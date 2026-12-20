package proxyl7

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cybericebox/laboratory/internal/bandwidth"

	"github.com/cybericebox/laboratory/internal/errorlog"

	_ "github.com/cybericebox/laboratory/pkg/runtime"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	_ "k8s.io/client-go/plugin/pkg/client/auth"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/activity"
	"github.com/cybericebox/laboratory/internal/clientaddr"
	"github.com/cybericebox/laboratory/internal/health"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/proxy"
	"github.com/cybericebox/laboratory/internal/proxy/l7"
)

var scheme = runtime.NewScheme()

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(laboratoryv1alpha1.AddToScheme(scheme))
}

func Run() {
	journalLog, journal := errorlog.Setup("l7-proxy", errorlog.Instance(), zap.New())
	ctrl.SetLogger(journalLog)
	log := ctrl.Log.WithName("proxy-l7")

	cfg, err := proxy.LoadL7Config()
	if err != nil {
		log.Error(err, "load config")
		os.Exit(1)
	}

	mgr, err := ctrl.NewManager(
		ctrl.GetConfigOrDie(), ctrl.Options{
			Scheme:                 scheme,
			Metrics:                metricsserver.Options{BindAddress: "0"},
			HealthProbeBindAddress: cfg.HealthAddr,
			// Secrets are read for the tenants' access keys only: watch that namespace, nothing else.
			Cache: proxyCacheOptions(cfg),
		},
	)
	if err != nil {
		log.Error(err, "create manager")
		os.Exit(1)
	}

	trust, err := clientaddr.Parse(cfg.ClientIPTrust)
	if err != nil {
		log.Error(err, "CLIENT_IP_TRUST")
		os.Exit(1)
	}

	instance := cfg.Instance
	if instance == "" {
		instance, _ = os.Hostname()
	}
	started := time.Now()
	meter := l7.NewMeter(fmt.Sprintf("%s-%d", instance, started.UnixNano()), started)

	access := &l7.AccessReader{Reader: mgr.GetClient()}
	origins, err := l7.NewEmbedMatcher(cfg.PlatformOrigins, nil)
	if err != nil {
		log.Error(err, "PLATFORM_ORIGINS")
		os.Exit(1)
	}
	handler := l7.NewHandler(l7.SecretKeys(mgr.GetClient()), cfg.BaseDomain, cfg.CookieName, nil).
		WithGrantMaxTTL(cfg.GrantMaxTTL).WithPlatformOrigins(origins).
		WithAccounting(meter, nil).WithAccessReader(access).WithLiveMaxLifetime(cfg.LiveMaxLifetime).
		WithLiveCaps(l7.LiveCaps{PerClient: cfg.LivePerClient, PerGroup: cfg.LivePerGroup, Total: cfg.LiveTotal}).WithAuthRateLimit(cfg.AuthRate, cfg.AuthBurst).
		WithAccessLog(log.WithName("access"), cfg.SlowRequest).WithClientIPTrust(trust)
	if cfg.TerminalEnabled {
		tc := l7.DefaultTerminalConfig()
		tc.Log = log.WithName("console")
		tc.PerClient, tc.Idle, tc.Lifetime = cfg.TerminalPerClient, cfg.TerminalIdle, cfg.TerminalLifetime
		if tc.Embed, err = l7.NewEmbedMatcher(cfg.TerminalEmbedAllow, cfg.TerminalEmbedDeny); err != nil {
			log.Error(err, "the embedding lists of the console")
			os.Exit(1)
		}
		tc.Devices = access.Device
		if cfg.VNCEnabled {
			tc.Screens = access.VNCDevice
		}
		tc.Services = l7.EndpointDirectory(mgr.GetClient(), cfg.TerminalNamespace, names.DeviceAccessApp, cfg.TerminalPort)
		handler.WithTerminal(tc)
	}
	if activity.Enabled() {
		// Console sessions are handed, as raw facts, to the agent through a ring in the group namespace; off by default (activityReports.enabled).
		hub := activity.New(mgr.GetClient(), "proxy-"+instance)
		hub.Reader = mgr.GetAPIReader()
		hub.OnError = func(err error) { log.Error(err, "write activity report") }
		handler.WithActivity(hub)
		if err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error { hub.Run(ctx, activity.FlushEvery); return nil })); err != nil {
			log.Error(err, "add activity writer")
			os.Exit(1)
		}
	}
	// Register all required informers before the manager starts: readiness must
	// wait for each cache used by authorization, rather than an empty cache set.
	if err := warmProxyCache(context.Background(), mgr.GetCache(), cfg); err != nil {
		log.Error(err, "register proxy cache")
		os.Exit(1)
	}

	reports := &l7.ReportWriter{
		Reader: mgr.GetAPIReader(), Writer: mgr.GetClient(), Meter: meter, Instance: instance,
		Namespaces: func(ctx context.Context) []string { return groupNamespaces(ctx, mgr.GetClient()) },
	}

	// Ready means the proxy really serves: the HTTPS listener is bound and the caches (groups, clients, policies, access keys) have synced.
	var listening health.Flag
	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		log.Error(err, "add health check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("caches", health.CacheSynced(mgr.GetCache())); err != nil {
		log.Error(err, "add ready check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("listener", listening.Check("the HTTPS listener is not bound yet")); err != nil {
		log.Error(err, "add ready check")
		os.Exit(1)
	}

	certWatcher, err := certwatcher.New(cfg.TLSCertPath, cfg.TLSKeyPath)
	if err != nil {
		log.Error(err, "init TLS cert watcher")
		os.Exit(1)
	}

	// Optional client CA bundle (chart proxy.l7.clientCA): the server then verifies a client certificate when one is given, so the "cert" rules
	// of CLIENT_IP_TRUST can match (Cloudflare's authenticated origin pull). A client without a certificate is served as before.
	var clientCAs *proxy.ClientCAs
	if cfg.TLSClientCAPath != "" {
		if clientCAs, err = proxy.LoadClientCAs(cfg.TLSClientCAPath); err != nil {
			log.Error(err, "TLS_CLIENT_CA_PATH")
			os.Exit(1)
		}
	}

	httpsSrv := proxy.NewHTTPServer(cfg, handler, clientCAs.Apply(&tls.Config{
		GetCertificate: certWatcher.GetCertificate,
		MinVersion:     tls.VersionTLS12,
		// a browser takes h2; the WebSocket of the console is HTTP/1.1.
		NextProtos: []string{"h2", "http/1.1"},
	}))

	for _, r := range []struct {
		runnable manager.Runnable
		name     string
	}{
		{certWatcher, "cert-watcher"},
		{manager.RunnableFunc(func(ctx context.Context) error {
			if clientCAs != nil {
				clientCAs.Run(ctx, proxy.ClientCAReloadEvery, func(changed bool, err error) {
					if err != nil {
						log.Error(err, "reload the client CA bundle; the previous one stays")
					} else if changed {
						log.Info("client CA bundle reloaded")
					}
				})
			}
			<-ctx.Done()
			return nil
		}), "client-ca-reload"},
		{manager.RunnableFunc(func(ctx context.Context) error {
			if !mgr.GetCache().WaitForCacheSync(ctx) {
				return nil
			}
			ln, err := net.Listen("tcp", httpsSrv.Addr)
			if err != nil {
				return err
			}
			defer func() { _ = ln.Close() }()
			return l7.RunLifecycle(ctx, httpsSrv, handler, reports, cfg.ReportInterval, cfg.LiveCheckInterval, func() error {
				listening.Set()
				return httpsSrv.ServeTLS(proxy.LimitListener(ln, cfg.MaxConnections), "", "")
			}, l7.LogReportFailure(log))
		}), "proxy-lifecycle"},
	} {
		if err := mgr.Add(r.runnable); err != nil {
			log.Error(err, "add runnable", "name", r.name)
			os.Exit(1)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	// The bandwidth limits of this node come from the operator's ConfigMap (a volume, the key of this node): the class of the proxy and the
	// ceiling of one participant. A pod made without the volume has no limits.
	go func() {
		err := bandwidth.WatchNode(ctx, bandwidth.ConfigMapDir, os.Getenv("NODE_NAME"),
			func(l bandwidth.Limits) {
				handler.Throttle().SetFloor(l.MinKbps)
				handler.Throttle().SetLimits(l.ClassKbps, l.CapKbps)
				log.Info("bandwidth limits", "classKbps", l.ClassKbps, "participantKbps", l.CapKbps, "participantMinKbps", l.MinKbps)
			},
			func(err error) { log.Error(err, "read the bandwidth annotation") })
		if err != nil {
			log.Error(err, "watch the bandwidth annotation")
		}
	}()

	log.Info("starting l7 proxy", "listen", cfg.Listen)
	errorlog.Start(ctx, journal, ctrl.GetConfigOrDie(), errorlog.Namespace("laboratory-system"), ctrl.Log.WithName("error-journal"))
	if err := mgr.Start(ctx); err != nil {
		log.Error(err, "manager error")
		os.Exit(1)
	}
}

func proxyCacheOptions(cfg *proxy.L7Config) cache.Options {
	by := map[client.Object]cache.ByObject{
		&corev1.Secret{}:                           {Namespaces: map[string]cache.Config{names.AccessKeysNamespace: {}}, Transform: l7.CompactCacheObject},
		&corev1.Service{}:                          {Transform: l7.CompactCacheObject},
		&laboratoryv1alpha1.Lab{}:                  {Transform: l7.CompactCacheObject},
		&laboratoryv1alpha1.LabGroup{}:             {Transform: l7.CompactCacheObject},
		&laboratoryv1alpha1.LabGroupClient{}:       {Transform: l7.CompactCacheObject},
		&laboratoryv1alpha1.LabGroupAccessPolicy{}: {Transform: l7.CompactCacheObject},
	}
	if cfg.TerminalEnabled {
		// The console reads the devices (their terminal settings and node) and the EndpointSlices of the device access service, and nothing
		// else: the slices are limited to the one namespace of the service and to its Service, and no pod is read at all.
		by[&laboratoryv1alpha1.Device{}] = cache.ByObject{Transform: l7.CompactCacheObject}
		by[&discoveryv1.EndpointSlice{}] = cache.ByObject{
			Namespaces: map[string]cache.Config{cfg.TerminalNamespace: {LabelSelector: labels.SelectorFromSet(labels.Set{l7.ServiceNameLabel: names.DeviceAccessApp})}},
			Transform:  l7.CompactCacheObject,
		}
	}
	return cache.Options{ReaderFailOnMissingInformer: true, ByObject: by}
}
func warmProxyCache(ctx context.Context, c cache.Cache, cfg *proxy.L7Config) error {
	objects := []client.Object{&corev1.Secret{}, &corev1.Service{}, &laboratoryv1alpha1.Lab{}, &laboratoryv1alpha1.LabGroup{}, &laboratoryv1alpha1.LabGroupClient{}, &laboratoryv1alpha1.LabGroupAccessPolicy{}}
	if cfg.TerminalEnabled {
		objects = append(objects, &laboratoryv1alpha1.Device{}, &discoveryv1.EndpointSlice{})
	}
	for _, object := range objects {
		if _, err := c.GetInformer(ctx, object, cache.BlockUntilSynced(false)); err != nil {
			return err
		}
	}
	return nil
}

func groupNamespaces(ctx context.Context, reader client.Reader) []string {
	var groups laboratoryv1alpha1.LabGroupList
	if err := reader.List(ctx, &groups); err != nil {
		return nil
	}
	out := make([]string, 0, len(groups.Items))
	for i := range groups.Items {
		out = append(out, laboratoryv1alpha1.LabGroupNamespaceOf(&groups.Items[i]))
	}
	return out
}
