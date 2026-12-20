package l7

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/cybericebox/laboratory/internal/activity"
	"github.com/cybericebox/laboratory/internal/bandwidth"
	"github.com/cybericebox/laboratory/internal/clientaddr"
	"github.com/cybericebox/laboratory/internal/grant"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
)

// BackendResolver maps (task, groupID) to a backend URL string.
type BackendResolver func(task, groupID string) (string, error)

// Attribution maps (task, groupID) to the lab a request reaches. It fails when
// the group does not own that lab.
type Attribution func(task, groupID string) (lab string, ok bool)

// Authorizer decides whether a LabGroupClient of a group may reach a lab. It is
type Authorizer func(groupID, client, lab string) bool

type Handler struct {
	// keys verifies the access grants the tenants' platforms sign; the proxy signs nothing.
	keys        KeyLookup
	groupTenant GroupTenant
	baseDomain  string
	// cookieName is the cookie a web host keeps its grant in (chart proxy.l7.grantCookieName).
	cookieName string
	// grantMax bounds exp - iat of a grant (chart proxy.l7.grantMaxTTL); origins are the platform pages that may post a grant (see
	// session.go); grants remembers verified cookies for a short time (see auth.go).
	grantMax  time.Duration
	origins   *EmbedMatcher
	grants    *grantCache
	resolver  BackendResolver
	transport http.RoundTripper

	access    *AccessReader
	prepare   func(context.Context, string) error
	meter     *Meter
	attribute Attribution
	authorize Authorizer
	now       func() time.Time
	// live holds the requests in flight so a lost access can cut them (see live.go); liveMax caps their lifetime.
	live    *liveSet
	liveMax time.Duration
	// caps bound the requests in flight (see LiveCaps); authLimit limits the handoff path.
	caps                       LiveCaps
	authLimit                  *bucketSet
	trust                      *clientaddr.Policy // who may name the client's address by a header (nil: the peer only)
	seen                       addressSeen        // the (client, address) pairs already handed to the activity ring
	activity                   *activity.Hub      // console sessions are handed to it (nil: activity reports are off)
	preAuthFine, preAuthCoarse *bucketSet         // per address, then per network, before anything is verified
	verifySem                  chan struct{}      // handoff verifications in flight (a cap, not a bucket)
	// accessLog, when set, writes a line per proxied request (see accesslog.go).
	accessLog *accessLog
	// terminal, when set, serves the console on a host of its own per device (see terminal.go).
	terminal *terminalState
	// throttle paces each participant to its fair share of the bandwidth class of this proxy (see pace.go); no limits until set.
	throttle *bandwidth.Throttle[string]
}

// upstreamTransport skips certificate verification for in-cluster backends
// that may use self-signed certificates. The trust boundary is the
// NetworkPolicy that admits only laboratory-proxy/app=proxy.
var upstreamTransport = &http.Transport{
	TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	}, // #nosec G402 — see comment above
	MaxIdleConns: 100,
	// Every task of a team is one upstream host: without this the default of 2 idle connections per host
	// makes every request beyond the second concurrent one open (and close) its own TCP connection.
	MaxIdleConnsPerHost: 100,
	IdleConnTimeout:     90 * time.Second,
}

func NewHandler(keys KeyLookup, baseDomain, cookieName string, resolver BackendResolver) *Handler {
	return &Handler{
		keys:       keys,
		baseDomain: baseDomain,
		cookieName: cookieName,
		resolver:   resolver,
		transport:  upstreamTransport,
		now:        time.Now,
		verifySem:  make(chan struct{}, 2*runtime.GOMAXPROCS(0)),
		live:       newLiveSet(),
		throttle:   bandwidth.NewThrottle[string](5 * time.Second),
		grantMax:   grant.DefaultMaxTTL,
		grants:     newGrantCache(),
	}
}

// WithGrantMaxTTL sets the longest accepted grant lifetime (exp - iat).
func (h *Handler) WithGrantMaxTTL(d time.Duration) *Handler {
	h.grantMax = d
	return h
}

// WithPlatformOrigins sets the pages that may post a grant: a post whose Origin is not matched is refused. Without it (or with an empty
// list) every post is refused.
func (h *Handler) WithPlatformOrigins(m *EmbedMatcher) *Handler {
	h.origins = m
	return h
}

// WithAccounting counts requests of a client per lab device. attribute
// maps the task host to the lab and device; without it nothing is counted.
func (h *Handler) WithAccounting(meter *Meter, attribute Attribution) *Handler {
	h.meter, h.attribute = meter, attribute
	return h
}

// WithGroupTenant tells the owner of a group. A grant whose issuer is not the tenant of its group
// is refused, and so is a session whose tenant no longer owns the group. Without it no
// grant is accepted.
func (h *Handler) WithGroupTenant(g GroupTenant) *Handler {
	h.groupTenant = g
	return h
}

// WithActivity keeps the facts of the console sessions in the ring of the hub (nil: activity reports are off).
func (h *Handler) WithActivity(hub *activity.Hub) *Handler {
	h.activity = hub
	return h
}

// WithAuthorizer restricts clients to the labs the group policy allows.
func (h *Handler) WithAuthorizer(authorize Authorizer) *Handler {
	h.authorize = authorize
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.live.stopping() {
		fail(w, r, http.StatusServiceUnavailable, pageBusy, "service unavailable")
		return
	}
	task, err := getTaskName(r, h.baseDomain)
	if err != nil {
		fail(w, r, http.StatusBadRequest, pageGone, "bad request")
		return
	}
	if h.serveOwnAuthKind(w, r, task) {
		return
	}
	// Only a web host is served from here on (a console host has been served above, when the console is on): a host of another kind (vnc, rdp,
	// a reserved letter), and a console host while the console is off, answer like a host that does not exist, whatever a request carries.
	if kind, _ := kindOfHost(task); kind != grant.KindWeb {
		fail(w, r, http.StatusNotFound, pageGone, "not found")
		return
	}
	if r.URL.Path == AuthPath {
		if !h.throttlePreAuth(w, r) {
			return
		}
		h.authenticate(w, r, task)
		return
	}
	// The grant is verified for this very host (a cookie of another device host, or one that names none, fails here).
	claims, err := h.cookieGrant(r, task)
	if err != nil {
		h.expired(w, r)
		return
	}
	client := claims.client()
	if client == "" {
		h.expired(w, r)
		return
	}
	namespace := ""
	var group AccessGroup
	if h.access != nil {
		group, err = h.access.Group(r.Context(), claims.Group)
		if err != nil || group.Tenant != claims.Tenant() {
			fail(w, r, http.StatusNotFound, pageGone, "not found")
			return
		}
		namespace = group.Namespace
	} else {
		if h.groupTenant != nil {
			if owner, ok := h.groupTenant(claims.Group); !ok || owner != claims.Tenant() {
				fail(w, r, http.StatusNotFound, pageGone, "not found")
				return
			}
		}
		namespace = ns(claims.Group)
	}
	backendURL, lab, ok := h.route(w, r, task, namespace, claims.Group, client, claims.Lab, claims.Dev)
	if !ok {
		return
	}
	target, err := url.Parse(backendURL)
	if err != nil {
		fail(w, r, http.StatusInternalServerError, pageFailed, "internal error")
		return
	}
	if h.prepare != nil {
		prepareCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		err = h.prepare(prepareCtx, namespace)
		cancel()
		if err != nil {
			fail(w, r, http.StatusServiceUnavailable, pageBusy, "service unavailable")
			return
		}
	}

	// The client address is read before the forwarding headers are stripped: only a header the policy trusts for this peer counts.
	clientAddr := h.trust.PublicFromRequest(r)
	h.noteAddress(namespace, client, lab, clientAddr, surfaceWeb, "", h.now())

	// Strip challenge cookie before forwarding.
	r = r.Clone(r.Context())
	stripCookie(r, h.cookieName)
	stripClientAddress(r.Header)
	r.Header.Set("X-Forwarded-Proto", schemeHTTPS)

	// Track the request: when the client loses access, CheckLive cancels it or closes its upgraded connection.
	clientCtx := r.Context()
	ctx, cancel := context.WithCancel(clientCtx)
	defer cancel()
	r = r.WithContext(ctx)
	entry := &liveEntry{group: claims.Group, client: client, lab: lab, tenant: claims.Tenant(), deadline: h.liveDeadline(claims.End()), cancel: cancel}
	if !h.live.tryAdd(entry, h.caps) {
		w.Header().Set("Retry-After", "5")
		fail(w, r, http.StatusTooManyRequests, pageBusy, "too many requests")
		return
	}
	defer h.live.remove(entry)
	transport := h.transport
	if h.accessLog != nil {
		rec := &accessRecorder{ResponseWriter: w}
		w = rec
		transport = &timedTransport{base: h.transport, rec: rec}
		defer h.accessLog.emit(rec, r, lab, clientAddr, clientCtx)
	}
	upgrade := &hijackRecorder{ResponseWriter: w, entry: entry, cookieName: h.cookieName, host: r.Host, baseDomain: h.baseDomain}
	w = upgrade

	deviceHost := r.Host
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = transport
	// A device must not set (or reset) the proxy's own session cookie: drop any Set-Cookie of that name from its responses.
	proxy.ModifyResponse = func(resp *http.Response) error {
		deviceResponseFilter(resp.Header, h.cookieName, deviceHost, h.baseDomain)
		return nil
	}

	// Count only what a client did to a known lab device, keyed by (group,
	// client, lab); the platform decides which groups are event traffic.
	if h.meter == nil || lab == "" {
		proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			upstreamFailed(w, r, err)
		}
		proxy.ServeHTTP(w, r)
		return
	}
	h.serveMeteredProxy(w, r, proxy, upgrade, namespace, client, lab)
}

func ns(groupID string) string { return GroupNamespace(groupID) }

// GroupNamespace is the namespace of a LabGroup the platform calls groupID: the group's custom resource is named
// after the id (encoded when the id is not a valid name). The namespace is the one in the group's status (a group
// created before the namespace prefix keeps its old one), else the name a new group gets.
func GroupNamespace(groupID string) string {
	groupNamespaceMu.RLock()
	r := groupReader
	groupNamespaceMu.RUnlock()
	name := names.EncodeName(groupID)
	if r != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var g laboratoryv1alpha1.LabGroup
		if err := r.Get(ctx, types.NamespacedName{Name: name}, &g); err == nil {
			return laboratoryv1alpha1.LabGroupNamespaceOf(&g)
		}
	}
	return laboratoryv1alpha1.LabGroupNamespace(name)
}

var (
	groupNamespaceMu sync.RWMutex
	groupReader      client.Reader
)

// UseGroupReader makes GroupNamespace read the LabGroup (from the proxy's cache) to find its namespace.
func UseGroupReader(r client.Reader) {
	groupNamespaceMu.Lock()
	groupReader = r
	groupNamespaceMu.Unlock()
}

// countingWriter counts only successfully written upstream body bytes.
type countingWriter struct {
	http.ResponseWriter
	request *RequestMeter
	pace    *pacer
}

func (w *countingWriter) Write(b []byte) (int, error) {
	if err := w.pace.wait(len(b)); err != nil {
		w.request.Incomplete()
		return 0, err
	}
	n, err := w.ResponseWriter.Write(b)
	w.request.AddIn(int64(n))
	if err != nil {
		w.request.Incomplete()
	}
	return n, err
}
func (w *countingWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// countingBody observes the body consumed by the upstream transport.
type countingBody struct {
	io.ReadCloser
	request *RequestMeter
	pace    *pacer
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if werr := b.pace.wait(n); werr != nil && err == nil {
		err = werr
	}
	b.request.AddOut(int64(n))
	if err != nil && err != io.EOF {
		b.request.Incomplete()
	}
	return n, err
}

// stripSessionCookie removes the Set-Cookie headers that name the proxy's session cookie, whatever their attributes
// (domain, path, expiry): the cookie is the proxy's, never the device's to set, replace or clear.
func stripSessionCookie(hdr http.Header, name string) {
	filterSetCookies(hdr, func(cookieName, _ string) bool { return cookieName != name })
}

// filterSetCookies keeps the Set-Cookie headers for which keep(name, domain) is true.
func filterSetCookies(hdr http.Header, keep func(name, domain string) bool) {
	values := hdr.Values("Set-Cookie")
	if len(values) == 0 {
		return
	}
	kept := make([]string, 0, len(values))
	for _, v := range values {
		parts := strings.Split(v, ";")
		cookieName, _, _ := strings.Cut(parts[0], "=")
		domain := ""
		for _, attr := range parts[1:] {
			k, val, _ := strings.Cut(strings.TrimSpace(attr), "=")
			if strings.EqualFold(k, "domain") {
				// a trailing dot names the same host (Domain=example.test. is Domain=example.test): compare without it
				domain = strings.TrimSuffix(strings.ToLower(strings.TrimPrefix(strings.TrimSpace(val), ".")), ".")
			}
		}
		if keep(strings.TrimSpace(cookieName), domain) {
			kept = append(kept, v)
		}
	}
	hdr.Del("Set-Cookie")
	for _, v := range kept {
		hdr.Add("Set-Cookie", v)
	}
}

// deviceResponseFilter is what a device's response may not do to the site around it. The labs are served on subdomains of one base domain
// that may itself sit under the platform's, so a device (its author is a participant) must not be able to:
//   - set a cookie for the whole base domain or any parent of it (a cookie that is host-only, or whose Domain is exactly the device's own
//     host, is left as it is);
//   - set a cookie named like the proxy's session cookie, whatever its domain;
//   - clear the site's data (Clear-Site-Data), pin it to HTTPS for good (Strict-Transport-Security) or set its Content-Security-Policy.
func deviceResponseFilter(hdr http.Header, sessionCookie, deviceHost, baseDomain string) {
	deviceHost = strings.ToLower(deviceHost)
	if h, _, ok := strings.Cut(deviceHost, ":"); ok {
		deviceHost = h
	}
	baseDomain = strings.ToLower(baseDomain)
	for _, name := range []string{"Clear-Site-Data", "Strict-Transport-Security", "Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		hdr.Del(name)
	}
	filterSetCookies(hdr, func(name, domain string) bool {
		if name == sessionCookie {
			return false
		}
		if domain == "" || domain == deviceHost {
			return true
		}
		// the base domain or a parent of it
		return domain != baseDomain && !strings.HasSuffix(baseDomain, "."+domain)
	})
}

// serveMeteredProxy runs after session, ownership, and route authorization,
// preserving upstream progress and incomplete accounting when forwarding aborts.
func (h *Handler) serveMeteredProxy(w http.ResponseWriter, r *http.Request, proxy *httputil.ReverseProxy, upgrade *hijackRecorder, namespace, client, lab string) {
	deviceHost := r.Host
	request := h.meter.Begin(namespace, client, lab, h.now())
	defer func() {
		if value := recover(); value != nil {
			request.Incomplete()
			request.End()
			panic(value)
		}
		request.End()
	}()
	pace := h.pacerFor(r.Context(), namespace, client)
	upgrade.pace = pace
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &countingBody{ReadCloser: r.Body, request: request, pace: pace}
	}
	proxy.ModifyResponse = func(resp *http.Response) error {
		deviceResponseFilter(resp.Header, h.cookieName, deviceHost, h.baseDomain)
		request.Responded(h.now())
		if resp.StatusCode == http.StatusSwitchingProtocols {
			if strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
				compression, known := websocketCompression(resp.Header.Get("Sec-WebSocket-Extensions"))
				if !known {
					request.Incomplete()
				} else {
					upgrade.meter = request
					upgrade.compression = compression
				}
			} else {
				request.Incomplete()
			}
		}
		return nil
	}
	rec := &countingWriter{ResponseWriter: w, request: request, pace: pace}
	proxy.ErrorHandler = func(_ http.ResponseWriter, r *http.Request, err error) {
		// Proxy-generated error pages are not traffic from a laboratory.
		upstreamFailed(w, r, err)
	}
	proxy.ServeHTTP(rec, r)
}

// clientAddressHeaders are the request headers that carry the address of a client (or of a hop on its way) under the common names.
var clientAddressHeaders = []string{
	"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Port", "X-Real-Ip", "X-Client-Ip", "True-Client-Ip",
	"Cf-Connecting-Ip", "X-Cluster-Client-Ip", "X-Originating-Ip",
	"Cf-Pseudo-Ipv4", "Cf-Connecting-Ipv6", "X-Envoy-External-Address", "Fastly-Client-Ip", "X-Original-Forwarded-For", "X-Forwarded",
}

// stripClientAddress makes sure no address of a client reaches a task device: what the client sent under those names is dropped, and
// X-Forwarded-For is set to nil, which tells the reverse proxy not to add the peer address itself (a nil entry, not an empty one).
// X-Forwarded-Proto stays.
func stripClientAddress(h http.Header) {
	for _, name := range clientAddressHeaders {
		h.Del(name)
	}
	h["X-Forwarded-For"] = nil
}

// serveOwnAuthKind serves the kinds that do not use the session cookie: the console (its own handoff, token and WebSocket, see terminal_console.go)
// and the screen of a vm (the same scheme, see vnc.go). It reports whether the host was one of them.
func (h *Handler) serveOwnAuthKind(w http.ResponseWriter, r *http.Request, task string) bool {
	switch _, _, kind := names.ParseAccessHost(task); {
	case kind == names.AccessKindTerminal && h.terminal != nil && h.access != nil:
		h.serveConsoleHost(w, r, task)
		return true
	case kind == names.AccessKindVNC && h.terminal != nil && h.terminal.cfg.Screens != nil && h.access != nil:
		h.serveVNCHost(w, r, task)
		return true
	}
	return false
}

// serveAccessKind answers a host that is the access of a kind other than http to a device and reports whether it did. The last character
// of the first label says which access the host is: a host of another kind is never the Service of a device. Only the console and the
// screen are served; rdp and the reserved characters answer like a host that does not exist.
func (h *Handler) serveAccessKind(w http.ResponseWriter, r *http.Request, task string) bool {
	_, _, kind := names.ParseAccessHost(task)
	if kind == "" || kind == names.AccessKindHTTP {
		return false
	}
	// the console is served before the cookie is looked at; nothing else is served
	fail(w, r, http.StatusNotFound, pageGone, "not found")
	return true
}

// route finds the backend and the lab of the task and checks that the client may use it. When it cannot it has answered the client itself:
// the starting page for a device without an address yet, "not found" for everything else (the same answer for an unknown host, a removed
// lab and a refused client).
// The grant is for one device (lab and dev): the host binding already says so, and the route the host resolves to must agree with it, which
// protects against a mistake in parsing a host. claimLab and claimDev are what the grant names.
func (h *Handler) route(w http.ResponseWriter, r *http.Request, task, namespace, groupID, client, claimLab, claimDev string) (backendURL, lab string, ok bool) {
	if h.access == nil {
		if backendURL, lab, ok = h.legacyRoute(task, groupID, client); !ok {
			fail(w, r, http.StatusNotFound, pageGone, "not found")
		}
		return backendURL, lab, ok
	}
	if h.serveAccessKind(w, r, task) {
		return "", "", false
	}
	route, err := h.access.Route(r.Context(), task, namespace)
	if errors.Is(err, ErrRouteNotReady) {
		// the device has no usable address yet: the lab is starting, nothing is connected to
		fail(w, r, http.StatusServiceUnavailable, pageStarting, "lab is starting")
		return "", "", false
	}
	if err != nil || route.Lab != claimLab || route.Device != claimDev || !h.access.Allowed(r.Context(), namespace, client, route.Lab) {
		fail(w, r, http.StatusNotFound, pageGone, "not found")
		return "", "", false
	}
	return route.URL, route.Lab, true
}

// legacyRoute is the route of a task without the access reader: the backend the resolver names, the lab the attribution gives and the
// authorization of the client for it. ok is false for any refusal.
func (h *Handler) legacyRoute(task, groupID, client string) (backendURL, lab string, ok bool) {
	backendURL, err := h.resolver(task, groupID)
	if err != nil {
		return "", "", false
	}
	if h.attribute != nil {
		if lab, _ = h.attribute(task, groupID); lab == "" {
			return "", "", false
		}
	}
	if h.authorize != nil && !h.authorize(groupID, client, lab) {
		return "", "", false
	}
	return backendURL, lab, true
}

// stripCookie removes the cookies of one name from the request, whatever number of Cookie headers carried them.
func stripCookie(r *http.Request, name string) {
	var kept []string
	for _, c := range r.Cookies() {
		if c.Name != name {
			kept = append(kept, c.Name+"="+c.Value)
		}
	}
	r.Header.Set("Cookie", strings.Join(kept, "; "))
}
