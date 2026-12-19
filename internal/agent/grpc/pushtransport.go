package grpc

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"

	"github.com/cybericebox/laboratory/internal/imagepolicy"
	"github.com/cybericebox/laboratory/internal/netguard"
)

// A push goes to a registry the tenant named, with the tenant's credentials. The name was checked against the push policy and the platform
// deny list, but a registry (or an answer it forges) can lead the client elsewhere: a token realm, an upload Location or a redirect may name
// any host. pushTransport is what the push client talks through: it
//   - speaks https only;
//   - lets a request go to the registry's own host and port, or to a token host that is named for that registry (defaultPushAuthHosts), and to
//     nothing else; a redirect (a request that answers another) only to the registry's own host and port;
//   - checks every host it is about to call against the platform deny list and the image cache;
//   - never uses a proxy of the environment, and connects through a dialer that refuses loopback, link-local (the metadata address),
//     private (RFC 1918, fc00::/7), CGNAT, unspecified and multicast addresses at the moment it connects, so the address that is judged is the
//     address that is used (a name that is changed to an internal one between a check and the connection cannot pass).
type pushTransport struct {
	host, port string
	authHosts  map[string]bool
	policy     imagepolicy.Policy
	base       http.RoundTripper
}

// defaultPushAuthHosts are the token hosts besides its own that a registry's challenge may name.
var defaultPushAuthHosts = map[string][]string{
	"index.docker.io": {"auth.docker.io"},
}

// errPushRefused is the error of a request the push transport did not send.
var errPushRefused = errors.New("a request of the push was refused")

// pushRefusal is a refusal with a fixed reason (never a host or text taken from an answer).
type pushRefusal struct{ reason string }

func (r *pushRefusal) Error() string { return errPushRefused.Error() + ": " + r.reason }

func (r *pushRefusal) Is(target error) bool { return target == errPushRefused }

// newPushTransport is the transport of a push to registry ("host" or "host:port"). resolver is nil in production (the system resolver).
func newPushTransport(registry string, authHosts []string, policy imagepolicy.Policy, resolver *net.Resolver) *pushTransport {
	host, port := splitHostPort(registry, "443")
	t := &pushTransport{host: host, port: port, authHosts: map[string]bool{}, policy: policy}
	for _, h := range authHosts {
		t.authHosts[strings.ToLower(h)] = true
	}
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Resolver: resolver, Control: netguard.RefuseInternalAddress}
	t.base = &http.Transport{
		Proxy: nil, // a proxy would be the address that is judged, not the registry's
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          4,
	}
	return t
}

func splitHostPort(hostport, defaultPort string) (string, string) {
	hostport = strings.ToLower(hostport)
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		return h, p
	}
	return strings.Trim(hostport, "[]"), defaultPort
}

// RoundTrip implements http.RoundTripper.
func (t *pushTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.check(req); err != nil {
		return nil, err
	}
	return t.base.RoundTrip(req)
}

func (t *pushTransport) check(req *http.Request) error {
	u := req.URL
	if u.Scheme != "https" {
		return &pushRefusal{"only https is spoken"}
	}
	if u.User != nil {
		return &pushRefusal{"an address with credentials in it"}
	}
	host, port := splitHostPort(u.Host, "443")
	own := host == t.host && port == t.port
	switch {
	case own:
	case req.Response != nil:
		return &pushRefusal{"a redirect leaves the registry"}
	case t.authHosts[host] && port == "443":
	default:
		return &pushRefusal{"a host that is neither the registry nor its token host"}
	}
	// The deny list of the platform and the image cache apply to every host called, whatever name the registry used for it.
	if err := (imagepolicy.Policy{Deny: t.policy.Deny, CachePrefixes: t.policy.CachePrefixes}).Check(hostForPolicy(u) + "/x"); err != nil {
		return &pushRefusal{"a host the platform does not allow"}
	}
	return nil
}

// hostForPolicy is the "host[:port]" of a URL as an image reference can spell it.
func hostForPolicy(u *url.URL) string { return strings.ToLower(u.Host) }

// pushError is what a failed push says to the caller: a fixed text and, when the registry answered, its HTTP status. Nothing of an answer's body
// or of an address the registry named is passed on.
func pushError(err error) string {
	var te *transport.Error
	var refusal *pushRefusal
	switch {
	case errors.Is(err, netguard.ErrInternalAddress):
		return "the registry host resolves to an address that is not allowed"
	case errors.As(err, &refusal):
		return "a request the registry led to was refused (" + refusal.reason + ")"
	case errors.As(err, &te):
		return "the registry answered HTTP " + strconv.Itoa(te.StatusCode)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "the registry did not answer in time"
	}
	return "the registry could not be reached"
}
