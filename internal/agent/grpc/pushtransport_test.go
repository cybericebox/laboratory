package grpc

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/cybericebox/laboratory/internal/imagepolicy"
	"github.com/cybericebox/laboratory/internal/netguard"
	"github.com/cybericebox/laboratory/internal/netguard/netguardtest"
	"github.com/cybericebox/laboratory/pkg/agent/protobuf"
)

// stubRT answers 200 and notes what reached it: what the guard let through.
type stubRT struct{ got []string }

func (s *stubRT) RoundTrip(r *http.Request) (*http.Response, error) {
	s.got = append(s.got, r.URL.String())
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("")), Request: r, Header: http.Header{}}, nil
}

func stubbed(registry string, auth []string, deny ...string) (*pushTransport, *stubRT) {
	t := newPushTransport(registry, auth, imagepolicy.Policy{Deny: deny}, nil)
	s := &stubRT{}
	t.base = s
	return t, s
}

func req(t *testing.T, rawURL string, hop bool) *http.Request {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	r := &http.Request{Method: http.MethodGet, URL: u, Header: http.Header{}}
	if hop {
		r.Response = &http.Response{StatusCode: 307}
	}
	return r
}

// The push client is led nowhere but the registry's own host (and a token host named for that registry), over https.
func TestPushTransportSendsOnlyWhereTheRegistryIs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		registry string
		url      string
		hop      bool
		deny     []string
		ok       bool
	}{
		{"the registry", "reg.example.com", "https://reg.example.com/v2/", false, nil, true},
		{"the registry, its port spelled out", "reg.example.com", "https://reg.example.com:443/v2/x", false, nil, true},
		{"a registry on its port", "reg.example.com:5000", "https://reg.example.com:5000/v2/", false, nil, true},
		{"a redirect on the registry", "reg.example.com", "https://reg.example.com/blob", true, nil, true},
		{"the token host of Docker Hub", "index.docker.io", "https://auth.docker.io/token?service=x", false, nil, true},

		{"plain http", "reg.example.com", "http://reg.example.com/v2/", false, nil, false},
		{"another port of the registry", "reg.example.com", "https://reg.example.com:8443/v2/", false, nil, false},
		{"another host (a token realm or an upload Location)", "reg.example.com", "https://evil.example.org/token", false, nil, false},
		{"the token host of another registry", "reg.example.com", "https://auth.docker.io/token", false, nil, false},
		{"credentials in the address", "reg.example.com", "https://user:pw@reg.example.com/", false, nil, false},
		{"a redirect to another host", "reg.example.com", "https://cdn.example.net/blob", true, nil, false},
		{"a redirect to a token host", "index.docker.io", "https://auth.docker.io/token", true, nil, false},
		{"a redirect to another port", "reg.example.com", "https://reg.example.com:8443/blob", true, nil, false},
		{"the metadata address", "reg.example.com", "https://169.254.169.254/latest/meta-data/", false, nil, false},
		{"loopback", "reg.example.com", "https://localhost/", false, nil, false},
		{"loopback by a redirect", "reg.example.com", "https://127.0.0.1/", true, nil, false},
		{"a token host on the deny list", "index.docker.io", "https://auth.docker.io/token", false, []string{"auth.docker.io"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, stub := stubbed(tc.registry, defaultPushAuthHosts[tc.registry], tc.deny...)
			_, err := tr.RoundTrip(req(t, tc.url, tc.hop))
			switch {
			case tc.ok && err != nil:
				t.Fatalf("must go through: %v", err)
			case !tc.ok && !errors.Is(err, errPushRefused):
				t.Fatalf("must be refused: %v", err)
			}
			if tc.ok != (len(stub.got) == 1) {
				t.Fatalf("what reached the network: %v", stub.got)
			}
		})
	}
}

// A redirect that the HTTP client follows by itself is judged as a hop.
func TestPushTransportRefusesARedirectOutOfTheRegistry(t *testing.T) {
	tr, _ := stubbed("reg.example.com", nil)
	var sent []string
	tr.base = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		sent = append(sent, r.URL.String())
		h := http.Header{}
		h.Set("Location", "https://169.254.169.254/latest/meta-data/")
		return &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: h, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})
	_, err := (&http.Client{Transport: tr}).Get("https://reg.example.com/v2/blob")
	if !errors.Is(err, errPushRefused) || len(sent) != 1 {
		t.Fatalf("err %v, sent %v", err, sent)
	}
}

// A name that is changed to an internal address is refused at the connection, the address judged being the one dialed: the registry's name
// resolves to the loopback, where a listener would have answered.
func TestPushTransportRefusesANameThatResolvesToAnInternalAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	registry := "reg.example.com:" + strconv.Itoa(port)
	tr := newPushTransport(registry, nil, imagepolicy.Policy{}, netguardtest.DNSServer(t))
	r, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+registry+"/v2/", nil)
	if _, err := tr.RoundTrip(r); !errors.Is(err, netguard.ErrInternalAddress) {
		t.Fatalf("%v", err)
	}
	if accepted.Load() != 0 {
		t.Fatal("the connection was made")
	}
}

// What the dialer refuses, by address.
func TestPushDialerRefusesInternalAddresses(t *testing.T) {
	for _, a := range []string{
		"127.0.0.1:443", "[::1]:443", "169.254.169.254:443", "10.1.2.3:443", "172.16.0.5:443", "192.168.1.1:443", "100.64.0.1:443", "0.0.0.0:443",
		"[fd00::1]:443", "[fe80::1]:443", "[::ffff:10.0.0.1]:443", "[::ffff:169.254.169.254]:443", "224.0.0.1:443",
	} {
		if err := netguard.RefuseInternalAddress("tcp", a, nil); !errors.Is(err, netguard.ErrInternalAddress) {
			t.Errorf("%s: %v", a, err)
		}
	}
	if err := netguard.RefuseInternalAddress("tcp", "93.184.216.34:443", nil); err != nil {
		t.Errorf("a public address: %v", err)
	}
	// the transport never uses a proxy of the environment: the proxy's address would be the one judged
	if tr, ok := newPushTransport("reg.example.com", nil, imagepolicy.Policy{}, nil).base.(*http.Transport); !ok || tr.Proxy != nil {
		t.Error("the push transport must not use a proxy")
	}
}

// What a failed push says is fixed text and a status, never the body of an answer or a host the registry named.
func TestPushErrorsAreFixedText(t *testing.T) {
	body := &transport.Error{StatusCode: 403, Errors: []transport.Diagnostic{{Code: "DENIED", Message: "secret-from-registry http://169.254.169.254/"}}}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{body, "the registry answered HTTP 403"},
		{&url.Error{Op: "Get", URL: "https://evil.example.org/t", Err: &pushRefusal{"a host that is neither the registry nor its token host"}}, "a request the registry led to was refused (a host that is neither the registry nor its token host)"},
		{&net.OpError{Op: "dial", Err: netguard.ErrInternalAddress}, "the registry host resolves to an address that is not allowed"},
		{context.DeadlineExceeded, "the registry did not answer in time"},
		{errors.New("dial tcp 10.1.2.3:443: connect: connection refused: evil text"), "the registry could not be reached"},
	} {
		if got := pushError(tc.err); got != tc.want {
			t.Errorf("%v: %q, want %q", tc.err, got, tc.want)
		}
	}
}

// Through the whole call: a registry whose name resolves to an internal address is Unavailable with the fixed text, and nothing is sent.
func TestPromoteSnapshotRefusesARegistryOnAnInternalAddress(t *testing.T) {
	rig, reg := promoteRig(t, "", []tent{{name: "f", body: "x"}})
	rig.h.SetPushTransport(nil)
	rig.h.pushResolver = netguardtest.DNSServer(t)
	_, err := rig.h.PromoteSnapshot(context.Background(), &protobuf.PromoteSnapshotRequest{Ref: webRef, Repository: "reg.example.com/team/web"})
	if status.Code(err) != codes.Unavailable || !strings.Contains(err.Error(), "resolves to an address that is not allowed") {
		t.Fatalf("%v", err)
	}
	if len(reg.paths) != 0 {
		t.Fatalf("nothing is sent: %v", reg.paths)
	}
}
