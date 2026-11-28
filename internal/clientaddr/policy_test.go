package clientaddr_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cybericebox/laboratory/internal/clientaddr"
)

// testCA is a self-signed CA certificate; chain is what a verified connection of that CA reports.
type testCA struct {
	cert *x509.Certificate
	hash string
}

func newCA(t *testing.T, cn string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Raw)
	return testCA{cert: cert, hash: hex.EncodeToString(sum[:])}
}

// state is a TLS session verified against ca: the leaf, then the CA at the end of the chain.
func (c testCA) state() *tls.ConnectionState {
	leaf := &x509.Certificate{Raw: []byte("leaf of " + c.cert.Subject.CommonName)}
	return &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf, c.cert}}}
}

func request(remote string, state *tls.ConnectionState, headers map[string][]string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = remote
	req.TLS = state
	for k, v := range headers {
		req.Header[http.CanonicalHeaderKey(k)] = v
	}
	return req
}

func TestPolicyRules(t *testing.T) {
	cf := newCA(t, "Cloudflare Origin Pull CA")
	own := newCA(t, "Own Proxy CA")
	h := func(k string, v ...string) map[string][]string { return map[string][]string{k: v} }

	cases := []struct {
		name    string
		setting string
		remote  string
		state   *tls.ConnectionState
		headers map[string][]string
		want    string
	}{
		// default and "none"
		{"default: cert reads CF header", "", "10.0.0.5:1", cf.state(), h("CF-Connecting-IP", "198.51.100.7"), "198.51.100.7"},
		{"default: no cert, header ignored", "", "10.0.0.5:1", nil, h("CF-Connecting-IP", "198.51.100.7"), "10.0.0.5"},
		{"default: unverified TLS, header ignored", "", "10.0.0.5:1", &tls.ConnectionState{}, h("CF-Connecting-IP", "198.51.100.7"), "10.0.0.5"},
		{"default: XFF never read", "", "10.0.0.5:1", cf.state(), h("X-Forwarded-For", "198.51.100.7"), "10.0.0.5"},
		{"none trusts nothing", "none", "10.0.0.5:1", cf.state(), h("CF-Connecting-IP", "198.51.100.7"), "10.0.0.5"},

		// address rules
		{"cidr: peer inside, X-Real-IP", "cidr:10.0.0.0/8 -> X-Real-IP", "10.1.2.3:1", nil, h("X-Real-IP", "198.51.100.7"), "198.51.100.7"},
		{"cidr: peer outside, header from an untrusted peer", "cidr:10.0.0.0/8 -> X-Real-IP", "203.0.113.9:1", nil, h("X-Real-IP", "198.51.100.7"), "203.0.113.9"},
		{"cidr: second CIDR of the list", "cidr:10.0.0.0/8, 192.168.0.0/16 -> CF-Connecting-IP", "192.168.1.1:1", nil, h("CF-Connecting-IP", "198.51.100.7"), "198.51.100.7"},
		{"cidr: bare address is a host rule", "cidr:10.0.0.5 -> X-Real-IP", "10.0.0.5:1", nil, h("X-Real-IP", "198.51.100.7"), "198.51.100.7"},
		{"cidr: bare address does not widen", "cidr:10.0.0.5 -> X-Real-IP", "10.0.0.6:1", nil, h("X-Real-IP", "198.51.100.7"), "10.0.0.6"},
		{"cidr: IPv6 peer", "cidr:fd00::/8 -> X-Real-IP", "[fd00::1]:1", nil, h("X-Real-IP", "2001:db8::7"), "2001:db8::7"},
		{"cidr: IPv6 peer outside", "cidr:fd00::/8 -> X-Real-IP", "[2001:db8::9]:1", nil, h("X-Real-IP", "2001:db8::7"), "2001:db8::9"},
		{"cidr: IPv4-mapped peer matches the IPv4 CIDR", "cidr:10.0.0.0/8 -> X-Real-IP", "[::ffff:10.0.0.5]:1", nil, h("X-Real-IP", "198.51.100.7"), "198.51.100.7"},
		{"cidr: mapped CIDR matches the IPv4 peer", "cidr:::ffff:10.0.0.0/104 -> X-Real-IP", "10.0.0.5:1", nil, h("X-Real-IP", "198.51.100.7"), "198.51.100.7"},
		{"cidr: mapped header value is unmapped", "cidr:10.0.0.0/8 -> X-Real-IP", "10.0.0.5:1", nil, h("X-Real-IP", "::ffff:198.51.100.7"), "198.51.100.7"},
		{"cidr: certificate does not matter", "cidr:10.0.0.0/8 -> X-Real-IP", "203.0.113.9:1", cf.state(), h("X-Real-IP", "198.51.100.7"), "203.0.113.9"},
		{"cidr: peer that is not an address", "cidr:10.0.0.0/8 -> X-Real-IP", "example.test:80", nil, h("X-Real-IP", "198.51.100.7"), ""},

		// malformed header values keep the peer
		{"X-Real-IP missing", "cidr:10.0.0.0/8 -> X-Real-IP", "10.0.0.5:1", nil, nil, "10.0.0.5"},
		{"X-Real-IP garbage", "cidr:10.0.0.0/8 -> X-Real-IP", "10.0.0.5:1", nil, h("X-Real-IP", "nope"), "10.0.0.5"},
		{"X-Real-IP list", "cidr:10.0.0.0/8 -> X-Real-IP", "10.0.0.5:1", nil, h("X-Real-IP", "1.2.3.4, 5.6.7.8"), "10.0.0.5"},
		{"X-Real-IP two lines", "cidr:10.0.0.0/8 -> X-Real-IP", "10.0.0.5:1", nil, h("X-Real-IP", "1.2.3.4", "5.6.7.8"), "10.0.0.5"},
		{"X-Real-IP port", "cidr:10.0.0.0/8 -> X-Real-IP", "10.0.0.5:1", nil, h("X-Real-IP", "1.2.3.4:80"), "10.0.0.5"},
		{"X-Real-IP zone", "cidr:10.0.0.0/8 -> X-Real-IP", "10.0.0.5:1", nil, h("X-Real-IP", "fe80::1%eth0"), "10.0.0.5"},
		{"X-Real-IP empty", "cidr:10.0.0.0/8 -> X-Real-IP", "10.0.0.5:1", nil, h("X-Real-IP", ""), "10.0.0.5"},

		// X-Forwarded-For
		{"XFF: one entry", "cidr:10.0.0.0/8 -> X-Forwarded-For", "10.0.0.5:1", nil, h("X-Forwarded-For", "198.51.100.7"), "198.51.100.7"},
		{"XFF: injected left entries are never read", "cidr:10.0.0.0/8 -> X-Forwarded-For", "10.0.0.5:1", nil, h("X-Forwarded-For", "6.6.6.6, 7.7.7.7, 198.51.100.7"), "198.51.100.7"},
		{"XFF: trusted hops on the right are skipped", "cidr:10.0.0.0/8 -> X-Forwarded-For", "10.0.0.5:1", nil, h("X-Forwarded-For", "6.6.6.6, 198.51.100.7, 10.0.0.9, 10.0.0.8"), "198.51.100.7"},
		{"XFF: several lines read as one list", "cidr:10.0.0.0/8 -> X-Forwarded-For", "10.0.0.5:1", nil, h("X-Forwarded-For", "6.6.6.6", "198.51.100.7, 10.0.0.9"), "198.51.100.7"},
		{"XFF: only trusted entries keep the peer", "cidr:10.0.0.0/8 -> X-Forwarded-For", "10.0.0.5:1", nil, h("X-Forwarded-For", "10.0.0.9, 10.0.0.8"), "10.0.0.5"},
		{"XFF: malformed entry stops the walk", "cidr:10.0.0.0/8 -> X-Forwarded-For", "10.0.0.5:1", nil, h("X-Forwarded-For", "198.51.100.7, garbage, 10.0.0.9"), "10.0.0.5"},
		{"XFF: malformed entry first from the right", "cidr:10.0.0.0/8 -> X-Forwarded-For", "10.0.0.5:1", nil, h("X-Forwarded-For", "198.51.100.7, 1.2.3.4:80"), "10.0.0.5"},
		{"XFF: empty entry stops the walk", "cidr:10.0.0.0/8 -> X-Forwarded-For", "10.0.0.5:1", nil, h("X-Forwarded-For", "198.51.100.7, "), "10.0.0.5"},
		{"XFF: empty header", "cidr:10.0.0.0/8 -> X-Forwarded-For", "10.0.0.5:1", nil, h("X-Forwarded-For", ""), "10.0.0.5"},
		{"XFF: missing", "cidr:10.0.0.0/8 -> X-Forwarded-For", "10.0.0.5:1", nil, nil, "10.0.0.5"},
		{"XFF: from an untrusted peer", "cidr:10.0.0.0/8 -> X-Forwarded-For", "203.0.113.9:1", nil, h("X-Forwarded-For", "198.51.100.7"), "203.0.113.9"},
		{"XFF: IPv6 entries and trusted IPv6 hop", "cidr:10.0.0.0/8,fd00::/8 -> X-Forwarded-For", "10.0.0.5:1", nil, h("X-Forwarded-For", "2001:db8::7, fd00::9"), "2001:db8::7"},
		{"XFF: mapped entry is unmapped and skipped when trusted", "cidr:10.0.0.0/8 -> X-Forwarded-For", "10.0.0.5:1", nil, h("X-Forwarded-For", "198.51.100.7, ::ffff:10.0.0.9"), "198.51.100.7"},
		{"XFF: zone entry is malformed", "cidr:10.0.0.0/8 -> X-Forwarded-For", "10.0.0.5:1", nil, h("X-Forwarded-For", "fe80::1%eth0"), "10.0.0.5"},
		{"XFF: header name is case-insensitive in the setting", "cidr:10.0.0.0/8 -> x-forwarded-for", "10.0.0.5:1", nil, h("X-Forwarded-For", "198.51.100.7"), "198.51.100.7"},
		{"XFF with a certificate rule skips the CIDRs of the address rules", "cidr:10.0.0.0/8 -> X-Real-IP; cert -> X-Forwarded-For", "203.0.113.9:1", cf.state(), h("X-Forwarded-For", "6.6.6.6, 198.51.100.7, 10.0.0.9"), "198.51.100.7"},

		// certificate rules by CA
		{"cert by fingerprint: right CA", "cert:sha256:" + cf.hash + " -> CF-Connecting-IP", "10.0.0.5:1", cf.state(), h("CF-Connecting-IP", "198.51.100.7"), "198.51.100.7"},
		{"cert by fingerprint: upper case and colons", "cert:sha256:" + strings.ToUpper(colons(cf.hash)) + " -> CF-Connecting-IP", "10.0.0.5:1", cf.state(), h("CF-Connecting-IP", "198.51.100.7"), "198.51.100.7"},
		{"cert by fingerprint: another CA does not unlock the header", "cert:sha256:" + cf.hash + " -> CF-Connecting-IP", "10.0.0.5:1", own.state(), h("CF-Connecting-IP", "198.51.100.7"), "10.0.0.5"},
		{"cert by subject: right CA", "cert:subject:CN=Cloudflare Origin Pull CA -> CF-Connecting-IP", "10.0.0.5:1", cf.state(), h("CF-Connecting-IP", "198.51.100.7"), "198.51.100.7"},
		{"cert by subject: another CA", "cert:subject:CN=Cloudflare Origin Pull CA -> CF-Connecting-IP", "10.0.0.5:1", own.state(), h("CF-Connecting-IP", "198.51.100.7"), "10.0.0.5"},
		{"cert by CA without a verified chain", "cert:sha256:" + cf.hash + " -> CF-Connecting-IP", "10.0.0.5:1", &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cf.cert}}, h("CF-Connecting-IP", "198.51.100.7"), "10.0.0.5"},
		{"two CAs, two headers: Cloudflare", "cert:sha256:" + cf.hash + " -> CF-Connecting-IP; cert:sha256:" + own.hash + " -> X-Real-IP", "10.0.0.5:1", cf.state(), map[string][]string{"CF-Connecting-IP": {"198.51.100.7"}, "X-Real-IP": {"6.6.6.6"}}, "198.51.100.7"},
		{"two CAs, two headers: own proxy", "cert:sha256:" + cf.hash + " -> CF-Connecting-IP; cert:sha256:" + own.hash + " -> X-Real-IP", "10.0.0.5:1", own.state(), map[string][]string{"CF-Connecting-IP": {"6.6.6.6"}, "X-Real-IP": {"198.51.100.7"}}, "198.51.100.7"},
		{"two CAs: own proxy cert, Cloudflare header ignored", "cert:sha256:" + cf.hash + " -> CF-Connecting-IP; cert:sha256:" + own.hash + " -> X-Real-IP", "10.0.0.5:1", own.state(), h("CF-Connecting-IP", "6.6.6.6"), "10.0.0.5"},

		// order: the first matching rule decides, even when its header is missing
		{"first match decides", "cidr:10.0.0.0/8 -> X-Real-IP; cert -> CF-Connecting-IP", "10.0.0.5:1", cf.state(), h("CF-Connecting-IP", "198.51.100.7"), "10.0.0.5"},
		{"later rule applies when the first does not match", "cidr:192.168.0.0/16 -> X-Real-IP; cert -> CF-Connecting-IP", "10.0.0.5:1", cf.state(), h("CF-Connecting-IP", "198.51.100.7"), "198.51.100.7"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := clientaddr.Parse(c.setting)
			if err != nil {
				t.Fatal(err)
			}
			req := request(c.remote, c.state, c.headers)
			if got := p.FromRequest(req); got != c.want {
				t.Errorf("Policy.FromRequest: got %q want %q", got, c.want)
			}
			// the package function reads the policy from the request context
			req = req.WithContext(clientaddr.NewContext(req.Context(), p))
			if got := clientaddr.FromRequest(req); got != c.want {
				t.Errorf("FromRequest with the policy in the context: got %q want %q", got, c.want)
			}
		})
	}
}

func colons(hexString string) string {
	var parts []string
	for i := 0; i < len(hexString); i += 2 {
		parts = append(parts, hexString[i:i+2])
	}
	return strings.Join(parts, ":")
}

func TestNilPolicyAndContextDefault(t *testing.T) {
	var p *clientaddr.Policy
	req := request("10.0.0.5:1", newCA(t, "x").state(), map[string][]string{"CF-Connecting-IP": {"198.51.100.7"}})
	if got := p.FromRequest(req); got != "10.0.0.5" {
		t.Errorf("nil policy: %q", got)
	}
	if got := p.FromRequest(nil); got != "" {
		t.Errorf("nil request: %q", got)
	}
	// no policy, or a nil one, in the context fails closed
	if got := clientaddr.FromRequest(req); got != "10.0.0.5" {
		t.Errorf("no policy in context: %q", got)
	}
	req = req.WithContext(clientaddr.NewContext(context.Background(), nil))
	if got := clientaddr.FromRequest(req); got != "10.0.0.5" {
		t.Errorf("nil policy in context: %q", got)
	}
	// the default is what Parse("") gives
	def, _ := clientaddr.Parse("")
	req = req.WithContext(clientaddr.NewContext(context.Background(), def))
	if got := clientaddr.FromRequest(req); got != "198.51.100.7" {
		t.Errorf("default policy in context: %q", got)
	}
	// "none" in the context turns the default off
	none, _ := clientaddr.Parse("none")
	req = req.WithContext(clientaddr.NewContext(context.Background(), none))
	if got := clientaddr.FromRequest(req); got != "10.0.0.5" {
		t.Errorf("none in context: %q", got)
	}
}

func TestParseRejects(t *testing.T) {
	cases := []struct{ setting, want string }{
		{"cert", "who -> header"},
		{"cert ->", "is not one of"},
		{"cert -> Forwarded", "is not one of"},
		{"cert -> True-Client-IP", "is not one of"},
		{"-> X-Real-IP", "who"},
		{"proxy -> X-Real-IP", "who"},
		{"cidr:10.0.0.0/33 -> X-Real-IP", "cidr"},
		{"cidr:nonsense -> X-Real-IP", "cidr"},
		{"cidr: -> X-Real-IP", "cidr"},
		{"cidr:fe80::1%eth0 -> X-Real-IP", "cidr"},
		{"cert:sha256:abcd -> CF-Connecting-IP", "64 hex"},
		{"cert:sha256:zz -> CF-Connecting-IP", "64 hex"},
		{"cert:subject: -> CF-Connecting-IP", "subject"},
		{"cert -> CF-Connecting-IP;", "empty rule"},
		{"cidr:0.0.0.0/0 -> X-Real-IP", "every peer"},
		{"cidr:::/0 -> CF-Connecting-IP", "every peer"},
		{"cidr:10.0.0.0/8,0.0.0.0/0 -> X-Real-IP", "every peer"},
		{"cidr:::ffff:0.0.0.0/96 -> X-Real-IP", "every peer"},
		{"cert -> CF-Connecting-IP;; cert -> X-Real-IP", "empty rule"},
	}
	for _, c := range cases {
		_, err := clientaddr.Parse(c.setting)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: want error containing %q, got %v", c.setting, c.want, err)
		}
	}
	for _, ok := range []string{"", "  ", "none", clientaddr.DefaultTrust, "cert -> cf-connecting-ip", "cidr:0.0.0.0/0 -> X-Forwarded-For", "cidr:::/0 -> X-Forwarded-For", "cidr:10.0.0.0/8,fd00::/8 -> X-Forwarded-For; cert -> CF-Connecting-IP"} {
		if _, err := clientaddr.Parse(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
}
