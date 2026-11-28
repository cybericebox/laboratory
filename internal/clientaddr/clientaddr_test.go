package clientaddr

import (
	"net/http/httptest"
	"testing"
)

func TestFromAddr(t *testing.T) {
	for in, want := range map[string]string{
		"198.51.100.7:4242":    "198.51.100.7",
		"198.51.100.7":         "198.51.100.7",
		"[2001:db8::1]:443":    "2001:db8::1",
		"[::ffff:192.0.2.1]:1": "192.0.2.1",
		"fe80::1%eth0":         "",
		"example.com:80":       "",
		"":                     "",
	} {
		if got := FromAddr(in); got != want {
			t.Errorf("FromAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPublic(t *testing.T) {
	for in, want := range map[string]string{
		"198.51.100.7": "198.51.100.7",
		"2001:db8::1":  "2001:db8::1",
		"10.8.0.5":     "",
		"172.16.3.4":   "",
		"192.168.1.1":  "",
		"100.64.0.9":   "",
		"127.0.0.1":    "",
		"169.254.1.1":  "",
		"0.0.0.0":      "",
		"224.0.0.1":    "",
		"fc00::1":      "",
		"::1":          "",
		"fe80::1":      "",
		"junk":         "",
		"":             "",
	} {
		if got := Public(in); got != want {
			t.Errorf("Public(%q) = %q, want %q", in, got, want)
		}
	}
}

// A forwarding header never decides the address: only the peer does.
func TestPublicFromRequestIgnoresHeaders(t *testing.T) {
	r := httptest.NewRequest("GET", "http://x/", nil)
	r.RemoteAddr = "198.51.100.7:4242"
	for _, h := range []string{"X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP", "True-Client-IP"} {
		r.Header.Set(h, "203.0.113.9")
	}
	if got := PublicFromRequest(r); got != "198.51.100.7" {
		t.Fatalf("got %q", got)
	}
	r.RemoteAddr = "10.0.0.3:1"
	if got := PublicFromRequest(r); got != "" {
		t.Fatalf("an internal peer must not be recorded, got %q", got)
	}
	if PublicFromRequest(nil) != "" {
		t.Fatal("nil request")
	}
}
