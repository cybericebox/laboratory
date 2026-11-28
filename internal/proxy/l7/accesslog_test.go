package l7

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/golang-jwt/jwt/v5"

	"github.com/cybericebox/laboratory/internal/clientaddr"
)

type logLines struct {
	mu    sync.Mutex
	lines []map[string]any
}

func (l *logLines) sink() logr.Logger {
	return funcr.NewJSON(func(obj string) {
		var m map[string]any
		if json.Unmarshal([]byte(obj), &m) == nil {
			l.mu.Lock()
			l.lines = append(l.lines, m)
			l.mu.Unlock()
		}
	}, funcr.Options{})
}

// The line names the peer of the connection (the public address) and nothing a client could choose: no forwarding header, no query.
func TestAccessLog_OneLinePerRequestWithPeerAddress(t *testing.T) {
	lab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(40 * time.Millisecond)
		_, _ = w.Write([]byte("hello"))
	}))
	defer lab.Close()
	var got logLines
	h := errHandler(t, func(string, string) (string, error) { return lab.URL, nil }).
		WithAccounting(NewMeter("b", time.Now()), func(string, string) (string, bool) { return "c-1", true }).
		WithAccessLog(got.sink(), 10*time.Millisecond)

	req := httptest.NewRequest("GET", "http://"+errHost+"/page/one?token=secret", nil)
	req.Host = errHost
	req.RemoteAddr = "203.0.113.9:4444"
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	req.AddCookie(&http.Cookie{Name: "challenge", Value: errCookie(t)})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "hello" {
		t.Fatalf("proxy: %d %q", rec.Code, rec.Body.String())
	}
	if len(got.lines) != 1 {
		t.Fatalf("%d lines", len(got.lines))
	}
	line := got.lines[0]
	if line["lab"] != "c-1" || line["method"] != "GET" || line["path"] != "/page/one" || line["status"] != float64(200) || line["bytes"] != float64(5) ||
		line["clientAddr"] != "203.0.113.9" || line["clientCancel"] != false || line["slow"] != true || line["upstreamMs"].(float64) < 30 {
		t.Fatalf("line: %v", line)
	}
	raw, _ := json.Marshal(line)
	for _, leak := range []string{"198.51.100.7", "secret", "token"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("line leaks %q: %s", leak, raw)
		}
	}
}

func TestAccessLog_FastRequestIsNotSlow(t *testing.T) {
	lab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer lab.Close()
	var got logLines
	h := errHandler(t, func(string, string) (string, error) { return lab.URL, nil }).
		WithAccounting(NewMeter("b", time.Now()), func(string, string) (string, bool) { return "c-1", true }).
		WithAccessLog(got.sink(), 0)
	rec := errCall(t, h, errHost, "text/html", "")
	if rec.Code != 204 || len(got.lines) != 1 || got.lines[0]["slow"] != false || got.lines[0]["status"] != float64(204) {
		t.Fatalf("%d %v", rec.Code, got.lines)
	}
}

func errCookie(t *testing.T) string {
	t.Helper()
	return signCookie(t, jwtClaims{GroupID: "g1", Client: "p-u1",
		RegisteredClaims: jwt.RegisteredClaims{ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))}})
}

// The address in the line follows CLIENT_IP_TRUST: a header counts only for a peer the rules trust, and the header still never reaches the device.
func TestAccessLog_ClientAddressFollowsTheTrustRules(t *testing.T) {
	for name, tc := range map[string]struct{ peer, want string }{
		"trusted peer names the client":    {"10.0.0.7:4444", "198.51.100.7"},
		"untrusted peer keeps its address": {"203.0.113.9:4444", "203.0.113.9"},
		"internal peer is not recorded":    {"192.168.1.5:4444", ""},
	} {
		t.Run(name, func(t *testing.T) {
			var seen http.Header
			lab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r.Header.Clone(); _, _ = w.Write([]byte("x")) }))
			defer lab.Close()
			policy, err := clientaddr.Parse("cidr:10.0.0.0/8 -> X-Real-IP")
			if err != nil {
				t.Fatal(err)
			}
			var got logLines
			h := errHandler(t, func(string, string) (string, error) { return lab.URL, nil }).
				WithAccounting(NewMeter("b", time.Now()), func(string, string) (string, bool) { return "c-1", true }).
				WithAccessLog(got.sink(), time.Second).WithClientIPTrust(policy)
			req := httptest.NewRequest("GET", "http://"+errHost+"/", nil)
			req.Host, req.RemoteAddr = errHost, tc.peer
			req.Header.Set("X-Real-IP", "198.51.100.7")
			req.AddCookie(&http.Cookie{Name: "challenge", Value: errCookie(t)})
			h.ServeHTTP(httptest.NewRecorder(), req)
			if len(got.lines) != 1 || got.lines[0]["clientAddr"] != tc.want {
				t.Fatalf("lines %v, want clientAddr %q", got.lines, tc.want)
			}
			if seen.Get("X-Real-IP") != "" {
				t.Fatal("the header reached the device")
			}
		})
	}
}

func TestAddressSeenIsDueOncePerRefresh(t *testing.T) {
	var s addressSeen
	k, now := seenKey{"ns", "c-1", "p-1", "198.51.100.7", surfaceWeb}, time.Now()
	if !s.due(k, now) || s.due(k, now.Add(time.Minute)) || !s.due(k, now.Add(addressRefresh)) {
		t.Fatal("a sighting is handed on once per refresh interval")
	}
}

// One lab's sighting does not suppress another lab's, and a full memory drops one entry, not everything.
func TestAddressSeenKeysByLabAndEvictsOneEntry(t *testing.T) {
	var s addressSeen
	now := time.Now()
	a, b := seenKey{"ns", "c-1", "p-1", "198.51.100.7", surfaceWeb}, seenKey{"ns", "c-2", "p-1", "198.51.100.7", surfaceWeb}
	if !s.due(a, now) || !s.due(b, now) {
		t.Fatal("two labs are two facts")
	}
	s = addressSeen{at: map[seenKey]time.Time{}}
	for i := 0; i < maxSeenAddresses; i++ {
		s.at[seenKey{"ns", "c", "p", "x" + time.Duration(i).String(), surfaceWeb}] = now.Add(time.Duration(i) * time.Millisecond)
	}
	if !s.due(a, now.Add(time.Second)) || len(s.at) != maxSeenAddresses {
		t.Fatalf("one entry is evicted, the rest stay: %d", len(s.at))
	}
}
