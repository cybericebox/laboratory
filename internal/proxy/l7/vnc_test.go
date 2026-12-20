package l7

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"k8s.io/apimachinery/pkg/types"

	lab "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/deviceaccess/wire"
	"github.com/cybericebox/laboratory/internal/devices"
	"github.com/cybericebox/laboratory/internal/grant"
	"github.com/cybericebox/laboratory/internal/names"
)

// vncFixture is the console fixture with the screens served and two more devices: lab1/screen with a vnc access and lab1/noscreen with none.
func newVNCFixture(t *testing.T, mutate func(cfg *TerminalConfig)) *termFixture {
	t.Helper()
	var access *AccessReader
	f := newTermFixture(t, func(c *TerminalConfig) {
		if mutate != nil {
			mutate(c)
		}
	})
	access = f.h.access
	f.h.terminal.cfg.Screens = access.VNCDevice
	for _, d := range []struct {
		name string
		vnc  bool
	}{{"screen", true}, {"noscreen", false}} {
		dev := termDevice("lab1", d.name, false, "n1")
		if d.vnc {
			dev.Spec.Access = []lab.DeviceAccess{{Kind: lab.AccessVNC}}
		}
		if err := f.cluster.Create(context.Background(), dev); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func vncHostFor(device string) string {
	label, _ := names.AccessHostLabel(device, termCodes["lab1/"+device], names.AccessKindVNC)
	return label + "." + termBaseDom
}

// vncGrant is the grant the platform would give the fixture's session for a vnc host: kind vnc, for that host only.
func vncGrant(t *testing.T, f *termFixture, host, kind string) string {
	t.Helper()
	sc := sessionOf(t, f.cookie)
	sc.Host, sc.Kind = host, kind
	sc.Lab, sc.Dev = termLabDevice(host)
	sc.Audience = []string{grant.AudienceProxy, grant.AudienceDeviceAccess}
	return signCookie(t, sc)
}

func (f *termFixture) postVNC(host, raw string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "http://"+host+AuthPath, strings.NewReader(url.Values{"grant": {raw}}.Encode()))
	req.Host = host
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", platformOrigin)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func (f *termFixture) dialVNC(host, token string) (*websocket.Conn, *http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hdr := http.Header{}
	hdr.Set("Origin", "http://"+host)
	return websocket.Dial(ctx, "ws"+strings.TrimPrefix(f.srv.URL, "http")+"/ws", &websocket.DialOptions{Host: host, HTTPHeader: hdr, Subprotocols: []string{VNCSubprotocol, token}})
}

func TestVNCPageHeadersAndAssets(t *testing.T) {
	f := newVNCFixture(t, nil)
	host := vncHostFor("screen")
	raw := vncGrant(t, f, host, grant.KindVNC)
	rec := f.postVNC(host, raw)
	if rec.Code != 200 {
		t.Fatalf("page: %d %s", rec.Code, rec.Body.String())
	}
	h, body := rec.Header(), rec.Body.String()
	csp := h.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "frame-ancestors 'none'", "img-src 'self' data: blob:", "connect-src 'self' wss://" + host} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP lacks %q: %s", want, csp)
		}
	}
	if len(h.Values("Set-Cookie")) != 0 || h.Get("Cache-Control") != "no-store" {
		t.Errorf("headers: %v", h)
	}
	if consoleToken(t, body) != raw || !strings.Contains(body, "Екран") || !strings.Contains(body, "/assets/vnc.js") {
		t.Errorf("page: %.400s", body)
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, "onclick=") {
		t.Error("an inline script in the page")
	}
	for name, typ := range map[string]string{"vnc.js": "javascript", "vnc.css": "text/css", "novnc/core/rfb.js": "javascript", "novnc/vendor/pako/lib/zlib/inflate.js": "javascript"} {
		a := f.getHost(host, "/assets/"+name, nil)
		if a.Code != 200 || a.Body.Len() == 0 || !strings.Contains(a.Header().Get("Content-Type"), typ) {
			t.Errorf("asset %s: %d %s", name, a.Code, a.Header().Get("Content-Type"))
		}
	}
	for _, name := range []string{"novnc/SHA256SUMS", "novnc/LICENSE.txt", "../x", "novnc/core"} {
		if a := f.getHost(host, "/assets/"+name, nil); a.Code == 200 {
			t.Errorf("%s was served", name)
		}
	}
}

func TestVNCSocketRelaysRawBytesBothWays(t *testing.T) {
	f := newVNCFixture(t, nil)
	host := vncHostFor("screen")
	raw := vncGrant(t, f, host, grant.KindVNC)
	c, resp, err := f.dialVNC(host, raw)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.CloseNow()
	if got := c.Subprotocol(); got != VNCSubprotocol || strings.Contains(resp.Header.Get("Sec-WebSocket-Protocol"), raw) {
		t.Fatalf("only the first subprotocol comes back: %q", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// RFB is binary and speaks at once: no hello, no frames in the browser's view
	if err := c.Write(ctx, websocket.MessageBinary, []byte("rfb 003.008\n")); err != nil {
		t.Fatal(err)
	}
	typ, msg, err := c.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || string(msg) != "RFB 003.008\n" {
		t.Fatalf("echo: %v %q %v", typ, msg, err)
	}
	// a message larger than a frame is cut into frames on the way and arrives whole in order
	big := bytes.Repeat([]byte("ab"), wire.MaxData) // 2 frames and a bit
	if err := c.Write(ctx, websocket.MessageBinary, big); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for len(got) < len(big) {
		_, m, err := c.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, m...)
	}
	if !bytes.Equal(got, bytes.ToUpper(big)) {
		t.Fatalf("the big message came back changed (%d bytes)", len(got))
	}
	_ = c.Close(websocket.StatusNormalClosure, "")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		f.svc.mu.Lock()
		n := f.svc.ended
		f.svc.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.svc.mu.Lock()
	defer f.svc.mu.Unlock()
	if f.svc.ended != 1 || len(f.svc.opens) != 1 {
		t.Fatalf("the service saw %d opens and %d ends", len(f.svc.opens), f.svc.ended)
	}
	o := f.svc.opens[0]
	if o.Kind != wire.KindVNC || o.Namespace != termNS || o.Lab != "lab1" || o.Device != "screen" || o.Grant != raw || len(o.Command) != 0 || o.Cols != 0 {
		t.Errorf("open request: %+v", o)
	}
}

func TestVNCNeedsItsOwnGrantKindHostAndDevice(t *testing.T) {
	f := newVNCFixture(t, nil)
	host := vncHostFor("screen")
	// a console grant opens no screen; a web grant neither
	for _, kind := range []string{grant.KindConsole, grant.KindWeb} {
		if rec := f.postVNC(host, vncGrant(t, f, host, kind)); rec.Code == 200 {
			t.Errorf("a %s grant opened the page", kind)
		}
		if c, _, err := f.dialVNC(host, vncGrant(t, f, host, kind)); err == nil {
			_ = c.CloseNow()
			t.Errorf("a %s grant opened the socket", kind)
		}
	}
	// a grant for another host
	other := vncHostFor("noscreen")
	if c, _, err := f.dialVNC(host, vncGrant(t, f, other, grant.KindVNC)); err == nil {
		_ = c.CloseNow()
		t.Error("a grant of another host opened the socket")
	}
	// a device with no vnc access has no screen, and a vnc grant opens no console
	if rec := f.postVNC(other, vncGrant(t, f, other, grant.KindVNC)); rec.Code != 404 {
		t.Errorf("a device without a vnc access: %d", rec.Code)
	}
	console := termHostFor("lab1", "kali")
	if rec := f.getHost(console, "/", nil); rec.Code != 200 {
		t.Fatalf("the console still works: %d", rec.Code)
	}
	req := httptest.NewRequest("POST", "http://"+console+AuthPath, strings.NewReader(url.Values{"grant": {vncGrant(t, f, console, grant.KindVNC)}}.Encode()))
	req.Host = console
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", platformOrigin)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code == 200 {
		t.Error("a vnc grant opened a console")
	}
}

func TestVNCIsNotServedWithoutItsSwitch(t *testing.T) {
	f := newTermFixture(t, nil) // Screens is nil: the chart's proxy.vnc.enabled is off
	host := vncHostFor("screen")
	rec := f.postVNC(host, vncGrant(t, f, host, grant.KindVNC))
	if rec.Code != 404 {
		t.Fatalf("an unserved kind is a host that does not exist: %d", rec.Code)
	}
}

func TestVNCCountsPerClient(t *testing.T) {
	f := newVNCFixture(t, func(c *TerminalConfig) { c.PerClient = 1 })
	host := vncHostFor("screen")
	c1, _, err := f.dialVNC(host, vncGrant(t, f, host, grant.KindVNC))
	if err != nil {
		t.Fatal(err)
	}
	defer c1.CloseNow()
	c2, resp, err := f.dialVNC(host, vncGrant(t, f, host, grant.KindVNC))
	if err == nil {
		_ = c2.CloseNow()
		t.Fatal("a second screen of one client opened")
	}
	if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("answer: %v", resp)
	}
}

// The viewer is the npm package of noVNC, unmodified: every file of vncassets/novnc is the one SHA256SUMS lists (pinned from
// @novnc/novnc 1.7.0, tarball sha256 32689f18d6abe96bc6530828a6bd0b9ae33bda07c083a6575ed255b5a8f2e903), and no other file is there.
func TestNoVNCFilesAreThePinnedOnes(t *testing.T) {
	sums, err := vncFS.ReadFile("vncassets/novnc/SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		sum, name, ok := strings.Cut(line, "  ")
		if !ok {
			t.Fatalf("bad line %q", line)
		}
		want[strings.TrimPrefix(name, "./")] = sum
	}
	n := 0
	err = fs.WalkDir(vncFS, "vncassets/novnc", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(p, "/SHA256SUMS") {
			return err
		}
		name := strings.TrimPrefix(p, "vncassets/novnc/")
		b, err := vncFS.ReadFile(p)
		if err != nil {
			return err
		}
		h := sha256.Sum256(b)
		if want[name] != hex.EncodeToString(h[:]) {
			t.Errorf("%s is not the pinned file", name)
		}
		n++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != len(want) {
		t.Errorf("%d files, %d pinned", n, len(want))
	}
	for _, must := range []string{"core/rfb.js", "LICENSE.txt", "LICENSE.MPL-2.0", "vendor/pako/LICENSE"} {
		if _, ok := want[must]; !ok {
			t.Errorf("%s is not pinned", must)
		}
	}
}

func (f *termFixture) getVNCState(host, bearer string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "http://"+host+"/state", nil)
	req.Host = host
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func TestVNCStateTellsWhetherTheGuestHasAClipboardAgent(t *testing.T) {
	f := newVNCFixture(t, nil)
	host := vncHostFor("screen")
	raw := vncGrant(t, f, host, grant.KindVNC)
	want := func(state string) {
		t.Helper()
		rec := f.getVNCState(host, raw)
		if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Body.String(), `"clipboard":"`+state+`"`) {
			t.Fatalf("want %s: %d %q %v", state, rec.Code, rec.Body.String(), rec.Header())
		}
	}
	// the launcher has not said
	want("unknown")
	set := func(g *lab.DeviceGuestStatus) {
		t.Helper()
		var d lab.Device
		if err := f.cluster.Get(context.Background(), types.NamespacedName{Namespace: termNS, Name: devices.Name("lab1", "screen")}, &d); err != nil {
			t.Fatal(err)
		}
		d.Status.Guest = g
		// the fake cluster of the fixture has no status subresource: a plain update keeps the status
		if err := f.cluster.Update(context.Background(), &d); err != nil {
			t.Fatal(err)
		}
	}
	set(&lab.DeviceGuestStatus{ClipboardAgent: false, GuestAgent: true})
	want("absent")
	set(&lab.DeviceGuestStatus{ClipboardAgent: true, GuestAgent: true})
	want("connected")

	// no token, a console grant, a grant of another host and a POST get no answer
	if rec := f.getVNCState(host, ""); rec.Code == 200 {
		t.Error("answered without a token")
	}
	if rec := f.getVNCState(host, vncGrant(t, f, host, grant.KindConsole)); rec.Code == 200 {
		t.Error("answered a console grant")
	}
	other := vncHostFor("noscreen")
	if rec := f.getVNCState(host, vncGrant(t, f, other, grant.KindVNC)); rec.Code == 200 {
		t.Error("answered a grant of another host")
	}
	req := httptest.NewRequest("POST", "http://"+host+"/state", nil)
	req.Host = host
	req.Header.Set("Authorization", "Bearer "+raw)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code == 200 {
		t.Error("answered a POST")
	}
}
