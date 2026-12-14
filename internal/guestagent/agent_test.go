package guestagent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type client struct {
	t  *testing.T
	c  net.Conn
	br *bufio.Reader
}

// start serves an Agent over an in-memory pipe and returns the host side.
func start(t *testing.T, o Options) *client {
	t.Helper()
	host, guest := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	a := New(o)
	go func() {
		defer close(done)
		_ = a.Serve(ctx, guest)
	}()
	t.Cleanup(func() {
		cancel()
		_ = host.Close()
		_ = guest.Close()
		<-done
	})
	return &client{t: t, c: host, br: bufio.NewReader(host)}
}

type reply struct {
	Return json.RawMessage `json:"return"`
	Error  *errorBody      `json:"error"`
	ID     json.RawMessage `json:"id"`
}

// raw sends one line and reads one reply line.
func (c *client) raw(line string) (string, reply) {
	c.t.Helper()
	_ = c.c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.c.Write([]byte(line + "\n")); err != nil {
		c.t.Fatal(err)
	}
	s, err := c.br.ReadString('\n')
	if err != nil {
		c.t.Fatal(err)
	}
	var r reply
	if err := json.Unmarshal(bytes.TrimPrefix([]byte(s), []byte{delimiter}), &r); err != nil {
		c.t.Fatalf("reply %q: %v", s, err)
	}
	return s, r
}

func (c *client) call(cmd string, args any) reply {
	c.t.Helper()
	line := `{"execute":"` + cmd + `"`
	if args != nil {
		b, _ := json.Marshal(args)
		line += `,"arguments":` + string(b)
	}
	_, r := c.raw(line + "}")
	return r
}

func (c *client) ok(cmd string, args any) map[string]any {
	c.t.Helper()
	r := c.call(cmd, args)
	if r.Error != nil {
		c.t.Fatalf("%s: %+v", cmd, r.Error)
	}
	var m map[string]any
	_ = json.Unmarshal(r.Return, &m)
	return m
}

func (c *client) fails(cmd string, args any) *errorBody {
	c.t.Helper()
	r := c.call(cmd, args)
	if r.Error == nil {
		c.t.Fatalf("%s: want an error, got %s", cmd, r.Return)
	}
	return r.Error
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func unb64(t *testing.T, v any) string {
	t.Helper()
	s, _ := v.(string)
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPingAndSync(t *testing.T) {
	c := start(t, Options{})
	if got := c.ok("guest-ping", nil); len(got) != 0 {
		t.Fatalf("ping = %v", got)
	}
	line, r := c.raw(`{"execute":"guest-sync","arguments":{"id":123456789012},"id":"x1"}`)
	if string(r.Return) != "123456789012" || string(r.ID) != `"x1"` || strings.HasPrefix(line, "\xff") {
		t.Fatalf("guest-sync = %q", line)
	}
	// A client flushes with 0xFF before the command; the reply of the delimited form starts with 0xFF.
	line, r = c.raw("\xff" + `{"execute":"guest-sync-delimited","arguments":{"id":7}}`)
	if !strings.HasPrefix(line, "\xff") || string(r.Return) != "7" {
		t.Fatalf("guest-sync-delimited = %q", line)
	}
}

func TestErrors(t *testing.T) {
	c := start(t, Options{})
	if e := c.fails("guest-nope", nil); e.Class != "CommandNotFound" || !strings.Contains(e.Desc, "guest-nope") {
		t.Fatalf("unknown command: %+v", e)
	}
	_, r := c.raw("{not json")
	if r.Error == nil || r.Error.Class != "GenericError" {
		t.Fatalf("bad JSON: %+v", r)
	}
	_, r = c.raw("{}")
	if r.Error == nil {
		t.Fatal("no execute: want an error")
	}
	if e := c.fails("guest-sync", map[string]any{}); !strings.Contains(e.Desc, "id") {
		t.Fatalf("missing id: %+v", e)
	}
	if e := c.fails("guest-sync", map[string]any{"id": "text"}); !strings.Contains(e.Desc, "invalid arguments") {
		t.Fatalf("wrong type: %+v", e)
	}
	c.ok("guest-ping", nil) // the agent still answers
}

func TestLineTooLong(t *testing.T) {
	c := start(t, Options{MaxLine: 64})
	_, r := c.raw(strings.Repeat("x", 500))
	if r.Error == nil || !strings.Contains(r.Error.Desc, "too long") {
		t.Fatalf("long line: %+v", r)
	}
	c.ok("guest-ping", nil)
}

func TestInfo(t *testing.T) {
	c := start(t, Options{})
	got := c.ok("guest-info", nil)
	if got["version"] != Version {
		t.Fatalf("version = %v", got["version"])
	}
	have := map[string]bool{}
	for _, v := range got["supported_commands"].([]any) {
		have[v.(map[string]any)["name"].(string)] = true
	}
	for _, name := range []string{
		"guest-sync", "guest-sync-delimited", "guest-ping", "guest-info", "guest-exec", "guest-exec-status",
		"guest-file-open", "guest-file-read", "guest-file-write", "guest-file-close", "guest-shutdown", "guest-get-osinfo",
	} {
		if !have[name] {
			t.Errorf("guest-info does not list %s", name)
		}
	}
}

func TestOSInfo(t *testing.T) {
	c := start(t, Options{})
	got := c.ok("guest-get-osinfo", nil)
	if got["id"] == "" || got["name"] == "" || got["machine"] == "" {
		t.Fatalf("osinfo = %v", got)
	}
}

func TestParseOSRelease(t *testing.T) {
	rel := parseOSRelease("# c\nNAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID='13'\n\nbroken\nPRETTY_NAME=\"Debian 13 (trixie)\"\n")
	info := osReleaseInfo(rel)
	if info["id"] != "debian" || info["name"] != "Debian GNU/Linux" || info["version-id"] != "13" ||
		info["pretty-name"] != "Debian 13 (trixie)" || len(info) != 4 {
		t.Fatalf("info = %v", info)
	}
}

func TestCapBuffer(t *testing.T) {
	b := &capBuffer{limit: 5}
	if n, err := b.Write([]byte("abcdefgh")); n != 8 || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	_, _ = b.Write([]byte("more"))
	if string(b.data) != "abcde" || !b.truncated {
		t.Fatalf("data = %q truncated = %v", b.data, b.truncated)
	}
}

func skipWithoutShell(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
}

// wait polls guest-exec-status until the command has exited.
func (c *client) wait(pid float64) map[string]any {
	c.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st := c.ok("guest-exec-status", map[string]any{"pid": int(pid)})
		if st["exited"] == true {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	c.t.Fatal("command did not exit")
	return nil
}

func TestExecCapturesOutputAndCode(t *testing.T) {
	skipWithoutShell(t)
	c := start(t, Options{})
	started := c.ok("guest-exec", map[string]any{
		"path": "/bin/sh", "arg": []string{"-c", "echo out; echo err >&2; echo $GA_TEST; exit 3"},
		"env": []string{"GA_TEST=value"}, "capture-output": true,
	})
	st := c.wait(started["pid"].(float64))
	if st["exitcode"] != float64(3) || unb64(t, st["out-data"]) != "out\nvalue\n" || unb64(t, st["err-data"]) != "err\n" ||
		st["out-truncated"] != false {
		t.Fatalf("status = %v", st)
	}
	// The result is handed over once.
	if e := c.fails("guest-exec-status", map[string]any{"pid": int(started["pid"].(float64))}); !strings.Contains(e.Desc, "does not exist") {
		t.Fatalf("second status: %+v", e)
	}
}

func TestExecInputAndNoCapture(t *testing.T) {
	skipWithoutShell(t)
	c := start(t, Options{})
	started := c.ok("guest-exec", map[string]any{"path": "/bin/cat", "input-data": b64("hello"), "capture-output": true})
	if st := c.wait(started["pid"].(float64)); unb64(t, st["out-data"]) != "hello" {
		t.Fatalf("status = %v", st)
	}
	started = c.ok("guest-exec", map[string]any{"path": "/bin/sh", "arg": []string{"-c", "echo lost"}})
	st := c.wait(started["pid"].(float64))
	if _, has := st["out-data"]; has || st["exitcode"] != float64(0) {
		t.Fatalf("status = %v", st)
	}
}

func TestExecSignalAndRunning(t *testing.T) {
	skipWithoutShell(t)
	c := start(t, Options{})
	started := c.ok("guest-exec", map[string]any{"path": "/bin/sh", "arg": []string{"-c", "sleep 30"}})
	pid := started["pid"].(float64)
	if st := c.ok("guest-exec-status", map[string]any{"pid": int(pid)}); st["exited"] != false {
		t.Fatalf("running = %v", st)
	}
	p, err := os.FindProcess(int(pid))
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Kill()
	st := c.wait(pid)
	if _, has := st["exitcode"]; has || st["signal"] == nil {
		t.Fatalf("killed = %v", st)
	}
}

func TestExecErrors(t *testing.T) {
	c := start(t, Options{})
	if e := c.fails("guest-exec", map[string]any{"path": filepath.Join(t.TempDir(), "missing")}); !strings.Contains(e.Desc, "cannot run") {
		t.Fatalf("missing program: %+v", e)
	}
	c.fails("guest-exec", map[string]any{})
	c.fails("guest-exec", map[string]any{"path": "x", "input-data": "!!!"})
	c.fails("guest-exec-status", map[string]any{})
	c.fails("guest-exec-status", map[string]any{"pid": 1 << 30})
}

func TestFiles(t *testing.T) {
	c := start(t, Options{})
	path := filepath.Join(t.TempDir(), "f.txt")
	h := c.call("guest-file-open", map[string]any{"path": path, "mode": "w"})
	if h.Error != nil {
		t.Fatal(h.Error)
	}
	var wh int64
	_ = json.Unmarshal(h.Return, &wh)
	if wh < firstHandle {
		t.Fatalf("handle = %d", wh)
	}
	if w := c.ok("guest-file-write", map[string]any{"handle": wh, "buf-b64": b64("hello world")}); w["count"] != float64(11) {
		t.Fatalf("write = %v", w)
	}
	c.ok("guest-file-write", map[string]any{"handle": wh, "buf-b64": b64("!!!"), "count": 1})
	c.ok("guest-file-close", map[string]any{"handle": wh})
	if b, _ := os.ReadFile(path); string(b) != "hello world!" {
		t.Fatalf("file = %q", b)
	}
	c.fails("guest-file-close", map[string]any{"handle": wh})

	var rh int64
	_ = json.Unmarshal(c.call("guest-file-open", map[string]any{"path": path}).Return, &rh)
	r := c.ok("guest-file-read", map[string]any{"handle": rh, "count": 5})
	if unb64(t, r["buf-b64"]) != "hello" || r["count"] != float64(5) || r["eof"] != false {
		t.Fatalf("read = %v", r)
	}
	r = c.ok("guest-file-read", map[string]any{"handle": rh})
	if unb64(t, r["buf-b64"]) != " world!" || r["eof"] != true {
		t.Fatalf("read rest = %v", r)
	}
	c.ok("guest-file-close", map[string]any{"handle": rh})

	var ah int64
	_ = json.Unmarshal(c.call("guest-file-open", map[string]any{"path": path, "mode": "a"}).Return, &ah)
	c.ok("guest-file-write", map[string]any{"handle": ah, "buf-b64": b64("?")})
	c.ok("guest-file-close", map[string]any{"handle": ah})
	if b, _ := os.ReadFile(path); string(b) != "hello world!?" {
		t.Fatalf("appended = %q", b)
	}
}

func TestFileErrors(t *testing.T) {
	c := start(t, Options{})
	c.fails("guest-file-open", map[string]any{})
	c.fails("guest-file-open", map[string]any{"path": filepath.Join(t.TempDir(), "missing")})
	c.fails("guest-file-open", map[string]any{"path": "x", "mode": "zz"})
	c.fails("guest-file-read", map[string]any{"handle": 1})
	c.fails("guest-file-read", map[string]any{})
	c.fails("guest-file-write", map[string]any{"handle": 1, "buf-b64": ""})
	path := filepath.Join(t.TempDir(), "f")
	var h int64
	_ = json.Unmarshal(c.call("guest-file-open", map[string]any{"path": path, "mode": "w"}).Return, &h)
	c.fails("guest-file-write", map[string]any{"handle": h, "buf-b64": "!!!"})
	c.fails("guest-file-write", map[string]any{"handle": h, "buf-b64": b64("ab"), "count": 3})
	c.fails("guest-file-read", map[string]any{"handle": h, "count": maxFileChunk + 1})
}

func TestShutdownRepliesBeforeAction(t *testing.T) {
	var mu sync.Mutex
	var modes []string
	called := make(chan struct{}, 4)
	c := start(t, Options{Power: func(mode string) error {
		mu.Lock()
		modes = append(modes, mode)
		mu.Unlock()
		called <- struct{}{}
		return nil
	}})
	c.ok("guest-shutdown", nil)
	c.ok("guest-shutdown", map[string]any{"mode": "reboot"})
	for range 2 {
		select {
		case <-called:
		case <-time.After(5 * time.Second):
			t.Fatal("power function was not called")
		}
	}
	if e := c.fails("guest-shutdown", map[string]any{"mode": "sleep"}); !strings.Contains(e.Desc, "invalid") {
		t.Fatalf("bad mode: %+v", e)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(modes) != 2 || modes[0] != ModePowerdown || modes[1] != ModeReboot {
		t.Fatalf("modes = %v", modes)
	}
}

func TestServeEndsOnEOF(t *testing.T) {
	host, guest := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- New(Options{}).Serve(context.Background(), guest) }()
	_ = host.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
}
