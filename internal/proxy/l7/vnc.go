package l7

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/cybericebox/laboratory/internal/deviceaccess/wire"
	"github.com/cybericebox/laboratory/internal/names"
)

// The screen of a vm device (contract 2.9). A device whose lab asks for a vnc access can be opened in the browser on a host of its own,
// <device>-<code>v.<base>. It is the console scheme (terminal_console.go) for another stream: the platform page posts a vnc grant to /_auth of
// the host and gets the page back, the page opens the WebSocket with the grant as the second subprotocol, and the proxy relays it to the device
// access service on the node of the device, which runs the launcher's bridge to the VNC socket of QEMU (nothing opens a port). The same checks
// stand before it (the grant for this host and kind, the group of the tenant, the client's policy, the lab running, the embedding lists, the
// Origin), and the same limits after it (clients, idle, lifetime, CheckLive). The browser speaks the RFB protocol itself (noVNC); the proxy
// carries its bytes in data frames and looks into none of them.

// VNCSubprotocol is the first subprotocol of the screen's WebSocket; the second is the session token (the vnc grant).
const VNCSubprotocol = "cib.vnc.v1"

// vncReadLimit bounds one message of the browser: a pointer or key event is a few bytes, a clipboard text a few kilobytes at most.
const vncReadLimit = 1 << 20

// serveVNCHost serves a vnc host: the grant post and the page at AuthPath, the assets, and the WebSocket at /ws. Every other path is the card
// "session over" or 404.
func (h *Handler) serveVNCHost(w http.ResponseWriter, r *http.Request, task string) {
	t := h.terminal
	ancestor := ancestorNone
	if r.URL.Path == AuthPath || r.URL.Path == "/" {
		w.Header().Add("Vary", "Referer")
		ancestor = t.cfg.Embed.Ancestor(r.Referer())
	}
	setVNCHeaders(w, r, ancestor)
	switch {
	case strings.HasPrefix(r.URL.Path, "/assets/"):
		serveVNCAsset(w, r)
	case r.URL.Path == AuthPath:
		h.vncOpen(w, r, task)
	case r.URL.Path == "/ws":
		h.vncSocket(w, r, task)
	case r.URL.Path == "/state":
		h.vncState(w, r, task)
	case r.URL.Path == "/":
		h.expired(w, r)
	default:
		fail(w, r, http.StatusNotFound, pageGone, "not found")
	}
}

// setVNCHeaders are the headers of every answer of the vnc host: those of the console host, and blob: images (the viewer draws the remote
// cursor from one).
func setVNCHeaders(w http.ResponseWriter, r *http.Request, ancestor string) {
	setTerminalHeaders(w, r, ancestor)
	hd := w.Header()
	hd.Set("Content-Security-Policy", strings.Replace(hd.Get("Content-Security-Policy"), "img-src 'self' data:", "img-src 'self' data: blob:", 1))
}

// vncOpen verifies the vnc grant posted to the host and answers with the page that holds it.
func (h *Handler) vncOpen(w http.ResponseWriter, r *http.Request, task string) {
	if !h.throttlePreAuth(w, r) {
		return
	}
	raw, _, ok := h.readAuthForm(w, r)
	if !ok {
		return
	}
	if !h.acquireVerify(w, r) {
		return
	}
	g, err := h.verifyLogin(raw, task, requestHost(r))
	h.releaseVerify()
	if err != nil {
		h.expired(w, r)
		return
	}
	if !h.throttleHandoff(w, r, task, g.Group+"|"+g.client()) {
		return
	}
	device, code, _ := names.ParseAccessHost(task)
	tg, ok := h.vncTarget(w, r, g, device, code)
	if !ok {
		return
	}
	serveVNCPage(w, r, tg, raw)
}

// vncSocket opens the WebSocket of a page that holds a session token.
func (h *Handler) vncSocket(w http.ResponseWriter, r *http.Request, task string) {
	raw, ok := subprotocolToken(r.Header.Values("Sec-WebSocket-Protocol"), VNCSubprotocol)
	if !ok {
		h.expired(w, r)
		return
	}
	if !h.throttlePreAuth(w, r) {
		return
	}
	if !h.acquireVerify(w, r) {
		return
	}
	claims, err := h.verifyGrant(raw, task, requestHost(r))
	h.releaseVerify()
	if err != nil {
		h.expired(w, r)
		return
	}
	device, code, _ := names.ParseAccessHost(task)
	tg, ok := h.vncTarget(w, r, claims, device, code)
	if !ok {
		return
	}
	h.screenSocket(w, r, tg)
}

// vncState answers what the page shows about the guest: whether a clipboard agent runs in it. The page asks every few seconds with its session token
// in the Authorization header (a fetch can set it, a WebSocket cannot), and the answer passes the checks of the socket. "unknown" is a launcher that has not said (yet).
func (h *Handler) vncState(w http.ResponseWriter, r *http.Request, task string) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if r.Method != http.MethodGet || !ok || raw == "" {
		h.expired(w, r)
		return
	}
	if !h.throttlePreAuth(w, r) {
		return
	}
	if !h.acquireVerify(w, r) {
		return
	}
	claims, err := h.verifyGrant(raw, task, requestHost(r))
	h.releaseVerify()
	if err != nil {
		h.expired(w, r)
		return
	}
	device, code, _ := names.ParseAccessHost(task)
	tg, ok := h.vncTarget(w, r, claims, device, code)
	if !ok {
		return
	}
	state := "unknown"
	if g := tg.info.Guest; g != nil {
		state = "absent"
		if g.ClipboardAgent {
			state = "connected"
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		Clipboard string `json:"clipboard"`
	}{state})
}

// vncTarget runs the checks every screen request passes: the group exists and still belongs to the tenant of the session, then the device
// has a vnc access, the client may reach the lab, and the node of the device has a service.
func (h *Handler) vncTarget(w http.ResponseWriter, r *http.Request, claims sessionGrant, device, code string) (terminalTarget, bool) {
	group, err := h.access.Group(r.Context(), claims.Group)
	if err != nil || group.Tenant != claims.Tenant() || claims.client() == "" {
		fail(w, r, http.StatusNotFound, pageGone, "not found")
		return terminalTarget{}, false
	}
	return h.authorizeDevice(w, r, h.terminal.cfg.Screens, device, code, claims, claims.client(), group)
}

// screenSocket is the WebSocket of a screen: the raw RFB bytes of the browser relayed to the service on the node of the device.
func (h *Handler) screenSocket(w http.ResponseWriter, r *http.Request, tg terminalTarget) {
	t := h.terminal
	if !t.originAllowed(r) {
		fail(w, r, http.StatusForbidden, pageGone, "forbidden")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	entry := &liveEntry{group: tg.claims.Group, client: tg.client, lab: tg.lab, tenant: tg.claims.Tenant(), deadline: h.liveDeadline(tg.claims.End()), cancel: cancel}
	if !h.live.tryAdd(entry, LiveCaps{}) {
		fail(w, r, http.StatusServiceUnavailable, pageBusy, "service unavailable")
		return
	}
	defer h.live.remove(entry)

	sess := &consoleSession{group: tg.claims.Group, client: tg.client, tenant: tg.claims.Tenant(), addr: h.trust.PublicFromRequest(r), grant: tg.claims.raw, namespace: tg.namespace,
		lab: tg.lab, dev: tg.device, base: tg.base, entry: entry, ackCh: make(chan struct{}, 1), started: time.Now()}
	if !t.add(sess) {
		fail(w, r, http.StatusTooManyRequests, pageBusy, "too many screens")
		return
	}
	defer t.remove(sess)

	var patterns []string
	if o := r.Header.Get("Origin"); o != "" {
		if i := strings.Index(o, "://"); i >= 0 {
			patterns = []string{o[i+3:]}
		}
	}
	browser, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled, Subprotocols: []string{VNCSubprotocol}, OriginPatterns: patterns})
	if err != nil {
		return
	}
	browser.SetReadLimit(vncReadLimit)
	defer func() { _ = browser.CloseNow() }()

	reason := h.relayScreen(ctx, browser, sess, entry)
	t.remove(sess)
	t.cfg.Log.Info("screen end", "reason", reason, "lab", sess.lab, "device", sess.dev, "namespace", sess.namespace, "client", sess.client, "clientAddr", sess.addr, "group", sess.group,
		"duration", time.Since(sess.started).Round(time.Millisecond).String(), "bytesIn", sess.bytesIn.Load(), "bytesOut", sess.bytesOut.Load())
	_ = browser.Close(websocket.StatusNormalClosure, reason)
}

// relayScreen runs the whole life of a screen and returns why it ended. The browser has no hello: its first bytes are the RFB version, sent when
// the connection opens, so the stream to the service is opened first and the browser's bytes wait in the socket.
func (h *Handler) relayScreen(ctx context.Context, browser *websocket.Conn, sess *consoleSession, entry *liveEntry) string {
	t := h.terminal
	svc, err := t.dial(ctx, sess.base)
	if err != nil {
		return wire.ReasonError
	}
	defer func() { _ = svc.CloseNow() }()
	open, err := t.openMessage(wire.OpenRequest{Kind: wire.KindVNC, Namespace: sess.namespace, Lab: sess.lab, Device: sess.dev, Client: sess.client, Group: sess.group, ClientAddr: sess.addr, Grant: sess.grant})
	if err != nil {
		return wire.ReasonError
	}
	wctx, wcancel := context.WithTimeout(ctx, terminalWrite)
	err = svc.Write(wctx, websocket.MessageText, open)
	wcancel()
	if err != nil {
		return wire.ReasonError
	}
	rctx, rcancel := context.WithTimeout(ctx, 20*time.Second)
	reply, err := readReply(rctx, svc)
	rcancel()
	if err != nil {
		return wire.ReasonError
	}
	if !reply.OK {
		return wire.ReasonRefused
	}

	rel, relCancel := context.WithCancel(ctx)
	defer relCancel()
	sess.touch()
	done := make(chan string, 2)
	go func() { done <- h.screenUp(rel, browser, svc, sess) }()
	go func() { done <- h.screenDown(rel, browser, svc, sess) }()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var life <-chan time.Time
	if t.cfg.Lifetime > 0 {
		timer := time.NewTimer(t.cfg.Lifetime)
		defer timer.Stop()
		life = timer.C
	}
	var reason string
loop:
	for {
		select {
		case reason = <-done:
			break loop
		case <-life:
			reason = wire.ReasonLifetime
			break loop
		case <-tick.C:
			if t.cfg.Idle > 0 && time.Since(time.Unix(0, sess.lastActive.Load())) > t.cfg.Idle {
				reason = wire.ReasonIdle
				break loop
			}
		case <-ctx.Done():
			reason = wire.ReasonAccess
			if !entry.deadline.IsZero() && !time.Now().Before(entry.deadline) {
				reason = wire.ReasonLifetime
			} else if h.live.stopping() {
				reason = wire.ReasonShutdown
			}
			break loop
		}
	}
	cctx, ccancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer ccancel()
	_ = svc.Write(cctx, websocket.MessageBinary, wire.Close(reason))
	relCancel()
	return reason
}

// screenUp carries the browser's bytes to the service as data frames of at most wire.MaxData.
func (h *Handler) screenUp(ctx context.Context, browser, svc *websocket.Conn, sess *consoleSession) string {
	for {
		typ, msg, err := browser.Read(ctx)
		if err != nil {
			return wire.ReasonClient
		}
		if typ != websocket.MessageBinary {
			return wire.ReasonError
		}
		sess.touch()
		for len(msg) > 0 {
			chunk := msg
			if len(chunk) > wire.MaxData {
				chunk = chunk[:wire.MaxData]
			}
			msg = msg[len(chunk):]
			sess.bytesIn.Add(int64(len(chunk)))
			wctx, cancel := context.WithTimeout(ctx, terminalWrite)
			err = svc.Write(wctx, websocket.MessageBinary, wire.Data(chunk))
			cancel()
			if err != nil {
				return wire.ReasonError
			}
		}
	}
}

// screenDown carries the service's data frames to the browser as binary messages. There is no window of acknowledgements: the browser cannot
// send them, so a slow browser slows the stream the way TCP does (the write below waits, the service's write to us waits, the bridge waits)
// and a browser that takes nothing for terminalWrite is cut.
func (h *Handler) screenDown(ctx context.Context, browser, svc *websocket.Conn, sess *consoleSession) string {
	for {
		typ, msg, err := svc.Read(ctx)
		if err != nil {
			return wire.ReasonError
		}
		if typ != websocket.MessageBinary {
			return wire.ReasonError
		}
		ft, payload, perr := wire.Parse(msg)
		if perr != nil {
			return wire.ReasonError
		}
		switch ft {
		case wire.TypeClose:
			return string(payload)
		case wire.TypeData:
			sess.bytesOut.Add(int64(len(payload)))
			sess.touch()
			wctx, cancel := context.WithTimeout(ctx, terminalWrite)
			err = browser.Write(wctx, websocket.MessageBinary, payload)
			cancel()
			if err != nil {
				return wire.ReasonClient
			}
		default:
			return wire.ReasonError
		}
	}
}

// readReply reads the open reply of the service.
func readReply(ctx context.Context, svc *websocket.Conn) (wire.OpenReply, error) {
	var r wire.OpenReply
	typ, msg, err := svc.Read(ctx)
	if err != nil || typ != websocket.MessageText || json.Unmarshal(msg, &r) != nil {
		return r, errors.New("no open reply")
	}
	return r, nil
}
