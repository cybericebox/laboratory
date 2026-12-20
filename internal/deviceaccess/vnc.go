package deviceaccess

import (
	"context"
	"errors"
	"io"

	"github.com/cybericebox/laboratory/internal/deviceaccess/wire"
	"github.com/cybericebox/laboratory/internal/grant"
	"github.com/cybericebox/laboratory/internal/names"
)

// vncCommand is what runs in the container of a vm device for a screen: the launcher's own bridge between its standard input and output and the
// VNC socket of QEMU (internal/vm VNCBridge). It is a fixed argument list: the proxy names no program, and the container is the one the pod
// labels say is a vm device with a vnc access.
var vncCommand = []string{names.VMBinary, "vnc-bridge"}

// serveVNC runs a screen: a plain (no terminal) exec of the bridge in the vm container, until the participant leaves, the guest or the
// launcher goes away, the stream is idle or too old, or the proxy goes away. The bytes are the RFB protocol of the VNC viewer in the browser;
// the service does not look into them. Limits, the lifetime, the grant's end and the recheck of the access key are those of a console
// (runConsole), and the streams of one participant count together (a screen and a shell are both "open devices").
func (s *Service) serveVNC(ctx context.Context, conn Conn, req wire.OpenRequest, claims grant.Claims) {
	if !s.counter.acquireConsole(s.lim, clientKey(req), labKey(req)) {
		s.refuse(ctx, conn, req, wire.CodeLimit, errors.New("too many screens"))
		return
	}
	defer s.counter.releaseConsole(clientKey(req), labKey(req))

	dev, code, err := s.resolveWith(ctx, ResolveVNC, req, claims.Group, claims.Issuer)
	if err != nil {
		s.refuse(ctx, conn, req, code, err)
		return
	}
	spec, err := s.rt.Spec(ctx, dev.ContainerID)
	if err != nil || spec.Process == nil {
		s.refuse(ctx, conn, req, wire.CodeUnavailable, errors.Join(err, errors.New("no container spec")))
		return
	}
	proc, err := ProcessFor(spec.Process, ExecArgs{Args: vncCommand})
	if err != nil {
		s.refuse(ctx, conn, req, wire.CodeUnavailable, err)
		return
	}
	st := s.newStream(req, s.lim.Idle)
	st.until = claims.End()
	st.tenant, st.keyID = claims.Issuer, claims.KeyID
	st.cmdHash = CommandHash(vncCommand)
	if !s.track(st) {
		s.refuse(ctx, conn, req, wire.CodeUnavailable, errors.New("shutting down"))
		return
	}
	defer s.untrack(st)
	stdin, stdinW := newPipe(s.lim.WriteTimeout)
	ex, err := s.rt.Start(ctx, dev.ContainerID, proc, IO{Stdin: stdin, Stdout: &outWriter{st: st, conn: conn}, Stderr: io.Discard})
	if err != nil {
		s.refuse(ctx, conn, req, wire.CodeUnavailable, err)
		return
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), s.lim.Cleanup)
		defer cancel()
		if err := ex.Close(cctx); err != nil {
			s.log.Error(err, "clean up the screen exec", "lab", req.Lab, "device", req.Device)
		}
	}()
	st.begin()
	wctx, cancel := context.WithTimeout(ctx, s.lim.WriteTimeout)
	err = conn.WriteText(wctx, encodeReply(wire.OpenReply{OK: true}))
	cancel()
	if err != nil {
		stdinW.Abort()
		st.end(wire.ReasonError)
		return
	}
	reason := st.runConsole(ctx, conn, ex, stdinW)
	stdinW.Abort()
	st.end(reason)
}
