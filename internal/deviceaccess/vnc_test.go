package deviceaccess

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/cybericebox/laboratory/internal/deviceaccess/wire"
	"github.com/cybericebox/laboratory/internal/grant"
	"github.com/cybericebox/laboratory/internal/names"
)

func vncGrantFor(t *testing.T, r wire.OpenRequest, kind string) string {
	t.Helper()
	c := testGrantKey.Claims(time.Now(), time.Hour, "dev-abc12v.labs.example.test")
	c.Group, c.Lab, c.Dev, c.Kind, c.Subject = r.Group, r.Lab, r.Device, kind, r.Client
	c.Audience = jwt.ClaimStrings{grant.AudienceProxy, grant.AudienceDeviceAccess}
	return testGrantKey.Sign(t, c)
}

func vncReq(t *testing.T) wire.OpenRequest {
	r := wire.OpenRequest{Kind: wire.KindVNC, Namespace: testNS, Lab: testLab, Device: testDev, Client: "c-1", Group: "g-1"}
	r.Grant = vncGrantFor(t, r, grant.KindVNC)
	return r
}

// vncRuntime has a vm device with a vnc access (and no console).
func vncRuntime() *fakeRuntime {
	rt := labRuntime()
	l := rt.containers[0].Labels
	delete(l, names.LabelTerminal)
	l[names.LabelVNC] = "true"
	return rt
}

func TestVNCStreamRunsTheBridgeAndCarriesBytesBothWays(t *testing.T) {
	rt := vncRuntime()
	svc := testService(rt)
	c, done := run(svc, context.Background())
	c.sendOpen(t, vncReq(t))
	if r := c.reply(t); !r.OK {
		t.Fatalf("refused: %+v", r)
	}
	c.send(wire.Data([]byte("rfb 003.008\n")))
	readData(t, c, "RFB 003.008\n")
	c.send(wire.Close(wire.ReasonClient))
	expectClose(t, c, wire.ReasonClient)
	waitDone(t, done)

	ex := rt.started()
	if len(ex) != 1 || ex[0].closes.Load() != 1 {
		t.Fatalf("execs %d, not all removed", len(ex))
	}
	if p := ex[0].proc; p.Terminal || len(p.Args) != 2 || p.Args[0] != names.VMBinary || p.Args[1] != "vnc-bridge" {
		t.Fatalf("process: %+v", p)
	}
	if p := ex[0].proc; p.User.UID != 1000 || !p.NoNewPrivileges || p.Capabilities.Bounding[0] != "CAP_CHOWN" {
		t.Fatalf("the exec is not the container's own process block: %+v", p)
	}
}

func TestVNCNeedsItsOwnGrantKindAndItsOwnLabel(t *testing.T) {
	// a console grant opens no screen, a screen grant opens no shell
	rt := vncRuntime()
	svc := testService(rt)
	r := vncReq(t)
	r.Grant = vncGrantFor(t, r, grant.KindConsole)
	c, done := run(svc, context.Background())
	c.sendOpen(t, r)
	if got := c.reply(t); got.OK || got.Error != wire.CodeUnauthorized {
		t.Fatalf("a console grant opened a screen: %+v", got)
	}
	waitDone(t, done)

	r = openReq()
	r.Grant = vncGrantFor(t, r, grant.KindVNC)
	c, done = run(testService(labRuntime()), context.Background())
	c.sendOpen(t, r)
	if got := c.reply(t); got.OK || got.Error != wire.CodeUnauthorized {
		t.Fatalf("a screen grant opened a console: %+v", got)
	}
	waitDone(t, done)

	// a device with a console but no vnc access has no screen
	c, done = run(testService(labRuntime()), context.Background())
	c.sendOpen(t, vncReq(t))
	if got := c.reply(t); got.OK || got.Error != wire.CodeDisabled {
		t.Fatalf("a device without a vnc access: %+v", got)
	}
	waitDone(t, done)

	// and a device with a screen has no console
	c, done = run(testService(vncRuntime()), context.Background())
	c.sendOpen(t, openReq())
	if got := c.reply(t); got.OK || got.Error != wire.CodeDisabled {
		t.Fatalf("a device without a console: %+v", got)
	}
	waitDone(t, done)
}

func TestVNCEndsWhenTheBridgeEnds(t *testing.T) {
	rt := vncRuntime()
	svc := testService(rt)
	c, done := run(svc, context.Background())
	c.sendOpen(t, vncReq(t))
	if r := c.reply(t); !r.OK {
		t.Fatalf("refused: %+v", r)
	}
	for len(rt.started()) == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	rt.started()[0].exit(0) // QEMU went away: the bridge ended
	expectClose(t, c, wire.ReasonExit)
	waitDone(t, done)
}

func TestVNCCountsWithTheConsolesOfTheClient(t *testing.T) {
	svc := testService(vncRuntime())
	svc.lim.PerClient = 1
	c1, d1 := run(svc, context.Background())
	c1.sendOpen(t, vncReq(t))
	if r := c1.reply(t); !r.OK {
		t.Fatalf("refused: %+v", r)
	}
	c2, d2 := run(svc, context.Background())
	c2.sendOpen(t, vncReq(t))
	if r := c2.reply(t); r.OK || r.Error != wire.CodeLimit {
		t.Fatalf("a second screen of one client: %+v", r)
	}
	waitDone(t, d2)
	c1.send(wire.Close(wire.ReasonClient))
	waitDone(t, d1)
}
