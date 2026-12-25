package deviceaccess

import (
	"context"
	"encoding/json"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/probe"
)

// A container that starts through the launcher runs as root; a console with no user of the author runs as the user the launcher drops to.
func TestConsoleWithoutUserIsTheImagesUser(t *testing.T) {
	rt := labRuntime()
	spec := rt.containers[1].spec.Process
	spec.User = specs.User{}
	spec.Args = []string{names.ProbeBinary, "launch", "-user", "app", "--", "/srv/app"}
	rt.behaviour = func(p *specs.Process, stdio IO, ex *fakeExec) {
		if len(p.Args) == 3 && p.Args[1] == probe.CommandResolveUser {
			_ = json.NewEncoder(stdio.Stdout).Encode(ExecUser{UID: 1234, GID: 1234, Home: "/home/" + p.Args[2]})
			ex.exit(0)
			return
		}
		echo(p, stdio, ex)
	}
	c, done := run(testService(rt), context.Background())
	c.sendOpen(t, openReq())
	if r := c.reply(t); !r.OK {
		t.Fatalf("refused: %+v", r)
	}
	c.hangUp()
	waitDone(t, done)
	ex := rt.started()
	shell := ex[len(ex)-1].proc
	if len(ex) != 2 || shell.User.UID != 1234 || ex[0].proc.Args[2] != "app" {
		t.Fatalf("execs %d, shell user %+v", len(ex), shell.User)
	}
}

func TestLaunchedUser(t *testing.T) {
	launch := func(args ...string) []string { return append([]string{names.ProbeBinary, "launch"}, args...) }
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"service user":          {launch("-bootstrap", "-user", "app", "-workdir", "/srv", "--", "/srv/app"), "app"},
		"root named":            {launch("-user", "root", "--", "/srv/app"), "root"},
		"uid and gid":           {launch("-ports", "/p", "-user", "1000:1000", "--", "/srv/app"), "1000:1000"},
		"no user":               {launch("--", "/srv/app"), ""},
		"the service's own arg": {launch("--", "/srv/app", "-user", "evil"), ""},
		"not the launcher":      {[]string{"/srv/app", "launch", "-user", "app"}, ""},
		"no process":            {nil, ""},
	} {
		if got := launchedUser(c.args); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
