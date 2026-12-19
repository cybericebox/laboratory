package grpc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/clientset/client/versioned/fake"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/pkg/agent/protobuf"
)

type execStream struct {
	grpc.ServerStream
	ctx    context.Context
	mu     sync.Mutex
	chunks []*protobuf.ExecDeviceChunk
}

func (s *execStream) Context() context.Context { return s.ctx }
func (s *execStream) Send(c *protobuf.ExecDeviceChunk) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.chunks = append(s.chunks, c)
	return nil
}

// text is what the stream carried on stdout and stderr, and its exit.
func (s *execStream) text() (stdout, stderr string, exit *protobuf.ExecDeviceExit) {
	var o, e bytes.Buffer
	for _, c := range s.chunks {
		switch v := c.Content.(type) {
		case *protobuf.ExecDeviceChunk_Stdout:
			o.Write(v.Stdout)
		case *protobuf.ExecDeviceChunk_Stderr:
			e.Write(v.Stderr)
		case *protobuf.ExecDeviceChunk_Exit:
			exit = v.Exit
		}
	}
	return o.String(), e.String(), exit
}

type execCall struct {
	ns, pod, container string
	cmd                []string
	stdin              string
}

// fakeExec answers every call with run.
type fakeExec struct {
	mu    sync.Mutex
	calls []execCall
	run   func(ctx context.Context, c execCall, stdout, stderr io.Writer) error
}

func (f *fakeExec) Exec(ctx context.Context, ns, pod, container string, cmd []string, stdin io.Reader, stdout, stderr io.Writer) error {
	c := execCall{ns: ns, pod: pod, container: container, cmd: cmd}
	if stdin != nil {
		b, _ := io.ReadAll(stdin)
		c.stdin = string(b)
	}
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
	return f.run(ctx, c, stdout, stderr)
}

type codeErr int

func (c codeErr) Error() string { return "exit" }
func (c codeErr) ExitCode() int { return int(c) }

func execFixture(t *testing.T, profile laboratoryv1alpha1.DeviceProfile, tenant string, running bool) (*Handler, *fakeExec) {
	t.Helper()
	group := &laboratoryv1alpha1.LabGroup{
		ObjectMeta: metav1.ObjectMeta{Name: "g", Labels: map[string]string{names.LabelTenant: tenant}},
		Status:     laboratoryv1alpha1.LabGroupStatus{Namespace: "g-ns"},
	}
	dev := &laboratoryv1alpha1.Device{ObjectMeta: metav1.ObjectMeta{Name: "a-web", Namespace: "g-ns"},
		Spec: laboratoryv1alpha1.DeviceSpec{LabRef: "a", Name: "web", Profile: profile}}
	phase := corev1.PodRunning
	if !running {
		phase = corev1.PodPending
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "a-web-0", Namespace: "g-ns", Labels: map[string]string{names.LabelLab: "a", names.LabelDevice: "web"}},
		Status:     corev1.PodStatus{Phase: phase},
	}
	other := &corev1.Pod{ // another device of the lab must never be picked
		ObjectMeta: metav1.ObjectMeta{Name: "a-db-0", Namespace: "g-ns", Labels: map[string]string{names.LabelLab: "a", names.LabelDevice: "db"}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	h := NewHandler(fake.NewSimpleClientset(group, dev), k8sfake.NewSimpleClientset(pod, other), nil)
	f := &fakeExec{}
	h.SetExec(f)
	return h, f
}

func execReq(cmd ...string) *protobuf.ExecDeviceRequest {
	return &protobuf.ExecDeviceRequest{Ref: &protobuf.ItemRef{LabGroup: "g", Lab: "a", Name: "web"}, Command: cmd}
}

func runExec(h *Handler, in *protobuf.ExecDeviceRequest) (*execStream, error) {
	s := &execStream{ctx: context.Background()}
	return s, h.ExecDevice(in, s)
}

func wantCode(t *testing.T, err error, want codes.Code) {
	t.Helper()
	if status.Code(err) != want {
		t.Fatalf("code = %v (%v), want %v", status.Code(err), err, want)
	}
}

func TestExecDeviceIsOffUnlessTheAgentHasAnExecutor(t *testing.T) {
	h, _ := execFixture(t, "", names.DefaultTenant, true)
	h.SetExec(nil)
	_, err := runExec(h, execReq("id"))
	wantCode(t, err, codes.FailedPrecondition)
}

func TestExecDeviceValidatesTheRequest(t *testing.T) {
	h, f := execFixture(t, "", names.DefaultTenant, true)
	big := make([]byte, execMaxStdin+1)
	for name, in := range map[string]*protobuf.ExecDeviceRequest{
		"no device":      {Ref: &protobuf.ItemRef{LabGroup: "g", Lab: "a"}, Command: []string{"id"}},
		"no command":     execReq(),
		"empty program":  execReq(""),
		"NUL":            execReq("a\x00b"),
		"too many":       execReq(append([]string{"x"}, make([]string, execMaxArgs)...)...),
		"bad env":        {Ref: execReq().Ref, Command: []string{"id"}, Env: []string{"NO_EQUALS"}},
		"bad env name":   {Ref: execReq().Ref, Command: []string{"id"}, Env: []string{"1A=b"}},
		"big stdin":      {Ref: execReq().Ref, Command: []string{"id"}, Stdin: big},
		"negative limit": {Ref: execReq().Ref, Command: []string{"id"}, TimeoutSeconds: -1},
		"limit too long": {Ref: execReq().Ref, Command: []string{"id"}, TimeoutSeconds: execMaxSeconds + 1},
	} {
		if _, err := runExec(h, in); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v, want InvalidArgument", name, err)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("nothing may run for a refused request: %v", f.calls)
	}
}

func TestExecDeviceRunsACommandInTheContainer(t *testing.T) {
	h, f := execFixture(t, "", names.DefaultTenant, true)
	f.run = func(_ context.Context, c execCall, stdout, stderr io.Writer) error {
		_, _ = stdout.Write([]byte("out:" + c.stdin))
		_, _ = stderr.Write([]byte("warn"))
		return codeErr(3)
	}
	in := execReq("/bin/tool", "-v")
	in.Env, in.Stdin = []string{"A=1", "B=x y"}, []byte("data")
	s, err := runExec(h, in)
	if err != nil {
		t.Fatal(err)
	}
	out, errOut, exit := s.text()
	if out != "out:data" || errOut != "warn" || exit == nil || exit.ExitCode != 3 || exit.TimedOut || exit.OutputTruncated {
		t.Fatalf("out %q err %q exit %v", out, errOut, exit)
	}
	if last := s.chunks[len(s.chunks)-1]; last.GetExit() == nil {
		t.Fatal("the exit must be the last message")
	}
	c := f.calls[0]
	if c.ns != "g-ns" || c.pod != "a-web-0" || c.container != "web" {
		t.Fatalf("ran in %+v", c)
	}
	if strings.Join(c.cmd, " ") != "env A=1 B=x y /bin/tool -v" {
		t.Fatalf("command %q", c.cmd)
	}
}

func TestExecDeviceRefusesAProgramThatEnvWouldReadAsOption(t *testing.T) {
	h, f := execFixture(t, "", names.DefaultTenant, true)
	for _, prog := range []string{"-i", "A=b"} {
		in := execReq(prog)
		in.Env = []string{"X=1"}
		_, err := runExec(h, in)
		wantCode(t, err, codes.InvalidArgument)
	}
	if len(f.calls) != 0 {
		t.Fatal("must not run")
	}
}

func TestExecDeviceIsForTheOwnTenantOnly(t *testing.T) {
	h, f := execFixture(t, "", "somebody-else", true)
	_, err := runExec(h, execReq("id"))
	wantCode(t, err, codes.NotFound)
	if len(f.calls) != 0 {
		t.Fatal("a foreign device must not be reached")
	}
	h2, _ := execFixture(t, "", names.DefaultTenant, true)
	in := execReq("id")
	in.Ref.Name = "nope"
	_, err = runExec(h2, in)
	wantCode(t, err, codes.NotFound)
}

func TestExecDeviceNeedsARunningPod(t *testing.T) {
	h, _ := execFixture(t, "", names.DefaultTenant, false)
	_, err := runExec(h, execReq("id"))
	wantCode(t, err, codes.FailedPrecondition)
}

func TestExecDeviceReportsACommandThatCouldNotStart(t *testing.T) {
	h, f := execFixture(t, "", names.DefaultTenant, true)
	f.run = func(context.Context, execCall, io.Writer, io.Writer) error {
		return errors.New("exec: \"nope\": executable file not found in $PATH")
	}
	_, err := runExec(h, execReq("nope"))
	wantCode(t, err, codes.FailedPrecondition)
	if !strings.Contains(err.Error(), "executable file not found") {
		t.Fatal(err)
	}
}

func TestExecDeviceTimeLimit(t *testing.T) {
	h, f := execFixture(t, "", names.DefaultTenant, true)
	f.run = func(ctx context.Context, _ execCall, stdout, _ io.Writer) error {
		_, _ = stdout.Write([]byte("partial"))
		<-ctx.Done()
		return ctx.Err()
	}
	in := execReq("sleep", "100")
	in.TimeoutSeconds = 1
	start := time.Now()
	s, err := runExec(h, in)
	if err != nil {
		t.Fatal(err)
	}
	out, _, exit := s.text()
	if out != "partial" || exit == nil || !exit.TimedOut || exit.ExitCode != -1 || time.Since(start) > 10*time.Second {
		t.Fatalf("out %q exit %v after %v", out, exit, time.Since(start))
	}
}

func TestExecDeviceStopsWhenTheCallerGoes(t *testing.T) {
	h, f := execFixture(t, "", names.DefaultTenant, true)
	f.run = func(ctx context.Context, _ execCall, _, _ io.Writer) error { <-ctx.Done(); return ctx.Err() }
	ctx, cancel := context.WithCancel(context.Background())
	s := &execStream{ctx: ctx}
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	wantCode(t, h.ExecDevice(execReq("sleep"), s), codes.Canceled)
}

func TestExecDeviceCutsTooMuchOutput(t *testing.T) {
	h, f := execFixture(t, "", names.DefaultTenant, true)
	f.run = func(_ context.Context, _ execCall, stdout, stderr io.Writer) error {
		block := bytes.Repeat([]byte("x"), 1<<20)
		for range 20 {
			_, _ = stdout.Write(block)
		}
		_, _ = stderr.Write([]byte("late"))
		return nil
	}
	s, err := runExec(h, execReq("yes"))
	if err != nil {
		t.Fatal(err)
	}
	out, errOut, exit := s.text()
	if len(out)+len(errOut) != execMaxOutput || !exit.OutputTruncated {
		t.Fatalf("kept %d bytes, truncated %v", len(out)+len(errOut), exit.OutputTruncated)
	}
	for _, c := range s.chunks {
		if len(c.GetStdout()) > execChunkSize {
			t.Fatalf("a chunk of %d bytes", len(c.GetStdout()))
		}
	}
}

// guestAgent plays "/vm ga" of the launcher: it answers guest-exec and guest-exec-status.
type guestAgent struct {
	mu       sync.Mutex
	execArgs map[string]any
	polls    int
	pollsTil int // guest-exec-status says "not yet" until this many calls
	status   map[string]any
	fail     string // what stderr says when set (the socket is not there)
	refuse   string // an error answer of the guest agent
}

func (g *guestAgent) run(_ context.Context, c execCall, stdout, stderr io.Writer) error {
	if g.fail != "" {
		_, _ = stderr.Write([]byte(g.fail))
		return codeErr(1)
	}
	var req struct {
		Execute   string         `json:"execute"`
		Arguments map[string]any `json:"arguments"`
	}
	if len(c.cmd) != 5 || c.cmd[0] != "/vm" || c.cmd[1] != "ga" || json.Unmarshal([]byte(c.cmd[4]), &req) != nil {
		return errors.New("unexpected command " + strings.Join(c.cmd, " "))
	}
	if g.refuse != "" {
		_, _ = stdout.Write([]byte(`{"error":{"class":"GenericError","desc":"` + g.refuse + `"}}`))
		return codeErr(1)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch req.Execute {
	case "guest-exec":
		g.execArgs = req.Arguments
		_, _ = stdout.Write([]byte(`{"return":{"pid":4242}}`))
	case "guest-exec-status":
		g.polls++
		if req.Arguments["pid"] != float64(4242) {
			return errors.New("wrong pid")
		}
		if g.polls < g.pollsTil {
			_, _ = stdout.Write([]byte(`{"return":{"exited":false}}`))
		} else {
			b, _ := json.Marshal(map[string]any{"return": g.status})
			_, _ = stdout.Write(b)
		}
	}
	return nil
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestExecDeviceRunsACommandInAVMGuest(t *testing.T) {
	guestPollMin, guestPollMax = time.Millisecond, 5*time.Millisecond
	h, f := execFixture(t, laboratoryv1alpha1.DeviceProfileVM, names.DefaultTenant, true)
	g := &guestAgent{pollsTil: 3, status: map[string]any{"exited": true, "exitcode": 2, "out-data": b64("hello\n"), "err-data": b64("oops")}}
	f.run = g.run
	in := execReq("/bin/sh", "-c", "echo hello")
	in.Env, in.Stdin = []string{"A=1"}, []byte("in")
	s, err := runExec(h, in)
	if err != nil {
		t.Fatal(err)
	}
	out, errOut, exit := s.text()
	if out != "hello\n" || errOut != "oops" || exit.ExitCode != 2 || exit.TimedOut {
		t.Fatalf("out %q err %q exit %v", out, errOut, exit)
	}
	if g.polls != 3 {
		t.Fatalf("polled %d times, want 3", g.polls)
	}
	want := map[string]any{"path": "/bin/sh", "arg": []any{"-c", "echo hello"}, "env": []any{"A=1"}, "input-data": b64("in"), "capture-output": true}
	got, _ := json.Marshal(g.execArgs)
	wantJSON, _ := json.Marshal(want)
	if string(got) != string(wantJSON) {
		t.Fatalf("guest-exec arguments %s, want %s", got, wantJSON)
	}
	for _, c := range f.calls {
		if c.pod != "a-web-0" || c.container != "web" || c.ns != "g-ns" {
			t.Fatalf("the launcher is in the main container of the pod: %+v", c)
		}
	}
}

func TestExecDeviceReportsASignalOfAGuestCommand(t *testing.T) {
	guestPollMin = time.Millisecond
	h, f := execFixture(t, laboratoryv1alpha1.DeviceProfileVM, names.DefaultTenant, true)
	g := &guestAgent{status: map[string]any{"exited": true, "signal": 9, "out-data": "", "err-data": ""}}
	f.run = g.run
	s, err := runExec(h, execReq("/bin/x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, exit := s.text(); exit.ExitCode != -1 || exit.Signal != 9 {
		t.Fatalf("exit %v", exit)
	}
}

func TestExecDeviceVMTimeLimit(t *testing.T) {
	guestPollMin, guestPollMax = time.Millisecond, 5*time.Millisecond
	h, f := execFixture(t, laboratoryv1alpha1.DeviceProfileVM, names.DefaultTenant, true)
	g := &guestAgent{pollsTil: 1 << 30}
	f.run = g.run
	in := execReq("/bin/sleep", "100")
	in.TimeoutSeconds = 1
	s, err := runExec(h, in)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, exit := s.text(); !exit.TimedOut || exit.ExitCode != -1 {
		t.Fatalf("exit %v", exit)
	}
}

func TestExecDeviceVMWithoutAGuestAgent(t *testing.T) {
	h, f := execFixture(t, laboratoryv1alpha1.DeviceProfileVM, names.DefaultTenant, true)
	g := &guestAgent{fail: "vm ga: dial unix /run/vm/qga.sock: connect: connection refused"}
	f.run = g.run
	_, err := runExec(h, execReq("/bin/x"))
	wantCode(t, err, codes.FailedPrecondition)
	if !strings.Contains(err.Error(), "guest agent does not answer") || !strings.Contains(err.Error(), "connection refused") {
		t.Fatal(err)
	}
	g = &guestAgent{refuse: "no such program"}
	f.run = g.run
	_, err = runExec(h, execReq("/bin/x"))
	wantCode(t, err, codes.FailedPrecondition)
	if !strings.Contains(err.Error(), "no such program") {
		t.Fatal(err)
	}
}
