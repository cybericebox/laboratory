package grpc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/pkg/agent/protobuf"
)

// The limits of ExecDevice (see the proto).
const (
	execDefaultSeconds  = 60
	execMaxSeconds      = 900
	execMaxArgs         = 256
	execMaxCommandBytes = 128 << 10
	execMaxStdin        = 1 << 20
	execMaxOutput       = 16 << 20
	execChunkSize       = 32 << 10
	// execGuestMaxAnswer bounds what one guest agent answer may hold: two streams of execMaxOutput as base64, and some room.
	execGuestMaxAnswer = 2*(execMaxOutput*4/3+16) + 4096
	// execGuestCallSeconds bounds one call of the guest agent (one pod exec of "/vm ga").
	execGuestCallSeconds = 20
)

// guestPollMin and guestPollMax bound the pause between two looks at a command running in a guest.
var (
	guestPollMin = 200 * time.Millisecond
	guestPollMax = 2 * time.Second
)

var envNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// PodExecutor runs a command in a container of a pod and waits for it (the pods/exec subresource of the Kubernetes API). A command that
// ended with a code other than 0 is returned as an error that has the method ExitCode() int; any other error is a failure to run it.
type PodExecutor interface {
	Exec(ctx context.Context, namespace, pod, container string, cmd []string, stdin io.Reader, stdout, stderr io.Writer) error
}

type exitCoder interface{ ExitCode() int }

// SetExec turns ExecDevice on with the executor that reaches the pods of the devices; nil (the default) turns it off, and the call
// answers FAILED_PRECONDITION. The chart turns it on with agent.exec.enabled, which also gives the agent the right to exec in the group
// namespaces.
func (h *Handler) SetExec(e PodExecutor) { h.exec = e }

// ExecDevice runs one command in one device and streams what it prints. See the proto.
func (h *Handler) ExecDevice(in *protobuf.ExecDeviceRequest, stream protobuf.LabManager_ExecDeviceServer) error {
	parent := stream.Context()
	if h.exec == nil {
		return status.Error(codes.FailedPrecondition, "ExecDevice is disabled in this cluster (the chart value agent.exec.enabled)")
	}
	if err := validateExec(in); err != nil {
		return err
	}
	ref := in.GetRef()
	ns, err := h.newResolver(parent).namespace(parent, ref.GetLabGroup())
	if err != nil {
		return apiErrorToStatus(err)
	}
	dev, err := h.getDevice(parent, ns, crName(ref.GetLab()), ref.GetName())
	if err != nil {
		return apiErrorToStatus(err)
	}
	if err := rejectTerminating(kindDevice, dev); err != nil {
		return err
	}
	pod, err := h.devicePod(parent, ns, dev)
	if err != nil {
		return err
	}
	seconds := int(in.GetTimeoutSeconds())
	if seconds == 0 {
		seconds = execDefaultSeconds
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(seconds)*time.Second)
	defer cancel()

	out := &execOutput{send: stream.Send}
	run := h.execContainer
	if dev.Spec.Profile.Effective() == laboratoryv1alpha1.DeviceProfileVM {
		run = h.execGuest
	}
	exit, err := run(ctx, ns, pod.Name, dev.Spec.Name, in, out)
	if err != nil {
		if parent.Err() != nil {
			return status.FromContextError(parent.Err()).Err()
		}
		return err
	}
	exit.OutputTruncated = out.truncated()
	return stream.Send(&protobuf.ExecDeviceChunk{Content: &protobuf.ExecDeviceChunk_Exit{Exit: exit}})
}

func validateExec(in *protobuf.ExecDeviceRequest) error {
	ref := in.GetRef()
	if ref.GetLabGroup() == "" || ref.GetLab() == "" || ref.GetName() == "" {
		return invalid("ref: lab_group, lab and name (the device) are required")
	}
	cmd := in.GetCommand()
	if len(cmd) == 0 || cmd[0] == "" {
		return invalid("command: the program is required")
	}
	size := 0
	for _, a := range append(append([]string{}, cmd...), in.GetEnv()...) {
		size += len(a)
		if strings.ContainsRune(a, 0) {
			return invalid("command and env must not contain a NUL byte")
		}
	}
	if len(cmd)+len(in.GetEnv()) > execMaxArgs || size > execMaxCommandBytes {
		return invalid("command and env: at most %d elements and %d bytes in all", execMaxArgs, execMaxCommandBytes)
	}
	for _, e := range in.GetEnv() {
		name, _, ok := strings.Cut(e, "=")
		if !ok || !envNameRE.MatchString(name) {
			return invalid("env: %q is not NAME=value", name)
		}
	}
	if len(in.GetStdin()) > execMaxStdin {
		return invalid("stdin: at most %d bytes", execMaxStdin)
	}
	if s := in.GetTimeoutSeconds(); s < 0 || s > execMaxSeconds {
		return invalid("timeout_seconds: between 0 and %d", execMaxSeconds)
	}
	return nil
}

// devicePod finds the running pod of a device. The Device was read in the namespace of the caller's group, so the pod is the caller's.
func (h *Handler) devicePod(ctx context.Context, ns string, dev *laboratoryv1alpha1.Device) (*corev1.Pod, error) {
	list, err := h.k8s.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{
		LabelSelector: names.LabelLab + "=" + dev.Spec.LabRef + "," + names.LabelDevice + "=" + dev.Spec.Name,
	})
	if err != nil {
		return nil, apiErrorToStatus(err)
	}
	for i := range list.Items {
		p := &list.Items[i]
		if p.DeletionTimestamp == nil && p.Status.Phase == corev1.PodRunning {
			return p, nil
		}
	}
	return nil, status.Errorf(codes.FailedPrecondition, "device %s has no running pod (it is stopped, starting or being replaced)", dev.Spec.Name)
}

// exitOf maps what a finished Exec returned: a code, the end of the time limit, or a failure.
func exitOf(ctx context.Context, err error) (*protobuf.ExecDeviceExit, error) {
	var ec exitCoder
	switch {
	case err == nil:
		return &protobuf.ExecDeviceExit{}, nil
	case errors.As(err, &ec):
		return &protobuf.ExecDeviceExit{ExitCode: int32(ec.ExitCode())}, nil
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return &protobuf.ExecDeviceExit{ExitCode: -1, TimedOut: true}, nil
	}
	return nil, status.Errorf(codes.FailedPrecondition, "the command could not be run in the device: %s", clip(err.Error(), 300))
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// execContainer runs the command in the main container of the device pod.
func (h *Handler) execContainer(ctx context.Context, ns, pod, container string, in *protobuf.ExecDeviceRequest, out *execOutput) (*protobuf.ExecDeviceExit, error) {
	cmd := in.GetCommand()
	if len(in.GetEnv()) > 0 {
		// pods/exec has no environment: env(1) of the image sets it. It reads a leading "-" as an option and a "=" as a variable.
		if strings.HasPrefix(cmd[0], "-") || strings.Contains(cmd[0], "=") {
			return nil, invalid("command: with env, the program must not start with - or contain =")
		}
		cmd = append(append([]string{"env"}, in.GetEnv()...), cmd...)
	}
	var stdin io.Reader
	if len(in.GetStdin()) > 0 {
		stdin = bytes.NewReader(in.GetStdin())
	}
	err := h.exec.Exec(ctx, ns, pod, container, cmd, stdin, out.stdout(), out.stderr())
	return exitOf(ctx, err)
}

// execGuest runs the command in the guest of a vm device through the guest agent: guest-exec, then guest-exec-status until the command
// has ended. Each call is "/vm ga" in the launcher container of the pod, which owns the socket of the guest agent.
func (h *Handler) execGuest(ctx context.Context, ns, pod, container string, in *protobuf.ExecDeviceRequest, out *execOutput) (*protobuf.ExecDeviceExit, error) {
	args := map[string]any{"path": in.GetCommand()[0], "capture-output": true}
	if len(in.GetCommand()) > 1 {
		args["arg"] = in.GetCommand()[1:]
	}
	if len(in.GetEnv()) > 0 {
		args["env"] = in.GetEnv()
	}
	if len(in.GetStdin()) > 0 {
		args["input-data"] = base64.StdEncoding.EncodeToString(in.GetStdin())
	}
	var started struct {
		Pid int64 `json:"pid"`
	}
	if err := h.guestCall(ctx, ns, pod, container, "guest-exec", args, &started); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return &protobuf.ExecDeviceExit{ExitCode: -1, TimedOut: true}, nil
		}
		return nil, err
	}
	wait := guestPollMin
	for {
		var st struct {
			Exited   bool   `json:"exited"`
			ExitCode *int32 `json:"exitcode"`
			Signal   *int32 `json:"signal"`
			OutData  string `json:"out-data"`
			ErrData  string `json:"err-data"`
		}
		if err := h.guestCall(ctx, ns, pod, container, "guest-exec-status", map[string]any{"pid": started.Pid}, &st); err != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return &protobuf.ExecDeviceExit{ExitCode: -1, TimedOut: true}, nil
			}
			return nil, err
		}
		if st.Exited {
			for _, s := range []struct {
				data string
				w    io.Writer
			}{{st.OutData, out.stdout()}, {st.ErrData, out.stderr()}} {
				raw, err := base64.StdEncoding.DecodeString(s.data)
				if err != nil {
					return nil, status.Error(codes.Internal, "the guest agent sent output that is not base64")
				}
				_, _ = s.w.Write(raw)
			}
			exit := &protobuf.ExecDeviceExit{ExitCode: -1}
			if st.ExitCode != nil {
				exit.ExitCode = *st.ExitCode
			}
			if st.Signal != nil {
				exit.Signal = *st.Signal
			}
			return exit, nil
		}
		select {
		case <-ctx.Done():
			return &protobuf.ExecDeviceExit{ExitCode: -1, TimedOut: true}, nil
		case <-time.After(wait):
		}
		wait = min(wait*2, guestPollMax)
	}
}

// guestCall sends one guest agent command through "/vm ga" and decodes its "return" member into into.
func (h *Handler) guestCall(ctx context.Context, ns, pod, container, command string, args map[string]any, into any) error {
	body, err := json.Marshal(map[string]any{"execute": command, "arguments": args})
	if err != nil {
		return status.Error(codes.Internal, err.Error())
	}
	var stdout, stderr limitedBuffer
	stdout.max, stderr.max = execGuestMaxAnswer, 4096
	err = h.exec.Exec(ctx, ns, pod, container, []string{"/vm", "ga", "-timeout", fmt.Sprintf("%ds", execGuestCallSeconds), string(body)}, nil, &stdout, &stderr)
	var reply struct {
		Return json.RawMessage `json:"return"`
		Error  *struct {
			Class string `json:"class"`
			Desc  string `json:"desc"`
		} `json:"error"`
	}
	if jerr := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &reply); jerr == nil {
		if reply.Error != nil {
			return status.Errorf(codes.FailedPrecondition, "the guest agent refused %s: %s", command, clip(reply.Error.Desc, 300))
		}
		if reply.Return != nil {
			if err := json.Unmarshal(reply.Return, into); err != nil {
				return status.Errorf(codes.Internal, "the answer of the guest agent to %s is not understood: %v", command, err)
			}
			return nil
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	msg := strings.TrimSpace(stderr.String())
	if msg == "" && err != nil {
		msg = err.Error()
	}
	return status.Errorf(codes.FailedPrecondition, "the guest agent does not answer (is it installed in the guest image, and has the guest booted?): %s", clip(msg, 300))
}

// limitedBuffer keeps at most max bytes and swallows the rest.
type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if room := b.max - b.Len(); n > room {
		p = p[:max(room, 0)]
	}
	_, _ = b.Buffer.Write(p)
	return n, nil
}

// execOutput sends the output of a command as chunks, one writer at a time (the stream is not safe for concurrent sends), and drops
// what goes beyond the limit.
type execOutput struct {
	send func(*protobuf.ExecDeviceChunk) error
	mu   sync.Mutex
	size int
	cut  bool
	err  error
}

func (o *execOutput) truncated() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.cut
}

type execWriter struct {
	o      *execOutput
	stderr bool
}

func (o *execOutput) stdout() io.Writer { return execWriter{o: o} }
func (o *execOutput) stderr() io.Writer { return execWriter{o: o, stderr: true} }

func (w execWriter) Write(p []byte) (int, error) {
	o := w.o
	o.mu.Lock()
	defer o.mu.Unlock()
	n := len(p)
	if o.err != nil {
		return 0, o.err
	}
	if room := execMaxOutput - o.size; len(p) > room {
		p, o.cut = p[:max(room, 0)], true
	}
	for len(p) > 0 {
		part := p[:min(len(p), execChunkSize)]
		p = p[len(part):]
		data := bytes.Clone(part)
		c := &protobuf.ExecDeviceChunk{}
		if w.stderr {
			c.Content = &protobuf.ExecDeviceChunk_Stderr{Stderr: data}
		} else {
			c.Content = &protobuf.ExecDeviceChunk_Stdout{Stdout: data}
		}
		if err := o.send(c); err != nil {
			o.err = err
			return 0, err
		}
		o.size += len(part)
	}
	return n, nil
}
