// Package podexec runs a command in a container of a pod through the Kubernetes API (the pods/exec subresource), which hands it to the
// container runtime of the node. It is how the management agent reaches a device (ExecDevice); the agent holds the permission only in the
// group namespaces (the chart's laboratory-agent-role, when agent.exec.enabled is on).
package podexec

import (
	"context"
	"errors"
	"fmt"
	"io"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/httpstream"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
	utilexec "k8s.io/client-go/util/exec"
)

// ExitError is the answer of a command that ran and ended with a code other than 0.
type ExitError struct{ Code int }

func (e *ExitError) Error() string { return fmt.Sprintf("the command exited with code %d", e.Code) }

// ExitCode is the exit code of the command.
func (e *ExitError) ExitCode() int { return e.Code }

// Executor runs commands in pods.
type Executor struct {
	cfg *rest.Config
	cs  kubernetes.Interface
}

// New returns an Executor that talks to the API server cfg describes.
func New(cfg *rest.Config, cs kubernetes.Interface) *Executor { return &Executor{cfg: cfg, cs: cs} }

// Exec runs cmd in the container of the pod and waits for it. stdin may be nil (the input is closed at once); stdout and stderr are
// written as the command prints. A command that ends with a non-zero code returns an *ExitError; any other error means that the
// command could not be run or the connection broke.
func (e *Executor) Exec(ctx context.Context, namespace, pod, container string, cmd []string, stdin io.Reader, stdout, stderr io.Writer) error {
	req := e.cs.CoreV1().RESTClient().Post().Resource("pods").Namespace(namespace).Name(pod).SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: container,
			Command:   cmd,
			Stdin:     stdin != nil,
			Stdout:    true,
			Stderr:    true,
		}, scheme.ParameterCodec)
	spdy, err := remotecommand.NewSPDYExecutor(e.cfg, "POST", req.URL())
	if err != nil {
		return err
	}
	ws, err := remotecommand.NewWebSocketExecutor(e.cfg, "GET", req.URL().String())
	if err != nil {
		return err
	}
	ex, err := remotecommand.NewFallbackExecutor(ws, spdy, httpstream.IsUpgradeFailure)
	if err != nil {
		return err
	}
	err = ex.StreamWithContext(ctx, remotecommand.StreamOptions{Stdin: stdin, Stdout: stdout, Stderr: stderr})
	return exitError(err)
}

// exitError turns the "command terminated with exit code N" error of the stream into an *ExitError.
func exitError(err error) error {
	var ee utilexec.ExitError
	if errors.As(err, &ee) && ee.Exited() {
		return &ExitError{Code: ee.ExitStatus()}
	}
	return err
}
