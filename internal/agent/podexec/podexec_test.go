package podexec

import (
	"errors"
	"testing"

	utilexec "k8s.io/client-go/util/exec"
)

func TestExitError(t *testing.T) {
	err := exitError(utilexec.CodeExitError{Err: errors.New("command terminated with exit code 3"), Code: 3})
	var ee *ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 3 {
		t.Fatalf("got %v", err)
	}
	other := errors.New("connection reset")
	if got := exitError(other); !errors.Is(got, other) {
		t.Fatalf("a failure of the stream must pass: %v", got)
	}
	if exitError(nil) != nil {
		t.Fatal("nil must stay nil")
	}
}
