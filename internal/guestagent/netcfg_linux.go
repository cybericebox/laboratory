package guestagent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type osConfigurator struct{}

func (osConfigurator) SetHostname(name string) (bool, error) {
	return false, linuxSetHostname(sysOps{}, name)
}

func (osConfigurator) SetNetwork(ifaces []iface) error { return linuxSetNetwork(sysOps{}, ifaces) }

// sysOps is the real system.
type sysOps struct{}

func (sysOps) run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (sysOps) have(program string) bool {
	_, err := exec.LookPath(program)
	return err == nil
}

func (sysOps) readFile(path string) ([]byte, error) { return os.ReadFile(path) }

func (sysOps) writeFile(path string, data []byte) error { return os.WriteFile(path, data, 0o644) }

func (sysOps) links() (map[string]string, error) {
	dirs, err := filepath.Glob("/sys/class/net/*")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, d := range dirs {
		b, err := os.ReadFile(filepath.Join(d, "address"))
		if err != nil {
			continue
		}
		out[filepath.Base(d)] = strings.ToLower(strings.TrimSpace(string(b)))
	}
	return out, nil
}
