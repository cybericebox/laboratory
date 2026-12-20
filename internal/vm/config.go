// Package vm is the launcher of a full virtual machine in an ordinary pod (the vm device profile): it prepares the disk
// overlay and the network of the pod, starts QEMU and talks to it (QMP) and to the guest agent. The binary is cmd/vm.
package vm

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Paths and names inside the pod. The controller mounts the volumes there; changing one is a change of the pod contract.
const (
	DiskDir       = "/disk"
	DiskTopFile   = "/disk/top"
	OverlayDir    = "/overlay"
	OverlayFile   = "/overlay/overlay.qcow2"
	OVMFVarsFile  = "/overlay/OVMF_VARS.fd"
	RunDir        = "/run/vm"
	QMPSocket     = "/run/vm/qmp.sock"
	QGASocket     = "/run/vm/qga.sock"
	VNCSocket     = "/run/vm/vnc.sock"
	OVMFCodeFile  = "/usr/share/OVMF/OVMF_CODE.fd"
	OVMFVarsImage = "/usr/share/OVMF/OVMF_VARS.fd"
	KVMDevice     = "/dev/kvm"
	// SerialAddr is the console0 of the guest: its first serial port, served as TCP inside the pod network namespace.
	SerialAddr = "127.0.0.1:5000"
)

// Guest operating systems and firmwares.
const (
	OSLinux   = "linux"
	OSWindows = "windows"
	FWBIOS    = "bios"
	FWUEFI    = "uefi"
	tapPrefix = "vmtap"
	maxIfaces = 8
	maxCPUs   = 256
	maxMemory = 1 << 21 // MiB
	maxDiskGi = 1 << 14
)

// Config is what the controller hands over in the environment of the main container.
type Config struct {
	OS         string
	Firmware   string
	CPUs       int
	MemoryMiB  int
	DiskSizeGi int
	Ifaces     []string
	AllowTCG   bool
	// Persist turns on the capture of the guest's writes into the writable layer of the container (state persistence, capture.go);
	// SnapshotMaxDepth is the most images a backing chain may have after a capture (VM_SNAPSHOT, VM_SNAPSHOT_MAX_DEPTH).
	Persist          bool
	SnapshotMaxDepth int
	// Hostname, InstanceID and Net are what the guest is told at boot (guestcfg.go): VM_HOSTNAME, VM_INSTANCE_ID (stable for the life of the device, so a
	// restored guest does not run its first-boot work again) and VM_NETCONFIG.
	Hostname   string
	InstanceID string
	Net        []NetEntry
	// ClipboardAgent: the guest is asked to install the clipboard agent at its first boot (VM_CLIPBOARD_AGENT=install).
	ClipboardAgent bool
}

// DefaultSnapshotMaxDepth is the chain length a capture may reach when the controller names none.
const DefaultSnapshotMaxDepth = 32

// ConfigFromEnv reads VM_OS, VM_FIRMWARE, VM_CPUS, VM_MEMORY_MIB, VM_DISK_SIZE_GI, VM_IFACES and VM_ALLOW_TCG with the given getenv.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	c := Config{OS: getenv("VM_OS"), Firmware: getenv("VM_FIRMWARE")}
	if c.Firmware == "" {
		c.Firmware = FWBIOS
	}
	var err error
	if c.CPUs, err = intEnv(getenv, "VM_CPUS", maxCPUs); err != nil {
		return Config{}, err
	}
	if c.MemoryMiB, err = intEnv(getenv, "VM_MEMORY_MIB", maxMemory); err != nil {
		return Config{}, err
	}
	if c.DiskSizeGi, err = intEnv(getenv, "VM_DISK_SIZE_GI", maxDiskGi); err != nil {
		return Config{}, err
	}
	for _, name := range strings.Split(getenv("VM_IFACES"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			c.Ifaces = append(c.Ifaces, name)
		}
	}
	switch strings.ToLower(strings.TrimSpace(getenv("VM_ALLOW_TCG"))) {
	case "", "false":
	case "true":
		c.AllowTCG = true
	default:
		return Config{}, fmt.Errorf("VM_ALLOW_TCG must be true or false, got %q", getenv("VM_ALLOW_TCG"))
	}
	switch strings.ToLower(strings.TrimSpace(getenv("VM_SNAPSHOT"))) {
	case "", "false":
	case "true":
		c.Persist = true
	default:
		return Config{}, fmt.Errorf("VM_SNAPSHOT must be true or false, got %q", getenv("VM_SNAPSHOT"))
	}
	switch v := strings.ToLower(strings.TrimSpace(getenv("VM_CLIPBOARD_AGENT"))); v {
	case "":
	case ClipboardAgentInstall:
		c.ClipboardAgent = true
	default:
		return Config{}, fmt.Errorf("VM_CLIPBOARD_AGENT must be %q or empty, got %q", ClipboardAgentInstall, getenv("VM_CLIPBOARD_AGENT"))
	}
	c.SnapshotMaxDepth = DefaultSnapshotMaxDepth
	if c.Hostname = strings.TrimSpace(getenv("VM_HOSTNAME")); c.Hostname != "" && !hostnameRE.MatchString(c.Hostname) {
		return Config{}, fmt.Errorf("VM_HOSTNAME %q is not a host name", c.Hostname)
	}
	c.Hostname = GuestHostname(c.OS, c.Hostname)
	if c.InstanceID = strings.TrimSpace(getenv("VM_INSTANCE_ID")); c.InstanceID != "" && !instanceIDRE.MatchString(c.InstanceID) {
		return Config{}, fmt.Errorf("VM_INSTANCE_ID %q is not an instance id", c.InstanceID)
	}
	var err2 error
	if c.Net, err2 = ParseNetConfig(getenv("VM_NETCONFIG"), c.Ifaces); err2 != nil {
		return Config{}, err2
	}
	if v := strings.TrimSpace(getenv("VM_SNAPSHOT_MAX_DEPTH")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 2 || n > MaxChainDepth {
			return Config{}, fmt.Errorf("VM_SNAPSHOT_MAX_DEPTH must be a number from 2 to %d, got %q", MaxChainDepth, v)
		}
		c.SnapshotMaxDepth = n
	}
	return c, c.Validate()
}

func intEnv(getenv func(string) string, name string, limit int) (int, error) {
	v := strings.TrimSpace(getenv(name))
	if v == "" {
		return 0, fmt.Errorf("%s is not set", name)
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > limit {
		return 0, fmt.Errorf("%s must be a number from 1 to %d, got %q", name, limit, v)
	}
	return n, nil
}

// Validate refuses a configuration QEMU could not be started with.
func (c Config) Validate() error {
	if c.OS != OSLinux && c.OS != OSWindows {
		return fmt.Errorf("VM_OS must be %s or %s, got %q", OSLinux, OSWindows, c.OS)
	}
	if c.Firmware != FWBIOS && c.Firmware != FWUEFI {
		return fmt.Errorf("VM_FIRMWARE must be %s or %s, got %q", FWBIOS, FWUEFI, c.Firmware)
	}
	if len(c.Ifaces) > maxIfaces {
		return fmt.Errorf("VM_IFACES lists %d interfaces, at most %d are supported", len(c.Ifaces), maxIfaces)
	}
	seen := map[string]bool{}
	for _, n := range c.Ifaces {
		if n == "" || len(n) > 15 || strings.ContainsAny(n, "/ \t\n,") {
			return fmt.Errorf("VM_IFACES: %q is not an interface name", n)
		}
		if seen[n] {
			return errors.New("VM_IFACES: " + n + " is listed twice")
		}
		seen[n] = true
	}
	return nil
}
