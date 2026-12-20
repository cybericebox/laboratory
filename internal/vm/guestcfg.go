package vm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/cybericebox/laboratory/internal/guestagent"
	"github.com/cybericebox/laboratory/internal/labchecks"
)

// The configuration a guest gets at boot, from the launcher: its host name, its addresses, the device's variables and its bootstrap list. A linux
// guest reads it from a cloud-init NoCloud seed (a small disk labelled cidata, made per launch in memory); a Windows guest gets the addresses from the
// guest agent (cib-set-network) after it has booted, and the seed carries only the host name.
const (
	// SeedISO is the seed disk of this launch (on the memory volume: it holds the device's variables).
	SeedISO = RunDir + "/seed.iso"
	// SeedBootstrapFile is the bootstrap list of the device (the Secret <device>-bootstrap, only when the device has a bootstrap).
	SeedBootstrapFile = "/run/vm-seed/bootstrap/" + labchecks.BootstrapKey
	// SeedEnvDir holds one file per variable of the device (the Secret <device>-env, optional).
	SeedEnvDir = "/run/vm-seed/env"

	// GuestEnvFile and GuestBootstrapDir are where the seed puts the variables and the script inside a linux guest.
	GuestEnvFile      = "/etc/cybericebox/device.env"
	GuestBootstrapDir = "/var/lib/cybericebox/bootstrap"

	// AgentsDir is a directory of the launcher image with the installers of the clipboard agent for a device that asks for it (vm.clipboardAgent: install):
	// linux/*.deb (spice-vdagent and what it needs) and windows/virtio-win-guest-tools.exe. Its files go on the seed disk under agents/, so the guest can
	// install without a network. A missing or empty directory is fine: a linux guest then uses its package manager, a Windows guest cannot install.
	AgentsDir = "/usr/share/cybericebox/guest-agents"
	// ClipboardAgentInstall is the value of VM_CLIPBOARD_AGENT (and of vm.clipboardAgent) that asks for the install.
	ClipboardAgentInstall = "install"

	// WindowsHostnameMax is the longest computer name of Windows.
	WindowsHostnameMax = 15
	maxEnvBytes        = 256 << 10
	seedVolumeID       = "cidata"
	defaultInstanceID  = "cybericebox"
)

var (
	hostnameRE   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	instanceIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	envKeyRE     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,255}$`)
)

// NetRoute is a static route of an interface.
type NetRoute struct {
	Dst string `json:"dst"`
	Via string `json:"via"`
}

// NetEntry is the address configuration of one lab interface: the entry the controller gives the netconfig init container of a container device
// (name, mode static or dhcp-preset, address, gateway, routes). An interface without an entry has no address.
type NetEntry struct {
	Name    string     `json:"name"`
	Mode    string     `json:"mode"`
	IP      string     `json:"ip,omitempty"`
	Gateway string     `json:"gateway,omitempty"`
	Routes  []NetRoute `json:"routes,omitempty"`
}

// The modes of a NetEntry.
const (
	NetStatic     = "static"
	NetDHCPPreset = "dhcp-preset"
)

// ParseNetConfig decodes VM_NETCONFIG and checks every entry against the interface names of the device.
func ParseNetConfig(raw string, ifaces []string) ([]NetEntry, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var entries []NetEntry
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return nil, fmt.Errorf("VM_NETCONFIG is not a list of interfaces: %w", err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if !contains(ifaces, e.Name) {
			return nil, fmt.Errorf("VM_NETCONFIG: %q is not one of the interfaces of the device", e.Name)
		}
		if seen[e.Name] {
			return nil, fmt.Errorf("VM_NETCONFIG: %q is listed twice", e.Name)
		}
		seen[e.Name] = true
		if err := e.validate(); err != nil {
			return nil, fmt.Errorf("VM_NETCONFIG: interface %s: %w", e.Name, err)
		}
	}
	return entries, nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func (e NetEntry) validate() error {
	switch e.Mode {
	case NetDHCPPreset:
		if e.IP != "" || e.Gateway != "" || len(e.Routes) != 0 {
			return errors.New("a dhcp interface has no static values")
		}
		return nil
	case NetStatic:
	default:
		return fmt.Errorf("unknown mode %q", e.Mode)
	}
	p, err := netip.ParsePrefix(e.IP)
	if err != nil || !p.Addr().Is4() {
		return fmt.Errorf("%q is not an IPv4 address with a prefix", e.IP)
	}
	if e.Gateway != "" {
		if a, err := netip.ParseAddr(e.Gateway); err != nil || !a.Is4() {
			return fmt.Errorf("gateway %q is not an IPv4 address", e.Gateway)
		}
	}
	for _, r := range e.Routes {
		if d, err := netip.ParsePrefix(r.Dst); err != nil || !d.Addr().Is4() {
			return fmt.Errorf("route %q is not an IPv4 prefix", r.Dst)
		}
		if a, err := netip.ParseAddr(r.Via); err != nil || !a.Is4() {
			return fmt.Errorf("route via %q is not an IPv4 address", r.Via)
		}
	}
	return nil
}

// GuestHostname is the host name the guest gets: the one the controller named, shortened for Windows.
func GuestHostname(os, name string) string {
	if os == OSWindows && len(name) > WindowsHostnameMax {
		name = strings.TrimRight(name[:WindowsHostnameMax], "-")
	}
	return name
}

// Seed is everything a launch tells the guest.
type Seed struct {
	OS         string
	InstanceID string
	Hostname   string
	NICs       []NIC
	Net        []NetEntry
	Env        map[string]string
	Bootstrap  *labchecks.Bootstrap
	// ClipboardAgent asks the guest to install the clipboard agent (spice-vdagent, the SPICE agent of virtio-win-guest-tools) at its first boot.
	ClipboardAgent bool
}

// SeedFiles returns the files of the NoCloud seed (user-data, meta-data and, for linux with addresses, network-config) by name.
func (s Seed) SeedFiles() (map[string][]byte, error) {
	files := map[string][]byte{"meta-data": s.metaData()}
	if s.OS == OSWindows {
		// cloudbase-init reads the seed for the host name only; the variables and the bootstrap of a Windows guest, and its addresses, are not
		// carried by the seed.
		files["user-data"] = []byte("#cloud-config\n{}\n")
		if s.ClipboardAgent {
			// a PowerShell script of cloudbase-init (its user-data plugin, enabled in the image of hack/vm-images/windows)
			files["user-data"] = []byte(windowsClipboardScript)
		}
		return files, nil
	}
	ud, err := s.userData()
	if err != nil {
		return nil, err
	}
	files["user-data"] = ud
	if nc := s.networkConfig(); nc != nil {
		files["network-config"] = nc
	}
	return files, nil
}

func (s Seed) metaData() []byte {
	id := s.InstanceID
	if id == "" {
		id = defaultInstanceID
	}
	out := "instance-id: " + id + "\n"
	if s.Hostname != "" {
		out += "local-hostname: " + s.Hostname + "\n"
	}
	return []byte(out)
}

type seedFile struct {
	Path        string `json:"path"`
	Content     string `json:"content"`
	Encoding    string `json:"encoding"`
	Permissions string `json:"permissions"`
}

// userData is the cloud-config of the guest. The document is JSON, which is YAML, so no value is ever interpolated into a YAML text and a
// value with any character stays what it is.
func (s Seed) userData() ([]byte, error) {
	cfg := map[string]any{}
	if len(s.Net) > 0 {
		// The addresses follow the device at every boot (a restored guest keeps its first-boot state, the lab may have given it new ones).
		cfg["updates"] = map[string]any{"network": map[string]any{"when": []string{"boot"}}}
	}
	var files []seedFile
	var runcmd [][]string
	add := func(path string, content []byte, mode uint32) {
		files = append(files, seedFile{Path: path, Content: base64.StdEncoding.EncodeToString(content), Encoding: "b64", Permissions: fmt.Sprintf("%04o", mode)})
	}
	envKeys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	if len(envKeys) > 0 {
		var env bytes.Buffer
		for _, k := range envKeys {
			if !envKeyRE.MatchString(k) {
				return nil, fmt.Errorf("%q is not a variable name", k)
			}
			env.WriteString(k + "=" + shellQuote(s.Env[k]) + "\n")
		}
		add(GuestEnvFile, env.Bytes(), 0o600)
	}
	if b := s.Bootstrap; !b.Empty() {
		for _, f := range b.Files {
			mode := f.Mode
			if mode == 0 {
				mode = 0o644
			}
			add(f.Path, f.Content, mode)
			// the owner may not exist yet when cloud-init writes files, so it is set in the final stage
			if f.Owner != "" || f.Group != "" {
				runcmd = append(runcmd, []string{"chown", f.Owner + ":" + f.Group, f.Path})
			}
		}
		if b.Script != "" {
			script := GuestBootstrapDir + "/script"
			add(script, []byte(b.Script), 0o700)
			interp := b.Interpreter
			if interp == "" {
				interp = labchecks.DefaultInterpreter
			}
			// The variables are loaded and the script runs under its time limit; the limit, the interpreter and the path are arguments of the shell,
			// never part of its text.
			runcmd = append(runcmd, []string{"/bin/sh", "-c", "set -a; [ -f " + GuestEnvFile + " ] && . " + GuestEnvFile + "; set +a; exec timeout \"$0\" \"$@\"",
				fmt.Sprint(b.TimeLimitSeconds), interp, script})
		}
	}
	if s.ClipboardAgent {
		runcmd = append(runcmd, []string{"/bin/sh", "-c", linuxClipboardScript})
	}
	if len(files) > 0 {
		cfg["write_files"] = files
	}
	if len(runcmd) > 0 {
		cfg["runcmd"] = runcmd
	}
	body, err := marshalNoEscape(cfg)
	if err != nil {
		return nil, err
	}
	return append([]byte("#cloud-config\n"), body...), nil
}

// linuxClipboardScript installs spice-vdagent: from the .deb files on the seed disk when it carries them (no network needed), else with the package
// manager of the guest (a mirror it can reach), then starts the agent daemon. A failure is not an error of the boot: the clipboard indicator of the
// screen page shows that the agent is still not there. The user-level agent of the desktop session is the guest's own business (a server without a
// graphical session has the daemon, which opens the port, and no clipboard to share).
const linuxClipboardScript = `
d=$(mktemp -d) && mount -o ro -L cidata "$d" 2>/dev/null
if ls "$d"/agents/linux/*.deb >/dev/null 2>&1 && command -v dpkg >/dev/null 2>&1; then
  dpkg -i "$d"/agents/linux/*.deb
elif command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive timeout 600 apt-get install -y spice-vdagent
elif command -v dnf >/dev/null 2>&1; then
  timeout 600 dnf install -y spice-vdagent
elif command -v yum >/dev/null 2>&1; then
  timeout 600 yum install -y spice-vdagent
fi
umount "$d" 2>/dev/null
systemctl enable --now spice-vdagentd.service 2>/dev/null || systemctl enable --now spice-vdagentd.socket 2>/dev/null
exit 0
`

// windowsClipboardScript runs the installer of virtio-win-guest-tools (it carries the SPICE agent) from the seed disk, found by its label.
const windowsClipboardScript = `#ps1_sysnative
$ErrorActionPreference = 'Stop'
$vol = Get-Volume | Where-Object { $_.FileSystemLabel -eq 'cidata' } | Select-Object -First 1
if (-not $vol) { Write-Output 'the seed disk is not there'; exit 1 }
$exe = Join-Path ($vol.DriveLetter + ':\') 'agents\windows\virtio-win-guest-tools.exe'
if (-not (Test-Path $exe)) { Write-Output 'the seed disk has no installer of the guest tools'; exit 1 }
$p = Start-Process -FilePath $exe -ArgumentList '/install /quiet /norestart' -Wait -PassThru
Write-Output ('guest tools installer exit code ' + $p.ExitCode)
if (@(0, 3010) -notcontains $p.ExitCode) { exit 1 }
`

// shellQuote quotes a value for a POSIX shell (the env file is sourced).
func shellQuote(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }

func marshalNoEscape(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// networkConfig is the version 2 network config of the linux guest: the interfaces that have an entry, found by MAC (the pod interface's) and named as
// the lab interface. nil when no interface has an address (cloud-init then leaves the network to the image).
func (s Seed) networkConfig() []byte {
	mac := map[string]string{}
	for _, n := range s.NICs {
		mac[n.Iface] = strings.ToLower(n.MAC)
	}
	eth := map[string]any{}
	for _, e := range s.Net {
		m, ok := mac[e.Name]
		if !ok {
			continue
		}
		c := map[string]any{"match": map[string]string{"macaddress": m}, "set-name": e.Name}
		if e.Mode == NetDHCPPreset {
			c["dhcp4"] = true
		} else {
			c["dhcp4"] = false
			c["addresses"] = []string{e.IP}
			var routes []map[string]string
			if e.Gateway != "" {
				routes = append(routes, map[string]string{"to": "0.0.0.0/0", "via": e.Gateway})
			}
			for _, r := range e.Routes {
				routes = append(routes, map[string]string{"to": r.Dst, "via": r.Via})
			}
			if len(routes) > 0 {
				c["routes"] = routes
			}
		}
		eth[e.Name] = c
	}
	if len(eth) == 0 {
		return nil
	}
	out, err := marshalNoEscape(map[string]any{"version": 2, "ethernets": eth})
	if err != nil {
		return nil
	}
	return out
}

// GuestNetworkCommand is the guest agent command that sets the host name and the addresses of a guest that has no cloud-init (a Windows guest):
// cib-set-network, interfaces matched by MAC. Nil when there is nothing to set.
func (s Seed) GuestNetworkCommand() ([]byte, error) {
	mac := map[string]string{}
	for _, n := range s.NICs {
		mac[n.Iface] = strings.ToLower(n.MAC)
	}
	cfg := guestagent.NetworkConfig{Hostname: s.Hostname}
	for _, e := range s.Net {
		m, ok := mac[e.Name]
		if !ok {
			continue
		}
		ic := guestagent.InterfaceConfig{MAC: m, DHCP: e.Mode == NetDHCPPreset}
		if e.Mode == NetStatic {
			ic.Addresses, ic.Gateway = []string{e.IP}, e.Gateway
			for _, r := range e.Routes {
				ic.Routes = append(ic.Routes, guestagent.RouteConfig{To: r.Dst, Via: r.Via})
			}
		}
		cfg.Interfaces = append(cfg.Interfaces, ic)
	}
	if len(cfg.Interfaces) == 0 && cfg.Hostname == "" {
		return nil, nil
	}
	return marshalNoEscape(map[string]any{"execute": guestagent.CommandSetNetwork, "arguments": cfg})
}

// LoadSeedInputs reads the Secrets of the device from the pod: its variables (a file per variable) and its bootstrap list.
func LoadSeedInputs(envDir, bootstrapFile string) (map[string]string, *labchecks.Bootstrap, error) {
	env := map[string]string{}
	total := 0
	entries, err := os.ReadDir(envDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("cannot read the variables of the device: %w", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue // the bookkeeping of a Secret volume (..data and its timestamped directory)
		}
		b, err := os.ReadFile(filepath.Join(envDir, e.Name()))
		if err != nil {
			return nil, nil, fmt.Errorf("cannot read variable %s: %w", e.Name(), err)
		}
		if total += len(b); total > maxEnvBytes {
			return nil, nil, errors.New("the variables of the device are larger than 256 KiB")
		}
		env[e.Name()] = string(b)
	}
	raw, err := os.ReadFile(bootstrapFile)
	if errors.Is(err, os.ErrNotExist) {
		return env, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read the bootstrap list: %w", err)
	}
	var b labchecks.Bootstrap
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, nil, errors.New("the bootstrap list is not valid")
	}
	return env, &b, nil
}

// BuildSeedISO writes the seed files into a private directory next to the image and packs them into an ISO 9660 disk labelled cidata with Rock Ridge and
// Joliet names (cloud-init looks for the label and the exact file names). The directory is removed whatever happens.
func BuildSeedISO(ctx context.Context, r Runner, files map[string][]byte, iso string) error {
	return BuildSeedISOWith(ctx, r, files, nil, iso)
}

// BuildSeedISOWith is BuildSeedISO with more files copied from the pod: extra maps a path on the disk (agents/linux/x.deb) to the file to copy.
func BuildSeedISOWith(ctx context.Context, r Runner, files map[string][]byte, extra map[string]string, iso string) error {
	dir, err := os.MkdirTemp(filepath.Dir(iso), ".seed-*")
	if err != nil {
		return fmt.Errorf("cannot make the seed: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return fmt.Errorf("cannot make the seed: %w", err)
		}
	}
	for name, src := range extra {
		if err := copyIntoSeed(dir, name, src); err != nil {
			return fmt.Errorf("cannot make the seed: %w", err)
		}
	}
	if _, err := r.Output(ctx, "genisoimage", "-quiet", "-output", iso, "-volid", seedVolumeID, "-joliet", "-rock", "-input-charset", "utf-8", dir); err != nil {
		_ = os.Remove(iso)
		return fmt.Errorf("cannot make the seed disk: %w", err)
	}
	return os.Chmod(iso, 0o600)
}

// copyIntoSeed copies the regular file src to dir/name (name is a relative path without ..).
func copyIntoSeed(dir, name, src string) error {
	if !filepath.IsLocal(name) {
		return fmt.Errorf("%q is not a path on the seed disk", name)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	dst := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// AgentMedia lists the installers in dir that go on the seed disk: the .deb files of linux/ and the installer of windows/, as disk path -> file.
// A missing directory is no media.
func AgentMedia(dir string) map[string]string {
	out := map[string]string{}
	debs, _ := filepath.Glob(filepath.Join(dir, "linux", "*.deb"))
	for _, f := range debs {
		out["agents/linux/"+filepath.Base(f)] = f
	}
	exe := filepath.Join(dir, "windows", "virtio-win-guest-tools.exe")
	if st, err := os.Stat(exe); err == nil && st.Mode().IsRegular() {
		out["agents/windows/virtio-win-guest-tools.exe"] = exe
	}
	return out
}
