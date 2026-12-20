package vm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cybericebox/laboratory/internal/labchecks"
)

func nicsFor() []NIC {
	return []NIC{{Iface: "net1", Tap: "vmtap0", MAC: "02:AA:BB:CC:DD:01"}, {Iface: "net2", Tap: "vmtap1", MAC: "02:aa:bb:cc:dd:02"}}
}

func staticNet() []NetEntry {
	return []NetEntry{
		{Name: "net1", Mode: NetStatic, IP: "10.0.0.5/24", Gateway: "10.0.0.1", Routes: []NetRoute{{Dst: "10.9.0.0/24", Via: "10.0.0.2"}}},
		{Name: "net2", Mode: NetDHCPPreset},
	}
}

func decodeCloudConfig(t *testing.T, b []byte) map[string]any {
	t.Helper()
	body, ok := strings.CutPrefix(string(b), "#cloud-config\n")
	if !ok {
		t.Fatalf("no #cloud-config header: %q", b)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestParseNetConfig(t *testing.T) {
	raw := `[{"name":"net1","mode":"static","ip":"10.0.0.5/24","gateway":"10.0.0.1","routes":[{"dst":"10.9.0.0/24","via":"10.0.0.2"}]},{"name":"net2","mode":"dhcp-preset"}]`
	e, err := ParseNetConfig(raw, []string{"net1", "net2"})
	if err != nil || len(e) != 2 || e[0].Routes[0].Via != "10.0.0.2" {
		t.Fatal(e, err)
	}
	if e, err := ParseNetConfig("", nil); err != nil || e != nil {
		t.Fatal(e, err)
	}
	for name, bad := range map[string]string{
		"garbage":     `nope`,
		"unknown nic": `[{"name":"eth9","mode":"dhcp-preset"}]`,
		"twice":       `[{"name":"net1","mode":"dhcp-preset"},{"name":"net1","mode":"dhcp-preset"}]`,
		"mode":        `[{"name":"net1","mode":"magic"}]`,
		"ip":          `[{"name":"net1","mode":"static","ip":"10.0.0.5"}]`,
		"ipv6":        `[{"name":"net1","mode":"static","ip":"fd00::1/64"}]`,
		"gateway":     `[{"name":"net1","mode":"static","ip":"10.0.0.5/24","gateway":"x"}]`,
		"route":       `[{"name":"net1","mode":"static","ip":"10.0.0.5/24","routes":[{"dst":"10.9.0.1","via":"10.0.0.2"}]}]`,
		"dhcp+ip":     `[{"name":"net1","mode":"dhcp-preset","ip":"10.0.0.5/24"}]`,
	} {
		if _, err := ParseNetConfig(bad, []string{"net1", "net2"}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestConfigGuestFields(t *testing.T) {
	m := baseEnv()
	m["VM_HOSTNAME"], m["VM_INSTANCE_ID"] = "web-1", "6f1c0b52-ae1d-4c8e-9a1c-0123456789ab"
	m["VM_NETCONFIG"] = `[{"name":"net1","mode":"dhcp-preset"}]`
	c, err := ConfigFromEnv(env(m))
	if err != nil || c.Hostname != "web-1" || c.InstanceID != m["VM_INSTANCE_ID"] || len(c.Net) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	for _, kv := range [][2]string{{"VM_HOSTNAME", "bad_name"}, {"VM_HOSTNAME", "-x"}, {"VM_INSTANCE_ID", "a b"}, {"VM_NETCONFIG", `[{"name":"zz","mode":"dhcp-preset"}]`}} {
		m := baseEnv()
		m[kv[0]] = kv[1]
		if _, err := ConfigFromEnv(env(m)); err == nil {
			t.Errorf("%v accepted", kv)
		}
	}
	m = baseEnv()
	m["VM_OS"], m["VM_HOSTNAME"] = "windows", "a-very-long-computer-name"
	if c, err := ConfigFromEnv(env(m)); err != nil || c.Hostname != "a-very-long-com" {
		t.Fatalf("%q %v", c.Hostname, err)
	}
}

func TestLinuxSeed(t *testing.T) {
	s := Seed{OS: OSLinux, InstanceID: "iid-1", Hostname: "web1", NICs: nicsFor(), Net: staticNet(),
		Env: map[string]string{"FLAG": "it's \"quoted\" $HOME\nline2", "A": "1"},
		Bootstrap: &labchecks.Bootstrap{Script: "echo hi\n", Interpreter: "/bin/bash", TimeLimitSeconds: 120, Files: []labchecks.File{
			{Path: "/etc/app.conf", Content: []byte("k=v"), Owner: "app", Group: "app", Mode: 0o640}, {Path: "/opt/x", Content: []byte("x")}}}}
	files, err := s.SeedFiles()
	if err != nil {
		t.Fatal(err)
	}
	if string(files["meta-data"]) != "instance-id: iid-1\nlocal-hostname: web1\n" {
		t.Fatalf("%q", files["meta-data"])
	}
	cc := decodeCloudConfig(t, files["user-data"])
	wf := cc["write_files"].([]any)
	byPath := map[string]map[string]any{}
	for _, f := range wf {
		m := f.(map[string]any)
		byPath[m["path"].(string)] = m
	}
	dec := func(p string) string {
		b, _ := base64.StdEncoding.DecodeString(byPath[p]["content"].(string))
		return string(b)
	}
	if dec("/etc/cybericebox/device.env") != "A='1'\nFLAG='it'\\''s \"quoted\" $HOME\nline2'\n" || byPath["/etc/cybericebox/device.env"]["permissions"] != "0600" {
		t.Errorf("env file %q", dec("/etc/cybericebox/device.env"))
	}
	if dec("/etc/app.conf") != "k=v" || byPath["/etc/app.conf"]["permissions"] != "0640" || byPath["/opt/x"]["permissions"] != "0644" {
		t.Errorf("files %v", byPath)
	}
	if byPath[GuestBootstrapDir+"/script"]["permissions"] != "0700" || dec(GuestBootstrapDir+"/script") != "echo hi\n" {
		t.Errorf("script %v", byPath[GuestBootstrapDir+"/script"])
	}
	var runcmd []string
	for _, c := range cc["runcmd"].([]any) {
		var parts []string
		for _, p := range c.([]any) {
			parts = append(parts, p.(string))
		}
		runcmd = append(runcmd, strings.Join(parts[:1], "")+"|"+strings.Join(parts[1:], " "))
	}
	if !strings.HasPrefix(runcmd[0], "chown|app:app /etc/app.conf") || !strings.HasSuffix(runcmd[1], "120 /bin/bash "+GuestBootstrapDir+"/script") {
		t.Errorf("runcmd %q", runcmd)
	}
	if strings.Contains(runcmd[1], "echo hi") {
		t.Error("the script text is in the command line")
	}
	if cc["updates"] == nil {
		t.Error("addresses are not reapplied at boot")
	}
	var nc struct {
		Version   int
		Ethernets map[string]struct {
			Match     map[string]string
			SetName   string `json:"set-name"`
			DHCP4     bool
			Addresses []string
			Routes    []map[string]string
		}
	}
	if err := json.Unmarshal(files["network-config"], &nc); err != nil {
		t.Fatal(err)
	}
	n1, n2 := nc.Ethernets["net1"], nc.Ethernets["net2"]
	if nc.Version != 2 || n1.Match["macaddress"] != "02:aa:bb:cc:dd:01" || n1.SetName != "net1" || n1.DHCP4 || !slices.Equal(n1.Addresses, []string{"10.0.0.5/24"}) ||
		len(n1.Routes) != 2 || n1.Routes[0]["to"] != "0.0.0.0/0" || n1.Routes[0]["via"] != "10.0.0.1" || n1.Routes[1]["to"] != "10.9.0.0/24" || !n2.DHCP4 || n2.Match["macaddress"] != "02:aa:bb:cc:dd:02" {
		t.Errorf("network-config %s", files["network-config"])
	}
}

func TestLinuxSeedMinimal(t *testing.T) {
	files, err := Seed{OS: OSLinux, NICs: nicsFor()}.SeedFiles()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["network-config"]; ok {
		t.Error("network-config without addresses")
	}
	if string(files["meta-data"]) != "instance-id: cybericebox\n" {
		t.Errorf("%q", files["meta-data"])
	}
	if cc := decodeCloudConfig(t, files["user-data"]); len(cc) != 0 {
		t.Errorf("%v", cc)
	}
	if _, err := (Seed{OS: OSLinux, Env: map[string]string{"bad name": "x"}}).SeedFiles(); err == nil {
		t.Error("a bad variable name was accepted")
	}
}

func TestWindowsSeedAndGuestCommand(t *testing.T) {
	s := Seed{OS: OSWindows, InstanceID: "i", Hostname: "WIN1", NICs: nicsFor(), Net: staticNet()}
	files, err := s.SeedFiles()
	if err != nil || len(files) != 2 || string(files["meta-data"]) != "instance-id: i\nlocal-hostname: WIN1\n" {
		t.Fatal(files, err)
	}
	cmd, err := s.GuestNetworkCommand()
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Execute   string
		Arguments struct {
			Hostname   string
			Interfaces []struct {
				MAC       string
				DHCP      bool
				Addresses []string
				Gateway   string
				Routes    []struct{ To, Via string }
			}
		}
	}
	if err := json.Unmarshal(cmd, &got); err != nil {
		t.Fatal(err)
	}
	a := got.Arguments
	if got.Execute != "cib-set-network" || a.Hostname != "WIN1" || len(a.Interfaces) != 2 || a.Interfaces[0].MAC != "02:aa:bb:cc:dd:01" || a.Interfaces[0].Addresses[0] != "10.0.0.5/24" ||
		a.Interfaces[0].Gateway != "10.0.0.1" || a.Interfaces[0].Routes[0].To != "10.9.0.0/24" || !a.Interfaces[1].DHCP {
		t.Errorf("%s", cmd)
	}
	if c, err := (Seed{OS: OSWindows}).GuestNetworkCommand(); c != nil || err != nil {
		t.Error("a command with nothing to set")
	}
}

func TestLoadSeedInputs(t *testing.T) {
	dir := t.TempDir()
	envDir := filepath.Join(dir, "env")
	// the layout of a Secret volume: keys are links into ..data, which is a link to a timestamped directory
	if err := os.MkdirAll(filepath.Join(envDir, "..2026_01_01"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(envDir, "..2026_01_01", "FLAG"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..2026_01_01", filepath.Join(envDir, "..data")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..data/FLAG", filepath.Join(envDir, "FLAG")); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(dir, "bootstrap.json")
	doc, _ := labchecks.MarshalBootstrap(&labchecks.Bootstrap{Script: "x", Interpreter: "/bin/sh", TimeLimitSeconds: 5, Files: []labchecks.File{{Path: "/a", Content: []byte("c")}}})
	if err := os.WriteFile(list, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	env, b, err := LoadSeedInputs(envDir, list)
	if err != nil || len(env) != 1 || env["FLAG"] != "secret" || b == nil || string(b.Files[0].Content) != "c" || b.Script != "x" {
		t.Fatalf("%v %+v %v", env, b, err)
	}
	if env, b, err := LoadSeedInputs(filepath.Join(dir, "none"), filepath.Join(dir, "none.json")); err != nil || len(env) != 0 || b != nil {
		t.Fatal("absent inputs are not an error", env, b, err)
	}
	if err := os.WriteFile(list, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadSeedInputs(envDir, list); err == nil {
		t.Fatal("a broken list was accepted")
	}
}

func TestBuildSeedISO(t *testing.T) {
	dir := t.TempDir()
	iso := filepath.Join(dir, "seed.iso")
	r := &fakeRunner{}
	if err := BuildSeedISO(context.Background(), r, map[string][]byte{"user-data": []byte("u"), "meta-data": []byte("m")}, iso); err != nil {
		t.Fatal(err)
	}
	c := r.calls[0]
	if c[0] != "genisoimage" || !slices.Contains(c, "-volid") || c[slices.Index(c, "-volid")+1] != "cidata" || !slices.Contains(c, "-rock") || !slices.Contains(c, "-joliet") {
		t.Fatalf("%v", c)
	}
	if st, err := os.Stat(iso); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".seed-*"))
	if len(left) != 0 {
		t.Fatalf("staging left behind: %v", left)
	}
	r = &fakeRunner{fail: func([]string) error { return errors.New("boom") }}
	if err := BuildSeedISO(context.Background(), r, map[string][]byte{"meta-data": []byte("m")}, filepath.Join(dir, "two.iso")); err == nil {
		t.Fatal("no error")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".seed-*")); len(left) != 0 {
		t.Fatalf("staging left behind after a failure: %v", left)
	}
}

func TestQEMUArgsSeed(t *testing.T) {
	lin := strings.Join(QEMUArgs(Machine{Config: Config{OS: OSLinux, Firmware: FWBIOS, CPUs: 1, MemoryMiB: 512}, Disk: "/o.qcow2", KVM: true, Seed: SeedISO}), " ")
	for _, want := range []string{"driver=file,node-name=seedfile,filename=" + SeedISO + ",read-only=on", "driver=raw,node-name=seed,file=seedfile,read-only=on", "ahci,id=ahci1", "ide-cd,drive=seed,bus=ahci1.0"} {
		if !strings.Contains(lin, want) {
			t.Errorf("linux: missing %q", want)
		}
	}
	win := strings.Join(QEMUArgs(Machine{Config: Config{OS: OSWindows, Firmware: FWBIOS, CPUs: 1, MemoryMiB: 512}, Disk: "/o.qcow2", KVM: true, Seed: SeedISO}), " ")
	if !strings.Contains(win, "ide-cd,drive=seed,bus=ahci0.1") || strings.Contains(win, "ahci1") {
		t.Errorf("windows: %s", win)
	}
	if strings.Contains(strings.Join(QEMUArgs(Machine{Config: Config{OS: OSLinux, Firmware: FWBIOS, CPUs: 1, MemoryMiB: 512}, Disk: "/o.qcow2"}), " "), "seed") {
		t.Error("a seed disk without a seed")
	}
}

func TestRunBuildsTheSeed(t *testing.T) {
	l, r, p, started, _ := launcherRig(t, true, false)
	l.Config.Hostname, l.Config.InstanceID = "web1", "iid-7"
	l.Config.Net = []NetEntry{{Name: "net1", Mode: NetDHCPPreset}}
	if err := os.MkdirAll(l.Guest.EnvDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.Guest.EnvDir, "FLAG"), []byte("v"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := make(chan error, 1)
	go func() { res <- l.Run(context.Background()) }()
	args := <-started
	if !slices.Contains(args, "ide-cd,drive=seed,bus=ahci1.0") {
		t.Fatalf("no seed disk: %v", args)
	}
	var gen []string
	for _, c := range r.calls {
		if c[0] == "genisoimage" {
			gen = c
		}
	}
	if gen == nil || gen[slices.Index(gen, "-output")+1] != l.Guest.ISO {
		t.Fatalf("seed disk not built: %v", r.calls)
	}
	p.done <- nil
	if err := <-res; err != nil {
		t.Fatal(err)
	}
}

func TestRunRefusesWindowsBootstrap(t *testing.T) {
	l, _, _, started, _ := launcherRig(t, true, false)
	l.Config.OS = OSWindows
	if err := os.MkdirAll(l.Guest.EnvDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.Guest.EnvDir, "FLAG"), []byte("v"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := l.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "Windows") || len(started) != 0 {
		t.Fatal(err)
	}
}

func windowsLauncher(send func(context.Context, []byte) ([]byte, error)) (Launcher, *[]string) {
	var logs []string
	return Launcher{
		Config: Config{OS: OSWindows, Ifaces: []string{"net1"}, Hostname: "WIN1", Net: []NetEntry{{Name: "net1", Mode: NetStatic, IP: "10.0.0.5/24"}}},
		Guest:  GuestSetup{Send: send, Poll: time.Millisecond, Wait: time.Second},
		Log:    func(f string, a ...any) { logs = append(logs, f) },
	}, &logs
}

func TestConfigureGuestRetriesUntilTheAgentAnswers(t *testing.T) {
	var calls atomic.Int32
	l, _ := windowsLauncher(func(_ context.Context, cmd []byte) ([]byte, error) {
		if calls.Add(1) < 3 {
			return nil, errors.New("connection refused")
		}
		if !strings.Contains(string(cmd), "cib-set-network") {
			t.Errorf("%s", cmd)
		}
		return []byte(`{"return":{}}`), nil
	})
	l.configureGuest(context.Background(), Seed{OS: OSWindows, Hostname: "WIN1", NICs: nicsFor(), Net: []NetEntry{{Name: "net1", Mode: NetStatic, IP: "10.0.0.5/24"}}})
	if calls.Load() != 3 {
		t.Fatalf("%d tries", calls.Load())
	}
}

func TestConfigureGuestStopsWhenTheAgentRefuses(t *testing.T) {
	var calls atomic.Int32
	l, logs := windowsLauncher(func(context.Context, []byte) ([]byte, error) {
		calls.Add(1)
		return []byte(`{"error":{}}`), ErrGuest
	})
	l.configureGuest(context.Background(), Seed{OS: OSWindows, Hostname: "WIN1"})
	if calls.Load() != 1 || len(*logs) == 0 {
		t.Fatalf("%d tries, logs %v", calls.Load(), *logs)
	}
}

func TestConfigureGuestGivesUp(t *testing.T) {
	l, _ := windowsLauncher(func(context.Context, []byte) ([]byte, error) { return nil, errors.New("no") })
	l.Guest.Wait = 20 * time.Millisecond
	done := make(chan struct{})
	go func() { l.configureGuest(context.Background(), Seed{OS: OSWindows, Hostname: "WIN1"}); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("it never gave up")
	}
}

func TestClipboardAgentInstallInTheSeed(t *testing.T) {
	// off by default: nothing about the agent in the guest's boot work
	off, err := Seed{OS: OSLinux}.SeedFiles()
	if err != nil || strings.Contains(string(off["user-data"]), "spice-vdagent") {
		t.Fatalf("a guest that did not ask is left alone: %v %s", err, off["user-data"])
	}
	on, err := Seed{OS: OSLinux, ClipboardAgent: true}.SeedFiles()
	if err != nil {
		t.Fatal(err)
	}
	cfg := decodeCloudConfig(t, on["user-data"])
	run, _ := cfg["runcmd"].([]any)
	if len(run) != 1 || !strings.Contains(string(on["user-data"]), "agents/linux/*.deb") || !strings.Contains(string(on["user-data"]), "spice-vdagentd") {
		t.Fatalf("linux install: %s", on["user-data"])
	}
	win, err := Seed{OS: OSWindows, ClipboardAgent: true}.SeedFiles()
	if err != nil || !strings.HasPrefix(string(win["user-data"]), "#ps1_sysnative\n") || !strings.Contains(string(win["user-data"]), "virtio-win-guest-tools.exe") {
		t.Fatalf("windows install: %v %s", err, win["user-data"])
	}
	plain, _ := Seed{OS: OSWindows}.SeedFiles()
	if string(plain["user-data"]) != "#cloud-config\n{}\n" {
		t.Fatalf("windows without the option: %s", plain["user-data"])
	}
}

func TestConfigClipboardAgent(t *testing.T) {
	base := map[string]string{"VM_OS": "linux", "VM_CPUS": "1", "VM_MEMORY_MIB": "512", "VM_DISK_SIZE_GI": "1"}
	get := func(extra string) func(string) string {
		return func(k string) string {
			if k == "VM_CLIPBOARD_AGENT" {
				return extra
			}
			return base[k]
		}
	}
	if c, err := ConfigFromEnv(get("")); err != nil || c.ClipboardAgent {
		t.Fatalf("default: %+v %v", c, err)
	}
	if c, err := ConfigFromEnv(get("install")); err != nil || !c.ClipboardAgent {
		t.Fatalf("install: %+v %v", c, err)
	}
	if _, err := ConfigFromEnv(get("yes")); err == nil {
		t.Fatal("an unknown value is refused")
	}
}

func TestAgentMediaGoesOnTheSeedDisk(t *testing.T) {
	dir := t.TempDir()
	if len(AgentMedia(dir)) != 0 || len(AgentMedia(filepath.Join(dir, "missing"))) != 0 {
		t.Fatal("no installers, no media")
	}
	for _, f := range []string{"linux/spice-vdagent_1.deb", "linux/libspice_1.deb", "linux/notes.txt", "windows/virtio-win-guest-tools.exe", "windows/other.exe"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(f)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), []byte(f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	media := AgentMedia(dir)
	want := []string{"agents/linux/libspice_1.deb", "agents/linux/spice-vdagent_1.deb", "agents/windows/virtio-win-guest-tools.exe"}
	got := make([]string, 0, len(media))
	for k := range media {
		got = append(got, k)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}

	iso := filepath.Join(t.TempDir(), "seed.iso")
	var staged []string
	r := &fakeRunner{fail: func(c []string) error {
		// the staging directory is the last argument of genisoimage: what is in it is what goes on the disk
		_ = filepath.Walk(c[len(c)-1], func(p string, st os.FileInfo, err error) error {
			if err == nil && st.Mode().IsRegular() {
				rel, _ := filepath.Rel(c[len(c)-1], p)
				staged = append(staged, rel)
			}
			return nil
		})
		return nil
	}}
	if err := BuildSeedISOWith(context.Background(), r, map[string][]byte{"meta-data": []byte("m")}, media, iso); err != nil {
		t.Fatal(err)
	}
	slices.Sort(staged)
	if !slices.Equal(staged, []string{"agents/linux/libspice_1.deb", "agents/linux/spice-vdagent_1.deb", "agents/windows/virtio-win-guest-tools.exe", "meta-data"}) {
		t.Fatalf("%v", staged)
	}
	// a path that leaves the disk is refused
	if err := BuildSeedISOWith(context.Background(), &fakeRunner{}, nil, map[string]string{"../x": filepath.Join(dir, "linux", "notes.txt")}, iso); err == nil {
		t.Fatal("a path outside the disk")
	}
}
