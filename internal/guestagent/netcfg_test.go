package guestagent

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func iface1() InterfaceConfig {
	return InterfaceConfig{
		MAC:       "52-54-00-AB-CD-EF",
		Addresses: []string{"10.0.0.5/24", "fd00::5/64"},
		Gateway:   "10.0.0.1",
		Routes:    []RouteConfig{{To: "10.9.0.0/16", Via: "10.0.0.254"}, {To: "192.168.7.0/24"}, {To: "default", Via: "fd00::1"}},
		DNS:       []string{"10.0.0.2", "fd00::2"},
	}
}

func TestNetworkConfigValidation(t *testing.T) {
	got, err := NetworkConfig{Interfaces: []InterfaceConfig{iface1()}}.validate()
	if err != nil {
		t.Fatal(err)
	}
	ic := got[0]
	if ic.mac != "52:54:00:ab:cd:ef" || len(ic.addrs) != 2 || len(ic.routes) != 4 || len(ic.dns) != 2 {
		t.Fatalf("parsed %+v", ic)
	}
	if !ic.routes[0].def || ic.routes[0].dest.String() != "0.0.0.0/0" || !ic.routes[3].def || ic.routes[3].dest.String() != "::/0" {
		t.Fatalf("default routes %+v", ic.routes)
	}

	bad := map[string]func(*InterfaceConfig){
		"mac":                  func(c *InterfaceConfig) { c.MAC = "zz" },
		"short mac":            func(c *InterfaceConfig) { c.MAC = "52:54:00:ab:cd" },
		"address no prefix":    func(c *InterfaceConfig) { c.Addresses = []string{"10.0.0.5"} },
		"address loopback":     func(c *InterfaceConfig) { c.Addresses = []string{"127.0.0.1/8"} },
		"address unspecified":  func(c *InterfaceConfig) { c.Addresses = []string{"0.0.0.0/0"} },
		"address link-local":   func(c *InterfaceConfig) { c.Addresses = []string{"169.254.1.1/16"} },
		"address injection":    func(c *InterfaceConfig) { c.Addresses = []string{"10.0.0.5/24'; calc; '"} },
		"gateway":              func(c *InterfaceConfig) { c.Gateway = "gw" },
		"route prefix":         func(c *InterfaceConfig) { c.Routes = []RouteConfig{{To: "10.0.0.0"}} },
		"route default no via": func(c *InterfaceConfig) { c.Routes = []RouteConfig{{To: "default"}} },
		"route families":       func(c *InterfaceConfig) { c.Routes = []RouteConfig{{To: "10.0.0.0/8", Via: "fd00::1"}} },
		"route via":            func(c *InterfaceConfig) { c.Routes = []RouteConfig{{To: "10.0.0.0/8", Via: "x"}} },
		"dns":                  func(c *InterfaceConfig) { c.DNS = []string{"example.com"} },
		"too many dns":         func(c *InterfaceConfig) { c.DNS = make([]string, maxDNS+1) },
	}
	for name, mutate := range bad {
		c := iface1()
		mutate(&c)
		if _, err := (NetworkConfig{Interfaces: []InterfaceConfig{c}}).validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := (NetworkConfig{}).validate(); err == nil {
		t.Error("no interfaces: accepted")
	}
	if _, err := (NetworkConfig{Interfaces: []InterfaceConfig{iface1(), iface1()}}).validate(); err == nil {
		t.Error("the same MAC twice: accepted")
	}
}

func TestHostnameValidation(t *testing.T) {
	for _, ok := range []string{"web1", "a", "Dc-01", strings.Repeat("a", 63)} {
		if validHostname(ok) != nil {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "-a", "a-", "a.b", "a b", "a'; x", strings.Repeat("a", 64), "ü"} {
		if validHostname(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLinuxInterfaceCommands(t *testing.T) {
	ifaces, err := NetworkConfig{Interfaces: []InterfaceConfig{iface1()}}.validate()
	if err != nil {
		t.Fatal(err)
	}
	got := linuxInterfaceCommands("eth1", ifaces[0])
	want := [][]string{
		{"ip", "link", "set", "dev", "eth1", "up"},
		{"ip", "addr", "flush", "dev", "eth1", "scope", "global"},
		{"ip", "addr", "add", "10.0.0.5/24", "dev", "eth1"},
		{"ip", "addr", "add", "fd00::5/64", "dev", "eth1"},
		{"ip", "-4", "route", "replace", "default", "via", "10.0.0.1", "dev", "eth1"},
		{"ip", "-4", "route", "replace", "10.9.0.0/16", "via", "10.0.0.254", "dev", "eth1"},
		{"ip", "-4", "route", "replace", "192.168.7.0/24", "dev", "eth1"},
		{"ip", "-6", "route", "replace", "default", "via", "fd00::1", "dev", "eth1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("commands:\n%v\nwant:\n%v", got, want)
	}
	// A gateway outside every prefix of the interface is set on-link.
	c := InterfaceConfig{MAC: "52:54:00:00:00:01", Addresses: []string{"10.0.0.5/32"}, Gateway: "10.0.0.1"}
	v, _ := NetworkConfig{Interfaces: []InterfaceConfig{c}}.validate()
	last := linuxInterfaceCommands("eth0", v[0])
	if got := last[len(last)-1]; got[len(got)-1] != "onlink" {
		t.Fatalf("a gateway outside the prefix needs onlink: %v", got)
	}
}

type fakeOps struct {
	cmds    []string
	files   map[string]string
	links_  map[string]string
	tools   map[string]bool
	failOn  string
	linkErr error
}

func (f *fakeOps) run(name string, args ...string) error {
	line := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, line)
	if f.failOn != "" && strings.HasPrefix(line, f.failOn) {
		return errors.New("boom")
	}
	return nil
}
func (f *fakeOps) have(p string) bool                 { return f.tools[p] }
func (f *fakeOps) readFile(p string) ([]byte, error)  { return []byte(f.files[p]), nil }
func (f *fakeOps) links() (map[string]string, error)  { return f.links_, f.linkErr }
func (f *fakeOps) writeFile(p string, d []byte) error { f.files[p] = string(d); return nil }

func newFakeOps(tools ...string) *fakeOps {
	f := &fakeOps{files: map[string]string{}, links_: map[string]string{"lo": "00:00:00:00:00:00", "eth0": "52:54:00:00:00:01", "eth1": "52:54:00:ab:cd:ef"}, tools: map[string]bool{}}
	for _, t := range tools {
		f.tools[t] = true
	}
	return f
}

func TestLinuxSetNetwork(t *testing.T) {
	v, _ := NetworkConfig{Interfaces: []InterfaceConfig{iface1()}}.validate()

	f := newFakeOps("resolvectl")
	if err := linuxSetNetwork(f, v); err != nil {
		t.Fatal(err)
	}
	if len(f.files) != 0 || f.cmds[len(f.cmds)-1] != "resolvectl dns eth1 10.0.0.2 fd00::2" || !strings.Contains(strings.Join(f.cmds, "\n"), "ip addr add 10.0.0.5/24 dev eth1") {
		t.Fatalf("with resolvectl: %v %v", f.cmds, f.files)
	}

	f = newFakeOps()
	if err := linuxSetNetwork(f, v); err != nil {
		t.Fatal(err)
	}
	if f.files[pathResolvConf] != "# written by the guest agent\nnameserver 10.0.0.2\nnameserver fd00::2\n" {
		t.Fatalf("resolv.conf %q", f.files[pathResolvConf])
	}

	f = newFakeOps()
	f.links_ = map[string]string{"eth0": "52:54:00:00:00:01"}
	if err := linuxSetNetwork(f, v); err == nil || !strings.Contains(err.Error(), "52:54:00:ab:cd:ef") || len(f.cmds) != 0 {
		t.Fatalf("a MAC no interface has: %v, ran %v", err, f.cmds)
	}

	f = newFakeOps()
	f.failOn = "ip addr add"
	if err := linuxSetNetwork(f, v); err == nil {
		t.Fatal("a failing command must fail the call")
	}
	for _, c := range f.cmds {
		if strings.HasPrefix(c, "ip -4 route") {
			t.Fatalf("nothing runs after a failure: %v", f.cmds)
		}
	}
}

func TestLinuxSetHostname(t *testing.T) {
	f := newFakeOps("hostnamectl")
	if err := linuxSetHostname(f, "web1"); err != nil || len(f.cmds) != 1 || f.cmds[0] != "hostnamectl set-hostname web1" {
		t.Fatalf("hostnamectl: %v %v", err, f.cmds)
	}
	f = newFakeOps()
	if err := linuxSetHostname(f, "web1"); err != nil || f.cmds[0] != "hostname web1" || f.files[pathHostname] != "web1\n" {
		t.Fatalf("plain: %v %v %v", err, f.cmds, f.files)
	}
}

func TestWindowsNetworkScript(t *testing.T) {
	v, _ := NetworkConfig{Interfaces: []InterfaceConfig{iface1()}}.validate()
	s := windowsNetworkScript(v)
	for _, want := range []string{
		"Where-Object { $_.MacAddress -eq '52-54-00-AB-CD-EF' }",
		"Set-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -Dhcp Disabled",
		"New-NetIPAddress -InterfaceIndex $i -IPAddress '10.0.0.5' -PrefixLength 24",
		"New-NetIPAddress -InterfaceIndex $i -IPAddress 'fd00::5' -PrefixLength 64",
		"New-NetRoute -InterfaceIndex $i -DestinationPrefix '0.0.0.0/0' -NextHop '10.0.0.1'",
		"New-NetRoute -InterfaceIndex $i -DestinationPrefix '10.9.0.0/16' -NextHop '10.0.0.254'",
		"New-NetRoute -InterfaceIndex $i -DestinationPrefix '192.168.7.0/24' -NextHop '0.0.0.0'",
		"New-NetRoute -InterfaceIndex $i -DestinationPrefix '::/0' -NextHop 'fd00::1'",
		"Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses ('10.0.0.2','fd00::2')",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the script lacks %q:\n%s", want, s)
		}
	}
	if got := psq("a'b"); got != "'a''b'" {
		t.Fatalf("psq = %s", got)
	}
	if h := windowsHostnameScript("web1"); !strings.Contains(h, "Rename-Computer -NewName 'web1' -Force") {
		t.Fatal(h)
	}
}

// fakeConfig records what the commands asked for.
type fakeConfig struct {
	host   string
	reboot bool
	ifaces []iface
	err    error
}

func (f *fakeConfig) SetHostname(n string) (bool, error) { f.host = n; return f.reboot, f.err }
func (f *fakeConfig) SetNetwork(i []iface) error         { f.ifaces = i; return f.err }

func TestConfigurationCommands(t *testing.T) {
	cfg := &fakeConfig{reboot: true}
	c := start(t, Options{Config: cfg})
	if got := c.ok(CommandSetHostname, map[string]any{"name": "web1"}); got["reboot-required"] != true || cfg.host != "web1" {
		t.Fatalf("hostname: %v %q", got, cfg.host)
	}
	if e := c.fails(CommandSetHostname, map[string]any{"name": "bad name"}); !strings.Contains(e.Desc, "name") {
		t.Fatalf("bad name: %+v", e)
	}
	c.fails(CommandSetHostname, nil)
	if cfg.host != "web1" {
		t.Fatal("a refused name must not reach the system")
	}

	if got := c.ok(CommandSetNetwork, NetworkConfig{Interfaces: []InterfaceConfig{iface1()}}); got["applied"] != float64(1) || len(cfg.ifaces) != 1 {
		t.Fatalf("network: %v %v", got, cfg.ifaces)
	}
	cfg.ifaces = nil
	if e := c.fails(CommandSetNetwork, NetworkConfig{Interfaces: []InterfaceConfig{{MAC: "bad"}}}); !strings.Contains(e.Desc, "interfaces[0]") || cfg.ifaces != nil {
		t.Fatalf("bad interface: %+v", e)
	}
	cfg.err = errors.New("no adapter")
	if e := c.fails(CommandSetNetwork, NetworkConfig{Interfaces: []InterfaceConfig{iface1()}}); !strings.Contains(e.Desc, "no adapter") {
		t.Fatalf("system error: %+v", e)
	}

	got := c.ok("guest-info", nil)
	have := map[string]bool{}
	for _, v := range got["supported_commands"].([]any) {
		have[v.(map[string]any)["name"].(string)] = true
	}
	if !have[CommandSetHostname] || !have[CommandSetNetwork] {
		t.Fatal("guest-info must list the configuration commands")
	}
}
