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

func TestSetNetworkCommand(t *testing.T) {
	cfg := &fakeConfig{}
	c := start(t, Options{Config: cfg})
	args := NetworkConfig{Hostname: "web1", Interfaces: []InterfaceConfig{iface1()}}
	r := c.call(CommandSetNetwork, args)
	if r.Error != nil || string(r.Return) != "{}" || cfg.host != "web1" || len(cfg.ifaces) != 1 || cfg.ifaces[0].mac != "52:54:00:ab:cd:ef" {
		t.Fatalf("reply %+v %s, host %q, ifaces %v", r.Error, r.Return, cfg.host, cfg.ifaces)
	}
	// the host name alone, and the interfaces alone
	cfg.host, cfg.ifaces = "", nil
	c.ok(CommandSetNetwork, NetworkConfig{Hostname: "db"})
	if cfg.host != "db" || cfg.ifaces != nil {
		t.Fatalf("host only: %q %v", cfg.host, cfg.ifaces)
	}
	cfg.host = ""
	c.ok(CommandSetNetwork, NetworkConfig{Interfaces: []InterfaceConfig{{MAC: "AA-BB-CC-DD-EE-01", DHCP: true}}})
	if cfg.host != "" || len(cfg.ifaces) != 1 || !cfg.ifaces[0].dhcp || cfg.ifaces[0].mac != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("dhcp: %q %v", cfg.host, cfg.ifaces)
	}

	// a refused request reaches nothing
	cfg.host, cfg.ifaces = "", nil
	for name, bad := range map[string]NetworkConfig{
		"empty":         {},
		"bad host":      {Hostname: "bad name", Interfaces: []InterfaceConfig{iface1()}},
		"bad mac":       {Interfaces: []InterfaceConfig{{MAC: "bad"}}},
		"dhcp+address":  {Interfaces: []InterfaceConfig{{MAC: "52:54:00:00:00:01", DHCP: true, Addresses: []string{"10.0.0.5/24"}}}},
		"dhcp+gateway":  {Interfaces: []InterfaceConfig{{MAC: "52:54:00:00:00:01", DHCP: true, Gateway: "10.0.0.1"}}},
		"too many ifcs": {Interfaces: make([]InterfaceConfig, maxInterfaces+1)},
	} {
		if e := c.fails(CommandSetNetwork, bad); e.Class != "GenericError" {
			t.Errorf("%s: %+v", name, e)
		}
	}
	if cfg.host != "" || cfg.ifaces != nil {
		t.Fatal("a refused request must not reach the system")
	}
	cfg.err = errors.New("no interface has the MAC 52:54:00:ab:cd:ef")
	if e := c.fails(CommandSetNetwork, args); !strings.Contains(e.Desc, "52:54:00:ab:cd:ef") {
		t.Fatalf("system error: %+v", e)
	}
	got := c.ok("guest-info", nil)
	found := false
	for _, v := range got["supported_commands"].([]any) {
		found = found || v.(map[string]any)["name"] == CommandSetNetwork
	}
	if !found {
		t.Fatal("guest-info must list " + CommandSetNetwork)
	}
}

func TestLinuxDHCP(t *testing.T) {
	v, _ := NetworkConfig{Interfaces: []InterfaceConfig{{MAC: "52:54:00:ab:cd:ef", DHCP: true}}}.validate()
	f := newFakeOps("dhclient")
	if err := linuxSetNetwork(f, v); err != nil {
		t.Fatal(err)
	}
	want := []string{"ip link set dev eth1 up", "ip addr flush dev eth1 scope global", "dhclient -4 -nw eth1"}
	if !reflect.DeepEqual(f.cmds, want) {
		t.Fatalf("commands %v", f.cmds)
	}
	if err := linuxSetNetwork(newFakeOps(), v); err == nil || !strings.Contains(err.Error(), "DHCP client") {
		t.Fatalf("no client: %v", err)
	}
}

func TestWindowsDHCPScript(t *testing.T) {
	v, _ := NetworkConfig{Interfaces: []InterfaceConfig{{MAC: "52:54:00:ab:cd:ef", DHCP: true}}}.validate()
	s := windowsNetworkScript(v)
	for _, want := range []string{"-AddressFamily IPv4 -Dhcp Enabled", "-AddressFamily IPv6 -Dhcp Disabled", "-ResetServerAddresses"} {
		if !strings.Contains(s, want) {
			t.Errorf("the script lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "New-NetIPAddress") {
		t.Error("a DHCP interface gets no static address")
	}
}
