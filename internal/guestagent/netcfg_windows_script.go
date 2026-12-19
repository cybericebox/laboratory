package guestagent

import (
	"fmt"
	"strings"
)

// The Windows side: one PowerShell script that sets the interfaces. Every value in it was parsed (an address, a prefix, a MAC) or matched
// against a fixed pattern (the host name) before it was written, so none can carry a quote or a command; the strings are still quoted.

// windowsNetworkScript is the script that configures the interfaces.
func windowsNetworkScript(ifaces []iface) string {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Stop'\n")
	for _, ic := range ifaces {
		mac := strings.ToUpper(strings.ReplaceAll(ic.mac, ":", "-"))
		fmt.Fprintf(&b, "$a = Get-NetAdapter | Where-Object { $_.MacAddress -eq %s }\n", psq(mac))
		fmt.Fprintf(&b, "if (-not $a) { throw %s }\n", psq("no network adapter has the MAC "+mac))
		b.WriteString("$i = @($a)[0].ifIndex\n")
		for _, fam := range []string{"IPv4", "IPv6"} {
			dhcp := "Disabled"
			if ic.dhcp && fam == "IPv4" {
				dhcp = "Enabled"
			}
			fmt.Fprintf(&b, "Set-NetIPInterface -InterfaceIndex $i -AddressFamily %s -Dhcp %s\n", fam, dhcp)
			fmt.Fprintf(&b, "Get-NetRoute -InterfaceIndex $i -AddressFamily %s -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.NextHop -ne '::' -and $_.DestinationPrefix -notlike 'ff*' } | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue\n", fam)
			fmt.Fprintf(&b, "Get-NetIPAddress -InterfaceIndex $i -AddressFamily %s -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike 'fe80*' -and $_.IPAddress -notlike '169.254.*' } | Remove-NetIPAddress -Confirm:$false\n", fam)
		}
		for _, a := range ic.addrs {
			fmt.Fprintf(&b, "New-NetIPAddress -InterfaceIndex $i -IPAddress %s -PrefixLength %d | Out-Null\n", psq(a.Addr().String()), a.Bits())
		}
		for _, r := range ic.routes {
			hop := "0.0.0.0"
			if r.dest.Addr().Is6() {
				hop = "::"
			}
			if r.via.IsValid() {
				hop = r.via.String()
			}
			fmt.Fprintf(&b, "New-NetRoute -InterfaceIndex $i -DestinationPrefix %s -NextHop %s | Out-Null\n", psq(r.dest.String()), psq(hop))
		}
		if ic.dhcp && len(ic.dns) == 0 {
			b.WriteString("Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses\n")
		}
		if len(ic.dns) > 0 {
			servers := make([]string, 0, len(ic.dns))
			for _, d := range ic.dns {
				servers = append(servers, psq(d.String()))
			}
			fmt.Fprintf(&b, "Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses (%s)\n", strings.Join(servers, ","))
		}
	}
	return b.String()
}

// windowsHostnameScript renames the computer; the name takes effect at the next boot.
func windowsHostnameScript(name string) string {
	return "$ErrorActionPreference = 'Stop'\nRename-Computer -NewName " + psq(name) + " -Force | Out-Null\n"
}

// psq is a PowerShell single-quoted string.
func psq(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
