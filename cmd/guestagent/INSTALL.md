# Installing the guest agent

The agent runs inside the guest of a full-VM device and talks to the host over the second serial port
(COM2 on Windows, `/dev/ttyS1` on Linux). It has no network listener and no configuration other than the port.

## Where to get it

The image `cybericebox/laboratory-guestagent:<tag>` carries the files, built for `linux/amd64` and `windows/amd64` with the
same tag as the other images of the release (it is never run as a container):

```text
/guestagent/linux-amd64/guestagent
/guestagent/windows-amd64/guestagent.exe
/guestagent/cybericebox-guestagent.service
/guestagent/INSTALL.md
```

Take them in the build that makes the disk image:

```dockerfile
# a stage that assembles the guest filesystem or the files a disk build script copies in
COPY --from=cybericebox/laboratory-guestagent:<tag> /guestagent/ /guestagent/
```

or without a Dockerfile:

```bash
id=$(docker create cybericebox/laboratory-guestagent:<tag> /guestagent)
docker cp "$id":/guestagent ./guestagent
docker rm "$id"
```

To build it from source instead, run from the repository root:

```bash
GOOS=linux   GOARCH=amd64 go build -o guestagent     ./cmd/guestagent
GOOS=windows GOARCH=amd64 go build -o guestagent.exe ./cmd/guestagent
```

## Linux (systemd)

Put the program and the unit file into the guest image, then enable the service:

```bash
install -m 0755 /guestagent/linux-amd64/guestagent /usr/local/sbin/guestagent
install -m 0644 /guestagent/cybericebox-guestagent.service /etc/systemd/system/
systemctl enable cybericebox-guestagent.service   # starts at the next boot; add --now to start it at once
```

When the disk is built offline (a chroot or a mounted image) `systemctl enable` still works with `--root=<mount point>`.
The unit runs as root (it must run commands, read and write files and shut the machine down as the host asks).

## Windows (service)

Copy `windows-amd64/guestagent.exe` into the image, for example to `C:\Program Files\CyberICEBox\guestagent.exe`, and in an
elevated prompt run it once from there:

```bat
"C:\Program Files\CyberICEBox\guestagent.exe" install
```

`install` registers the service `CyberICEBoxGuestAgent` (start type automatic, account LocalSystem) and starts it;
`guestagent.exe uninstall` removes it. The service needs no driver: COM2 is a plain serial port of the virtual machine.
Run `install` while preparing the image (before the last shutdown), so the service is already registered at the first boot.

## Configuration command

Besides the QEMU guest agent subset, the agent has one command of its own for a guest that has no cloud-init. It is idempotent, so the host
may send it at every boot. Run it with `/vm ga` (or any client of the serial channel):

```bash
/vm ga '{"execute":"cib-set-network","arguments":{"hostname":"web1","interfaces":[{"mac":"02:aa:bb:cc:dd:01","addresses":["10.0.0.5/24"],"gateway":"10.0.0.1","routes":[{"to":"10.9.0.0/24","via":"10.0.0.2"}],"dns":["10.0.0.2"]}]}}'
```

- `hostname` is optional (empty: left as it is). A Windows computer name has at most 15 characters and is taken at the next boot.
- An interface is found by its MAC address (case does not matter; `:` or `-`); one that is not listed is left alone, and an unknown MAC is an error that
  names it. A listed interface is configured completely: its addresses and routes (the IPv6 link-local address stays) are replaced by the ones given,
  or, with `"dhcp":true`, by DHCP (IPv4) (`dhcp` excludes addresses, gateway and routes). `gateway` is the default route; a route is a prefix or
  `"default"` with `via`, without `via` it is on-link; `dns` is optional.
- Answer: `{"return":{}}`, or `{"error":{"class":"GenericError","desc":"..."}}`.
- Linux uses `ip`, `hostnamectl` and `resolvectl` (else it writes `/etc/resolv.conf`), and a DHCP client (dhcpcd, dhclient or udhcpc) for `dhcp`.
  Windows uses PowerShell's NetTCPIP cmdlets. The Go type is `guestagent.NetworkConfig`.

## Check from the host

```bash
/vm ga '{"execute":"guest-ping"}'
```

```json
{"return":{}}
```
