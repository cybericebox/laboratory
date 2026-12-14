# Installing the guest agent

The agent runs inside the guest of a full-VM device and talks to the host over the second serial port
(COM2 on Windows, `/dev/ttyS1` on Linux). It has no network listener and no configuration other than the port.
Build it from the repository root:

```bash
GOOS=linux   GOARCH=amd64 go build -o guestagent     ./cmd/guestagent
GOOS=windows GOARCH=amd64 go build -o guestagent.exe ./cmd/guestagent
```

## Linux (systemd)

Put the program and the unit file into the guest image, then enable the service:

```bash
install -m 0755 guestagent /usr/local/sbin/guestagent
install -m 0644 cybericebox-guestagent.service /etc/systemd/system/
systemctl enable cybericebox-guestagent.service   # starts at the next boot; add --now to start it at once
```

The unit runs as root (it must run commands, read and write files and shut the machine down as the host asks).

## Windows (service)

In an elevated prompt, with `guestagent.exe` in its final place (for example `C:\Program Files\CyberICEBox\`):

```bat
guestagent.exe install
guestagent.exe uninstall
```

`install` registers the service `CyberICEBoxGuestAgent` (start type automatic, account LocalSystem) and starts it;
`uninstall` removes it. The service needs no driver: COM2 is a plain serial port of the virtual machine.

## Check from the host

```bash
/vm ga '{"execute":"guest-ping"}'
```

```json
{"return":{}}
```
