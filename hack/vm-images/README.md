# VM disk images

Recipes for the OCI images of VM disks of the `vm` device profile (the disk contract: the qcow2 and the file `top` at the **root** of the image, which the node mounts at `/disk` of the pod, so the launcher reads `/disk/top`; see `Dockerfile.disk`).
They are built on a Linux builder or a cluster node, not on a workstation (see "Build and push").

| Recipe | Result | Needs |
|---|---|---|
| `ubuntu/` | Ubuntu 24.04 server: the cloud image, the guest agent as a systemd service, cloud-init limited to the NoCloud seed of the launcher | any Docker builder (no KVM) |
| `windows/` | Windows Server 2025 (evaluation ISO): unattended install, the guest agent service, cloudbase-init (NoCloud, host name), sysprep | a Linux host with KVM, the ISO and the cloudbase-init MSI with their checksums |

`mise run vm-image:ubuntu` and `mise run vm-image:windows` run them; the variables are in their descriptions (`mise tasks`).

## Build and push

Test disk images are not built by CI: the owner of an environment builds them for its own registry. The inputs are variables, the registry is any registry that
the Docker of the builder is logged in to.

```
GUESTAGENT_IMAGE=cybericebox/laboratory-guestagent:<tag> IMAGE=<registry>/<repository>/vm-disk-ubuntu-2404:<tag> PUSH=true mise run vm-image:ubuntu
GUESTAGENT_DIR=<the /guestagent directory of the guest agent image> OUT=<empty directory> IMAGE=<registry>/<repository>/vm-disk-windows-2025:<tag> PUSH=true mise run vm-image:windows
```

- Both images have the disk contract at the root of the image: `/disk.qcow2` and `/top` (the node mounts the image at `/disk` of the pod, so the launcher reads `/disk/top`). `top` holds `disk.qcow2`.
- Ubuntu needs only Docker. Windows needs a Linux host with KVM, about 20 GB in `TMPDIR` and 1 to 2 hours (an unattended install in QEMU; a line every 5 minutes shows it is alive). The infrastructure repository builds it on the lab node of a test cluster (`mise run vm-image` there).
- The pinned inputs of the Windows image are in `windows/sources.env`: the Windows Server 2025 evaluation ISO (a dated link of Microsoft, build 26100.1742) and cloudbase-init 1.1.9, both downloaded and SHA-256 checked by `build.sh`. A new release is a change of that file; the environment overrides any value.
- The build is observable. The guest says what it does on COM1 (the first logon of Autounattend.xml and `provision.ps1`, one line per step marked `CIB-PROVISION:`), the host prints the lines as `guest: ...`, a line every 5 minutes says the install is alive, and with `SCREENSHOT_DIR` set the screen is kept every 10 minutes (`screen-<minutes>.png`, `screen.png` is the latest) together with `serial.log` when the build fails. A failure in the guest ends in a power off after a message, and the build fails at once; a guest that powers off without reaching sysprep, or whose first logon never starts `provision.ps1` (`FIRST_LOGON_TIMEOUT`, 90 minutes), is an error too. `BUILD_TIMEOUT` stops anything else.

### The Windows image is private

It is built from a Microsoft **evaluation** licence (180 days): push it only to a private registry, never make it public or copy it to a public registry. Build a new one at least every 3 months and delete the old versions.

## Clipboard agent (the screen of a vm)

The launcher gives every guest a virtio serial port `com.redhat.spice.0` on which QEMU shares the clipboard with the VNC viewer (see "The screen of a vm" in DEPLOY.md). The images carry the guest side: the Ubuntu image installs `spice-vdagent`; the Windows image installs `virtio-win-guest-tools.exe` (the virtio serial driver and the SPICE agent; the version and checksum are in `windows/sources.env`). A guest without an agent still works: the page has "type as key presses".

## What a guest gets from the launcher

- Linux: a cloud-init NoCloud seed (host name, addresses by MAC, the variables of the device in `/etc/cybericebox/device.env`, the bootstrap files and
  script). The interfaces are named as the lab interfaces (`set-name`).
- Windows: the host name from the seed (cloudbase-init), the addresses from the guest agent command `cib-set-network`, sent once the agent answers. A Windows
  device has no bootstrap and no variables yet.
- Both guests have the guest agent on the second serial port (`/vm ga`).

An image that has no cloud-init (or no guest agent) simply ignores the seed disk: it boots with the configuration it was built with.
