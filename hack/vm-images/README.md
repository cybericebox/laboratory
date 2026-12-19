# VM disk images

Recipes for the OCI images of VM disks of the `vm` device profile (the disk contract: the qcow2 and the file `top` at the **root** of the image, which the node mounts at `/disk` of the pod, so the launcher reads `/disk/top`; see `Dockerfile.disk`).
They are built on a builder or a cluster node, not on a workstation.

| Recipe | Result | Needs |
|---|---|---|
| `ubuntu/` | Ubuntu 24.04 server: the cloud image, the guest agent as a systemd service, cloud-init limited to the NoCloud seed of the launcher | any Docker builder (no KVM) |
| `windows/` | Windows Server (evaluation ISO): unattended install, the guest agent service, cloudbase-init (NoCloud, host name), sysprep | a Linux host with KVM, the ISO and the cloudbase-init MSI with their checksums |

`mise run vm-image:ubuntu` and `mise run vm-image:windows` run them; the variables are in their descriptions (`mise tasks`).

## What a guest gets from the launcher

- Linux: a cloud-init NoCloud seed (host name, addresses by MAC, the variables of the device in `/etc/cybericebox/device.env`, the bootstrap files and
  script). The interfaces are named as the lab interfaces (`set-name`).
- Windows: the host name from the seed (cloudbase-init), the addresses from the guest agent command `cib-set-network`, sent once the agent answers. A Windows
  device has no bootstrap and no variables yet.
- Both guests have the guest agent on the second serial port (`/vm ga`).

An image that has no cloud-init (or no guest agent) simply ignores the seed disk: it boots with the configuration it was built with.
