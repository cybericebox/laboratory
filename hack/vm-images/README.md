# VM disk images

Recipes for the OCI images of VM disks of the `vm` device profile (the disk contract: the qcow2 and the file `top` at the **root** of the image, which the node mounts at `/disk` of the pod, so the launcher reads `/disk/top`; see `Dockerfile.disk`).
They are built in CI (the workflow `VM disk image`, below) or on a Linux builder, not on a workstation.

| Recipe | Result | Needs |
|---|---|---|
| `ubuntu/` | Ubuntu 24.04 server: the cloud image, the guest agent as a systemd service, cloud-init limited to the NoCloud seed of the launcher | any Docker builder (no KVM) |
| `windows/` | Windows Server 2025 (evaluation ISO): unattended install, the guest agent service, cloudbase-init (NoCloud, host name), sysprep | a Linux host with KVM, the ISO and the cloudbase-init MSI with their checksums |

`mise run vm-image:ubuntu` and `mise run vm-image:windows` run them; the variables are in their descriptions (`mise tasks`).

## Build in CI (no manual steps)

The workflow `.github/workflows/vm-image.yml` (**Actions > VM disk image > Run workflow**, from `develop`) builds one image and pushes it to GHCR:

| Input | Meaning |
|---|---|
| `os` | `ubuntu` or `windows` |
| `guestagent_tag` | the tag of `cybericebox/laboratory-guestagent` on Docker Hub whose guest agent goes into the image (`sha-<7 characters>` of a built commit, or a version) |
| `tag` | the tag of the disk image (default: the date, `YYYYMMDD`) |
| `win_iso_url`, `win_iso_sha256` | Windows only, both or none: another evaluation ISO than the pinned one |

From a shell: `gh workflow run vm-image.yml -R cybericebox/laboratory --ref develop -f os=windows -f guestagent_tag=sha-1234567` (the same with `os=ubuntu`).

| `os` | Result | Time |
|---|---|---|
| `ubuntu` | `ghcr.io/cybericebox/vm-disk-ubuntu-2404:<tag>` | about 10 minutes |
| `windows` | `ghcr.io/cybericebox/vm-disk-windows-2025:<tag>` | 1 to 2 hours: an unattended install in QEMU |

- Both images have the disk contract at the root of the image: `/disk.qcow2` and `/top` (the node mounts the image at `/disk` of the pod, so the launcher reads `/disk/top`). `top` holds `disk.qcow2`.
- The Windows install needs KVM. The Linux runners of a public repository expose `/dev/kvm` (4 vCPU, 16 GB); the workflow opens the device with a udev rule and fails at once if it is missing. The files of the build live on `/mnt` (the system disk of a runner is too small for the ISO and the disk).
- The pinned inputs are in the `env` of the workflow: the Windows Server 2025 evaluation ISO (a dated link of Microsoft, build 26100.1742, SHA-256 checked) and cloudbase-init 1.1.9 (SHA-256 checked). A new release is a change of these values. If Microsoft takes the dated link down, run with `win_iso_url` and `win_iso_sha256`.
- If the install does not finish, `BUILD_TIMEOUT` stops it and the run keeps a screenshot of the guest as the artifact `windows-install-screen` (3 days).

### The Windows image is private

It is built from a Microsoft **evaluation** licence (180 days): it must never be public or copied to a public registry.

- The package is created by the first push and is private by default. The image has no `org.opencontainers.image.source` label on purpose: that label links the package to this public repository and makes it inherit the visibility. The workflow reads the visibility after the push and fails if it is public.
- The cluster pulls the private package with a pull secret for `ghcr.io` (a token with `read:packages`, kept in the vault, never in the repository).
- If a later run is refused to push to an existing package: in the package settings, under *Manage Actions access*, add this repository with the Write role.
- Retention: an evaluation image stops being valid 180 days after the install, so build a new one at least every 3 months and delete the old versions (Packages > the package > Package settings > versions, or `gh api -X DELETE /orgs/cybericebox/packages/container/vm-disk-windows-2025/versions/<id>`). Keep one version per tag in use by a catalog.

## What a guest gets from the launcher

- Linux: a cloud-init NoCloud seed (host name, addresses by MAC, the variables of the device in `/etc/cybericebox/device.env`, the bootstrap files and
  script). The interfaces are named as the lab interfaces (`set-name`).
- Windows: the host name from the seed (cloudbase-init), the addresses from the guest agent command `cib-set-network`, sent once the agent answers. A Windows
  device has no bootstrap and no variables yet.
- Both guests have the guest agent on the second serial port (`/vm ga`).

An image that has no cloud-init (or no guest agent) simply ignores the seed disk: it boots with the configuration it was built with.
