#!/usr/bin/env bash
# Builds the disk image of a Windows Server guest for the vm profile: an unattended install in QEMU (UEFI, AHCI, e1000e: the devices the launcher gives a
# Windows guest), the guest agent and cloudbase-init installed on the first logon, then sysprep. It needs a Linux host with /dev/kvm (a cluster node with
# nested virtualization, a CI runner with KVM): the install takes tens of minutes and is not run on a workstation.
#   WIN_ISO, CBI_MSI, GUEST_TOOLS  files of the Windows Server evaluation ISO, of the cloudbase-init MSI and of virtio-win-guest-tools.exe (the SPICE agent
#   that shares the clipboard with the VNC viewer, and the virtio serial driver it needs). Without them they are downloaded from WIN_ISO_URL, CBI_URL,
#   GUEST_TOOLS_URL (into TMPDIR); the URLs and the checksums WIN_ISO_SHA256, CBI_SHA256, GUEST_TOOLS_SHA256 are pinned in sources.env, the environment
#   overrides them.
#   GUESTAGENT_DIR=<the /guestagent directory of the guest agent image>      OUT=<output directory>
#   WIN_IMAGE_NAME  the edition in the ISO (default "Windows Server 2025 SERVERSTANDARD", the one with the desktop)
#   VM_CPUS, VM_MEMORY_MIB, VM_DISK_GI  (4, 8192, 40)     BUILD_TIMEOUT  (seconds, 7200)
#   SCREENSHOT_DIR  (optional) a directory for what shows where a stuck install stopped: screen-<minutes>.png every 10 minutes, screen.png (the latest, and
#   the one of a failure), serial.log (what provision.ps1 said on COM1). The lines of the guest are printed as "guest: ..." in any case.
#   FIRST_LOGON_TIMEOUT  seconds to wait for provision.ps1 to start (5400): the first logon commands of Autounattend.xml run it
# The work files (a copy of the disk, the provisioning ISO) go to TMPDIR: it needs about 20 GB free.
# Result: $OUT/disk.qcow2 and $OUT/top, the files of hack/vm-images/Dockerfile.disk. Needs qemu-system-x86_64, qemu-img, genisoimage, socat, OVMF.
set -euo pipefail

: "${GUESTAGENT_DIR:?GUESTAGENT_DIR is not set}" "${OUT:?OUT is not set}"
WIN_IMAGE_NAME=${WIN_IMAGE_NAME:-Windows Server 2025 SERVERSTANDARD}
cpus=${VM_CPUS:-4}
mem=${VM_MEMORY_MIB:-8192}
disk=${VM_DISK_GI:-40}
timeout_s=${BUILD_TIMEOUT:-7200}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ovmf_code=${OVMF_CODE:-/usr/share/OVMF/OVMF_CODE.fd}
ovmf_vars=${OVMF_VARS:-/usr/share/OVMF/OVMF_VARS.fd}
# shellcheck source=/dev/null
. "$here/sources.env"

[[ -c /dev/kvm ]] || { echo "no /dev/kvm: this build needs KVM" >&2; exit 1; }
[[ -f $GUESTAGENT_DIR/windows-amd64/guestagent.exe ]] || { echo "$GUESTAGENT_DIR/windows-amd64/guestagent.exe is missing" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/prov" "$OUT"

# The inputs are downloaded when no file is given, and checked either way.
if [[ -z ${WIN_ISO:-} ]]; then
  WIN_ISO=$work/windows.iso
  echo "downloading the Windows ISO" >&2
  curl -fsSL --retry 5 --retry-delay 10 -o "$WIN_ISO" "$WIN_ISO_URL"
fi
if [[ -z ${CBI_MSI:-} ]]; then
  CBI_MSI=$work/cloudbase-init.msi
  curl -fsSL --retry 5 --retry-delay 10 -o "$CBI_MSI" "$CBI_URL"
fi
if [[ -z ${GUEST_TOOLS:-} ]]; then
  GUEST_TOOLS=$work/virtio-win-guest-tools.exe
  curl -fsSL --retry 5 --retry-delay 10 -o "$GUEST_TOOLS" "$GUEST_TOOLS_URL"
fi
echo "$WIN_ISO_SHA256  $WIN_ISO" | sha256sum -c - >&2
echo "$CBI_SHA256  $CBI_MSI" | sha256sum -c - >&2
echo "$GUEST_TOOLS_SHA256  $GUEST_TOOLS" | sha256sum -c - >&2

# The Administrator password only lives for the install: it is random, never printed and never kept (the sysprep'd image is the product).
password=$(head -c 24 /dev/urandom | base64 | tr -d '+/=' | cut -c1-24)aA1
sed -e "s|@IMAGE_NAME@|$WIN_IMAGE_NAME|" -e "s|@ADMIN_PASSWORD@|$password|g" "$here/Autounattend.xml" > "$work/prov/Autounattend.xml"
cp "$here/provision.ps1" "$here/cloudbase-init.conf" "$work/prov/"
cp "$GUESTAGENT_DIR/windows-amd64/guestagent.exe" "$work/prov/"
cp "$CBI_MSI" "$work/prov/CloudbaseInitSetup.msi"
cp "$GUEST_TOOLS" "$work/prov/virtio-win-guest-tools.exe"
genisoimage -quiet -output "$work/prov.iso" -volid PROVISION -joliet -rock -input-charset utf-8 "$work/prov"

qemu-img create -q -f qcow2 "$work/disk.qcow2" "${disk}G"
cp "$ovmf_vars" "$work/vars.fd"

qemu-system-x86_64 -nodefaults -no-user-config -display none \
  -machine q35,accel=kvm -cpu host,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time -smp "$cpus" -m "$mem" -rtc base=localtime \
  -drive "if=pflash,format=raw,unit=0,readonly=on,file=$ovmf_code" -drive "if=pflash,format=raw,unit=1,file=$work/vars.fd" \
  -device ahci,id=ahci0 \
  -drive "if=none,id=disk0,format=qcow2,file=$work/disk.qcow2" -device ide-hd,drive=disk0,bus=ahci0.0,bootindex=1 \
  -drive "if=none,id=install,format=raw,media=cdrom,readonly=on,file=$WIN_ISO" -device ide-cd,drive=install,bus=ahci0.1,bootindex=0 \
  -drive "if=none,id=prov,format=raw,media=cdrom,readonly=on,file=$work/prov.iso" -device ide-cd,drive=prov,bus=ahci0.2 \
  -netdev user,id=net0 -device e1000e,netdev=net0 -device VGA \
  -device virtio-serial-pci,id=vserial0 \
  -serial "file:$work/serial.log" \
  -qmp "unix:$work/qmp.sock,server=on,wait=off" -pidfile "$work/qemu.pid" &
qemu=$!

# The install media asks to press a key when the disk is empty: press Enter for a while after the start.
for _ in $(seq 1 20); do
  sleep 1
  [[ -S $work/qmp.sock ]] || continue
  printf '%s\n' '{"execute":"qmp_capabilities"}' '{"execute":"human-monitor-command","arguments":{"command-line":"sendkey ret"}}' |
    socat -t1 - "UNIX-CONNECT:$work/qmp.sock" >/dev/null 2>&1 || true
done

# The screen of the guest as a PNG, through the QMP socket (best effort: it only helps to see where a stuck install is). The name is the file without
# .png; screen.png is always the latest.
screenshot() {
  [[ -n ${SCREENSHOT_DIR:-} && -S $work/qmp.sock ]] || return 0
  local name=${1:-screen}
  mkdir -p "$SCREENSHOT_DIR"
  printf '%s\n' '{"execute":"qmp_capabilities"}' "{\"execute\":\"screendump\",\"arguments\":{\"filename\":\"$SCREENSHOT_DIR/$name.png\",\"format\":\"png\"}}" |
    socat -t2 - "UNIX-CONNECT:$work/qmp.sock" >/dev/null 2>&1 || true
  sleep 1
  if [[ $name != screen && -f $SCREENSHOT_DIR/$name.png ]]; then cp "$SCREENSHOT_DIR/$name.png" "$SCREENSHOT_DIR/screen.png"; fi
}

# What the guest says: provision.ps1 and the first logon write lines marked "CIB-PROVISION:" to COM1, which QEMU puts in serial.log. New lines are printed
# as they come ("guest: ..."), so a build that is stuck shows where. The log is also kept next to the screenshots when the build fails.
serial_log=$work/serial.log
serial_seen=0
poll_serial() {
  local size
  size=$(stat -c %s "$serial_log" 2>/dev/null || echo 0)
  (( size > serial_seen )) || return 0
  tail -c +$((serial_seen + 1)) "$serial_log" | tr -d '\r\000' | while IFS= read -r line; do [[ -z $line ]] || echo "guest: $line" >&2; done
  serial_seen=$size
}
keep_logs() {
  [[ -n ${SCREENSHOT_DIR:-} && -f $serial_log ]] || return 0
  mkdir -p "$SCREENSHOT_DIR"
  cp "$serial_log" "$SCREENSHOT_DIR/serial.log" || true
}
guest_said() { grep -aqF "CIB-PROVISION: $1" "$serial_log" 2>/dev/null; }
fail_build() { # message
  poll_serial
  screenshot
  keep_logs
  sleep 2
  kill "$qemu" 2>/dev/null || true
  echo "$1" >&2
  exit 1
}

# provision.ps1 ends the install by sysprep, which powers the machine off, which ends QEMU; a failure of it ends in a power off after a message, which
# the check below after the loop turns into an error. Every 10 seconds the lines of the guest are printed, every 5 minutes a line says the install is alive,
# every 10 minutes the screen is kept (screen-<minutes>.png). The first logon must have started provision.ps1 in first_logon_s (the install of Windows is
# part of it, about 30 minutes under KVM).
first_logon_s=${FIRST_LOGON_TIMEOUT:-5400}
for ((waited = 0; waited < timeout_s; waited += 10)); do
  kill -0 "$qemu" 2>/dev/null || break
  sleep 10
  poll_serial
  elapsed=$((waited + 10))
  if (( elapsed % 300 == 0 )); then echo "the install runs: $((elapsed / 60)) min" >&2; fi
  if (( elapsed % 600 == 0 )); then screenshot "$(printf 'screen-%03d' $((elapsed / 60)))"; fi
  if (( elapsed >= first_logon_s )) && ! guest_said "started from"; then
    fail_build "provision.ps1 did not start in $((first_logon_s / 60)) minutes: the first logon commands (Autounattend.xml) did not run it"
  fi
done
poll_serial
if kill -0 "$qemu" 2>/dev/null; then
  fail_build "the install did not finish in ${timeout_s}s"
fi
wait "$qemu" || { keep_logs; echo "QEMU failed" >&2; exit 1; }
if guest_said "FAILED"; then
  keep_logs
  echo "provision.ps1 failed in the guest (see the lines above)" >&2
  exit 1
fi
if ! guest_said "sysprep starts"; then
  keep_logs
  echo "the guest powered off without reaching sysprep: the disk is not a generalized image" >&2
  exit 1
fi

qemu-img convert -c -O qcow2 "$work/disk.qcow2" "$OUT/disk.qcow2"
printf 'disk.qcow2\n' > "$OUT/top"
qemu-img check "$OUT/disk.qcow2" >&2
echo "the Windows disk image is in $OUT" >&2
