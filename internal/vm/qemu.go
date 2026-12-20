package vm

import (
	"fmt"
	"strings"
)

// Machine is everything the QEMU command line depends on.
type Machine struct {
	Config Config
	NICs   []NIC
	Chain  []Image // the validated base images, top first
	Disk   string  // the overlay the guest boots
	KVM    bool    // false: software emulation (tests only)
	Seed   string  // the cloud-init seed disk (guestcfg.go); empty: none
}

// QEMUArgs builds the arguments of qemu-system-x86_64. It is a pure function of the machine.
func QEMUArgs(m Machine) []string {
	c := m.Config
	win := c.OS == OSWindows
	accel := "kvm"
	cpu := "host"
	if !m.KVM {
		accel, cpu = "tcg", "max"
	}
	if win && m.KVM {
		cpu += ",hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time"
	}
	args := []string{
		"-nodefaults", "-no-user-config", "-display", "none",
		"-machine", "q35,accel=" + accel,
		"-cpu", cpu,
		"-smp", fmt.Sprint(c.CPUs),
		"-m", fmt.Sprint(c.MemoryMiB),
	}
	if win {
		args = append(args, "-rtc", "base=localtime")
	}
	if c.Firmware == FWUEFI {
		args = append(args,
			"-drive", "if=pflash,format=raw,unit=0,readonly=on,file="+OVMFCodeFile,
			"-drive", "if=pflash,format=raw,unit=1,file="+OVMFVarsFile)
	}
	args = append(args, blockdevArgs(m)...)
	if win {
		args = append(args, "-device", "ahci,id=ahci0", "-device", "ide-hd,drive=overlay,bus=ahci0.0,bootindex=0")
	} else {
		args = append(args, "-device", "virtio-blk-pci,drive=overlay,bootindex=0")
	}
	if m.Seed != "" {
		args = append(args,
			"-blockdev", "driver=file,node-name=seedfile,filename="+escapeOpt(m.Seed)+",read-only=on",
			"-blockdev", "driver=raw,node-name=seed,file=seedfile,read-only=on")
		if win {
			args = append(args, "-device", "ide-cd,drive=seed,bus=ahci0.1")
		} else {
			// a read-only CD on a controller of its own: every cloud image has the driver, and it needs nothing of the guest's virtio setup
			args = append(args, "-device", "ahci,id=ahci1", "-device", "ide-cd,drive=seed,bus=ahci1.0")
		}
	}
	model := "virtio-net-pci"
	if win {
		model = "e1000e"
	}
	for i, n := range m.NICs {
		id := fmt.Sprintf("net%d", i)
		args = append(args,
			"-netdev", "tap,id="+id+",ifname="+n.Tap+",script=no,downscript=no",
			"-device", model+",netdev="+id+",mac="+n.MAC)
	}
	args = append(args,
		"-device", "VGA",
		"-serial", "tcp:"+SerialAddr+",server=on,wait=off",
		"-chardev", "socket,id=qga,path="+QGASocket+",server=on,wait=off",
		"-device", "isa-serial,chardev=qga,index=1",
		"-qmp", "unix:"+QMPSocket+",server=on,wait=off",
		"-vnc", "unix:"+VNCSocket,
		// The clipboard of the VNC viewer and of the guest: the SPICE agent channel (QEMU's own vdagent chardev, the VNC server does the extended
		// clipboard of RFB with it) on a virtio serial port. The guest syncs it when the agent runs in it (spice-vdagent on Linux, the SPICE
		// guest tools on Windows); without an agent the port is just there. The pointer is the tablet, not the agent (mouse=off).
		"-chardev", "qemu-vdagent,id=vdagent,name=vdagent,clipboard=on,mouse=off",
		"-device", "virtio-serial-pci,id=vserial0",
		"-device", "virtserialport,chardev=vdagent,name=com.redhat.spice.0",
		// An absolute pointer for every guest: the VNC viewer sends positions, and a relative mouse cannot follow them.
		"-device", "qemu-xhci", "-device", "usb-tablet")
	return args
}

// QEMUCommandLine is for log messages.
func QEMUCommandLine(args []string) string { return "qemu-system-x86_64 " + strings.Join(args, " ") }

// blockdevArgs pins the whole disk chain: one file node and one format node per image, each with its format given, and the backing of
// every node named explicitly. QEMU never probes a format and never opens a backing file named inside an image.
func blockdevArgs(m Machine) []string {
	var args []string
	backing := ""
	for i := len(m.Chain) - 1; i >= 0; i-- {
		img := m.Chain[i]
		f, d := fmt.Sprintf("f%d", i), fmt.Sprintf("d%d", i)
		args = append(args, "-blockdev", fmt.Sprintf("driver=file,node-name=%s,filename=%s,read-only=on", f, escapeOpt(img.Path)))
		node := fmt.Sprintf("driver=%s,node-name=%s,file=%s,read-only=on", img.Format, d, f)
		if img.Format == FormatQcow2 && backing != "" {
			// the bottom image has no backing file (checked), so nothing is left for QEMU to open by itself
			node += ",backing=" + backing
		}
		args = append(args, "-blockdev", node)
		backing = d
	}
	return append(args,
		"-blockdev", "driver=file,node-name=ofile,filename="+escapeOpt(m.Disk),
		"-blockdev", "driver=qcow2,node-name=overlay,file=ofile,backing="+backing)
}

// escapeOpt doubles the commas of a value in a QEMU option string.
func escapeOpt(s string) string { return strings.ReplaceAll(s, ",", ",,") }
