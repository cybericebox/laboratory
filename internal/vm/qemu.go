package vm

import (
	"fmt"
	"strings"
)

// Machine is everything the QEMU command line depends on.
type Machine struct {
	Config Config
	NICs   []NIC
	Disk   string // the disk image the guest boots (the overlay)
	KVM    bool   // false: software emulation (tests only)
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
	args = append(args, "-drive", "if=none,id=disk0,format=qcow2,file="+m.Disk)
	if win {
		args = append(args, "-device", "ahci,id=ahci0", "-device", "ide-hd,drive=disk0,bus=ahci0.0,bootindex=0")
	} else {
		args = append(args, "-device", "virtio-blk-pci,drive=disk0,bootindex=0")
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
		"-vnc", "unix:"+VNCSocket)
	if win {
		args = append(args, "-device", "qemu-xhci", "-device", "usb-tablet")
	}
	return args
}

// QEMUCommandLine is for log messages.
func QEMUCommandLine(args []string) string { return "qemu-system-x86_64 " + strings.Join(args, " ") }
