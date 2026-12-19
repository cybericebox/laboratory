package nodecap

import (
	"testing"

	"github.com/cybericebox/laboratory/internal/limits"
	"github.com/cybericebox/laboratory/internal/names"
)

func TestProfilePolicyDefaultsAreToday(t *testing.T) {
	var p ProfilePolicy
	if p.Active() || !p.Supported("") || !p.Supported(ProfileContainer) || p.Supported(ProfileMicroVM) || p.Supported("vm") {
		t.Fatalf("zero policy: %+v", p)
	}
	if len(p.Selector("")) != 0 || !p.NodeRuns(nil, ProfileContainer) {
		t.Fatal("a container device selects no label while the profile labels are off")
	}
}

func TestProfilePolicyNodeSelection(t *testing.T) {
	p := ProfilePolicy{Labels: true, MicroVM: true}
	c := map[string]string{names.LabelProfileContainer: "true"}
	kvm := map[string]string{names.LabelProfileContainer: "true", names.LabelProfileMicroVM: "true", names.LabelRuntimeKataCLH: "true"}
	noImpl := map[string]string{names.LabelProfileMicroVM: "true"}
	for _, tc := range []struct {
		labels  map[string]string
		profile string
		want    bool
	}{
		{c, ProfileContainer, true}, {c, ProfileMicroVM, false}, {kvm, ProfileMicroVM, true}, {kvm, ProfileContainer, true},
		{noImpl, ProfileMicroVM, false}, {noImpl, ProfileContainer, false}, {nil, ProfileContainer, false},
	} {
		if got := p.NodeRuns(tc.labels, tc.profile); got != tc.want {
			t.Errorf("NodeRuns(%v, %s) = %v", tc.labels, tc.profile, got)
		}
	}
	if got := p.Selector(ProfileMicroVM); got[names.LabelProfileMicroVM] != "true" || len(got) != 1 {
		t.Errorf("microvm selector: %v", got)
	}
}

func TestProfileConfigPolicy(t *testing.T) {
	p, err := ProfileConfig{MicroVMEnabled: true, MicroVMOverheadCPU: "50m", MicroVMOverheadMemory: "120Mi", ScaleUpProfiles: []string{"microvm"}}.Policy()
	if err != nil || p.Overhead.CPU != 50 || p.Overhead.Memory != 120<<20 || !p.CanScaleUp(ProfileMicroVM) || p.CanScaleUp(ProfileContainer) || !p.ScaleUpKnown() {
		t.Fatalf("%+v %v", p, err)
	}
	if p, _ = (ProfileConfig{}).Policy(); p.ScaleUpKnown() {
		t.Fatal("no node group list: not known")
	}
	if _, err := (ProfileConfig{ScaleUpProfiles: []string{"bogus"}}).Policy(); err == nil {
		t.Fatal("an unknown scale-up profile must fail")
	}
	if _, err := (ProfileConfig{MicroVMEnabled: true, MicroVMOverheadCPU: "x", MicroVMOverheadMemory: "1"}).Policy(); err == nil {
		t.Fatal("a bad overhead must fail")
	}
}

func TestVMProfilePolicy(t *testing.T) {
	p, err := ProfileConfig{VMEnabled: true, VMOverheadCPU: "100m", VMOverheadMemory: "256Mi", VMDefaultCPUs: 2, VMDefaultMemory: "2Gi", VMDefaultDiskSizeGi: 20,
		ScaleUpProfiles: []string{"vm"}}.Policy()
	if err != nil || !p.VM || !p.Supported(ProfileVM) || p.VMOverhead.CPU != 100 || p.VMOverhead.Memory != 256<<20 || !p.CanScaleUp(ProfileVM) || !p.Active() {
		t.Fatalf("%+v %v", p, err)
	}
	if got := p.OverheadOf(ProfileVM); got != p.VMOverhead || p.OverheadOf(ProfileMicroVM) != (Amount{}) {
		t.Errorf("overhead of vm %v, of microvm %v", got, p.OverheadOf(ProfileMicroVM))
	}
	if got := p.Selector(ProfileVM); got[names.LabelProfileVM] != "true" || len(got) != 1 {
		t.Errorf("vm selector: %v", got)
	}
	// a vm needs the profile label only: no implementation label, no container label
	if !p.NodeRuns(map[string]string{names.LabelProfileVM: "true"}, ProfileVM) || p.NodeRuns(map[string]string{names.LabelProfileMicroVM: "true", names.LabelRuntimeKataCLH: "true"}, ProfileVM) {
		t.Error("NodeRuns for vm follows the vm label alone")
	}
	if (ProfilePolicy{}).Supported(ProfileVM) {
		t.Error("vm is off by default")
	}
	for name, c := range map[string]ProfileConfig{
		"overhead":  {VMEnabled: true, VMOverheadCPU: "x", VMOverheadMemory: "1", VMDefaultCPUs: 2, VMDefaultMemory: "1Gi", VMDefaultDiskSizeGi: 1},
		"cpus":      {VMEnabled: true, VMOverheadCPU: "1", VMOverheadMemory: "1", VMDefaultCPUs: 0, VMDefaultMemory: "1Gi", VMDefaultDiskSizeGi: 1},
		"memory":    {VMEnabled: true, VMOverheadCPU: "1", VMOverheadMemory: "1", VMDefaultCPUs: 1, VMDefaultMemory: "0", VMDefaultDiskSizeGi: 1},
		"disk size": {VMEnabled: true, VMOverheadCPU: "1", VMOverheadMemory: "1", VMDefaultCPUs: 1, VMDefaultMemory: "1Gi", VMDefaultDiskSizeGi: 0},
	} {
		if _, err := c.Policy(); err == nil {
			t.Errorf("a bad %s must fail", name)
		}
	}
}

func TestProfileConfigApplyTo(t *testing.T) {
	var d limits.DeviceDefaults
	ProfileConfig{VMDefaultCPUs: 4}.ApplyTo(&d)
	if d != (limits.DeviceDefaults{}) {
		t.Fatalf("profiles that are off set nothing: %+v", d)
	}
	ProfileConfig{VMEnabled: true, VMOverheadCPU: "100m", VMOverheadMemory: "256Mi", VMDefaultCPUs: 4, VMDefaultMemory: "3Gi", VMDefaultDiskSizeGi: 30}.ApplyTo(&d)
	if d.VMOverheadCPU != "100m" || d.VMOverheadMemory != "256Mi" || d.VMCPU != "4" || d.VMMemory != "3Gi" || d.VMDiskSizeGi != 30 || d.MicroVMOverheadCPU != "" {
		t.Fatalf("%+v", d)
	}
}
