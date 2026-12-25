package startorder

import (
	"strings"
	"testing"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
)

func device(name string, after ...string) laboratoryv1alpha1.DeviceTemplate {
	return laboratoryv1alpha1.DeviceTemplate{Name: name, Type: laboratoryv1alpha1.DeviceTypeContainer, StartAfter: after}
}

func TestValidate(t *testing.T) {
	sw := laboratoryv1alpha1.DeviceTemplate{Name: "sw", Type: laboratoryv1alpha1.DeviceTypeUnmanagedSwitch}
	swAfter := sw
	swAfter.StartAfter = []string{"a"}
	nine := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
	many := []laboratoryv1alpha1.DeviceTemplate{device("z", nine...)}
	for _, n := range nine {
		many = append(many, device(n))
	}
	for name, c := range map[string]struct {
		devices []laboratoryv1alpha1.DeviceTemplate
		want    string
	}{
		"no order":      {[]laboratoryv1alpha1.DeviceTemplate{device("a"), sw}, ""},
		"a chain":       {[]laboratoryv1alpha1.DeviceTemplate{device("a"), device("b", "a"), device("c", "a", "b")}, ""},
		"unknown":       {[]laboratoryv1alpha1.DeviceTemplate{device("b", "x")}, `device "b": startAfter names unknown device "x"`},
		"itself":        {[]laboratoryv1alpha1.DeviceTemplate{device("b", "b")}, "names the device itself"},
		"twice":         {[]laboratoryv1alpha1.DeviceTemplate{device("a"), device("b", "a", "a")}, `names "a" twice`},
		"too many":      {many, "has 9 names, at most 8"},
		"on a switch":   {[]laboratoryv1alpha1.DeviceTemplate{device("a"), swAfter}, "only for a container"},
		"after switch":  {[]laboratoryv1alpha1.DeviceTemplate{sw, device("b", "sw")}, "which is not a container"},
		"a cycle":       {[]laboratoryv1alpha1.DeviceTemplate{device("a", "b"), device("b", "a")}, "cycle: a -> b -> a"},
		"a later cycle": {[]laboratoryv1alpha1.DeviceTemplate{device("a", "b"), device("b", "c"), device("c", "b")}, "cycle: b -> c -> b"},
	} {
		err := Validate(&laboratoryv1alpha1.LabSpec{Devices: c.devices})
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}
