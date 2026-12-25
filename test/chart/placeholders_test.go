package chart_test

import (
	"strings"
	"testing"
)

const placeholdersOn = "capacity.placeholders.enabled=true"

// Placeholders are off by default: no class, no setting reaches the operator, and its admission policy allows no other class than
// the group and the device one.
func TestPlaceholdersOffRenderNothing(t *testing.T) {
	cfg := operatorConfig(t)
	for k := range cfg {
		if strings.HasPrefix(k, "PLACEHOLDERS_") || k == "PRIORITY_CLASS_RESERVATION" {
			t.Errorf("%s is rendered with the placeholders off", k)
		}
	}
	out, err := helmTemplate(t, "-s", "templates/priorityclasses.yaml")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if strings.Contains(out, "laboratory-reservation") {
		t.Error("the reservation PriorityClass is rendered with the placeholders off")
	}
	out, err = helmTemplate(t, "-s", "templates/operator/admission-policy.yaml")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if strings.Contains(out, "laboratory-reservation") {
		t.Error("the admission policy allows the reservation class with the placeholders off")
	}
}

// With them on: the operator gets the settings, the class exists below the device class, and the operator's pod policy allows it.
func TestPlaceholdersOn(t *testing.T) {
	cfg := operatorConfig(t, "--set", placeholdersOn)
	want := map[string]string{
		"PLACEHOLDERS_ENABLED": "true", "PLACEHOLDERS_LEAD": "10m", "PLACEHOLDERS_BLOCK_MEMORY": "256Mi",
		"PLACEHOLDERS_IMAGE": "registry.k8s.io/pause:3.10", "PRIORITY_CLASS_RESERVATION": "laboratory-reservation",
	}
	for k, v := range want {
		if cfg[k] != v {
			t.Errorf("%s = %q, want %q", k, cfg[k], v)
		}
	}
	out, err := helmTemplate(t, "--set", placeholdersOn, "-s", "templates/priorityclasses.yaml")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if !strings.Contains(out, "name: laboratory-reservation") || !strings.Contains(out, "value: 10\n") {
		t.Errorf("the reservation PriorityClass is missing or has another value:\n%s", out)
	}
	pol, err := helmTemplate(t, "--set", placeholdersOn, "-s", "templates/operator/admission-policy.yaml")
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, out)
	}
	if strings.Count(pol, "'laboratory-reservation'") != 2 {
		t.Errorf("both pod policy rules must allow the reservation class:\n%s", pol)
	}
}

// The registry of the pause image is allowed even when allowedRegistries does not list it.
func TestPlaceholderImageRegistryIsAllowed(t *testing.T) {
	cfg := operatorConfig(t, "--set", placeholdersOn, "--set", "registry.allowedRegistries={docker.io}")
	if !strings.Contains(cfg["ALLOWED_REGISTRIES"], "registry.k8s.io") {
		t.Errorf("ALLOWED_REGISTRIES = %q, want the registry of the pause image", cfg["ALLOWED_REGISTRIES"])
	}
}

func TestPlaceholderValuesAreValidated(t *testing.T) {
	for name, args := range map[string][]string{
		"reservation class not below device": {"--set", "priorityClasses.reservation.value=100"},
		"reservation class at the cutoff":    {"--set", "priorityClasses.reservation.value=-10"},
		"lead not a duration":                {"--set", "capacity.placeholders.lead=soon"},
		"lead zero":                          {"--set", "capacity.placeholders.lead=0s"},
		"lead over a day":                    {"--set", "capacity.placeholders.lead=30h"},
		"block memory not a quantity":        {"--set", "capacity.placeholders.block.memory=big"},
		"block memory below 1Mi":             {"--set", "capacity.placeholders.block.memory=100Ki"},
		"image tag latest":                   {"--set", "capacity.placeholders.image.tag=latest"},
		"no resource check":                  {"--set", "scheduler.resourceCheck=false"},
		"no scheduler":                       {"--set", "scheduler.enabled=false"},
		"classes not created":                {"--set", "priorityClasses.create=false"},
	} {
		out, err := helmTemplate(t, append([]string{"--set", placeholdersOn}, args...)...)
		if err == nil {
			t.Errorf("%s: the chart rendered; it must refuse:\n%.200s", name, out)
		}
	}
	// the class ordering is checked with the placeholders off too
	if _, err := helmTemplate(t, "--set", "priorityClasses.reservation.value=100"); err == nil {
		t.Error("reservation >= device rendered with the placeholders off")
	}
	// a good override renders
	if out, err := helmTemplate(t, "--set", placeholdersOn, "--set", "capacity.placeholders.lead=1h30m", "--set", "capacity.placeholders.block.memory=512Mi"); err != nil {
		t.Errorf("a valid override is refused: %v\n%s", err, out)
	}
}
