// Package startorder holds the rules of Lab.spec devices[].startAfter, the one place the management agent and the operator check them.
package startorder

import (
	"fmt"
	"slices"
	"strings"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
)

// MaxDependencies is the most names one startAfter may have (the CRD holds the same number).
const MaxDependencies = 8

// Validate refuses a start order that cannot work: an unknown name, the device itself, a name twice, too many names, a device that runs no
// pod on either side, or a cycle.
func Validate(spec *laboratoryv1alpha1.LabSpec) error {
	runs := map[string]bool{}
	after := map[string][]string{}
	for i := range spec.Devices {
		runs[spec.Devices[i].Name] = spec.Devices[i].Type == laboratoryv1alpha1.DeviceTypeContainer
	}
	for i := range spec.Devices {
		d := &spec.Devices[i]
		if len(d.StartAfter) == 0 {
			continue
		}
		if !runs[d.Name] {
			return fmt.Errorf("device %q: startAfter is only for a container, microvm or vm device", d.Name)
		}
		if len(d.StartAfter) > MaxDependencies {
			return fmt.Errorf("device %q: startAfter has %d names, at most %d", d.Name, len(d.StartAfter), MaxDependencies)
		}
		seen := map[string]bool{}
		for _, name := range d.StartAfter {
			isRunning, known := runs[name]
			switch {
			case name == d.Name:
				return fmt.Errorf("device %q: startAfter names the device itself", d.Name)
			case seen[name]:
				return fmt.Errorf("device %q: startAfter names %q twice", d.Name, name)
			case !known:
				return fmt.Errorf("device %q: startAfter names unknown device %q", d.Name, name)
			case !isRunning:
				return fmt.Errorf("device %q: startAfter names %q, which is not a container, microvm or vm device", d.Name, name)
			}
			seen[name] = true
		}
		after[d.Name] = d.StartAfter
	}
	return cycle(spec, after)
}

// cycle reports the first cycle, devices in the order of the spec, so that the message is the same every time.
func cycle(spec *laboratoryv1alpha1.LabSpec, after map[string][]string) error {
	done := map[string]bool{}
	var path []string
	var walk func(name string) error
	walk = func(name string) error {
		if i := slices.Index(path, name); i >= 0 {
			return fmt.Errorf("startAfter has a cycle: %s", strings.Join(append(path[i:], name), " -> "))
		}
		if done[name] {
			return nil
		}
		path = append(path, name)
		for _, next := range after[name] {
			if err := walk(next); err != nil {
				return err
			}
		}
		path = path[:len(path)-1]
		done[name] = true
		return nil
	}
	for i := range spec.Devices {
		if err := walk(spec.Devices[i].Name); err != nil {
			return err
		}
	}
	return nil
}
