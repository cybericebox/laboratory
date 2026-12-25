package grpc

import (
	"context"
	"slices"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/consolespec"
	controller "github.com/cybericebox/laboratory/internal/controller/laboratory"
	"github.com/cybericebox/laboratory/internal/gatewayspec"
	"github.com/cybericebox/laboratory/internal/labchecks"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/nodecap"
	"github.com/cybericebox/laboratory/internal/startorder"
	"github.com/cybericebox/laboratory/pkg/agent/protobuf"
)

// Mutable labs (contract 3.5): AddDevices, RemoveDevices, ReplaceDevices, StopDevices and StartDevices change the spec of a Lab that
// exists. The agent stays a thin layer: it checks the change as CreateLabs checks a lab, writes the new spec, and the operator does the
// work (it creates what is new, deletes what is gone, makes a changed template again, keeps no pod for a stopped device).

// labEdit is what one change does to the spec of a lab: it changes next in place (a copy of the live Lab) or refuses.
type labEdit struct {
	// need is what the change adds to the lab's requests (the reservation fit); zero for a change that adds nothing.
	need nodecap.Amount
	// apply changes next. It runs again when the write conflicts, so it must not keep state.
	apply func(next *laboratoryv1alpha1.Lab) error
	// secrets are written before the spec: the variables and the bootstrap lists of added or replaced devices, and the removal of those
	// of removed devices (write-only: never read back).
	secrets *labSecrets
	// changed is set by apply when it changed the spec; an edit that changes nothing writes nothing (the calls are idempotent).
	changed bool
}

// editLab is the one path of every change of a lab: it takes the locks, checks that the lab may change, checks the room of the
// change in the lab's reservation, writes the secrets and then the spec. Everything else the change must satisfy is in e.apply.
func (h *Handler) editLab(ctx context.Context, resolver *groupResolver, group, lab string, e *labEdit) error {
	ns, err := resolver.namespace(ctx, group)
	if err != nil {
		return err
	}
	labs := h.cs.LaboratoryV1alpha1().Labs(ns)
	cur, err := labs.Get(ctx, crName(lab), metav1.GetOptions{})
	if err != nil {
		return err
	}
	// The reservation lock comes before the group lock, as in CreateLabs (two calls never wait on each other crosswise).
	reservation, _ := names.ReservationOf(cur.Labels)
	defer h.lockReservations([]string{reservation})()
	defer h.groupLock(group)()

	wroteSecrets := false
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		cur, err := labs.Get(ctx, crName(lab), metav1.GetOptions{})
		if err != nil {
			return err
		}
		if err := h.mutableLab(cur); err != nil {
			return err
		}
		next := cur.DeepCopy()
		e.changed = false
		if err := e.apply(next); err != nil {
			return err
		}
		if !e.changed {
			return nil
		}
		if e.need != (nodecap.Amount{}) {
			if err := h.fitInReservation(ctx, cur, e.need); err != nil {
				return err
			}
		}
		if e.secrets != nil && !wroteSecrets {
			if err := h.writeDeviceSecrets(ctx, cur, *e.secrets); err != nil {
				return err
			}
			wroteSecrets = true
			// the claim of the write changed the Lab: the spec is written on its latest version
			if cur, err = labs.Get(ctx, crName(lab), metav1.GetOptions{}); err != nil {
				return err
			}
			next = cur.DeepCopy()
			if err := e.apply(next); err != nil {
				return err
			}
		}
		dep, after := deployOf(next.Annotations)
		if next.Annotations == nil {
			next.Annotations = map[string]string{}
		}
		next.Annotations[names.AnnotationSpecHash] = specHash(&next.Spec, deploySpec{group: dep, after: after})
		_, err = labs.Update(ctx, next, metav1.UpdateOptions{})
		return err
	})
}

// mutableLab says a lab may be edited: it is not going away, not retired, and not stopped (a stopped lab has no devices to change; start it
// first).
func (h *Handler) mutableLab(l *laboratoryv1alpha1.Lab) error {
	if err := rejectTerminating(kindLab, l); err != nil {
		return err
	}
	if err := birthWriteReady(l); err != nil {
		return err
	}
	if l.Annotations[names.AnnotationLifecycleRetirement] != "" {
		return status.Errorf(codes.FailedPrecondition, "the lab is retired and cannot be changed")
	}
	if life := l.Spec.Lifecycle; life != nil && (life.IsStopped() || life.Terminal) {
		return status.Errorf(codes.FailedPrecondition, "the lab is stopped: start it before its devices are changed")
	}
	return nil
}

// fitInReservation refuses an addition that does not fit the rest of the reservation the lab runs under (RESERVATION_FULL). A lab
// under no reservation is not checked.
func (h *Handler) fitInReservation(ctx context.Context, l *laboratoryv1alpha1.Lab, need nodecap.Amount) error {
	reservation, ok := names.ReservationOf(l.Labels)
	if !ok || reservation == "" {
		return nil
	}
	refusals, err := h.reservationRefusals(ctx, tenantOf(ctx), []fitItem{{reservation: reservation, need: need}})
	if err != nil {
		return err
	}
	return refusals[0]
}

// admitDevices runs on the spec the lab would have, and on the devices that are new in it, the checks CreateLabs makes of a variant.
func (h *Handler) admitDevices(ctx context.Context, merged, added *laboratoryv1alpha1.LabSpec, lab *laboratoryv1alpha1.Lab) error {
	policy, err := h.imagePolicy(ctx)
	if err != nil {
		return err
	}
	for i := range added.Devices {
		if err := names.ValidateNewDeviceName(added.Devices[i].Name); err != nil {
			return invalid("%v", err)
		}
	}
	if err := h.features.Limits.CheckSpec(merged); err != nil {
		return invalid("%v", err)
	}
	if err := h.checkProfiles(added); err != nil {
		return invalid("%v", err)
	}
	refused, err := h.profileRefusalOf(ctx, added, &nodeList{})
	if err != nil {
		return err
	}
	if refused != nil {
		return refused
	}
	if err := checkSpecImages(policy, added); err != nil {
		return imageRefusal("", err)
	}
	if err := h.requireTerminal(merged); err != nil {
		return invalid("%v", err)
	}
	if err := consolespec.Validate(merged); err != nil {
		return consoleCableRefusal("", err)
	}
	if err := gatewayspec.Validate(merged, h.maxLabGateways()); err != nil {
		return invalid("%v", err)
	}
	if err := startorder.Validate(merged); err != nil {
		return startOrderRefusal("", err)
	}
	if err := h.clusterRefusal(merged); err != nil {
		return err
	}
	probe := lab.DeepCopy()
	probe.Spec = *merged
	if err := controller.ValidateLabSpec(probe); err != nil {
		return invalid("the lab would not be valid: %v", err)
	}
	return nil
}

// parseDevicesItem reads the fragment of an Add or Replace item and its variables.
func (h *Handler) parseDevicesItem(ctx context.Context, it *protobuf.LabDevicesItem) (frag laboratoryv1alpha1.LabSpec, env deviceVars, boot bootstrapLists, err error) {
	persistence, err := h.persistenceAllowed(ctx)
	if err != nil {
		return frag, nil, nil, err
	}
	if frag, err = parseLabSpec(it.GetSpecJson(), persistence); err != nil {
		return frag, nil, nil, invalid("%v", err)
	}
	if len(frag.Gateways) > 0 || frag.ImagePullSecret != "" || frag.Lifecycle != nil {
		return frag, nil, nil, invalid("spec_json carries only devices, connections and consoleCables")
	}
	if len(frag.Devices) == 0 {
		return frag, nil, nil, invalid("spec_json has no devices")
	}
	env = mergeEnvLists(it.GetEnv())
	if err := validateEnv(env, specDevices(&frag)); err != nil {
		return frag, nil, nil, invalid("%v", err)
	}
	boot = mergeBootstrapLists(it.GetBootstrap())
	if err := validateBootstrapLists(boot, &frag); err != nil {
		return frag, nil, nil, invalid("%v", err)
	}
	stampContract(&frag, boot, nil)
	return frag, env, boot, nil
}

func templateNames(devices []laboratoryv1alpha1.DeviceTemplate) []string {
	out := make([]string, 0, len(devices))
	for i := range devices {
		out = append(out, devices[i].Name)
	}
	return out
}

func deviceIndex(spec *laboratoryv1alpha1.LabSpec, name string) int {
	return slices.IndexFunc(spec.Devices, func(d laboratoryv1alpha1.DeviceTemplate) bool { return d.Name == name })
}

// needOf is what devices request together, as a running device (a stopped one is counted as if it ran).
func (h *Handler) needOf(devices []laboratoryv1alpha1.DeviceTemplate) nodecap.Amount {
	running := make([]laboratoryv1alpha1.DeviceTemplate, len(devices))
	for i := range devices {
		running[i] = devices[i]
		running[i].Stopped = false
	}
	return labNeed(&laboratoryv1alpha1.LabSpec{Devices: running}, h.features.DeviceDefaults)
}

func gatewayIndex(spec *laboratoryv1alpha1.LabSpec, name string) int {
	return slices.IndexFunc(spec.Gateways, func(g laboratoryv1alpha1.GatewayTemplate) bool { return g.Name == name })
}

// positiveDifference is a - b where it is above zero, per resource.
func positiveDifference(a, b nodecap.Amount) nodecap.Amount {
	return nodecap.Amount{CPU: max(a.CPU-b.CPU, 0), Memory: max(a.Memory-b.Memory, 0)}
}

// AddDevices adds devices, connections and console cables to labs that exist.
func (h *Handler) AddDevices(ctx context.Context, in *protobuf.AddDevicesRequest) (*protobuf.BatchResult, error) {
	return h.changeDevices(ctx, in.GetItems(), false)
}

// ReplaceDevices makes devices again from new templates (same names).
func (h *Handler) ReplaceDevices(ctx context.Context, in *protobuf.ReplaceDevicesRequest) (*protobuf.BatchResult, error) {
	return h.changeDevices(ctx, in.GetItems(), true)
}

func (h *Handler) changeDevices(ctx context.Context, items []*protobuf.LabDevicesItem, replace bool) (*protobuf.BatchResult, error) {
	if err := checkItemCount(len(items)); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, invalid("give items")
	}
	refs := make([]*protobuf.ItemRef, len(items))
	for i, it := range items {
		if it.GetLabGroup() == "" || it.GetLab() == "" {
			return nil, invalid("item %d: lab_group and lab are required", i)
		}
		refs[i] = nsRef(it.GetLabGroup(), it.GetLab())
	}
	if err := dupRefs(refs); err != nil {
		return nil, err
	}
	resolver := h.newResolver(ctx)
	return &protobuf.BatchResult{Results: forEachItem(ctx, refs, func(i int) *protobuf.ItemResult {
		if err := h.changeDevicesOf(ctx, resolver, items[i], replace); err != nil {
			return failedResult(refs[i], err)
		}
		return result(refs[i], protobuf.ItemState_ITEM_STATE_UPDATED)
	})}, nil
}

func (h *Handler) changeDevicesOf(ctx context.Context, resolver *groupResolver, it *protobuf.LabDevicesItem, replace bool) error {
	frag, env, boot, err := h.parseDevicesItem(ctx, it)
	if err != nil {
		return err
	}
	if replace && (len(frag.Connections) > 0 || len(frag.ConsoleCables) > 0) {
		return invalid("a replace changes devices only: the connections and console cables stay")
	}
	for _, name := range templateNames(frag.Devices) {
		if boot[name] == nil {
			boot[name] = &labchecks.Bootstrap{} // a device with no list of its own loses an old one
		}
	}
	e := &labEdit{secrets: &labSecrets{devices: templateNames(frag.Devices), env: env, bootstrap: boot}}
	e.apply = func(next *laboratoryv1alpha1.Lab) error {
		devices := slices.Clone(frag.Devices)
		if replace {
			var olds []laboratoryv1alpha1.DeviceTemplate
			for i := range devices {
				at := deviceIndex(&next.Spec, devices[i].Name)
				switch {
				case at < 0:
					return apierrors.NewNotFound(laboratoryv1alpha1.Resource("devices"), devices[i].Name)
				case next.Spec.Devices[at].Type != devices[i].Type:
					return invalid("device %q: a replace keeps the type of the device", devices[i].Name)
				}
				old := next.Spec.Devices[at]
				// what is switched off stays off, and the revision moves, so that the device is made again even when nothing else changed
				devices[i].Stopped, devices[i].Revision = old.Stopped, old.Revision+1
				if !old.Stopped {
					olds = append(olds, old)
				}
				next.Spec.Devices[at] = devices[i]
			}
			var running []laboratoryv1alpha1.DeviceTemplate
			for i := range devices {
				if !devices[i].Stopped {
					running = append(running, devices[i])
				}
			}
			e.need = positiveDifference(h.needOf(running), h.needOf(olds))
		} else {
			for i := range devices {
				if deviceIndex(&next.Spec, devices[i].Name) >= 0 || gatewayIndex(&next.Spec, devices[i].Name) >= 0 {
					return invalid("the name %q is taken in the lab", devices[i].Name)
				}
			}
			next.Spec.Devices = append(next.Spec.Devices, devices...)
			next.Spec.Connections = append(next.Spec.Connections, frag.Connections...)
			next.Spec.ConsoleCables = append(next.Spec.ConsoleCables, frag.ConsoleCables...)
			e.need = h.needOf(devices)
		}
		e.changed = true
		return h.admitDevices(ctx, &next.Spec, &laboratoryv1alpha1.LabSpec{Devices: devices}, next)
	}
	return h.editLab(ctx, resolver, it.GetLabGroup(), it.GetLab(), e)
}

// RemoveDevices deletes devices from labs. The connections and console cables of a device go with it (its links detach); a device that
// a check of the lab names stays (the ids and devices of the checks cannot change).
func (h *Handler) RemoveDevices(ctx context.Context, in *protobuf.DevicesRequest) (*protobuf.BatchResult, error) {
	refs, err := h.deviceTargets(ctx, in)
	if err != nil {
		return nil, err
	}
	resolver := h.newResolver(ctx)
	return &protobuf.BatchResult{Results: forEachItem(ctx, refs, func(i int) *protobuf.ItemResult {
		if err := h.removeDevice(ctx, resolver, refs[i]); err != nil {
			return failedResult(refs[i], err)
		}
		return result(refs[i], protobuf.ItemState_ITEM_STATE_UPDATED)
	})}, nil
}

func (h *Handler) removeDevice(ctx context.Context, resolver *groupResolver, ref *protobuf.ItemRef) error {
	name := ref.GetName()
	e := &labEdit{secrets: &labSecrets{devices: []string{name}, env: deviceVars{}, bootstrap: bootstrapLists{name: &labchecks.Bootstrap{}}}}
	e.apply = func(next *laboratoryv1alpha1.Lab) error {
		at := deviceIndex(&next.Spec, name)
		if at < 0 {
			return apierrors.NewNotFound(laboratoryv1alpha1.Resource("devices"), name)
		}
		if next.Spec.Checks != nil {
			for _, c := range next.Spec.Checks.Items {
				if c.Device == name {
					return status.Errorf(codes.FailedPrecondition, "the check %q of the lab is about device %q: a device of a check cannot be removed", c.ID, name)
				}
			}
		}
		next.Spec.Devices = slices.Delete(next.Spec.Devices, at, at+1)
		next.Spec.Connections = slices.DeleteFunc(next.Spec.Connections, func(c laboratoryv1alpha1.ConnectionTemplate) bool {
			return slices.ContainsFunc(c.Endpoints, func(ep laboratoryv1alpha1.EndpointSpec) bool { return ep.Device == name })
		})
		next.Spec.ConsoleCables = slices.DeleteFunc(next.Spec.ConsoleCables, func(c laboratoryv1alpha1.ConsoleCableTemplate) bool {
			return c.Serial.Device == name || c.Console.Device == name
		})
		e.changed = true
		// Only what the removal can break: the graph. The limits and the policies the lab was admitted under are not asked again.
		probe := next.DeepCopy()
		if err := controller.ValidateLabSpec(probe); err != nil {
			return invalid("the lab would not be valid: %v", err)
		}
		return nil
	}
	return h.editLab(ctx, resolver, ref.GetLabGroup(), ref.GetLab(), e)
}

// StopDevices switches devices off; the operator keeps no pod for them and a device with state persistence takes its exit snapshot.
func (h *Handler) StopDevices(ctx context.Context, in *protobuf.DevicesRequest) (*protobuf.BatchResult, error) {
	return h.switchDevices(ctx, in, true)
}

// StartDevices switches devices on again.
func (h *Handler) StartDevices(ctx context.Context, in *protobuf.DevicesRequest) (*protobuf.BatchResult, error) {
	return h.switchDevices(ctx, in, false)
}

func (h *Handler) switchDevices(ctx context.Context, in *protobuf.DevicesRequest, off bool) (*protobuf.BatchResult, error) {
	refs, err := h.deviceTargets(ctx, in)
	if err != nil {
		return nil, err
	}
	resolver := h.newResolver(ctx)
	return &protobuf.BatchResult{Results: forEachItem(ctx, refs, func(i int) *protobuf.ItemResult {
		if err := h.switchDevice(ctx, resolver, refs[i], off); err != nil {
			return failedResult(refs[i], err)
		}
		return result(refs[i], protobuf.ItemState_ITEM_STATE_UPDATED)
	})}, nil
}

func (h *Handler) switchDevice(ctx context.Context, resolver *groupResolver, ref *protobuf.ItemRef, off bool) error {
	name := ref.GetName()
	e := &labEdit{}
	e.apply = func(next *laboratoryv1alpha1.Lab) error {
		at := deviceIndex(&next.Spec, name)
		if at < 0 {
			return apierrors.NewNotFound(laboratoryv1alpha1.Resource("devices"), name)
		}
		d := &next.Spec.Devices[at]
		if d.Type != laboratoryv1alpha1.DeviceTypeContainer {
			return status.Errorf(codes.FailedPrecondition, "device %q is a %s: only a container device (a VM included) is switched off and on", name, d.Type)
		}
		if d.Stopped == off {
			return nil // already so
		}
		d.Stopped = off
		e.changed = true
		e.need = nodecap.Amount{}
		if !off {
			e.need = h.needOf([]laboratoryv1alpha1.DeviceTemplate{*d})
		}
		return nil
	}
	return h.editLab(ctx, resolver, ref.GetLabGroup(), ref.GetLab(), e)
}
