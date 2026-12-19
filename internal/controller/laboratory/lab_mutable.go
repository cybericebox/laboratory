package laboratory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"sigs.k8s.io/controller-runtime/pkg/client"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/reconcileutil"
)

// A lab is mutable: its devices and connections may be added, removed and replaced after it was made, and a device may be switched off
// and on, by editing Lab.spec (the management agent does it: AddDevices, RemoveDevices, ReplaceDevices, StopDevices, StartDevices).
// Add and remove need nothing special here (materializeDevices creates what is missing, pruneDevices and pruneConnections delete what the
// spec no longer names). What this file adds is the rest:
//   - replace: a Device remembers the hash of the template it was made from; when the template of its name changes (a new image, other
//     settings, another revision) the Device is deleted and made again from the new template;
//   - stop and start: Stopped of the template is copied to the Device, whose reconciler then keeps no pod for it.

// templateHash fingerprints a device template for the replace rule: every field but Stopped (switching a device off or on never
// replaces it).
func templateHash(t laboratoryv1alpha1.DeviceTemplate) string {
	t.Stopped = false
	raw, _ := json.Marshal(t)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// syncExistingDevice makes an existing Device follow its lab: the user labels, and for a container the template (reconcileTemplate).
func (r *LabReconciler) syncExistingDevice(ctx context.Context, tmpl laboratoryv1alpha1.DeviceTemplate, existing *laboratoryv1alpha1.Device, wantLabels map[string]string) error {
	orig := existing.DeepCopy()
	if applyUserLabels(existing, wantLabels) {
		if err := r.Patch(ctx, existing, client.MergeFrom(orig)); err != nil {
			return err
		}
	}
	if tmpl.Type != laboratoryv1alpha1.DeviceTypeContainer {
		return nil
	}
	return r.reconcileTemplate(ctx, tmpl, existing)
}

// reconcileTemplate brings an existing Device of a container template in line with the template: it replaces a device whose template
// changed (the deletion is the whole step: the Device is made again from the template once the old one is gone), copies Stopped, and
// records the hash on a Device that has none.
func (r *LabReconciler) reconcileTemplate(ctx context.Context, tmpl laboratoryv1alpha1.DeviceTemplate, existing *laboratoryv1alpha1.Device) error {
	if !existing.DeletionTimestamp.IsZero() {
		return nil // going away: the next reconcile makes it again, if the template still names it
	}
	want := templateHash(tmpl)
	if have := existing.Annotations[names.AnnotationTemplateHash]; have != "" && have != want {
		return r.deleteDevice(ctx, existing)
	}
	if existing.Annotations[names.AnnotationTemplateHash] == want && existing.Spec.Stopped == tmpl.Stopped {
		return nil
	}
	orig := existing.DeepCopy()
	if existing.Annotations == nil {
		existing.Annotations = map[string]string{}
	}
	existing.Annotations[names.AnnotationTemplateHash] = want
	existing.Spec.Stopped = tmpl.Stopped
	return r.Patch(ctx, existing, client.MergeFrom(orig))
}

// ValidateLabSpec runs the checks the operator makes of a lab's graph before it creates anything: device and port names, occupancy,
// switch cycles, broadcast domains and the address references of the interfaces. The management agent calls it for a spec it is about
// to change, so an edit that the operator would refuse (and then stop reconciling the lab for) is never written.
func ValidateLabSpec(l *laboratoryv1alpha1.Lab) error {
	if err := (&LabReconciler{}).validateGraph(l); err != nil {
		return err
	}
	_, err := resolveLabDeviceInterfaces(l)
	return err
}

// pinAddedImages pins the images of devices that were added (or replaced with another image) after the lab was made, the way the
// first ones were pinned at its creation; the digests already recorded stay. Nothing happens for a lab that does not use the image
// cache, or when every image is pinned already (the usual case: no API call). A tag that cannot be pinned never refuses the running
// lab: the warning is recorded, and the device pulls the tag (the registry gate refuses it when it requires digests, and the pod then
// shows the failed pull).
func (r *LabReconciler) pinAddedImages(ctx context.Context, lab *laboratoryv1alpha1.Lab) error {
	if r.Pinner == nil || lab.Status.ImageCache == nil || !*lab.Status.ImageCache || !r.hasUnpinnedImage(lab) {
		return nil
	}
	source, pending, err := r.pinSource(ctx, lab)
	if err != nil {
		return err
	}
	if pending {
		return reconcileutil.Waiting(errPullSecretPending, pullSecretRetry)
	}
	before := lab.Status.DeepCopy()
	pending, err = r.pinImages(ctx, lab, source)
	var required *digestRequiredError
	switch {
	case errors.As(err, &required):
		lab.Status.ImageWarning = required.Error()
		if r.Recorder != nil {
			r.Recorder.Event(lab, corev1.EventTypeWarning, "ImageNotPinned", lab.Status.ImageWarning)
		}
	case err != nil:
		return err
	case pending:
		return reconcileutil.Waiting(errPinningPending, pinningRecheck)
	}
	if equality.Semantic.DeepEqual(before.ImageDigests, lab.Status.ImageDigests) && before.ImageWarning == lab.Status.ImageWarning {
		return nil
	}
	return r.Status().Update(ctx, lab)
}

// hasUnpinnedImage says some container device of the lab has an image that goes through the cache, has no recorded digest and was not
// tried before.
func (r *LabReconciler) hasUnpinnedImage(lab *laboratoryv1alpha1.Lab) bool {
	tenant := names.TenantOf(lab.Labels)
	unpinned := func(ref string) bool {
		if ref == "" {
			return false
		}
		if _, pinned := lab.Status.ImageDigests[ref]; pinned || strings.Contains(lab.Status.ImageWarning, ref) {
			return false // pinned, or tried and failed (named in the warning): not asked again on every reconcile
		}
		return r.Mirror.RewriteFor(tenant, ref) != ref
	}
	containers, vms := false, false
	for _, d := range lab.Spec.Devices {
		if d.Type != laboratoryv1alpha1.DeviceTypeContainer {
			continue
		}
		containers = true
		vms = vms || d.Profile.Effective() == laboratoryv1alpha1.DeviceProfileVM
		if unpinned(d.Image) {
			return true
		}
	}
	// The images the platform injects (the netconfig image, the vm launcher) change with every upgrade: a lab pinned before it
	// has no digest for the new tags, and the gate refuses what is not pinned.
	return (containers && unpinned(r.NetConfigImage)) || (vms && unpinned(r.VMLauncherImage))
}
