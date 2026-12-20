//go:build linux

package nodeagent

import (
	"context"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	lab "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/devicestate"
	"github.com/cybericebox/laboratory/internal/vm"
)

// guestInterval is how often the guest state of the vm devices of the node is read.
const guestInterval = 10 * time.Second

// GuestMonitor publishes which agents run in the guest of the vm devices of its node. The launcher writes what it sees (clipboard agent port open,
// guest agent answering) to a file of its container's writable layer; the monitor reads it through the container runtime (the VM pod has no
// rights on the API) and writes it to Device.status.guest when it changes. The lab controller copies it to the lab status, the agent sends it on
// (LabDeviceStatus.guest), and the screen page shows it.
type GuestMonitor struct {
	Client   client.Client
	NodeName string
	// Runtime finds the writable layer of a container.
	Runtime interface {
		Inspect(ctx context.Context, id string) (devicestate.Container, error)
	}
	Interval time.Duration
}

// NeedLeaderElection: every node-agent looks after the pods of its own node.
func (m *GuestMonitor) NeedLeaderElection() bool { return false }

// Start blocks until ctx ends.
func (m *GuestMonitor) Start(ctx context.Context) error {
	interval := m.Interval
	if interval <= 0 {
		interval = guestInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		m.Check(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Check runs one round over the vm devices of the node.
func (m *GuestMonitor) Check(ctx context.Context) {
	log := ctrl.Log.WithName("guest-agents")
	var devices lab.DeviceList
	if err := m.Client.List(ctx, &devices); err != nil {
		log.Error(err, "list devices")
		return
	}
	for i := range devices.Items {
		d := &devices.Items[i]
		if d.Status.NodeName != m.NodeName || d.Status.PodName == "" || d.DeletionTimestamp != nil || d.Spec.Profile.Effective() != lab.DeviceProfileVM {
			continue
		}
		var pod corev1.Pod
		if err := m.Client.Get(ctx, types.NamespacedName{Namespace: d.Namespace, Name: d.Status.PodName}, &pod); err != nil {
			continue
		}
		id := runningContainerID(&pod, d.Spec.Name)
		if id == "" {
			continue
		}
		c, err := m.Runtime.Inspect(ctx, id)
		if err != nil {
			continue
		}
		st, ok := devicestate.ReadVMGuestState(c.UpperDir)
		next, change := nextGuestStatus(d.Status.Guest, st, ok)
		if !change {
			continue
		}
		base := d.DeepCopy()
		d.Status.Guest = next
		if err := m.Client.Status().Patch(ctx, d, client.MergeFrom(base)); err != nil {
			log.Error(err, "publish guest agents", "device", client.ObjectKeyFromObject(d))
		}
	}
}

// nextGuestStatus decides what Device.status.guest becomes. No file (the launcher has not said, or the container was replaced) clears it; a value
// is written only when an answer changes, not when the launcher only refreshed its time.
func nextGuestStatus(current *lab.DeviceGuestStatus, st vm.GuestState, ok bool) (*lab.DeviceGuestStatus, bool) {
	if !ok {
		return nil, current != nil
	}
	if current != nil && current.ClipboardAgent == st.ClipboardAgent && current.GuestAgent == st.GuestAgent {
		return current, false
	}
	return &lab.DeviceGuestStatus{ClipboardAgent: st.ClipboardAgent, GuestAgent: st.GuestAgent, ObservedAt: metav1.NewTime(st.ObservedAt)}, true
}
