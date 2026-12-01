package laboratory

import (
	"context"
	"fmt"
	"maps"
	"sort"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	utilrand "k8s.io/apimachinery/pkg/util/rand"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/internal/nodecap"
)

// Placeholders: pause pods that hold the room of a Reservation on the lab nodes, so a node autoscaler adds the nodes before the
// window opens. The laboratory knows no autoscaler and no cloud: a placeholder is a plain pod, and on a cluster without an
// autoscaler it simply holds room that exists.
//
// The scheduler owns the pods (this file is called from its tick):
//   - From (spec.from - lead) until spec.to a reservation is "holding" (reservationHolding): it wants ceil(unused / block) placeholders,
//     the unused part being its amount less what it has taken (dispatched pods and the gangs admitted in the pass). Before the window
//     the count follows that number (rounded up; inside the window rounded down, see wantedPlaceholders); inside the window it only goes down (status.placeholders.desired is the memory), so a withdrawn
//     gang never makes the pods come back and flap.
//   - A placeholder is a bare pod (the operator picks which one goes), in the release namespace, with the lab pods' scheduler, node
//     selector and tolerations, the class laboratory-reservation (above the cluster autoscaler's expendable cutoff, below every lab
//     pod), requests = limits of one block (the CPU of a block follows the cpu:memory ratio of the reservation, so blocks fill both
//     dimensions).
//   - Their room is the reservation's: nodecap.FreeForLabs does not count them, and reservationPass.withhold takes the reservation's
//     room from its bound placeholders first.
//   - Before a gang of the reservation goes out the placeholders on the nodes the simulation placed it on are deleted (releasePlaceholders),
//     the pods of the gang follow in the same tick. The reservation controller deletes the rest when the reservation ends.
//
// The pod count is bounded by the node: placeholderBlock never makes a block so small that a full node of them runs out of pod slots
// (kubelet max-pods) before it runs out of memory.

// PlaceholderConfig is the placeholder policy of the scheduler (the chart's capacity.placeholders).
type PlaceholderConfig struct {
	// Enabled: no placeholder is made; the ones that exist are deleted.
	Enabled bool
	// Lead is how long before spec.from a reservation starts to hold its room: the time a node needs to join the cluster.
	Lead time.Duration
	// BlockMemory is the memory of one placeholder (bytes); its CPU follows the ratio of the reservation.
	BlockMemory int64
	// Image is the pause image, as the nodes can pull it directly.
	Image string
	// Namespace is the namespace of the pods (the release namespace).
	Namespace string
	// PriorityClass and SchedulerName are those of the lab pods side: the class laboratory-reservation and the lab scheduler.
	PriorityClass, SchedulerName string
}

const (
	// placeholderBatch is the most placeholders a tick creates for one reservation, so an event of a thousand blocks does not flood
	// the API server; the rest follow on the next ticks.
	placeholderBatch = 100
	// defaultPodSlots is the kubelet's default max-pods, used when no lab node reports its allocatable pods.
	defaultPodSlots = 110
)

var placeholderPods = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "laboratory_reservation_placeholders",
	Help: "Placeholder pods of all reservations by state: desired, bound (on a node) and pending (waiting for a node an autoscaler adds).",
}, []string{"state"})

func init() { metrics.Registry.MustRegister(placeholderPods) }

// ceilDiv is a/b rounded up for a >= 0, b > 0.
func ceilDiv(a, b int64) int64 {
	if a <= 0 {
		return 0
	}
	return (a + b - 1) / b
}

// placeholderBlock is the room one placeholder holds for a reservation that reserves a: the configured memory (raised so that a full
// node of blocks leaves half of its free pod slots to the lab pods that take over, see below) and the CPU of the same cpu:memory ratio
// as a, rounded up. A zero amount has no block.
//
// Pod slots: a node runs at most podSlots pods (kubelet max-pods: 110 by default, 512 on our nodes), the platform's pods and the lab
// pods among them. The placeholders on a node never exceed what its memory holds in blocks, so the block is made at least the largest
// node's memory divided by half of the free slots (podSlots less the most pods any lab node runs besides placeholders); the other half
// is left for the lab pods that replace blocks (a lab pod is smaller than a block more often than not). So the scheduler never has more
// placeholders to bind than a node has slots, and the autoscaler is never asked for a node only to get pod slots.
func placeholderBlock(a amount, cfg PlaceholderConfig, c *capacitySnapshot) amount {
	if a.cpu <= 0 || a.mem <= 0 {
		return amount{}
	}
	mem := max(cfg.BlockMemory, 1<<20)
	if c != nil && c.maxAllocMem > 0 {
		slots := c.podSlots
		if slots <= 0 {
			slots = defaultPodSlots
		}
		slots = max((slots-c.nodePods)/2, 1)
		mem = max(mem, ceilDiv(ceilDiv(c.maxAllocMem, slots), 1<<20)<<20)
	}
	// cpu = mem * a.cpu / a.mem, rounded up (a.mem is bytes of a few TiB at most: the product fits)
	cpu := max(ceilDiv(mem*a.cpu, a.mem), 1)
	return amount{cpu: cpu, mem: mem}
}

// wantedPlaceholders is how many blocks cover the unused room, in both dimensions. Before the window the blocks are rounded up
// (ceil(unused / block): the whole room is held). Inside the window they are rounded down: what a gang took is off the unused part,
// and a rounded-up block that no node has room for any more would stay Pending and only make the autoscaler add a node for nothing;
// the sub-block rest is still withheld by the simulation, abstractly.
func wantedPlaceholders(unused, block amount, inWindow bool) int {
	if block.cpu <= 0 || block.mem <= 0 {
		return 0
	}
	if inWindow {
		return int(max(min(unused.cpu/block.cpu, unused.mem/block.mem), 0))
	}
	return int(max(ceilDiv(unused.cpu, block.cpu), ceilDiv(unused.mem, block.mem)))
}

// placeholderPod is the pod of one block of a reservation.
func (s *Scheduler) placeholderPod(r *laboratoryv1alpha1.Reservation, block amount) *corev1.Pod {
	cfg := s.Config.Placeholders
	sel := map[string]string{}
	maps.Copy(sel, s.LabNodeSelector)
	maps.Copy(sel, s.Config.Profiles.Selector(nodecap.ProfileContainer))
	res := corev1.ResourceList{
		corev1.ResourceCPU:    *resource.NewMilliQuantity(block.cpu, resource.DecimalSI),
		corev1.ResourceMemory: *resource.NewQuantity(block.mem, resource.BinarySI),
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ph-" + r.Name + "-" + utilrand.String(5),
			Namespace: cfg.Namespace,
			Labels:    map[string]string{names.LabelPlaceholder: r.Name},
			// the pod is the autoscaler's demand: it must never be moved to make a node empty
			Annotations: map[string]string{names.AnnotationSafeToEvict: strconv.FormatBool(false)},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: laboratoryv1alpha1.SchemeGroupVersion.String(), Kind: "Reservation", Name: r.Name, UID: r.UID,
			}},
		},
		Spec: corev1.PodSpec{
			NodeSelector:                  sel,
			Tolerations:                   s.LabTolerations,
			PriorityClassName:             cfg.PriorityClass,
			SchedulerName:                 cfg.SchedulerName,
			TerminationGracePeriodSeconds: ptr.To(int64(0)),
			AutomountServiceAccountToken:  ptr.To(false),
			EnableServiceLinks:            ptr.To(false),
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot:   ptr.To(true),
				RunAsUser:      ptr.To(int64(65534)),
				RunAsGroup:     ptr.To(int64(65534)),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			Containers: []corev1.Container{{
				Name:            "pause",
				Image:           cfg.Image,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Resources:       corev1.ResourceRequirements{Requests: res, Limits: res},
				SecurityContext: &corev1.SecurityContext{
					AllowPrivilegeEscalation: ptr.To(false),
					ReadOnlyRootFilesystem:   ptr.To(true),
					Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
		},
	}
}

// placeholdersByReservation groups the placeholder pods that are not being deleted by the reservation they hold room for.
func placeholdersByReservation(pods []*corev1.Pod) map[string][]*corev1.Pod {
	out := map[string][]*corev1.Pod{}
	for _, p := range pods {
		if nodecap.IsPlaceholderPod(p) && p.DeletionTimestamp == nil && p.Status.Phase != corev1.PodSucceeded && p.Status.Phase != corev1.PodFailed {
			r := p.Labels[names.LabelPlaceholder]
			out[r] = append(out[r], p)
		}
	}
	for _, l := range out {
		sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name })
	}
	return out
}

// tenantPresent says the tenant exists and is not being deleted (a reservation of a gone tenant holds nothing).
func tenantPresent(snap *clusterView, name string) bool {
	t := snap.tenants[name]
	return t != nil && t.DeletionTimestamp == nil
}

// addPlaceholders puts into the usage of the pass what the placeholders say: holding for a reservation within its lead, and the room
// its bound placeholders hold. Without the placeholders switched on a reservation holds when it is active only, as before.
func (s *Scheduler) addPlaceholders(usage map[string]reservationUsage, snap *clusterView, c *capacitySnapshot, now time.Time) {
	cfg := s.Config.Placeholders
	for i := range snap.reservations {
		r := &snap.reservations[i]
		u, ok := usage[r.Name]
		if !ok {
			continue
		}
		if cfg.Enabled && reservationHolding(r, now, cfg.Lead) && tenantPresent(snap, r.Spec.Tenant) {
			u.holding = true
		}
		if c != nil {
			u.held = c.placeholders[r.Name]
		}
		usage[r.Name] = u
	}
}

// physicalFree is the room each node really has for new pods now: the room for labs less the lab pods bound there, less what every
// placeholder holds.
func physicalFree(c *capacitySnapshot) map[string]amount {
	out := map[string]amount{}
	for _, r := range c.freeRooms() {
		out[r.Name] = amount{cpu: r.CPU, mem: r.Memory}
	}
	for _, byNode := range c.placeholders {
		for n, a := range byNode {
			out[n] = out[n].sub(a).floorZero()
		}
	}
	return out
}

// releasePlaceholders deletes, for every gang under a reservation that goes out in this pass, the placeholders of the reservation on
// the nodes the simulation placed it on, enough blocks to cover what the gang needs there beyond the room that is physically free; and
// the reservation's pending placeholders, which could otherwise bind to the room just freed before the pods of the gang exist. They
// come back (up to the wanted count) once the gang's pods are on nodes.
//
// Deleting and dispatching in the same tick is safe: a placeholder has terminationGracePeriodSeconds 0 and is deleted with a grace
// period of 0, so the object is gone from the API (and from the kube-scheduler's cache) when the delete returns; the pods of the gang
// are created later, by the device reconciler, after the status this tick writes. A gang whose release failed does not go out this tick
// (blocked); the next pass plans it again. deleted are the pods removed now (the cached list still shows them), releasedFor the
// reservations that released.
func (s *Scheduler) releasePlaceholders(ctx context.Context, snap *clusterView, plan schedPlan, c *capacitySnapshot) (blocked map[*schedPod]bool, deleted map[types.UID]bool, releasedFor map[string]bool) {
	blocked, deleted, releasedFor = map[*schedPod]bool{}, map[types.UID]bool{}, map[string]bool{}
	if len(plan.releases) == 0 || c == nil {
		return blocked, deleted, releasedFor
	}
	logger := log.FromContext(ctx).WithName("scheduler")
	byRes := placeholdersByReservation(snap.pods)
	reservations := map[string]*laboratoryv1alpha1.Reservation{}
	for i := range snap.reservations {
		reservations[snap.reservations[i].Name] = &snap.reservations[i]
	}
	free := physicalFree(c)
	for _, rel := range plan.releases {
		pods, r := byRes[rel.reservation], reservations[rel.reservation]
		if len(pods) == 0 || r == nil {
			continue
		}
		releasedFor[rel.reservation] = true
		block := placeholderBlock(reservationAmount(r), s.Config.Placeholders, c)
		if block == (amount{}) {
			continue
		}
		var del []*corev1.Pod
		for _, p := range pods {
			if p.Spec.NodeName == "" {
				del = append(del, p) // pending: out of the way of the freed room
			}
		}
		nodes := make([]string, 0, len(rel.at))
		for n := range rel.at {
			nodes = append(nodes, n)
		}
		sort.Strings(nodes)
		for _, n := range nodes {
			if n == nodecap.VirtualRoomName {
				continue
			}
			need := rel.at[n].sub(free[n]).floorZero()
			free[n] = free[n].sub(rel.at[n]).floorZero()
			k := int(max(ceilDiv(need.cpu, block.cpu), ceilDiv(need.mem, block.mem)))
			for _, p := range pods {
				if k == 0 {
					break
				}
				if p.Spec.NodeName == n && !deleted[p.UID] {
					del = append(del, p)
					k--
				}
			}
		}
		failed := false
		for _, p := range del {
			if deleted[p.UID] {
				continue
			}
			if err := s.deletePlaceholder(ctx, p); err != nil {
				logger.Error(err, "release placeholder", "pod", p.Name, "reservation", rel.reservation)
				failed = true
				continue
			}
			deleted[p.UID] = true
		}
		if failed {
			for _, p := range rel.pods {
				blocked[p] = true
			}
		}
	}
	return blocked, deleted, releasedFor
}

// withoutBlocked is the dispatch list less the pods whose release failed.
func withoutBlocked(dispatch []*schedPod, blocked map[*schedPod]bool) []*schedPod {
	if len(blocked) == 0 {
		return dispatch
	}
	out := make([]*schedPod, 0, len(dispatch))
	for _, p := range dispatch {
		if !blocked[p] {
			out = append(out, p)
		}
	}
	return out
}

// deletePlaceholder deletes the exact pod at once (grace period 0); gone is done.
func (s *Scheduler) deletePlaceholder(ctx context.Context, p *corev1.Pod) error {
	uid := p.UID
	err := s.Delete(ctx, p, client.GracePeriodSeconds(0), client.Preconditions{UID: &uid})
	if err != nil && !errors.IsNotFound(err) && !errors.IsConflict(err) {
		return err
	}
	return nil
}

// unboundReservations are the reservations that have a dispatched pod that is not on a node yet (or gangs dispatched in this pass):
// no placeholder is made for them, it could take the room those pods wait for.
func unboundReservations(env *clusterEnv, plan schedPlan) map[string]bool {
	out := map[string]bool{}
	for _, o := range env.objs {
		if o.reservation == "" {
			continue
		}
		for _, p := range o.pods {
			if p.state == laboratoryv1alpha1.PodStarting && env.nodeOf(p) == "" {
				out[o.reservation] = true
			}
		}
	}
	for _, rel := range plan.releases {
		out[rel.reservation] = true
	}
	return out
}

// syncPlaceholders brings the placeholder pods of every reservation to the wanted count, deletes those of a reservation that holds
// nothing (or of one that is gone) and writes status.placeholders. deleted are the pods releasePlaceholders removed in this pass.
//
//nolint:gocyclo // one decision over many cases; splitting it would scatter the rule
func (s *Scheduler) syncPlaceholders(ctx context.Context, snap *clusterView, env *clusterEnv, plan schedPlan, deleted map[types.UID]bool, now time.Time) {
	cfg := s.Config.Placeholders
	logger := log.FromContext(ctx).WithName("scheduler")
	c := s.placeholderCapacity(env)
	if c == nil && cfg.Enabled {
		return
	}
	if s.phRecent == nil {
		s.phRecent = map[string]phRecent{}
	}
	seen := map[string]bool{}
	for _, p := range snap.pods {
		seen[p.Name] = true
	}
	recent := map[string]int{}
	for n, rec := range s.phRecent {
		if seen[n] || now.Sub(rec.at) >= recentDispatchTTL {
			delete(s.phRecent, n)
			continue
		}
		recent[rec.reservation]++
	}
	byRes := placeholdersByReservation(snap.pods)
	usage := env.fairness().usage
	blockedRes := unboundReservations(env, plan)
	var totalDesired, totalBound, totalPending int
	known := map[string]bool{}
	for i := range snap.reservations {
		r := &snap.reservations[i]
		known[r.Name] = true
		u := usage[r.Name]
		var pods []*corev1.Pod
		for _, p := range byRes[r.Name] {
			if !deleted[p.UID] {
				pods = append(pods, p)
			}
		}
		desired := 0
		var block amount
		if cfg.Enabled && (u.active || u.holding) && tenantPresent(snap, r.Spec.Tenant) && u.amount != (amount{}) {
			block = placeholderBlock(u.amount, cfg, c)
			desired = wantedPlaceholders(u.amount.sub(plan.taken[r.Name]).floorZero(), block, u.active)
			if u.active && r.Status.Placeholders != nil {
				desired = min(desired, int(r.Status.Placeholders.Desired))
			}
		}
		existing := len(pods) + recent[r.Name]
		created := 0
		switch {
		case existing > desired:
			// pending ones first (they hold nothing), then the newest bound ones
			sort.SliceStable(pods, func(a, b int) bool {
				pa, pb := pods[a].Spec.NodeName == "", pods[b].Spec.NodeName == ""
				if pa != pb {
					return pa
				}
				return pods[a].CreationTimestamp.After(pods[b].CreationTimestamp.Time)
			})
			extra := existing - desired
			for _, p := range pods {
				if extra == 0 {
					break
				}
				if err := s.deletePlaceholder(ctx, p); err != nil {
					logger.Error(err, "delete placeholder", "pod", p.Name, "reservation", r.Name)
					continue
				}
				deleted[p.UID] = true
				extra--
			}
		case existing < desired && !blockedRes[r.Name]:
			for n := min(desired-existing, placeholderBatch); n > 0; n-- {
				p := s.placeholderPod(r, block)
				if err := s.Create(ctx, p); err != nil {
					logger.Error(err, "create placeholder", "reservation", r.Name)
					break
				}
				s.phRecent[p.Name] = phRecent{reservation: r.Name, at: now}
				created++
			}
		}
		bound, live := 0, 0
		for _, p := range pods {
			if !deleted[p.UID] {
				live++
				if p.Spec.NodeName != "" {
					bound++
				}
			}
		}
		pending := live - bound + recent[r.Name] + created
		s.writePlaceholderStatus(ctx, r, desired, bound, pending)
		totalDesired, totalBound, totalPending = totalDesired+desired, totalBound+bound, totalPending+pending
	}
	// the pods of a reservation that is gone (the owner reference would remove them too, a little later)
	if !s.noReservations {
		for name, pods := range byRes {
			if known[name] {
				continue
			}
			for _, p := range pods {
				if err := s.deletePlaceholder(ctx, p); err != nil {
					logger.Error(err, "delete orphan placeholder", "pod", p.Name)
				}
			}
		}
	}
	placeholderPods.WithLabelValues("desired").Set(float64(totalDesired))
	placeholderPods.WithLabelValues("bound").Set(float64(totalBound))
	placeholderPods.WithLabelValues("pending").Set(float64(totalPending))
}

// placeholderCapacity is the capacity of the pass when placeholders can exist (they are placed per node, so they need the resource
// check); nil otherwise, and nothing is listed for them.
func (s *Scheduler) placeholderCapacity(env *clusterEnv) *capacitySnapshot {
	if !s.Config.ResourceCheck {
		return nil
	}
	return env.capacity()
}

// phRecent is a placeholder created a moment ago: the informer cache may not show it yet, and it must not be made twice.
type phRecent struct {
	reservation string
	at          time.Time
}

// writePlaceholderStatus writes status.placeholders when it changed (nothing at all for a reservation that holds none).
func (s *Scheduler) writePlaceholderStatus(ctx context.Context, r *laboratoryv1alpha1.Reservation, desired, bound, pending int) {
	var want *laboratoryv1alpha1.ReservationPlaceholders
	if desired > 0 || bound+pending > 0 {
		want = &laboratoryv1alpha1.ReservationPlaceholders{Desired: int32(desired), Bound: int32(bound), Pending: int32(pending)}
	}
	cur := r.Status.Placeholders
	if (cur == nil && want == nil) || (cur != nil && want != nil && *cur == *want) {
		return
	}
	orig := r.DeepCopy()
	r.Status.Placeholders = want
	if err := s.Status().Patch(ctx, r, client.MergeFrom(orig)); err != nil && !errors.IsNotFound(err) {
		log.FromContext(ctx).WithName("scheduler").Error(err, "write placeholder status", "reservation", r.Name)
	}
}

// placeholdersReadyCondition is the PlaceholdersReady condition of a reservation (nil: none, it holds nothing), from what the
// scheduler counted in status.placeholders and the clock: pending placeholders that stay so for more than twice the lead (counted
// from the start of the holding) say the autoscaler cannot give the nodes.
func placeholdersReadyCondition(r *laboratoryv1alpha1.Reservation, enabled bool, lead time.Duration, now time.Time) *metav1.Condition {
	ph := r.Status.Placeholders
	if !enabled || ph == nil || r.Status.Phase == laboratoryv1alpha1.ReservationPhaseEnded || ph.Desired == 0 && ph.Bound+ph.Pending == 0 {
		return nil
	}
	if ph.Pending == 0 {
		return &metav1.Condition{Type: laboratoryv1alpha1.ReservationConditionPlaceholdersReady, Status: metav1.ConditionTrue, Reason: laboratoryv1alpha1.ReservationReasonPlaceholdersBound,
			Message: fmt.Sprintf("%d placeholders hold the room", ph.Bound)}
	}
	since := r.Spec.From.Add(-lead)
	if now.After(since.Add(2 * lead)) {
		return &metav1.Condition{Type: laboratoryv1alpha1.ReservationConditionPlaceholdersReady, Status: metav1.ConditionFalse, Reason: laboratoryv1alpha1.ReservationReasonPlaceholdersPending,
			Message: fmt.Sprintf("%d of %d placeholders have no node after twice the lead (%s): the node autoscaler may have reached its limit", ph.Pending, ph.Desired, 2*lead)}
	}
	return &metav1.Condition{Type: laboratoryv1alpha1.ReservationConditionPlaceholdersReady, Status: metav1.ConditionFalse, Reason: laboratoryv1alpha1.ReservationReasonPlaceholdersStarting,
		Message: fmt.Sprintf("%d of %d placeholders wait for a node", ph.Pending, ph.Desired)}
}
