package laboratory

import (
	"context"
	"sync"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
)

// indexLabGroupPubKey is the field index of the LabGroups by the public key they publish in status.vpn.publicKey, the routing key of
// the demux. It makes "who else publishes this key" one lookup instead of a list of every group.
const indexLabGroupPubKey = "status.vpn.publicKey"

func labGroupPubKeyIndex(o client.Object) []string {
	g, ok := o.(*laboratoryv1alpha1.LabGroup)
	if !ok || g.Status.VPN.PublicKey == "" {
		return nil
	}
	return []string{g.Status.VPN.PublicKey}
}

// pubKeyHolder is the group that has taken a routing key in this process.
type pubKeyHolder struct {
	name string
	uid  types.UID
}

// pubKeyClaims makes the routing key of a group unique while several workers reconcile groups at once. A key is claimed under one mutex,
// before it is written to the status, so two workers can never both pass the check with the same key: the first one holds it, the other
// is refused. The status of the groups that are already published (the field index) answers for what was claimed before this process
// started. The claims live in the memory of the one active operator (leader election); a new leader rebuilds the picture from the status.
type pubKeyClaims struct {
	mu      sync.Mutex
	byKey   map[string]pubKeyHolder
	byGroup map[string]string // group name -> the key it holds
}

// claimPubKey returns "" when the group holds pubKey now (or already held it), else the name of the group that does. A key a group
// held earlier and no longer uses is released.
func (r *LabGroupReconciler) claimPubKey(ctx context.Context, lg *laboratoryv1alpha1.LabGroup, pubKey string) (string, error) {
	if pubKey == "" {
		return "", nil
	}
	c := &r.pubKeys
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byKey == nil {
		c.byKey, c.byGroup = map[string]pubKeyHolder{}, map[string]string{}
	}
	if old, ok := c.byGroup[lg.Name]; ok && old != pubKey {
		delete(c.byKey, old)
		delete(c.byGroup, lg.Name)
	}
	if h, ok := c.byKey[pubKey]; ok && (h.name != lg.Name || h.uid != lg.UID) {
		if r.claimStillHeld(ctx, h) {
			return h.name, nil
		}
		delete(c.byKey, pubKey)
		delete(c.byGroup, h.name)
	}
	dup, err := r.publishedBy(ctx, lg, pubKey)
	if err != nil || dup != "" {
		return dup, err
	}
	c.byKey[pubKey] = pubKeyHolder{name: lg.Name, uid: lg.UID}
	c.byGroup[lg.Name] = pubKey
	return "", nil
}

// releasePubKey drops what the group holds (the group is gone).
func (r *LabGroupReconciler) releasePubKey(name string) {
	c := &r.pubKeys
	c.mu.Lock()
	defer c.mu.Unlock()
	if key, ok := c.byGroup[name]; ok {
		delete(c.byKey, key)
		delete(c.byGroup, name)
	}
}

// claimStillHeld says whether the group of a claim is still there (the same object, not deleted). A claim of a group that vanished
// without its finalizer running must not block the key for good.
func (r *LabGroupReconciler) claimStillHeld(ctx context.Context, h pubKeyHolder) bool {
	var g laboratoryv1alpha1.LabGroup
	if err := r.Get(ctx, types.NamespacedName{Name: h.name}, &g); err != nil {
		return false
	}
	return g.UID == h.uid
}

// publishedBy returns the name of another group that publishes pubKey in its status, or "". When both this group and the other already
// publish it (two workers raced in an older version, or the status was copied), the older group wins (creation time, then UID), so exactly one of
// them keeps the key whichever of them is looked at first.
func (r *LabGroupReconciler) publishedBy(ctx context.Context, lg *laboratoryv1alpha1.LabGroup, pubKey string) (string, error) {
	var list laboratoryv1alpha1.LabGroupList
	var opts []client.ListOption
	if r.pubKeyIndexed {
		opts = append(opts, client.MatchingFields{indexLabGroupPubKey: pubKey})
	}
	if err := r.List(ctx, &list, opts...); err != nil {
		return "", err
	}
	selfPublishes := lg.Status.VPN.PublicKey == pubKey
	for i := range list.Items {
		other := &list.Items[i]
		if other.Name == lg.Name || other.Status.VPN.PublicKey != pubKey {
			continue
		}
		if selfPublishes && groupPrecedes(lg, other) {
			continue
		}
		return other.Name, nil
	}
	return "", nil
}

// groupPrecedes is the fixed order of two groups: older first, then by UID.
func groupPrecedes(a, b *laboratoryv1alpha1.LabGroup) bool {
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return a.CreationTimestamp.Before(&b.CreationTimestamp)
	}
	return a.UID < b.UID
}
