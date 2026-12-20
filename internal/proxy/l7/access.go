package l7

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	lab "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/names"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// schemeHTTPS is the name of the https scheme and of the https protocol of a web port.
const schemeHTTPS = "https"

// ErrRouteNotReady says the device exists but has no usable address yet (its pod is starting, was replaced, or the operator has not
// published the new address): the caller shows the starting page and the client retries. It is never answered by a connection to a guess.
var ErrRouteNotReady = errors.New("device is not ready")

type AccessGroup struct{ Namespace, Tenant string }

// AccessRoute is where a web host goes: the upstream, and the lab and device (the Service labels) the host stands for.
type AccessRoute struct{ URL, Lab, Device string }

// AccessReader uses the proxy's compact informer cache, without a permission
// TTL. A request reads its group once and its route Service once.
type AccessReader struct{ Reader client.Reader }

func (a *AccessReader) Group(ctx context.Context, id string) (AccessGroup, error) {
	var g lab.LabGroup
	if err := a.Reader.Get(ctx, types.NamespacedName{Name: names.EncodeName(id)}, &g); err != nil {
		return AccessGroup{}, err
	}
	if !g.DeletionTimestamp.IsZero() {
		return AccessGroup{}, fmt.Errorf("group is deleting")
	}
	return AccessGroup{lab.LabGroupNamespaceOf(&g), names.TenantOf(g.Labels)}, nil
}
func (a *AccessReader) Route(ctx context.Context, task, namespace string) (AccessRoute, error) {
	var svc corev1.Service
	if err := a.Reader.Get(ctx, types.NamespacedName{Name: task, Namespace: namespace}, &svc); err != nil {
		return AccessRoute{}, err
	}
	if !svc.DeletionTimestamp.IsZero() || svc.Labels[names.LabelLab] == "" || svc.Labels[names.LabelDevice] == "" || len(svc.Spec.Ports) == 0 {
		return AccessRoute{}, fmt.Errorf("service is not an exposed lab device")
	}
	declared := svc.Spec.Ports[0]
	protocol := declared.Name
	if protocol == "" {
		protocol = "http"
	}
	if protocol != "http" && protocol != schemeHTTPS || declared.Port < 1 || declared.Port > 65535 || declared.Protocol != "" && declared.Protocol != corev1.ProtocolTCP {
		return AccessRoute{}, fmt.Errorf("service has an invalid web port")
	}
	// The Service gives the port and says which lab and device the host is; it is headless (no ClusterIP to read), and a lab node does not
	// depend on cluster DNS, so the address is the pod address the operator publishes in the status of that very device. The request keeps
	// the Host the client sent; the address is only where the connection goes.
	addr, err := a.deviceAddress(ctx, namespace, svc.Labels[names.LabelLab], svc.Labels[names.LabelDevice])
	if err != nil {
		return AccessRoute{}, err
	}
	return AccessRoute{URL: fmt.Sprintf("%s://%s", protocol, net.JoinHostPort(addr, strconv.Itoa(int(declared.Port)))), Lab: svc.Labels[names.LabelLab], Device: svc.Labels[names.LabelDevice]}, nil
}

// deviceAddress is the pod address of the device `device` of lab `labName` in the namespace, from the Device the operator keeps. Only a
// Device of the Service's own lab and name in the group's own namespace counts, so a status elsewhere can never steer the route. A device
// that is gone is "not found"; one without a Ready pod and a usable address is ErrRouteNotReady.
func (a *AccessReader) deviceAddress(ctx context.Context, namespace, labName, device string) (string, error) {
	var list lab.DeviceList
	if err := a.Reader.List(ctx, &list, client.InNamespace(namespace)); err != nil {
		return "", err
	}
	for i := range list.Items {
		d := &list.Items[i]
		if d.Spec.LabRef != labName || d.Spec.Name != device {
			continue
		}
		if !d.DeletionTimestamp.IsZero() {
			break
		}
		if !d.Status.Ready || !usablePodAddress(d.Status.PodIP) {
			return "", ErrRouteNotReady
		}
		return d.Status.PodIP, nil
	}
	return "", fmt.Errorf("device is not found")
}

// usablePodAddress is a unicast address a pod can have. The status is written by the operator only (the node-agent's policy pins it);
// this refuses what no pod has anyway, so a damaged value cannot point the proxy at the node itself or at a multicast group.
func usablePodAddress(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.IsGlobalUnicast() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}
func (a *AccessReader) Allowed(ctx context.Context, namespace, member, labName string) bool {
	var target lab.Lab
	if err := a.Reader.Get(ctx, types.NamespacedName{Name: labName, Namespace: namespace}, &target); err != nil || !target.DeletionTimestamp.IsZero() || target.Spec.Lifecycle.IsStopped() {
		return false
	}
	var c lab.LabGroupClient
	if err := a.Reader.Get(ctx, types.NamespacedName{Name: member, Namespace: namespace}, &c); err != nil || !c.DeletionTimestamp.IsZero() {
		return false
	}
	var policy lab.LabGroupAccessPolicy
	if err := a.Reader.Get(ctx, types.NamespacedName{Name: names.LabGroupAccessPolicyName, Namespace: namespace}, &policy); err != nil || !policy.DeletionTimestamp.IsZero() {
		return false
	}
	return PolicyAllows(policy.Spec.Rules, member, labName)
}

// Device finds the device of a lab that has a console. A device without one, a missing device and a deleting one are the same
// answer. Node is empty while the device has no pod placed yet.
func (a *AccessReader) Device(ctx context.Context, namespace, device, code string) (DeviceInfo, error) {
	var list lab.DeviceList
	if err := a.Reader.List(ctx, &list, client.InNamespace(namespace)); err != nil {
		return DeviceInfo{}, ErrNoConsole
	}
	for i := range list.Items {
		d := &list.Items[i]
		// The code is what makes the host: a device without one (it predates codes) has no console host. The label is unique in
		// the namespace, and the first match is the only one.
		if d.Spec.Code == "" || d.Spec.Code != code || d.Spec.Name != device {
			continue
		}
		if !d.DeletionTimestamp.IsZero() {
			break
		}
		enabled, command, user := d.TerminalSettings()
		if !enabled {
			break
		}
		return DeviceInfo{Lab: d.Spec.LabRef, Device: d.Spec.Name, Node: d.Status.NodeName, Command: command, User: user}, nil
	}
	return DeviceInfo{}, ErrNoConsole
}

// VNCDevice finds the device of a lab that has a vnc access (the screen of a vm). It is Device for a screen: a device without one, a missing device
// and a deleting one are the same answer. Node is empty while the device has no pod placed yet.
func (a *AccessReader) VNCDevice(ctx context.Context, namespace, device, code string) (DeviceInfo, error) {
	var list lab.DeviceList
	if err := a.Reader.List(ctx, &list, client.InNamespace(namespace)); err != nil {
		return DeviceInfo{}, ErrNoConsole
	}
	for i := range list.Items {
		d := &list.Items[i]
		if d.Spec.Code == "" || d.Spec.Code != code || d.Spec.Name != device {
			continue
		}
		if !d.DeletionTimestamp.IsZero() || lab.AccessOf(d.Spec.Access, lab.AccessVNC) == nil {
			break
		}
		info := DeviceInfo{Lab: d.Spec.LabRef, Device: d.Spec.Name, Node: d.Status.NodeName}
		if g := d.Status.Guest; g != nil {
			info.Guest = &GuestInfo{ClipboardAgent: g.ClipboardAgent, GuestAgent: g.GuestAgent}
		}
		return info, nil
	}
	return DeviceInfo{}, ErrNoConsole
}

func (a *AccessReader) Tenant(id string) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g, err := a.Group(ctx, id)
	return g.Tenant, err == nil
}
func (h *Handler) WithAccessReader(a *AccessReader) *Handler {
	h.access = a
	h.groupTenant = a.Tenant
	return h
}
func (h *Handler) WithReportPreparation(prepare func(context.Context, string) error) *Handler {
	h.prepare = prepare
	return h
}

// CompactCacheObject preserves only what proxy authorization/routing uses.
// It owns its copy; objects supplied by informer transforms remain untouched.
func CompactCacheObject(in any) (any, error) {
	var out client.Object
	switch x := in.(type) {
	case *lab.LabGroup:
		g := x.DeepCopy()
		namespace := g.Status.Namespace
		g.Spec = lab.LabGroupSpec{}
		g.Status = lab.LabGroupStatus{Namespace: namespace}
		out = g
	case *lab.Lab:
		l := x.DeepCopy()
		l.Spec = lab.LabSpec{Lifecycle: l.Spec.Lifecycle}
		l.Status = lab.LabStatus{}
		out = l
	case *lab.LabGroupClient:
		c := x.DeepCopy()
		c.Status = lab.LabGroupClientStatus{}
		c.Spec = lab.LabGroupClientSpec{}
		out = c
	case *lab.LabGroupAccessPolicy:
		out = x.DeepCopy()
	case *corev1.Service:
		s := x.DeepCopy()
		ports := s.Spec.Ports
		s.Spec = corev1.ServiceSpec{Ports: ports}
		s.Status = corev1.ServiceStatus{}
		out = s
	case *lab.Device:
		// Only what the console and the web route need: which device it is, its terminal settings, the node it runs on and its pod address.
		d := &lab.Device{ObjectMeta: x.ObjectMeta}
		d.Spec = lab.DeviceSpec{Name: x.Spec.Name, LabRef: x.Spec.LabRef, Code: x.Spec.Code, Access: x.Spec.Access}
		d.Status = lab.DeviceStatus{NodeName: x.Status.NodeName, PodIP: x.Status.PodIP, Ready: x.Status.Ready, Guest: x.Status.Guest}
		out = d
	case *discoveryv1.EndpointSlice:
		// The addresses and node names of the device access service, and nothing else.
		e := &discoveryv1.EndpointSlice{ObjectMeta: x.ObjectMeta, AddressType: x.AddressType}
		for _, ep := range x.Endpoints {
			e.Endpoints = append(e.Endpoints, discoveryv1.Endpoint{Addresses: ep.Addresses, Conditions: ep.Conditions, NodeName: ep.NodeName})
		}
		out = e
	case *corev1.Secret:
		out = x.DeepCopy()
	default:
		return in, nil
	}
	out.SetManagedFields(nil)
	return out, nil
}
