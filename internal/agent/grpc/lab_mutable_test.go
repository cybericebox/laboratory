package grpc

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	devnames "github.com/cybericebox/laboratory/internal/devices"
	"github.com/cybericebox/laboratory/internal/names"
	"github.com/cybericebox/laboratory/pkg/agent/protobuf"
)

func fragmentJSON(t *testing.T, devices []laboratoryv1alpha1.DeviceTemplate, conns ...laboratoryv1alpha1.ConnectionTemplate) []byte {
	t.Helper()
	raw, err := json.Marshal(laboratoryv1alpha1.LabSpec{Devices: devices, Connections: conns})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func container(name, image string) laboratoryv1alpha1.DeviceTemplate {
	return laboratoryv1alpha1.DeviceTemplate{Name: name, Type: laboratoryv1alpha1.DeviceTypeContainer, Image: image}
}

func devRef(group, lab, device string) *protobuf.ItemRef {
	return &protobuf.ItemRef{LabGroup: group, Lab: lab, Name: device}
}

func mutableLab(t *testing.T) (*Handler, context.Context) {
	t.Helper()
	h, k8s := newTestHandler(t)
	ctx := context.Background()
	readyGroup(t, h, k8s, "team", "team", nil)
	res, err := h.CreateLabs(ctx, &protobuf.CreateLabsRequest{
		Variants: []*protobuf.LabVariant{{VariantId: "v", SpecJson: specJSON("web", "db")}},
		Items:    []*protobuf.LabItem{{LabGroup: "team", Name: "lab1", VariantId: "v"}},
	})
	wantStates(t, res, err, stCreated)
	return h, ctx
}

func labOf(t *testing.T, h *Handler, name string) *laboratoryv1alpha1.Lab {
	t.Helper()
	l, err := h.cs.LaboratoryV1alpha1().Labs("team").Get(context.Background(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func templateOf(l *laboratoryv1alpha1.Lab, device string) *laboratoryv1alpha1.DeviceTemplate {
	for i := range l.Spec.Devices {
		if l.Spec.Devices[i].Name == device {
			return &l.Spec.Devices[i]
		}
	}
	return nil
}

func TestAddDevices(t *testing.T) {
	h, ctx := mutableLab(t)
	before := labOf(t, h, "lab1")

	add := &protobuf.AddDevicesRequest{Items: []*protobuf.LabDevicesItem{{
		LabGroup: "team", Lab: "lab1",
		SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{container("cache", "redis:7")}),
		Env:      []*protobuf.DeviceEnv{envOf("cache", "FLAG", "ICE{x}")},
	}}}
	res, err := h.AddDevices(ctx, add)
	wantStates(t, res, err, stUpdated)
	if res.Results[0].Ref.GetLabGroup() != "team" || res.Results[0].Ref.GetName() != "lab1" {
		t.Errorf("result names the lab: %v", res.Results[0].Ref)
	}
	got := labOf(t, h, "lab1")
	if len(got.Spec.Devices) != 3 || templateOf(got, "cache") == nil || templateOf(got, "cache").Image != "redis:7" || templateOf(got, "web") == nil {
		t.Fatalf("devices: %+v", got.Spec.Devices)
	}
	if got.Annotations[names.AnnotationSpecHash] == before.Annotations[names.AnnotationSpecHash] || got.Annotations[names.AnnotationSpecHash] == "" {
		t.Error("the spec hash follows the spec")
	}
	if got.Annotations[names.AnnotationLabVariableAdmission] != "" {
		t.Error("the variable claim is released")
	}
	s, err := h.k8s.CoreV1().Secrets("team").Get(ctx, devnames.Name("lab1", "cache")+"-env", metav1.GetOptions{})
	if err != nil || string(s.Data["FLAG"]) != "ICE{x}" {
		t.Fatalf("env secret: %v %v", s, err)
	}

	// the same names again: refused, nothing changes
	res, err = h.AddDevices(ctx, add)
	wantStates(t, res, err, stFailed)
	if !strings.Contains(res.Results[0].Error, "cache") {
		t.Errorf("the refusal names the device: %q", res.Results[0].Error)
	}
	// a name that is a gateway, an unknown lab, an unknown group
	res, err = h.AddDevices(ctx, &protobuf.AddDevicesRequest{Items: []*protobuf.LabDevicesItem{
		{LabGroup: "team", Lab: "lab1", SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{container("entry", "nginx")})},
		{LabGroup: "team", Lab: "nolab", SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{container("x", "nginx")})},
		{LabGroup: "nogroup", Lab: "lab1", SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{container("x", "nginx")})},
	}})
	wantStates(t, res, err, stFailed, stNotFound, stNotFound)
	if n := len(labOf(t, h, "lab1").Spec.Devices); n != 3 {
		t.Fatalf("a refused addition changes nothing: %d devices", n)
	}
}

func TestAddDevicesRefusesWhatCreateRefuses(t *testing.T) {
	h, ctx := mutableLab(t)
	for name, item := range map[string]*protobuf.LabDevicesItem{
		"env on a device": {SpecJson: []byte(`{"devices":[{"name":"x","type":"container","image":"nginx","env":{"A":"b"}}]}`)},
		"a gateway":       {SpecJson: []byte(`{"gateways":[{"name":"g2","kind":"internet"}],"devices":[{"name":"x","type":"container","image":"nginx"}]}`)},
		"no devices":      {SpecJson: []byte(`{}`)},
		"unknown field":   {SpecJson: []byte(`{"devices":[{"name":"x","type":"container","image":"nginx","bogus":1}]}`)},
		"a bad name":      {SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{container("Bad_Name", "nginx")})},
		"env for nobody":  {SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{container("x", "nginx")}), Env: []*protobuf.DeviceEnv{envOf("y", "A", "b")}},
		"a profile off":   {SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{{Name: "x", Type: laboratoryv1alpha1.DeviceTypeContainer, Image: "nginx", Profile: laboratoryv1alpha1.DeviceProfileMicroVM}})},
		"a dangling link": {SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{container("x", "nginx")},
			laboratoryv1alpha1.ConnectionTemplate{Endpoints: []laboratoryv1alpha1.EndpointSpec{{Device: "x", Interface: "eth0"}, {Device: "ghost", Interface: "eth0"}}})},
	} {
		item.LabGroup, item.Lab = "team", "lab1"
		res, err := h.AddDevices(ctx, &protobuf.AddDevicesRequest{Items: []*protobuf.LabDevicesItem{item}})
		if err == nil && res.Results[0].State != stFailed {
			t.Errorf("%s: %v", name, res.Results[0])
		}
		if n := len(labOf(t, h, "lab1").Spec.Devices); n != 2 {
			t.Errorf("%s: the lab changed (%d devices)", name, n)
		}
	}
}

func TestRemoveDevices(t *testing.T) {
	h, ctx := mutableLab(t)
	// a device with a connection to another one: both are in the lab, the link is added with a new switch
	res, err := h.AddDevices(ctx, &protobuf.AddDevicesRequest{Items: []*protobuf.LabDevicesItem{{
		LabGroup: "team", Lab: "lab1",
		SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{container("cache", "redis:7")}),
		Env:      []*protobuf.DeviceEnv{envOf("cache", "A", "b")},
	}}})
	wantStates(t, res, err, stUpdated)

	res, err = h.RemoveDevices(ctx, &protobuf.DevicesRequest{Items: []*protobuf.ItemRef{devRef("team", "lab1", "cache"), devRef("team", "lab1", "ghost")}})
	wantStates(t, res, err, stUpdated, stNotFound)
	got := labOf(t, h, "lab1")
	if templateOf(got, "cache") != nil || len(got.Spec.Devices) != 2 {
		t.Fatalf("devices: %+v", got.Spec.Devices)
	}
	if _, err := h.k8s.CoreV1().Secrets("team").Get(ctx, devnames.Name("lab1", "cache")+"-env", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Errorf("the variables of a removed device go with it: %v", err)
	}
}

func TestReplaceDevices(t *testing.T) {
	h, ctx := mutableLab(t)
	res, err := h.ReplaceDevices(ctx, &protobuf.ReplaceDevicesRequest{Items: []*protobuf.LabDevicesItem{{
		LabGroup: "team", Lab: "lab1",
		SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{container("web", "nginx:2")}),
		Env:      []*protobuf.DeviceEnv{envOf("web", "MODE", "new")},
	}}})
	wantStates(t, res, err, stUpdated)
	got := labOf(t, h, "lab1")
	web := templateOf(got, "web")
	if web == nil || web.Image != "nginx:2" || web.Revision != 1 || len(got.Spec.Devices) != 2 {
		t.Fatalf("web: %+v devices %d", web, len(got.Spec.Devices))
	}
	if got.Spec.Devices[0].Name != "web" {
		t.Error("the order of the devices stays")
	}
	// again with the very same template: the revision moves, so the device is made again
	res, err = h.ReplaceDevices(ctx, &protobuf.ReplaceDevicesRequest{Items: []*protobuf.LabDevicesItem{{
		LabGroup: "team", Lab: "lab1", SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{container("web", "nginx:2")}),
	}}})
	wantStates(t, res, err, stUpdated)
	if templateOf(labOf(t, h, "lab1"), "web").Revision != 2 {
		t.Error("revision 2")
	}
	// not in the lab, and a replace never adds
	res, err = h.ReplaceDevices(ctx, &protobuf.ReplaceDevicesRequest{Items: []*protobuf.LabDevicesItem{{
		LabGroup: "team", Lab: "lab1", SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{container("new", "nginx")}),
	}}})
	wantStates(t, res, err, stNotFound)
	if len(labOf(t, h, "lab1").Spec.Devices) != 2 {
		t.Error("a replace never adds")
	}
	// the type stays
	res, err = h.ReplaceDevices(ctx, &protobuf.ReplaceDevicesRequest{Items: []*protobuf.LabDevicesItem{{
		LabGroup: "team", Lab: "lab1", SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{{Name: "web", Type: laboratoryv1alpha1.DeviceTypeHub}}),
	}}})
	wantStates(t, res, err, stFailed)
}

func TestStopAndStartDevices(t *testing.T) {
	h, ctx := mutableLab(t)
	req := &protobuf.DevicesRequest{Items: []*protobuf.ItemRef{devRef("team", "lab1", "web")}}
	res, err := h.StopDevices(ctx, req)
	wantStates(t, res, err, stUpdated)
	if !templateOf(labOf(t, h, "lab1"), "web").Stopped || templateOf(labOf(t, h, "lab1"), "db").Stopped {
		t.Fatal("web is stopped, db is not")
	}
	// idempotent: no write
	rv := labOf(t, h, "lab1").ResourceVersion
	res, err = h.StopDevices(ctx, req)
	wantStates(t, res, err, stUpdated)
	if labOf(t, h, "lab1").ResourceVersion != rv {
		t.Error("stopping a stopped device writes nothing")
	}
	res, err = h.StartDevices(ctx, req)
	wantStates(t, res, err, stUpdated)
	if templateOf(labOf(t, h, "lab1"), "web").Stopped {
		t.Fatal("web runs again")
	}
	res, err = h.StopDevices(ctx, &protobuf.DevicesRequest{Items: []*protobuf.ItemRef{devRef("team", "lab1", "ghost")}})
	wantStates(t, res, err, stNotFound)
}

// A tenant touches only its own labs: another tenant's group and lab are NotFound.
func TestMutableLabsAreTheTenantsOwn(t *testing.T) {
	h, _ := mutableLab(t)
	other := ctxWithCN("other")
	res, err := h.AddDevices(other, &protobuf.AddDevicesRequest{Items: []*protobuf.LabDevicesItem{{
		LabGroup: "team", Lab: "lab1", SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{container("x", "nginx")}),
	}}})
	wantStates(t, res, err, stNotFound)
	res, err = h.ReplaceDevices(other, &protobuf.ReplaceDevicesRequest{Items: []*protobuf.LabDevicesItem{{
		LabGroup: "team", Lab: "lab1", SpecJson: fragmentJSON(t, []laboratoryv1alpha1.DeviceTemplate{container("web", "evil")}),
	}}})
	wantStates(t, res, err, stNotFound)
	for _, call := range []func(context.Context, *protobuf.DevicesRequest) (*protobuf.BatchResult, error){h.RemoveDevices, h.StopDevices, h.StartDevices} {
		res, err = call(other, &protobuf.DevicesRequest{Items: []*protobuf.ItemRef{devRef("team", "lab1", "web")}})
		wantStates(t, res, err, stNotFound)
	}
	got := labOf(t, h, "lab1")
	if len(got.Spec.Devices) != 2 || templateOf(got, "web").Image != "nginx" || templateOf(got, "web").Stopped {
		t.Fatalf("the lab of another tenant was changed: %+v", got.Spec.Devices)
	}
}

func TestMutableLabRefusesAStoppedOrRetiredLab(t *testing.T) {
	h, ctx := mutableLab(t)
	l := labOf(t, h, "lab1")
	l.Annotations[names.AnnotationLifecycleRetirement] = "x"
	if _, err := h.cs.LaboratoryV1alpha1().Labs("team").Update(ctx, l, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	res, err := h.StopDevices(ctx, &protobuf.DevicesRequest{Items: []*protobuf.ItemRef{devRef("team", "lab1", "web")}})
	wantStates(t, res, err, stFailed)
	if !strings.Contains(res.Results[0].Error, "retired") {
		t.Errorf("error %q", res.Results[0].Error)
	}
}
