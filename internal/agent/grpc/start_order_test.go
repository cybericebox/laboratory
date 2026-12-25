package grpc

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/pkg/agent/client"
	"github.com/cybericebox/laboratory/pkg/agent/protobuf"
)

// A lab with a start order is created and the order passes through; a cycle is refused with START_ORDER_INVALID; the feature is told.
func TestCreateLabsChecksTheStartOrder(t *testing.T) {
	h, _ := contractHandler(t, testFeatures)
	order := func(first, second []string) func(*laboratoryv1alpha1.LabSpec) {
		return func(s *laboratoryv1alpha1.LabSpec) { s.Devices[0].StartAfter, s.Devices[1].StartAfter = first, second }
	}
	wantStates(t, createContractLab(t, h, &protobuf.LabVariant{SpecJson: contractSpecJSON(t, order(nil, []string{"db"}), "db", "web")}, &protobuf.LabItem{}), nil, stCreated)

	_, err := h.CreateLabs(context.Background(), &protobuf.CreateLabsRequest{
		Variants: []*protobuf.LabVariant{{VariantId: "v", SpecJson: contractSpecJSON(t, order([]string{"web"}, []string{"db"}), "db", "web")}},
		Items:    []*protobuf.LabItem{{LabGroup: "team-lab", Name: "c1", VariantId: "v"}},
	})
	st := status.Convert(err)
	if st.Code() != codes.InvalidArgument || !strings.Contains(st.Message(), "cycle: db -> web -> db") {
		t.Fatalf("got %v", err)
	}
	info, ok := st.Details()[0].(*errdetails.ErrorInfo)
	if !ok || info.GetReason() != client.ReasonStartOrderInvalid {
		t.Fatalf("details %v", st.Details())
	}
	f, err := h.GetFeatures(context.Background(), &protobuf.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if !f.GetStartOrder().GetEnabled() || f.GetStartOrder().GetMaxDependencies() != 8 {
		t.Fatalf("start_order = %v", f.GetStartOrder())
	}
}

// Whom a device waits for and whose failure stopped it reach the caller.
func TestLabStatusCarriesTheStartOrder(t *testing.T) {
	lab := &laboratoryv1alpha1.Lab{}
	lab.Status.Devices = []laboratoryv1alpha1.DeviceRef{{Name: "web", WaitingFor: []string{"db"}}}
	if got := labToProto(lab).GetStatus().GetDevices()[0].GetWaitingFor(); len(got) != 1 || got[0] != "db" {
		t.Fatalf("waiting_for = %v", got)
	}
	s := podScheduleToProto(&laboratoryv1alpha1.PodSchedule{State: laboratoryv1alpha1.PodFailed,
		Failure: &laboratoryv1alpha1.PodFailure{Reason: laboratoryv1alpha1.FailureDependency, Dependency: "db"}})
	if s.GetFailure().GetDependency() != "db" {
		t.Fatalf("failure = %v", s.GetFailure())
	}
}
