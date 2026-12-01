//go:build linux

package reconciler

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/cybericebox/laboratory/internal/activity"
	"github.com/cybericebox/laboratory/internal/names"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/vpn"
	"github.com/cybericebox/laboratory/internal/vpn/flowacct"
)

// prepareFlowAccounting resumes the single ledger before any controller can
// replace surviving chains. Read/API failure leaves the startup gate closed.
func prepareFlowAccounting(ctx context.Context, mgr ctrl.Manager, cfg *vpn.Config, ipt *vpn.IPTablesManager, bootID string) (*flowacct.Reporter, *flowacct.Conntrack, error) {
	// With the nft forwarding there is no connection tracking to read: the totals and the attempts come from the counters of the pairs.
	var source *flowacct.Conntrack
	var dump flowacct.Source
	if cfg.Firewall != "nft" {
		source = flowacct.NewConntrack()
		dump = source
	}
	instance, _ := os.Hostname()
	if bootID == "" {
		if source != nil {
			source.Close()
		}
		return nil, nil, fmt.Errorf("current VPN boot is unknown")
	}
	reader, cached := mgr.GetAPIReader(), mgr.GetClient()
	collector := flowacct.New(dump, func() flowacct.Topology { return buildTopology(ctx, cached, cfg.Namespace) }, bootID, flowacct.DefaultPollEvery)
	reporter := &flowacct.Reporter{Reader: reader, Writer: cached, Namespace: cfg.Namespace, Instance: instance, Collector: collector, CounterReader: ipt, OnResume: ipt.RestoreCounterBindings, BeforeShutdown: ipt.Quiesce}
	if activity.Enabled() {
		// The per-address facts come from conntrack (iptables forwarding) or from the touch sets of the nft forwarding.
		collector.EnableTouches()
		hub := activity.New(cached, "vpn")
		hub.Reader = reader
		hub.OnError = func(err error) { ctrl.Log.WithName("activity").Error(err, "write activity report") }
		reporter.Activity = hub
	}
	reporter.OnPublish = func(ctx context.Context, report flowacct.Report) error {
		return publishAccessTotals(ctx, cached, cfg.Namespace, report)
	}
	if err := reporter.Resume(ctx); err != nil {
		if source != nil {
			source.Close()
		}
		return nil, nil, err
	}
	ipt.BeforeRetire = func(snapshot flowacct.CounterSnapshot) error { return reporter.Retire(ctx, snapshot) }
	ipt.AfterRetire = reporter.ForgetBindings
	return reporter, source, nil
}

func accessTotals(report flowacct.Report) map[string]vpn.TrafficCounter {
	totals := map[string]vpn.TrafficCounter{}
	for _, row := range report.Ledger {
		totals[vpn.AccessRule{ClientName: row.Subject, LabName: row.Lab, Action: vpn.AccessAllow}.Identifier()] = vpn.TrafficCounter{Packets: row.PacketsOut, Bytes: row.BytesOut}
	}
	return totals
}
func publishAccessTotals(ctx context.Context, c client.Client, namespace string, report flowacct.Report) error {
	policy := &laboratoryv1alpha1.LabGroupAccessPolicy{}
	err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: names.LabGroupAccessPolicyName}, policy)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	base := policy.DeepCopy()
	totals := accessTotals(report)
	for i := range policy.Status.Rules {
		row := &policy.Status.Rules[i]
		if row.Action != laboratoryv1alpha1.LabGroupAccessAllow {
			row.Packets = 0
			row.Bytes = 0
			continue
		}
		counter := totals[vpn.AccessRule{ClientName: row.ClientName, LabName: row.LabName, Action: vpn.AccessAllow}.Identifier()]
		row.Packets = counter.Packets
		row.Bytes = counter.Bytes
		row.CounterReset = report.Partial
	}
	return c.Status().Patch(ctx, policy, client.MergeFrom(base))
}

func buildTopology(ctx context.Context, c client.Client, namespace string) flowacct.Topology {
	topo := flowacct.Topology{Clients: map[netip.Addr]string{}}
	var clients laboratoryv1alpha1.LabGroupClientList
	if c.List(ctx, &clients, client.InNamespace(namespace)) == nil {
		for i := range clients.Items {
			if addr, ok := parseAddr(clients.Items[i].Status.AssignedIP); ok {
				topo.Clients[addr] = clients.Items[i].Name
			}
		}
	}
	var legs laboratoryv1alpha1.LabVPNList
	if c.List(ctx, &legs, client.InNamespace(namespace)) == nil {
		var labs laboratoryv1alpha1.LabList
		cidrs := map[string]string{}
		if c.List(ctx, &labs, client.InNamespace(namespace)) == nil {
			for i := range labs.Items {
				for _, g := range labs.Items[i].Status.Gateways {
					cidrs[labs.Items[i].Name+"/"+g.Name] = g.CIDR
				}
			}
		}
		// One network per VPN gateway of a lab; the traffic of a client to any of them counts as access to the lab.
		for _, leg := range legs.Items {
			prefix, err := netip.ParsePrefix(cidrs[leg.Spec.LabName+"/"+leg.Spec.Device])
			if err != nil {
				continue
			}
			topo.Labs = append(topo.Labs, flowacct.LabNet{Name: leg.Spec.LabName, Prefix: prefix, Index: uint16(leg.Spec.NetworkIndex)})
		}
	}
	return topo
}

// parseAddr accepts "10.8.0.5" and "10.8.0.5/32".
func parseAddr(value string) (netip.Addr, bool) {
	value, _, _ = strings.Cut(value, "/")
	addr, err := netip.ParseAddr(value)
	return addr, err == nil
}

// statelessRevoker is the revoker of the nft forwarding: nothing is tracked, a revoked pair stops with its next packet because its
// element left the set, so there is nothing to close.
type statelessRevoker struct{}

func (statelessRevoker) Revoke([]string, []vpn.AccessRule, ...[]string) (int, error) { return 0, nil }

func accessRevokerFor(cfg *vpn.Config) accessRevoker {
	if cfg.Firewall == "nft" {
		return statelessRevoker{}
	}
	return vpn.NewConntrackRevoker()
}
