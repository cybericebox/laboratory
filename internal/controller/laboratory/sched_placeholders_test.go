package laboratory

import (
	"testing"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
)

// lead is a reservation whose window opens soon: it holds its room, is not active.
func lead(tenant string, used, amt amount, held map[string]amount) reservationUsage {
	return reservationUsage{used: used, amount: amt, tenant: tenant, holding: true, held: held}
}

// The room of a reservation comes from its bound placeholders first, wherever the simulation would have put it: the emptiest node
// would be n1, the placeholders are on n2.
func TestWithholdTakesBoundPlaceholdersFirst(t *testing.T) {
	nodes := []nodeRoom{room("n1", 4000, 8*gi), room("n2", 4000, 6*gi)}
	usage := map[string]reservationUsage{"r1": lead("t1", amount{}, amount{cpu: 2000, mem: 4 * gi}, map[string]amount{"n2": {cpu: 1000, mem: 2 * gi}})}
	plan := planSchedule(nil, 10, false, &fakeEnv{nodes: nodes, empty: nodes, fair: fairness{usage: usage}})
	w := plan.withheld["r1"]
	if w["n2"] != (amount{cpu: 1000, mem: 2 * gi}) || w["n1"] != (amount{cpu: 1000, mem: 2 * gi}) {
		t.Fatalf("withheld = %+v, want the placeholders' room on n2 and the rest on n1", w)
	}
}

// What the placeholders hold beyond the unused part (rounding, a smaller reservation) is no one's: it comes off the room of the
// others, and is not withheld.
func TestPlaceholderStraysAreNotOffered(t *testing.T) {
	nodes := []nodeRoom{room("n1", 4000, 4*gi)}
	usage := map[string]reservationUsage{"r1": lead("t1", amount{cpu: 1500, mem: 3 * gi}, amount{cpu: 2000, mem: 4 * gi}, map[string]amount{"n1": {cpu: 1000, mem: 2 * gi}})}
	u := under("u", "", "t2", 1, gi, "p1", "p2")
	plan := planSchedule([]*schedObject{u}, 10, false, &fakeEnv{nodes: nodes, empty: nodes, fair: fairness{usage: usage}})
	// unused is 500m/1Gi: that much is withheld, the other 1Gi of the placeholders is stray: 4Gi - 1Gi - 1Gi = 2Gi for the lab
	if w := plan.withheld["r1"]["n1"]; w != (amount{cpu: 500, mem: gi}) {
		t.Fatalf("withheld = %+v", plan.withheld["r1"])
	}
	wantDispatch(t, plan, "u/p1", "u/p2")
	three := under("u", "", "t2", 1, gi, "p1", "p2", "p3")
	wantDispatch(t, planSchedule([]*schedObject{three}, 10, false, &fakeEnv{nodes: nodes, empty: nodes, fair: fairness{usage: usage}}))
}

// Holding keeps the others off the room before the window, but the gang of the reservation itself is not admitted (NotActive) and
// no shortfall is raised: nothing is evicted a lead early. The same reservation active, with no room, has a shortfall.
func TestHoldingKeepsRoomWithoutShortfall(t *testing.T) {
	nodes := []nodeRoom{room("n1", 2000, 4*gi)}
	amt := amount{cpu: 3000, mem: 6 * gi}
	mine := under("a", "r1", "t1", 1, gi, "p1")
	other := under("o", "", "t2", 2, gi, "p1")
	usage := map[string]reservationUsage{"r1": lead("t1", amount{}, amt, nil)}
	plan := planSchedule([]*schedObject{mine, other}, 10, false, &fakeEnv{nodes: nodes, empty: nodes, fair: fairness{usage: usage}})
	reasonOf(t, plan, "lab/a", laboratoryv1alpha1.WaitReservationNotActive)
	wantDispatch(t, plan) // everything of the node is held for r1
	if len(plan.shortfall) != 0 {
		t.Fatalf("shortfall = %+v, want none while only holding", plan.shortfall)
	}
	usage["r1"] = open("t1", amount{}, amt)
	plan = planSchedule([]*schedObject{other}, 10, false, &fakeEnv{nodes: nodes, empty: nodes, fair: fairness{usage: usage}})
	if len(plan.shortfall) == 0 {
		t.Fatal("an active reservation without room has a shortfall")
	}
}

// A gang of a reservation is recorded with the nodes it was placed on, and what the reservation has taken, for the release of its
// placeholders.
func TestPlanRecordsReleases(t *testing.T) {
	nodes := []nodeRoom{room("n1", 4000, 8*gi), room("n2", 4000, 8*gi)}
	usage := map[string]reservationUsage{"r1": open("t1", amount{}, amount{cpu: 2000, mem: 4 * gi})}
	u := usage["r1"]
	u.held = map[string]amount{"n2": {cpu: 2000, mem: 4 * gi}}
	usage["r1"] = u
	a := under("a", "r1", "t1", 1, gi, "p1", "p2")
	plan := planSchedule([]*schedObject{a}, 10, false, &fakeEnv{nodes: nodes, empty: nodes, fair: fairness{usage: usage}})
	wantDispatch(t, plan, "a/p1", "a/p2")
	if len(plan.releases) != 1 || plan.releases[0].reservation != "r1" || plan.releases[0].at["n2"] != (amount{cpu: 200, mem: 2 * gi}) || plan.releases[0].at["n1"] != (amount{}) {
		t.Fatalf("releases = %+v, want the gang on n2, where the placeholders are", plan.releases)
	}
	if plan.taken["r1"] != (amount{cpu: 200, mem: 2 * gi}) {
		t.Fatalf("taken = %+v", plan.taken)
	}
}

// A remainder of an admitted gang of another reservation (or of none) is not placed on room the placeholders of a reservation hold.
func TestRemainderAvoidsOthersPlaceholders(t *testing.T) {
	nodes := []nodeRoom{room("n1", 2000, 2*gi), room("n2", 2000, 2*gi)}
	usage := map[string]reservationUsage{"r1": lead("t1", amount{}, amount{cpu: 2000, mem: 2 * gi}, map[string]amount{"n1": {cpu: 2000, mem: 2 * gi}})}
	started := under("s", "", "t2", 1, gi, "p1", "p2")
	started.pods[0].state = laboratoryv1alpha1.PodStarted
	env := &fakeEnv{nodes: nodes, empty: nodes, fair: fairness{usage: usage}}
	plan := planSchedule([]*schedObject{started}, 10, false, env)
	wantDispatch(t, plan, "s/p2")
	if l := plan.left; l[0].Memory != 2*gi || l[1].Memory != gi {
		t.Fatalf("left = %+v: the remainder belongs on n2, n1 is held", l)
	}
}
