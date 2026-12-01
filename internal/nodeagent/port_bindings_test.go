package nodeagent

import "testing"

func TestPortBindingsFlushOnRebindAndOnReuse(t *testing.T) {
	var b portBindings
	if !b.changed(7, 100) {
		t.Fatal("a port not seen before is a new binding: flush")
	}
	b.set(7, 100)
	if b.changed(7, 100) {
		t.Fatal("the same port in the same VNI keeps its MACs (the 60 s resync must not flush them)")
	}
	if !b.changed(7, 200) {
		t.Fatal("a port rebound to another VNI must lose the MACs learned under the old one")
	}
	b.set(7, 200)
	if b.changed(7, 200) || !b.changed(7, 100) {
		t.Fatal("the new binding is the one that counts")
	}
}

func TestPortBindingsForgetMakesAReusedNumberNew(t *testing.T) {
	var b portBindings
	b.set(7, 100)
	// the port was deleted (purged, retired or unbound) and its number comes back for a port of the same VNI or another one
	b.forget(7)
	if !b.changed(7, 100) || !b.changed(7, 300) {
		t.Fatal("a reused number is a new binding whatever the VNI")
	}
	b.forget(99) // forgetting a number that was never bound is harmless
}
