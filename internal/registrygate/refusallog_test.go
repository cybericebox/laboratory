package registrygate

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type journalLines struct {
	mu    sync.Mutex
	lines []string
}

func (j *journalLines) add(msg string, kv ...any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.lines = append(j.lines, msg+" "+fmt.Sprint(kv...))
}

func (j *journalLines) all() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return strings.Join(j.lines, "\n")
}

func (j *journalLines) count(sub string) int {
	j.mu.Lock()
	defer j.mu.Unlock()
	n := 0
	for _, l := range j.lines {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

// A refusal says why: the reason, whether the image was asked for without a credential, the answer of the registry. The wrong password and the
// tenant credentials are in no line, and a repeated refusal is one line a minute.
func TestRefusalIsJournaledWithItsReasonAndNoCredential(t *testing.T) {
	r := newRig(t)
	j := &journalLines{}
	r.cache.Journal, r.cache.Up.Note = j.add, j.add
	layer := []byte("L")
	ld := r.up.put("org/private", "blobs", layer)
	cfg := r.up.put("org/private", "blobs", []byte("{}"))
	md := r.up.put("org/private", "manifests", manifestBody(cfg, ld))

	for i := 0; i < 3; i++ {
		if code, _, _ := r.pull("GET", mpath("org/private", md), "t9~alice", "wrong-password-xyz", nil); code != 403 {
			t.Fatalf("a wrong password: %d", code)
		}
	}
	out := j.all()
	if !strings.Contains(out, "cache request refused") || !strings.Contains(out, "denied") || !strings.Contains(out, "org/private") {
		t.Fatalf("the refusal is not in the journal:\n%s", out)
	}
	if !strings.Contains(out, "upstream registry did not allow the proof") || !strings.Contains(out, "the token endpoint refused the credentials") {
		t.Fatalf("the answer of the registry is not in the journal:\n%s", out)
	}
	for _, secret := range []string{"wrong-password-xyz", "t9~alice", "pw"} {
		if strings.Contains(out, secret) {
			t.Fatalf("%q leaked into the journal:\n%s", secret, out)
		}
	}
	if n := j.count("cache request refused"); n != 1 {
		t.Fatalf("a repeated refusal is one line a minute, got %d:\n%s", n, out)
	}

	// an image asked for without a credential says so
	j2 := &journalLines{}
	r.cache.Journal, r.cache.Up.Note = j2.add, j2.add
	if code, _, _ := r.pull("GET", mpath("org/private", md), "", "", nil); code != 403 {
		t.Fatalf("anonymous: %d", code)
	}
	if out := j2.all(); !strings.Contains(out, "anonymoustrue") {
		t.Fatalf("an anonymous request must say so:\n%s", out)
	}
}

func TestOnceEveryLetsOneKeyThroughPerWindow(t *testing.T) {
	var l onceEvery
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	if !l.allow("a", now) || l.allow("a", now.Add(10*time.Second)) {
		t.Fatal("the second one inside the window must be held back")
	}
	if !l.allow("b", now) {
		t.Fatal("another key goes through")
	}
	if !l.allow("a", now.Add(61*time.Second)) {
		t.Fatal("after the window the key goes through again")
	}
	for i := 0; i < refusalMaxKeys+5; i++ {
		l.allow(fmt.Sprint("k", i), now)
	}
	if len(l.seen) > refusalMaxKeys {
		t.Fatalf("the limiter must stay bounded: %d", len(l.seen))
	}
}
