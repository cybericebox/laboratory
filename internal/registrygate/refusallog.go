package registrygate

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// refusalEvery is how often the same refusal is written to the journal: a kubelet asks again every few seconds and a pod in back-off would
// otherwise fill the log. The counters (registry_gate_cache_refusals_total, upstream_checks_total, decisions_total) count every one.
const refusalEvery = time.Minute

// refusalMaxKeys bounds what the limiter remembers; when it is full it forgets everything (a repeated line is better than a growing map).
const refusalMaxKeys = 2000

// onceEvery lets one key through at most every refusalEvery.
type onceEvery struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (l *onceEvery) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil || len(l.seen) >= refusalMaxKeys {
		l.seen = map[string]time.Time{}
	}
	if at, ok := l.seen[key]; ok && now.Sub(at) < refusalEvery {
		return false
	}
	l.seen[key] = now
	return true
}

// logRefusal writes why the cache refused a request, once a minute per (reason, node, reference). It carries what the path already shows
// (the tenant segment, the registry, the repository, the reference, the node) and the extra pairs of the caller; never a credential, a
// token, a hash or an Authorization header. node is "" for the agent. o is nil when the path did not parse.
func (c *Cache) logRefusal(reason string, o *objectRef, node string, kv ...any) {
	if c.Journal == nil {
		return
	}
	fields := []any{"reason", reason, "node", node}
	key := reason + "|" + node
	if o != nil {
		fields = append(fields, "segment", o.Tenant, "registry", o.Registry, "repository", o.Repo, "kind", o.Kind, "reference", o.Ref)
		key += "|" + o.Tenant + "|" + o.Registry + "|" + o.Repo + "|" + o.Kind + "|" + o.Ref
	}
	if !c.refusalSeen.allow(key, time.Now()) {
		return
	}
	c.Journal("cache request refused", append(fields, kv...)...)
}

// noteUpstream says what an upstream registry answered to a proof that was not an allow: the status of the HEAD, or that the token endpoint
// refused the credentials. anonymous tells that the request carried no credential at all.
func (u *Upstream) noteUpstream(reg Registry, o Object, anonymous bool, what string, status int) {
	if u.Note == nil {
		return
	}
	key := reg.Name + "|" + o.Repo + "|" + o.Kind + "|" + o.Ref + "|" + what + "|" + fmt.Sprint(status) + "|" + fmt.Sprint(anonymous)
	if !u.noteSeen.allow(key, time.Now()) {
		return
	}
	u.Note("upstream registry did not allow the proof", "registry", strings.TrimSpace(reg.Name), "repository", o.Repo, "kind", o.Kind,
		"reference", o.Ref, "answer", what, "status", status, "anonymous", anonymous)
}
