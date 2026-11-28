package l7

import (
	"sync"
	"time"

	laboratoryv1alpha1 "github.com/cybericebox/laboratory/api/laboratory/v1alpha1"
	"github.com/cybericebox/laboratory/internal/clientaddr"
)

// The surfaces a client address is seen on, as the activity fact names them.
const (
	surfaceWeb     = "web"
	surfaceConsole = "console"
)

// addressRefresh is how often the same (client, address, surface) is handed to the activity ring again: the platform keeps the first and
// the last time it was seen, so a long session shows up as a fact every few minutes, not one per request.
const addressRefresh = 5 * time.Minute

// maxSeenAddresses bounds the memory of the de-duplication; past it the oldest entries are dropped.
const maxSeenAddresses = 20000

// WithClientIPTrust sets who may name the client's address by a header (CLIENT_IP_TRUST, the same rules as the backend). A nil policy
// trusts no header: the address is the peer of the connection. The forwarding headers are stripped before the device whatever the policy says.
func (h *Handler) WithClientIPTrust(p *clientaddr.Policy) *Handler {
	h.trust = p
	return h
}

type seenKey struct{ namespace, lab, client, addr, surface string }

// addressSeen remembers when each (client, address, surface) was last handed to the activity ring.
type addressSeen struct {
	mu sync.Mutex
	at map[seenKey]time.Time
}

// due says whether k should be handed on now, and remembers it when so.
func (s *addressSeen) due(k seenKey, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.at == nil {
		s.at = map[seenKey]time.Time{}
	}
	if last, ok := s.at[k]; ok && now.Sub(last) < addressRefresh {
		return false
	}
	if len(s.at) >= maxSeenAddresses {
		// Make room: drop what is due again anyway, and if everything is fresh, the single oldest entry (never all of them: that would let
		// every client be handed on again at once).
		var oldest seenKey
		var oldestAt time.Time
		for key, t := range s.at {
			if now.Sub(t) >= addressRefresh {
				delete(s.at, key)
			} else if oldestAt.IsZero() || t.Before(oldestAt) {
				oldest, oldestAt = key, t
			}
		}
		if len(s.at) >= maxSeenAddresses {
			delete(s.at, oldest)
		}
	}
	s.at[k] = now
	return true
}

// noteAddress hands the public address a client came from to the activity ring of its group (nothing when activity reports are off or the peer
// had no public address). The fact says where the participant was seen from, on the web proxy or in a console; the platform stores it.
func (h *Handler) noteAddress(namespace, client, lab, addr, surface, sessionID string, now time.Time) {
	if h.activity == nil || addr == "" || client == "" {
		return
	}
	if !h.seen.due(seenKey{namespace, lab, client, addr, surface}, now) {
		return
	}
	ms := now.UnixMilli()
	h.activity.Add(namespace, laboratoryv1alpha1.ActivityEvent{Kind: laboratoryv1alpha1.ActivityClientAddress, AtMs: ms, LabName: lab, Client: client,
		ClientAddr: addr, Surface: surface, SessionID: sessionID, FirstSeenMs: ms, LastSeenMs: ms})
}
