package server

import (
	"strings"
	"sync"
	"time"

	"github.com/miravuong/tripwire/rotation"
)

const eventCacheTTL = 24 * time.Hour

// eventCache remembers recently handled events so that a retry, or the push and
// pull_request runs of one commit, does not alert and rotate twice. It lives in
// memory and therefore only covers a single replica.
type eventCache struct {
	mu   sync.Mutex
	ttl  time.Duration
	seen map[string]time.Time
}

func newEventCache(ttl time.Duration) *eventCache {
	return &eventCache{ttl: ttl, seen: make(map[string]time.Time)}
}

// claim reports whether key is new, and records it if so.
func (c *eventCache) claim(key string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	for k, at := range c.seen {
		if now.Sub(at) >= c.ttl {
			delete(c.seen, k)
		}
	}
	if _, ok := c.seen[key]; ok {
		return false
	}
	c.seen[key] = now
	return true
}

// release forgets key so the event can be sent again.
func (c *eventCache) release(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.seen, key)
}

func eventKey(e rotation.DetectionEvent) string {
	return strings.Join([]string{e.Repository, e.CommitSHA, e.Rule, e.FilePath, e.AccessKeyID}, "\x00")
}
