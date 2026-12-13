package oauth

import (
	"sync"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
)

type cimdCacheEntry struct {
	client  *store.OAuthClient
	expires time.Time
}

// cimdCache is a process-local TTL cache for successfully validated CIMD
// clients. Errors and malformed documents are never stored.
type cimdCache struct {
	mu      sync.Mutex
	entries map[string]cimdCacheEntry
	ttl     time.Duration
	max     int
	clock   func() time.Time
}

func newCIMDCache(ttl time.Duration, clock func() time.Time) *cimdCache {
	if ttl <= 0 {
		ttl = defaultCIMDCacheTTL
	}
	if clock == nil {
		clock = time.Now
	}
	return &cimdCache{
		entries: make(map[string]cimdCacheEntry),
		ttl:     ttl,
		max:     maxCIMDCacheEntries,
		clock:   clock,
	}
}

func (c *cimdCache) get(clientID string) *store.OAuthClient {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[clientID]
	if !ok {
		return nil
	}
	if !ent.expires.After(c.clock().UTC()) {
		delete(c.entries, clientID)
		return nil
	}
	return cloneOAuthClient(ent.client)
}

func (c *cimdCache) put(clientID string, client *store.OAuthClient) {
	if c == nil || client == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= c.max {
		// Drop one arbitrary expired or oldest-ish entry (KISS: clear all expired first).
		now := c.clock().UTC()
		for k, ent := range c.entries {
			if !ent.expires.After(now) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.max {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	c.entries[clientID] = cimdCacheEntry{
		client:  cloneOAuthClient(client),
		expires: c.clock().UTC().Add(c.ttl),
	}
}

func cloneOAuthClient(c *store.OAuthClient) *store.OAuthClient {
	if c == nil {
		return nil
	}
	out := *c
	out.RedirectURIs = append([]string(nil), c.RedirectURIs...)
	out.GrantTypes = append([]string(nil), c.GrantTypes...)
	out.ResponseTypes = append([]string(nil), c.ResponseTypes...)
	return &out
}
