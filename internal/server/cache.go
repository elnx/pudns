package server

import (
	"sync"
	"time"

	"github.com/elnx/pudns/internal/request"
)

type cacheEntry struct {
	wire   []byte
	expire time.Time
}

type responseCache struct {
	mu                sync.RWMutex
	items             map[request.Key]cacheEntry
	defaultExpiration time.Duration
	cleanupInterval   time.Duration
}

func newResponseCache(defaultExpiration, cleanupInterval time.Duration) *responseCache {
	c := &responseCache{
		items:             make(map[request.Key]cacheEntry, 64),
		defaultExpiration: defaultExpiration,
		cleanupInterval:   cleanupInterval,
	}
	go c.janitor()
	return c
}

func (c *responseCache) janitor() {
	if c.cleanupInterval <= 0 {
		return
	}
	ticker := time.NewTicker(c.cleanupInterval)
	defer ticker.Stop()
	for now := range ticker.C {
		c.mu.Lock()
		for k, e := range c.items {
			if !e.expire.IsZero() && now.After(e.expire) {
				delete(c.items, k)
			}
		}
		c.mu.Unlock()
	}
}

func (c *responseCache) get(key request.Key) ([]byte, bool) {
	c.mu.RLock()
	e, ok := c.items[key]
	c.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if !e.expire.IsZero() && time.Now().After(e.expire) {
		return nil, false
	}
	return e.wire, true
}

func (c *responseCache) set(key request.Key, wire []byte, d time.Duration) {
	var expire time.Time
	if d == 0 {
		d = c.defaultExpiration
	}
	if d > 0 {
		expire = time.Now().Add(d)
	}
	c.mu.Lock()
	c.items[key] = cacheEntry{wire: wire, expire: expire}
	c.mu.Unlock()
}

func (c *responseCache) delete(key request.Key) {
	c.mu.Lock()
	delete(c.items, key)
	c.mu.Unlock()
}
