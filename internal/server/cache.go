package server

import (
	"container/list"
	"encoding/binary"
	"fmt"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/config"
	"github.com/elnx/pudns/internal/request"
)

const cacheEntryOverhead = 128

type cacheEntry struct {
	key         request.Key
	wire        []byte
	storedAt    time.Time
	expire      time.Time
	qtypeOffset int
	ttlOffsets  []int
	nxdomain    bool
	size        int64
}

type responseCache struct {
	mu              sync.RWMutex
	items           map[request.Key]*list.Element
	lru             *list.List
	maxTTL          time.Duration
	maxNCacheTTL    time.Duration
	maxSize         int64
	curSize         int64
	cleanupInterval time.Duration
	now             func() time.Time
}

func newResponseCache(settings config.CacheSettings, cleanupInterval time.Duration) *responseCache {
	c := &responseCache{
		items:           make(map[request.Key]*list.Element, 64),
		lru:             list.New(),
		maxTTL:          settings.MaxTTL,
		maxNCacheTTL:    settings.MaxNCacheTTL,
		maxSize:         settings.MaxSize,
		cleanupInterval: cleanupInterval,
		now:             time.Now,
	}
	if cleanupInterval > 0 {
		go c.janitor()
	}
	return c
}

func (c *responseCache) janitor() {
	ticker := time.NewTicker(c.cleanupInterval)
	defer ticker.Stop()
	for range ticker.C {
		now := c.now()
		c.mu.Lock()
		for _, el := range c.items {
			e := el.Value.(*cacheEntry)
			if !now.Before(e.expire) {
				c.removeElement(el)
			}
		}
		c.mu.Unlock()
	}
}

func (c *responseCache) removeElement(el *list.Element) {
	e := el.Value.(*cacheEntry)
	c.lru.Remove(el)
	delete(c.items, e.key)
	c.curSize -= e.size
}

func (c *responseCache) get(key request.Key) (cacheEntry, bool) {
	now := c.now()
	c.mu.RLock()
	el, ok := c.items[key]
	if !ok {
		c.mu.RUnlock()
		return cacheEntry{}, false
	}
	e := el.Value.(*cacheEntry)
	entry := *e
	c.mu.RUnlock()
	if !now.Before(entry.expire) {
		c.mu.Lock()
		if cur, ok := c.items[key]; ok && cur == el {
			c.removeElement(el)
		}
		c.mu.Unlock()
		return cacheEntry{}, false
	}
	return entry, true
}

func (c *responseCache) set(key request.Key, wire []byte, ttl time.Duration, nxdomain bool) {
	if ttl <= 0 || len(wire) == 0 {
		return
	}

	qtypeOffset, ttlOffsets, err := scanWire(wire)
	if err != nil {
		return
	}

	size := int64(len(wire) + len(key.Name) + len(ttlOffsets)*8 + cacheEntryOverhead)
	if c.maxSize > 0 && size > c.maxSize {
		return
	}

	now := c.now()
	e := &cacheEntry{
		key:         key,
		wire:        wire,
		storedAt:    now,
		expire:      now.Add(ttl),
		qtypeOffset: qtypeOffset,
		ttlOffsets:  ttlOffsets,
		nxdomain:    nxdomain,
		size:        size,
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if old, ok := c.items[key]; ok {
		c.removeElement(old)
	}
	el := c.lru.PushFront(e)
	c.items[key] = el
	c.curSize += size

	if c.maxSize > 0 {
		for c.curSize > c.maxSize && c.lru.Len() > 0 {
			c.removeElement(c.lru.Back())
		}
	}
}

func (c *responseCache) delete(key request.Key) {
	c.mu.Lock()
	if el, ok := c.items[key]; ok {
		c.removeElement(el)
	}
	c.mu.Unlock()
}

// scanWire locates the first question's QTYPE offset and the TTL field
// offsets of all non-OPT resource records in a packed DNS message.
func scanWire(pkt []byte) (qtypeOffset int, ttlOffsets []int, err error) {
	if len(pkt) < 12 {
		return -1, nil, fmt.Errorf("short dns message")
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	ns := int(binary.BigEndian.Uint16(pkt[8:10]))
	ar := int(binary.BigEndian.Uint16(pkt[10:12]))

	skipName := func(off int) (int, error) {
		for {
			if off >= len(pkt) {
				return 0, fmt.Errorf("truncated name")
			}
			l := int(pkt[off])
			if l == 0 {
				return off + 1, nil
			}
			if l&0xc0 == 0xc0 {
				if off+2 > len(pkt) {
					return 0, fmt.Errorf("truncated pointer")
				}
				return off + 2, nil
			}
			if l&0xc0 != 0 {
				return 0, fmt.Errorf("invalid label")
			}
			off += 1 + l
		}
	}

	off := 12
	qtypeOffset = -1
	for i := range qd {
		off, err = skipName(off)
		if err != nil {
			return -1, nil, err
		}
		if off+4 > len(pkt) {
			return -1, nil, fmt.Errorf("truncated question")
		}
		if i == 0 {
			qtypeOffset = off
		}
		off += 4
	}

	total := an + ns + ar
	for range total {
		off, err = skipName(off)
		if err != nil {
			return -1, nil, err
		}
		if off+10 > len(pkt) {
			return -1, nil, fmt.Errorf("truncated resource record")
		}
		rrtype := binary.BigEndian.Uint16(pkt[off : off+2])
		if rrtype != dns.TypeOPT {
			ttlOffsets = append(ttlOffsets, off+4)
		}
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10 + rdlen
		if off > len(pkt) {
			return -1, nil, fmt.Errorf("truncated rdata")
		}
	}

	return qtypeOffset, ttlOffsets, nil
}
