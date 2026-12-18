package server

import (
	"encoding/binary"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/config"
	"github.com/elnx/pudns/internal/request"
)

const (
	cacheEntryOverhead = 176
	maxCacheShards     = 256
	minShardBudget     = 256 << 10
	noQtypeOffset      = ^uint16(0)
	maxClockScan       = 64
)

// cacheEntry is an intrusive list node owned by a single cache shard.
// Times are stored as Unix seconds because DNS TTL resolution is seconds.
type cacheEntry struct {
	prev        *cacheEntry
	next        *cacheEntry
	key         request.Key
	wire        []byte
	ttlOffsets  []uint16
	storedSec   int64
	expireSec   int64
	size        int32
	accessed    uint32 // accessed is manipulated atomically
	qtypeOffset uint16
	nxdomain    bool
}

type cacheShard struct {
	mu      sync.RWMutex
	items   map[request.Key]*cacheEntry
	head    *cacheEntry
	tail    *cacheEntry
	hand    *cacheEntry
	curSize int64
	maxSize int64
}

type responseCache struct {
	shards          []cacheShard
	maxTTL          time.Duration
	maxNCacheTTL    time.Duration
	maxSize         int64
	cleanupInterval time.Duration
	now             func() time.Time
}

func newResponseCache(settings config.CacheSettings, cleanupInterval time.Duration) *responseCache {
	shardCount := cacheShardCount(settings.MaxSize)
	shardBudget := int64(0)
	if settings.MaxSize > 0 {
		shardBudget = settings.MaxSize / int64(shardCount)
	}
	c := &responseCache{
		shards:          make([]cacheShard, shardCount),
		maxTTL:          settings.MaxTTL,
		maxNCacheTTL:    settings.MaxNCacheTTL,
		maxSize:         settings.MaxSize,
		cleanupInterval: cleanupInterval,
		now:             time.Now,
	}
	for i := range c.shards {
		c.shards[i].maxSize = shardBudget
	}
	if cleanupInterval > 0 {
		go c.janitor()
	}
	return c
}

// cacheShardCount picks a power-of-two shard count whose per-shard budget is
// at least minShardBudget. Tiny max_size budgets stay single-sharded so their
// exact eviction behavior is preserved.
func cacheShardCount(maxSize int64) int {
	if maxSize <= 0 {
		return maxCacheShards
	}
	n := maxSize / minShardBudget
	if n < 1 {
		return 1
	}
	if n >= maxCacheShards {
		return maxCacheShards
	}
	p := 1
	for p*2 <= int(n) {
		p *= 2
	}
	return p
}

func cacheHash(name string, qclass uint16) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	for i := range len(name) {
		h ^= uint64(name[i])
		h *= prime64
	}
	h ^= uint64(qclass)
	h *= prime64
	h ^= uint64(qclass >> 8)
	h *= prime64
	return h
}

// shardFor hashes Name and Qclass only so exact, NODATA and NXDOMAIN keys for
// the same name/class always map to the same shard.
func (c *responseCache) shardFor(key request.Key) *cacheShard {
	idx := cacheHash(key.Name, key.Qclass) & uint64(len(c.shards)-1)
	return &c.shards[idx]
}

func (c *responseCache) janitor() {
	ticker := time.NewTicker(c.cleanupInterval)
	defer ticker.Stop()
	for range ticker.C {
		c.cleanupExpired(c.now())
	}
}

func (c *responseCache) cleanupExpired(now time.Time) {
	nowSec := now.Unix()
	for i := range c.shards {
		sh := &c.shards[i]
		sh.mu.Lock()
		for e := sh.tail; e != nil; {
			prev := e.prev
			if nowSec >= e.expireSec {
				sh.removeLocked(e)
			}
			e = prev
		}
		sh.mu.Unlock()
	}
}

func (sh *cacheShard) insertFrontLocked(e *cacheEntry) {
	e.prev = nil
	e.next = sh.head
	if sh.head != nil {
		sh.head.prev = e
	} else {
		sh.tail = e
		sh.hand = e
	}
	sh.head = e
	if sh.items == nil {
		sh.items = make(map[request.Key]*cacheEntry)
	}
	sh.items[e.key] = e
	sh.curSize += int64(e.size)
}

func (sh *cacheShard) removeLocked(e *cacheEntry) {
	if sh.hand == e {
		if e.prev != nil {
			sh.hand = e.prev
		} else if sh.tail != e {
			sh.hand = sh.tail
		} else {
			sh.hand = nil
		}
	}
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		sh.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		sh.tail = e.prev
	}
	e.prev = nil
	e.next = nil
	delete(sh.items, e.key)
	sh.curSize -= int64(e.size)
	if sh.head == nil {
		sh.hand = nil
	}
}

// evictLocked applies CLOCK/second-chance eviction from the hand, which
// traverses oldest to newest and wraps from head to tail. Expired entries are
// removed immediately; accessed entries just lose their bit and hand advances
// without moving them. The hand scan is capped so a full shard with many
// recently accessed entries cannot hold the write lock for an unbounded time.
func (sh *cacheShard) evictLocked(nowSec int64) {
	if sh.maxSize <= 0 {
		return
	}
	scanned := 0
	for sh.curSize > sh.maxSize && sh.tail != nil {
		e := sh.hand
		if e == nil {
			e = sh.tail
			sh.hand = e
		}
		if nowSec >= e.expireSec {
			sh.removeLocked(e)
			continue
		}
		if scanned < maxClockScan && atomic.SwapUint32(&e.accessed, 0) != 0 {
			sh.hand = e.prev
			if sh.hand == nil {
				sh.hand = sh.tail
			}
			scanned++
			continue
		}
		sh.removeLocked(e)
	}
}

func markAccessed(e *cacheEntry) {
	if atomic.LoadUint32(&e.accessed) == 0 {
		atomic.StoreUint32(&e.accessed, 1)
	}
}

func snapshotEntry(e *cacheEntry) cacheEntry {
	return cacheEntry{
		key:         e.key,
		wire:        e.wire,
		ttlOffsets:  e.ttlOffsets,
		storedSec:   e.storedSec,
		expireSec:   e.expireSec,
		size:        e.size,
		accessed:    atomic.LoadUint32(&e.accessed),
		qtypeOffset: e.qtypeOffset,
		nxdomain:    e.nxdomain,
	}
}

// get performs an exact-key lookup using the current time.
func (c *responseCache) get(key request.Key) (cacheEntry, bool) {
	return c.getAt(key, c.now())
}

// getAt performs an exact-key lookup at now.
func (c *responseCache) getAt(key request.Key, now time.Time) (cacheEntry, bool) {
	nowSec := now.Unix()
	sh := c.shardFor(key)
	sh.mu.RLock()
	e := sh.items[key]
	if e == nil {
		sh.mu.RUnlock()
		return cacheEntry{}, false
	}
	if nowSec < e.expireSec {
		markAccessed(e)
		entry := snapshotEntry(e)
		sh.mu.RUnlock()
		return entry, true
	}
	sh.mu.RUnlock()
	return c.getExactSlow(key, nowSec)
}

func (c *responseCache) getExactSlow(key request.Key, nowSec int64) (cacheEntry, bool) {
	sh := c.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e := sh.items[key]
	if e == nil {
		return cacheEntry{}, false
	}
	if nowSec >= e.expireSec {
		sh.removeLocked(e)
		return cacheEntry{}, false
	}
	markAccessed(e)
	return snapshotEntry(e), true
}

// lookup checks the exact key and then its NXDOMAIN key under one shard read
// lock. Expired entries take a write-lock upgrade path that removes them and
// re-evaluates both keys.
func (c *responseCache) lookup(key request.Key, now time.Time) (cacheEntry, bool) {
	nowSec := now.Unix()
	sh := c.shardFor(key)
	sh.mu.RLock()
	e := sh.items[key]
	if e == nil && key.HasQuestion && !key.NXDomain {
		e = sh.items[key.AsNXDomain()]
	}
	if e == nil {
		sh.mu.RUnlock()
		return cacheEntry{}, false
	}
	if nowSec < e.expireSec {
		markAccessed(e)
		entry := snapshotEntry(e)
		sh.mu.RUnlock()
		return entry, true
	}
	sh.mu.RUnlock()
	return c.lookupSlow(key, nowSec)
}

func (c *responseCache) lookupSlow(key request.Key, nowSec int64) (cacheEntry, bool) {
	sh := c.shardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	e := sh.items[key]
	if e != nil && nowSec >= e.expireSec {
		sh.removeLocked(e)
		e = nil
	}
	if e == nil && key.HasQuestion && !key.NXDomain {
		nx := sh.items[key.AsNXDomain()]
		if nx != nil && nowSec >= nx.expireSec {
			sh.removeLocked(nx)
			nx = nil
		}
		e = nx
	}
	if e == nil {
		return cacheEntry{}, false
	}
	markAccessed(e)
	return snapshotEntry(e), true
}

func (c *responseCache) set(key request.Key, wire []byte, ttl time.Duration, nxdomain bool) {
	c.setAt(key, wire, ttl, nxdomain, c.now())
}

func (c *responseCache) setAt(key request.Key, wire []byte, ttl time.Duration, nxdomain bool, now time.Time) {
	if ttl <= 0 || len(wire) == 0 {
		return
	}
	qtypeOffset, ttlOffsets, err := scanWire(wire)
	if err != nil {
		return
	}

	size := int64(len(wire) + len(key.Name) + len(ttlOffsets)*2 + cacheEntryOverhead)
	if c.maxSize > 0 && size > c.maxSize {
		return
	}
	if size > math.MaxInt32 {
		return
	}

	ttlSec := int64(ttl / time.Second)
	if ttl%time.Second != 0 {
		ttlSec++
	}
	nowSec := now.Unix()
	qto := noQtypeOffset
	if qtypeOffset >= 0 {
		qto = uint16(qtypeOffset)
	}
	e := &cacheEntry{
		key:         key,
		wire:        wire,
		ttlOffsets:  ttlOffsets,
		storedSec:   nowSec,
		expireSec:   nowSec + ttlSec,
		size:        int32(size),
		accessed:    1,
		qtypeOffset: qto,
		nxdomain:    nxdomain,
	}

	sh := c.shardFor(key)
	sh.mu.Lock()
	if sh.maxSize > 0 && int64(e.size) > sh.maxSize {
		sh.mu.Unlock()
		return
	}
	if old := sh.items[key]; old != nil {
		sh.removeLocked(old)
	}
	sh.insertFrontLocked(e)
	sh.evictLocked(nowSec)
	sh.mu.Unlock()
}

func (c *responseCache) delete(key request.Key) {
	sh := c.shardFor(key)
	sh.mu.Lock()
	if e := sh.items[key]; e != nil {
		sh.removeLocked(e)
	}
	sh.mu.Unlock()
}

// scanWire locates the first question's QTYPE offset and the TTL field
// offsets of all non-OPT resource records in a packed DNS message.
func scanWire(pkt []byte) (qtypeOffset int, ttlOffsets []uint16, err error) {
	if len(pkt) < 12 {
		return -1, nil, fmt.Errorf("short dns message")
	}
	if len(pkt) > math.MaxUint16 {
		return -1, nil, fmt.Errorf("dns message too large")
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
	hint := total
	if remaining := len(pkt) - off; remaining/11 < hint {
		hint = remaining / 11
	}
	if hint > 0 {
		ttlOffsets = make([]uint16, 0, hint)
	}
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
			ttlOffsets = append(ttlOffsets, uint16(off+4))
		}
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10 + rdlen
		if off > len(pkt) {
			return -1, nil, fmt.Errorf("truncated rdata")
		}
	}

	return qtypeOffset, ttlOffsets, nil
}
