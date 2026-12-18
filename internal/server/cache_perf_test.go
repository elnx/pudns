package server

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/config"
	"github.com/elnx/pudns/internal/request"
	"github.com/elnx/pudns/internal/upstream"
)

func testCacheWire(t *testing.T, name string, ttl uint32, answers int) ([]byte, request.Key) {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	m.Response = true
	for range answers {
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
			A:   net.IPv4(192, 0, 2, 1),
		})
	}
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire, request.KeyOf(m)
}

func testCacheEntrySize(t *testing.T, key request.Key, wire []byte) int64 {
	t.Helper()
	_, offsets, err := scanWire(wire)
	if err != nil {
		t.Fatal(err)
	}
	return int64(len(wire) + len(key.Name) + len(offsets)*2 + cacheEntryOverhead)
}

func TestCacheShardingByKey(t *testing.T) {
	c := newResponseCache(config.CacheSettings{
		MaxTTL:       time.Hour,
		MaxNCacheTTL: time.Minute,
		MaxSize:      0,
	}, 0)
	if got := len(c.shards); got != maxCacheShards {
		t.Fatalf("unlimited cache shards = %d, want %d", got, maxCacheShards)
	}

	base := request.Key{
		Name:        "shard.example.",
		Qtype:       dns.TypeA,
		Qclass:      dns.ClassINET,
		HasQuestion: true,
	}
	aaaa := base
	aaaa.Qtype = dns.TypeAAAA
	nx := base.AsNXDomain()
	baseShard := c.shardFor(base)
	for _, key := range []request.Key{base, aaaa, nx} {
		if got := c.shardFor(key); got != baseShard {
			t.Fatalf("key %+v mapped to different shard", key)
		}
	}

	seen := make(map[*cacheShard]int)
	for i := range 512 {
		key := request.Key{
			Name:        fmt.Sprintf("k%d.example.", i),
			Qtype:       dns.TypeA,
			Qclass:      dns.ClassINET,
			HasQuestion: true,
		}
		seen[c.shardFor(key)]++
	}
	if len(seen) < 128 {
		t.Fatalf("512 distinct names spread over only %d shards", len(seen))
	}

	if got := cacheShardCount(0); got != maxCacheShards {
		t.Fatalf("shard count for unlimited = %d", got)
	}
	if got := cacheShardCount(100 << 10); got != 1 {
		t.Fatalf("shard count for tiny budget = %d, want 1", got)
	}
	if got := cacheShardCount(512 << 10); got != 2 {
		t.Fatalf("shard count for 512KiB budget = %d, want 2", got)
	}
	if got := cacheShardCount(int64(1) << 30); got != maxCacheShards {
		t.Fatalf("shard count for 1GiB budget = %d, want %d", got, maxCacheShards)
	}
}

func TestCacheLookupNXDOMANDuringExactExpiry(t *testing.T) {
	c := newResponseCache(testCacheSettings(), 0)
	now := time.Unix(5000, 0)
	wireA, keyA := testCacheWire(t, "lookup.example.", 300, 1)
	wireNX, _ := testCacheWire(t, "lookup.example.", 60, 1)
	keyNX := keyA.AsNXDomain()
	keyAAAA := keyA
	keyAAAA.Qtype = dns.TypeAAAA

	c.setAt(keyA, wireA, 5*time.Second, false, now)
	c.setAt(keyNX, wireNX, 60*time.Second, true, now)

	if e, ok := c.lookup(keyA, now.Add(4*time.Second)); !ok || e.nxdomain {
		t.Fatalf("exact lookup at +4s: ok=%v nxdomain=%v", ok, e.nxdomain)
	}
	// Exact-key lookup for a different qtype falls back to the NXDOMAIN entry.
	if e, ok := c.lookup(keyAAAA, now.Add(10*time.Second)); !ok || !e.nxdomain {
		t.Fatalf("NXDOMAIN fallback at +10s: ok=%v nxdomain=%v", ok, e.nxdomain)
	}
	// The positive exact entry is expired; lookup must remove it and still
	// return the valid NXDOMAIN entry.
	if e, ok := c.lookup(keyA, now.Add(10*time.Second)); !ok || !e.nxdomain {
		t.Fatalf("expired exact -> NXDOMAIN fallback: ok=%v nxdomain=%v", ok, e.nxdomain)
	}
	sh := c.shardFor(keyA)
	sh.mu.RLock()
	_, exactStillPresent := sh.items[keyA]
	sh.mu.RUnlock()
	if exactStillPresent {
		t.Fatal("expired exact entry was not removed by lookup upgrade")
	}

	if _, ok := c.lookup(keyAAAA, now.Add(60*time.Second)); ok {
		t.Fatal("expired NXDOMAIN entry still hit")
	}
	sh.mu.RLock()
	remaining := len(sh.items)
	sh.mu.RUnlock()
	if remaining != 0 {
		t.Fatalf("shard entries after NXDOMAIN expiry = %d, want 0", remaining)
	}

	// NODATA remains qtype-specific.
	now = time.Unix(5100, 0)
	c.setAt(keyA, wireA, time.Minute, false, now)
	if _, ok := c.lookup(keyAAAA, now); ok {
		t.Fatal("NODATA entry matched a different qtype")
	}
	if e, ok := c.lookup(keyA, now); !ok || e.nxdomain {
		t.Fatalf("NODATA exact lookup: ok=%v nxdomain=%v", ok, e.nxdomain)
	}
}

func TestCacheMaxSizeAccountingAndEviction(t *testing.T) {
	c := newResponseCache(config.CacheSettings{
		MaxTTL:       time.Hour,
		MaxNCacheTTL: time.Minute,
		MaxSize:      0,
	}, 0)
	now := time.Unix(6000, 0)

	wire1, key1 := testCacheWire(t, "size1.example.", 60, 1)
	wire2, key2 := testCacheWire(t, "size2.example.", 60, 3)
	want1 := testCacheEntrySize(t, key1, wire1)
	want2 := testCacheEntrySize(t, key2, wire2)
	c.setAt(key1, wire1, time.Minute, false, now)
	c.setAt(key2, wire2, time.Minute, false, now)

	var total int64
	for i := range c.shards {
		sh := &c.shards[i]
		sh.mu.RLock()
		total += sh.curSize
		for _, e := range sh.items {
			var want int64
			switch e.key {
			case key1:
				want = want1
			case key2:
				want = want2
			default:
				t.Fatalf("unexpected key %+v", e.key)
			}
			if int64(e.size) != want {
				t.Fatalf("entry %q size = %d, want %d", e.key.Name, e.size, want)
			}
			if got := int64(len(e.wire) + len(e.key.Name) + len(e.ttlOffsets)*2 + cacheEntryOverhead); got != want {
				t.Fatalf("accounting for %q = %d, want %d", e.key.Name, got, want)
			}
		}
		sh.mu.RUnlock()
	}
	if total != want1+want2 {
		t.Fatalf("total accounted size = %d, want %d", total, want1+want2)
	}

	// Replacing an existing entry must replace, not accumulate, its size.
	wire1b, _ := testCacheWire(t, "size1.example.", 30, 2)
	want1b := testCacheEntrySize(t, key1, wire1b)
	c.setAt(key1, wire1b, time.Minute, false, now)
	total = 0
	for i := range c.shards {
		sh := &c.shards[i]
		sh.mu.RLock()
		total += sh.curSize
		sh.mu.RUnlock()
	}
	if total != want1b+want2 {
		t.Fatalf("total after replace = %d, want %d", total, want1b+want2)
	}

	// Unlimited cache must not evict even when the total is large.
	for i := range 1000 {
		wire, key := testCacheWire(t, fmt.Sprintf("unlimited%d.example.", i), 60, 1)
		c.setAt(key, wire, time.Minute, false, now)
	}
	total = 0
	count := 0
	for i := range c.shards {
		sh := &c.shards[i]
		sh.mu.RLock()
		total += sh.curSize
		count += len(sh.items)
		sh.mu.RUnlock()
	}
	if total <= 0 || count != 1002 {
		t.Fatalf("unlimited cache count=%d total=%d, want count=1002", count, total)
	}

	// A budget smaller than one entry stores nothing and does not panic.
	tiny := newResponseCache(config.CacheSettings{
		MaxTTL:       time.Hour,
		MaxNCacheTTL: time.Minute,
		MaxSize:      1,
	}, 0)
	tiny.setAt(key1, wire1, time.Minute, false, now)
	if _, ok := tiny.lookup(key1, now); ok {
		t.Fatal("entry stored despite max_size smaller than entry")
	}
	if len(tiny.shards) != 1 {
		t.Fatalf("tiny cache shards = %d, want 1", len(tiny.shards))
	}
}

func TestCacheCLOCKSecondChance(t *testing.T) {
	now := time.Unix(7000, 0)
	wire1, key1 := testCacheWire(t, "clk1.example.", 60, 1)
	wire2, key2 := testCacheWire(t, "clk2.example.", 60, 1)
	wire3, key3 := testCacheWire(t, "clk3.example.", 60, 1)
	wire4, key4 := testCacheWire(t, "clk4.example.", 60, 1)
	entrySize := testCacheEntrySize(t, key1, wire1)
	for _, key := range []request.Key{key2, key3, key4} {
		if got := testCacheEntrySize(t, key, wire1); got != entrySize {
			t.Fatalf("test keys have unequal sizes: %d vs %d", got, entrySize)
		}
	}

	c := newResponseCache(config.CacheSettings{
		MaxTTL:       time.Hour,
		MaxNCacheTTL: time.Minute,
		MaxSize:      2 * entrySize,
	}, 0)
	sh := c.shardFor(key1)
	has := func(k request.Key) bool {
		sh.mu.RLock()
		defer sh.mu.RUnlock()
		_, ok := sh.items[k]
		return ok
	}

	c.setAt(key1, wire1, time.Minute, false, now)
	c.setAt(key2, wire2, time.Minute, false, now)
	// Inserting the third entry sweeps the all-accessed shard once and evicts
	// the oldest entry, clearing accessed bits on the survivors.
	c.setAt(key3, wire3, time.Minute, false, now)
	if has(key1) {
		t.Fatal("oldest entry should have been evicted")
	}
	if !has(key2) || !has(key3) {
		t.Fatalf("survivors after first eviction: key2=%v key3=%v, want both", has(key2), has(key3))
	}

	// key2 is accessed, so inserting key4 must give key2 a second chance and
	// evict the unaccessed key3 instead of strict FIFO.
	if _, ok := c.lookup(key2, now); !ok {
		t.Fatal("key2 lookup failed")
	}
	c.setAt(key4, wire4, time.Minute, false, now)
	if !has(key2) || has(key3) || !has(key4) {
		t.Fatalf("CLOCK retention: key2=%v key3=%v key4=%v, want true/false/true", has(key2), has(key3), has(key4))
	}
}

func TestCacheClockEvictionScanIsBounded(t *testing.T) {
	now := time.Unix(7050, 0)
	total := maxClockScan + 2
	wires := make([][]byte, total)
	keys := make([]request.Key, total)
	for i := range total {
		wires[i], keys[i] = testCacheWire(t, fmt.Sprintf("bound%03d.example.", i), 60, 1)
	}
	entrySize := testCacheEntrySize(t, keys[0], wires[0])
	for i := 1; i < total; i++ {
		if got := testCacheEntrySize(t, keys[i], wires[i]); got != entrySize {
			t.Fatalf("test key %d size = %d, want %d", i, got, entrySize)
		}
	}

	c := newResponseCache(config.CacheSettings{
		MaxTTL:       time.Hour,
		MaxNCacheTTL: time.Minute,
		MaxSize:      int64(maxClockScan+1) * entrySize,
	}, 0)
	if len(c.shards) != 1 {
		t.Fatalf("test cache shards = %d, want 1", len(c.shards))
	}
	sh := c.shardFor(keys[0])
	has := func(k request.Key) bool {
		sh.mu.RLock()
		defer sh.mu.RUnlock()
		_, ok := sh.items[k]
		return ok
	}

	// Fill the shard to capacity. Every insertion starts with accessed=1, so a
	// full scan of all entries would give every entry a second chance.
	for i := range maxClockScan + 1 {
		c.setAt(keys[i], wires[i], time.Hour, false, now)
	}
	c.setAt(keys[maxClockScan+1], wires[maxClockScan+1], time.Hour, false, now)

	if has(keys[maxClockScan]) {
		t.Fatalf("entry at hand+maxClockScan should be evicted after bounded scan")
	}
	if !has(keys[0]) || !has(keys[maxClockScan+1]) {
		t.Fatalf("bounded scan survivors: oldest=%v newest=%v, want both", has(keys[0]), has(keys[maxClockScan+1]))
	}
	validateCacheShards(t, c)
}

func TestCacheExpiredEntryRemovedOnEviction(t *testing.T) {
	now := time.Unix(7100, 0)
	wireA, keyA := testCacheWire(t, "expa.example.", 60, 1)
	wireB, keyB := testCacheWire(t, "expb.example.", 60, 1)
	wireC, keyC := testCacheWire(t, "expc.example.", 60, 1)
	wireD, keyD := testCacheWire(t, "expd.example.", 60, 1)
	entrySize := testCacheEntrySize(t, keyA, wireA)
	for _, tc := range []struct {
		key  request.Key
		wire []byte
	}{
		{keyB, wireB},
		{keyC, wireC},
		{keyD, wireD},
	} {
		if got := testCacheEntrySize(t, tc.key, tc.wire); got != entrySize {
			t.Fatalf("test keys have unequal sizes: %d vs %d", got, entrySize)
		}
	}

	c := newResponseCache(config.CacheSettings{
		MaxTTL:       time.Hour,
		MaxNCacheTTL: time.Minute,
		MaxSize:      2 * entrySize,
	}, 0)
	if len(c.shards) != 1 {
		t.Fatalf("test cache shards = %d, want 1", len(c.shards))
	}
	sh := c.shardFor(keyA)
	has := func(k request.Key) bool {
		sh.mu.RLock()
		defer sh.mu.RUnlock()
		_, ok := sh.items[k]
		return ok
	}

	// Fill the shard with two long-lived entries and a short-lived one that is
	// still valid during the sweep that clears the survivors' accessed bits.
	c.setAt(keyA, wireA, time.Minute, false, now)
	c.setAt(keyB, wireB, time.Second, false, now)
	c.setAt(keyC, wireC, time.Minute, false, now)
	if has(keyA) || !has(keyB) || !has(keyC) {
		t.Fatalf("setup survivors: A=%v B=%v C=%v, want false/true/true", has(keyA), has(keyB), has(keyC))
	}

	// Mark the short-lived entry accessed while it is live. It is now the CLOCK
	// hand, its bit is set, and the unexpired keyC has its bit clear.
	if _, ok := c.lookup(keyB, now); !ok {
		t.Fatal("short-lived entry lookup at insertion second failed")
	}

	// Once keyB expires, eviction must remove it immediately instead of using
	// its accessed bit as a second chance and evicting the live keyC.
	expiredNow := now.Add(2 * time.Second)
	c.setAt(keyD, wireD, time.Minute, false, expiredNow)
	if has(keyB) {
		t.Fatal("expired entry was not removed during setAt eviction")
	}
	if !has(keyC) || !has(keyD) {
		t.Fatalf("unexpired survivors: C=%v D=%v, want both", has(keyC), has(keyD))
	}
	validateCacheShards(t, c)
}

func TestCacheExpiryAndJanitor(t *testing.T) {
	c := newResponseCache(testCacheSettings(), 0)
	now := time.Unix(8000, 0)
	const total = 64
	keys := make([]request.Key, total)
	for i := range total {
		wire, key := testCacheWire(t, fmt.Sprintf("exp%02d.example.", i), 60, 1)
		keys[i] = key
		ttl := 5 * time.Second
		if i%2 == 0 {
			ttl = 60 * time.Second
		}
		c.setAt(key, wire, ttl, false, now)
	}

	// Lazy expiry removes an expired entry on lookup.
	expired := keys[1] // odd index => 5s TTL
	if _, ok := c.lookup(expired, now.Add(10*time.Second)); ok {
		t.Fatal("expired entry still hit after lazy lookup")
	}
	sh := c.shardFor(expired)
	sh.mu.RLock()
	_, present := sh.items[expired]
	sh.mu.RUnlock()
	if present {
		t.Fatal("lazy lookup did not remove expired entry")
	}

	// Janitor sweep removes remaining expired entries across all shards and
	// keeps unexpired ones.
	c.cleanupExpired(now.Add(10 * time.Second))
	remaining := 0
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		for _, e := range s.items {
			remaining++
			if e.expireSec <= now.Add(10*time.Second).Unix() {
				t.Fatalf("janitor left expired entry %q", e.key.Name)
			}
		}
		s.mu.Unlock()
	}
	if remaining != total/2 {
		t.Fatalf("remaining entries after cleanup = %d, want %d", remaining, total/2)
	}

	// Expiry at the exact second boundary is inclusive.
	wire, key := testCacheWire(t, "boundary.example.", 60, 1)
	c.setAt(key, wire, time.Second, false, now)
	if _, ok := c.lookup(key, now); !ok {
		t.Fatal("entry should be valid at insertion second")
	}
	if _, ok := c.lookup(key, now.Add(time.Second)); ok {
		t.Fatal("entry should expire at stored+ttl second")
	}
}

func TestCacheConcurrentAccess(t *testing.T) {
	now := time.Unix(9000, 0)
	wire, baseKey := testCacheWire(t, "race.example.", 60, 1)
	entrySize := testCacheEntrySize(t, baseKey, wire)
	const keyCount = 16
	keys := make([]request.Key, keyCount)
	wires := make([][]byte, keyCount)
	for i := range keyCount {
		w, k := testCacheWire(t, fmt.Sprintf("race%02d.example.", i), 60, 1)
		keys[i] = k
		wires[i] = w
	}
	nxKey := baseKey.AsNXDomain()

	c := newResponseCache(config.CacheSettings{
		MaxTTL:       time.Hour,
		MaxNCacheTTL: time.Minute,
		MaxSize:      4 * entrySize,
	}, 0)

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range 400 {
				ki := (g*31 + i) % keyCount
				k := keys[ki]
				at := now.Add(time.Duration(i%30) * time.Second)
				switch i % 5 {
				case 0:
					c.setAt(k, wires[ki], time.Minute, false, at)
				case 1:
					c.lookup(k, at)
				case 2:
					c.delete(k)
				case 3:
					c.getAt(k, at)
				case 4:
					if i%50 == 0 {
						c.setAt(nxKey, wire, 30*time.Second, true, at)
						c.lookup(k, at)
						c.cleanupExpired(at)
					}
				}
			}
		}(g)
	}
	wg.Wait()
	validateCacheShards(t, c)
}

func validateCacheShards(t *testing.T, c *responseCache) {
	t.Helper()
	for i := range c.shards {
		sh := &c.shards[i]
		sh.mu.Lock()
		if sh.head == nil || sh.tail == nil {
			if sh.head != nil || sh.tail != nil || sh.hand != nil || len(sh.items) != 0 || sh.curSize != 0 {
				t.Fatalf("shard %d inconsistent empty state", i)
			}
			sh.mu.Unlock()
			continue
		}
		if sh.head.prev != nil || sh.tail.next != nil {
			t.Fatalf("shard %d broken list ends", i)
		}
		if sh.hand == nil {
			t.Fatalf("shard %d non-empty list has nil hand", i)
		}
		var sum int64
		count := 0
		seenHand := false
		var prev *cacheEntry
		for e := sh.head; e != nil; e = e.next {
			if e.prev != prev {
				t.Fatalf("shard %d broken prev link", i)
			}
			if sh.items[e.key] != e {
				t.Fatalf("shard %d map/list mismatch for %q", i, e.key.Name)
			}
			if e == sh.hand {
				seenHand = true
			}
			sum += int64(e.size)
			prev = e
			count++
		}
		if prev != sh.tail {
			t.Fatalf("shard %d tail mismatch", i)
		}
		if !seenHand {
			t.Fatalf("shard %d hand is not reachable in list", i)
		}
		if sh.items[sh.hand.key] != sh.hand {
			t.Fatalf("shard %d hand is not present in items map", i)
		}
		if count != len(sh.items) {
			t.Fatalf("shard %d list len %d != map len %d", i, count, len(sh.items))
		}
		if sum != sh.curSize {
			t.Fatalf("shard %d curSize=%d, sum=%d", i, sh.curSize, sum)
		}
		if sh.maxSize > 0 && sh.curSize > sh.maxSize {
			t.Fatalf("shard %d curSize=%d exceeds maxSize=%d", i, sh.curSize, sh.maxSize)
		}
		sh.mu.Unlock()
	}
}

func TestScanWireCompactOffsets(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("scan.example.", dns.TypeA)
	m.Response = true
	m.Answer = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "scan.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 11}, A: net.IPv4(192, 0, 2, 1)},
		&dns.A{Hdr: dns.RR_Header{Name: "scan.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 22}, A: net.IPv4(192, 0, 2, 2)},
	}
	m.Ns = []dns.RR{soaRRttl("ns.example.com.", 33, 60)}
	m.Extra = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "extra.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 44}, A: net.IPv4(192, 0, 2, 3)},
		&dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 4096}},
	}
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	qtypeOffset, offsets, err := scanWire(wire)
	if err != nil {
		t.Fatal(err)
	}
	if qtypeOffset < 0 || binary.BigEndian.Uint16(wire[qtypeOffset:qtypeOffset+2]) != dns.TypeA {
		t.Fatalf("qtypeOffset = %d, want QTYPE A", qtypeOffset)
	}
	if len(offsets) != 4 {
		t.Fatalf("ttl offsets = %d, want 4 (OPT excluded)", len(offsets))
	}
	if cap(offsets) != 5 {
		t.Fatalf("ttl offsets capacity = %d, want 5 (total RRs)", cap(offsets))
	}
	wantTTLs := []uint32{11, 22, 33, 44}
	for i, off := range offsets {
		if int(off)+4 > len(wire) {
			t.Fatalf("offset %d out of bounds", off)
		}
		if got := binary.BigEndian.Uint32(wire[off : off+4]); got != wantTTLs[i] {
			t.Fatalf("offset %d TTL = %d, want %d", off, got, wantTTLs[i])
		}
	}
	if _, _, err := scanWire([]byte{1, 2, 3}); err == nil {
		t.Fatal("short packet should fail scanWire")
	}
}

func TestWriteCachedResponseBounds(t *testing.T) {
	wire, _ := testCacheWire(t, "bounds.example.", 60, 1)
	_, offsets, err := scanWire(wire)
	if err != nil {
		t.Fatal(err)
	}
	ttlOffsets := append([]uint16(nil), offsets...)
	ttlOffsets = append(ttlOffsets,
		math.MaxUint16,
		uint16(len(wire)-3),
		uint16(len(wire)-2),
	)
	e := cacheEntry{
		wire:        wire,
		storedSec:   100,
		expireSec:   160,
		qtypeOffset: uint16(len(wire) - 1),
		nxdomain:    true,
		ttlOffsets:  ttlOffsets,
	}
	w := &captureWriter{}
	if err := writeCachedResponse(w, e, 0x1234, dns.TypeAAAA, time.Unix(110, 0)); err != nil {
		t.Fatal(err)
	}
	got := w.msg(t)
	if got.Id != 0x1234 || len(got.Answer) != 1 {
		t.Fatalf("response id=%d answers=%d", got.Id, len(got.Answer))
	}
	if got.Answer[0].Header().Ttl != 50 {
		t.Fatalf("TTL = %d, want 50", got.Answer[0].Header().Ttl)
	}
}

func TestServeDNSCacheHitZeroAllocs(t *testing.T) {
	s, q, resp := newBenchServer()
	packed, err := resp.Pack()
	if err != nil {
		t.Fatal(err)
	}
	s.c.set(request.KeyOf(q), packed, time.Hour, false)
	w := benchWriter{}
	s.ServeDNS(w, q) // warm the wire buffer pool
	allocs := testing.AllocsPerRun(200, func() {
		s.ServeDNS(w, q)
	})
	if allocs != 0 {
		t.Fatalf("cache hit allocations = %v, want 0", allocs)
	}
}

func TestServeDNSSingleNowPerRequest(t *testing.T) {
	resp := new(dns.Msg)
	resp.SetQuestion("now.example.com.", dns.TypeA)
	resp.Response = true
	resp.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "now.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, 10),
		},
	}
	up := &countingUpstream{msg: resp}
	s := newTestServer(up, testCacheSettings(), nil)
	now := time.Unix(10000, 0)
	var calls atomic.Int64
	s.c.now = func() time.Time {
		calls.Add(1)
		return now
	}

	query := func(id uint16) {
		q := new(dns.Msg)
		q.SetQuestion("now.example.com.", dns.TypeA)
		q.Id = id
		s.ServeDNS(&captureWriter{}, q)
	}
	query(1) // miss populates cache
	if got := calls.Load(); got != 1 {
		t.Fatalf("time.Now calls on miss = %d, want 1", got)
	}
	query(2) // hit
	if got := calls.Load(); got != 2 {
		t.Fatalf("time.Now calls after hit = %d, want 2", got)
	}
	if got := up.calls.Load(); got != 1 {
		t.Fatalf("upstream calls = %d, want 1", got)
	}
}

func newShardedBenchServer() (*Server, []*dns.Msg) {
	const count = 1024
	queries := make([]*dns.Msg, count)
	responses := make([][]byte, count)
	now := time.Now()
	for i := range count {
		name := fmt.Sprintf("bench%04d.example.com.", i)
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		queries[i] = q
		resp := new(dns.Msg)
		resp.SetReply(q)
		resp.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(192, 0, 2, byte(i)),
			},
		}
		packed, err := resp.Pack()
		if err != nil {
			panic(err)
		}
		responses[i] = packed
	}
	c := newResponseCache(config.DefaultCacheSettings(), 0)
	c.now = func() time.Time { return now }
	for i := range count {
		c.setAt(request.KeyOf(queries[i]), responses[i], time.Hour, false, now)
	}
	s := &Server{
		upsrteams: map[string]upstream.Upstream{},
		rules:     map[string]upstream.Upstream{},
		c:         c,
	}
	return s, queries
}

func BenchmarkServeDNSCacheHitSharded(b *testing.B) {
	s, queries := newShardedBenchServer()
	w := benchWriter{}
	b.ReportAllocs()
	b.ResetTimer()
	i := 0
	for b.Loop() {
		q := queries[i&(len(queries)-1)]
		i++
		s.ServeDNS(w, q)
	}
}

func BenchmarkServeDNSCacheHitShardedParallel(b *testing.B) {
	s, queries := newShardedBenchServer()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		w := benchWriter{}
		i := 0
		for pb.Next() {
			q := queries[i&(len(queries)-1)]
			i++
			s.ServeDNS(w, q)
		}
	})
}
