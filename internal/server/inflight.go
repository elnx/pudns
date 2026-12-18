package server

import (
	"encoding/binary"
	"sync"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

const inflightShardCount = 64

// flightKey identifies identical in-flight upstream work. It combines the
// normalized cache key with query fields that can change the upstream
// response: opcode, RD/CD/AD flags, EDNS presence, DO bit, EDNS UDP size and
// EDNS version. Non-OPT additional records are not part of the key.
type flightKey struct {
	key         request.Key
	opcode      int
	udpSize     uint16
	ednsVersion uint8
	rd          bool
	cd          bool
	ad          bool
	hasEDNS     bool
	do          bool
}

func newFlightKey(r *dns.Msg, key request.Key) flightKey {
	fk := flightKey{
		key:    key,
		opcode: r.Opcode,
		rd:     r.RecursionDesired,
		cd:     r.CheckingDisabled,
		ad:     r.AuthenticatedData,
	}
	if opt := r.IsEdns0(); opt != nil {
		fk.hasEDNS = true
		fk.do = opt.Do()
		fk.udpSize = opt.UDPSize()
		fk.ednsVersion = opt.Version()
	}
	return fk
}

func (k flightKey) hash() uint64 {
	const prime64 = 1099511628211
	h := cacheHash(k.key.Name, k.key.Qclass)
	h ^= uint64(k.key.Qtype)
	h *= prime64
	h ^= uint64(k.opcode)
	h *= prime64
	h ^= uint64(k.udpSize)
	h *= prime64
	h ^= uint64(k.ednsVersion)
	h *= prime64

	var bits uint64
	if k.key.HasQuestion {
		bits |= 1 << 0
	}
	if k.key.NXDomain {
		bits |= 1 << 1
	}
	if k.rd {
		bits |= 1 << 2
	}
	if k.cd {
		bits |= 1 << 3
	}
	if k.ad {
		bits |= 1 << 4
	}
	if k.hasEDNS {
		bits |= 1 << 5
	}
	if k.do {
		bits |= 1 << 6
	}
	h ^= bits
	h *= prime64
	return h
}

type inflightResult struct {
	wire []byte
	ok   bool
}

type inflightCall struct {
	wg      sync.WaitGroup
	result  inflightResult
	waiters int // guarded by inflightShard.mu
}

type inflightShard struct {
	mu    sync.Mutex
	calls map[flightKey]*inflightCall
}

// inflightGroup coalesces concurrent identical cache misses. It is
// zero-value-safe; New preallocates the shard maps and literals lazily
// initialize them in join.
type inflightGroup struct {
	shards [inflightShardCount]inflightShard
}

func (g *inflightGroup) init() {
	for i := range g.shards {
		g.shards[i].calls = make(map[flightKey]*inflightCall)
	}
}

func (g *inflightGroup) shardFor(k flightKey) *inflightShard {
	return &g.shards[k.hash()&(inflightShardCount-1)]
}

// join returns the existing call for key as a follower, or registers a new
// call and reports leader=true. Followers wait on the returned call's done
// channel and then read result.
func (g *inflightGroup) join(k flightKey) (call *inflightCall, leader bool) {
	sh := g.shardFor(k)
	sh.mu.Lock()
	if sh.calls == nil {
		sh.calls = make(map[flightKey]*inflightCall)
	}
	if call, ok := sh.calls[k]; ok {
		call.waiters++
		sh.mu.Unlock()
		return call, false
	}
	call = &inflightCall{}
	call.wg.Add(1)
	sh.calls[k] = call
	sh.mu.Unlock()
	return call, true
}

// finish removes the call from the in-flight map, publishes its result and
// unblocks waiters. Waiters read result only after wg.Wait returns, which
// establishes the necessary happens-before edge with the result assignment.
func (g *inflightGroup) finish(k flightKey, call *inflightCall, result inflightResult) {
	sh := g.shardFor(k)
	sh.mu.Lock()
	if sh.calls[k] != call {
		sh.mu.Unlock()
		return
	}
	delete(sh.calls, k)
	call.result = result
	sh.mu.Unlock()
	call.wg.Done()
}

// writeWireResponse copies immutable shared wire bytes into a pooled buffer,
// rewrites the DNS ID for the waiter and writes it without mutating wire.
func writeWireResponse(w dns.ResponseWriter, wire []byte, id uint16) error {
	buf, bp, pooled := getWireBuf(len(wire))
	copy(buf, wire)
	binary.BigEndian.PutUint16(buf[:2], id)

	_, err := w.Write(buf)
	putWireBuf(buf, bp, pooled)
	return err
}
