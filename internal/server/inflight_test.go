package server

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
	"github.com/elnx/pudns/internal/upstream"
)

func testAnswerMsg(name string, ttl uint32) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	m.Response = true
	m.RecursionAvailable = true
	m.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
			A:   net.IPv4(192, 0, 2, 10),
		},
	}
	return m
}

type gatedUpstream struct {
	calls      atomic.Int64
	started    chan struct{}
	release    chan struct{}
	msg        *dns.Msg
	err        error
	panicValue any
	serve      func(*request.Request) (*dns.Msg, error)
}

func (u *gatedUpstream) ServeDNS(r *request.Request) (*dns.Msg, error) {
	u.calls.Add(1)
	if u.started != nil {
		select {
		case u.started <- struct{}{}:
		default:
		}
	}
	if u.release != nil {
		<-u.release
	}
	if u.panicValue != nil {
		panic(u.panicValue)
	}
	if u.serve != nil {
		return u.serve(r)
	}
	if u.err != nil {
		return nil, u.err
	}
	m := u.msg.Copy()
	m.Id = r.R.Id
	if len(m.Question) > 0 && len(r.R.Question) > 0 {
		m.Question[0] = r.R.Question[0]
	}
	return m, nil
}

func (u *gatedUpstream) Name() string { return "gated" }

type failWriter struct {
	writes atomic.Int64
	err    error
}

func (w *failWriter) LocalAddr() net.Addr  { return nil }
func (w *failWriter) RemoteAddr() net.Addr { return nil }
func (w *failWriter) WriteMsg(*dns.Msg) error {
	w.writes.Add(1)
	return w.err
}
func (w *failWriter) Write([]byte) (int, error) {
	w.writes.Add(1)
	return 0, w.err
}
func (w *failWriter) Close() error        { return nil }
func (w *failWriter) TsigStatus() error   { return nil }
func (w *failWriter) TsigTimersOnly(bool) {}
func (w *failWriter) Hijack()             {}

func testQuery(name string, qtype uint16, id uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	q.Id = id
	return q
}

func waitSignal(t *testing.T, ch <-chan struct{}, n int, what string) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for range n {
		select {
		case <-ch:
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func waitDone(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func waitGroup(t *testing.T, wg *sync.WaitGroup, what string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	waitDone(t, done, what)
}

func waitInflightWaiters(t *testing.T, g *inflightGroup, key flightKey, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		sh := g.shardFor(key)
		sh.mu.Lock()
		got := 0
		if call := sh.calls[key]; call != nil {
			got = call.waiters
		}
		sh.mu.Unlock()
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d in-flight waiters, got %d", want, got)
		}
		time.Sleep(time.Millisecond)
	}
}

func assertNoInflight(t *testing.T, g *inflightGroup) {
	t.Helper()
	for i := range g.shards {
		sh := &g.shards[i]
		sh.mu.Lock()
		n := len(sh.calls)
		sh.mu.Unlock()
		if n != 0 {
			t.Fatalf("inflight shard %d still has %d calls", i, n)
		}
	}
}

func capturedLen(w *captureWriter) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.raw)
}

func decodeWriter(t *testing.T, w *captureWriter) *dns.Msg {
	t.Helper()
	return w.msg(t)
}

func runConcurrentQueries(t *testing.T, s *Server, queries []*dns.Msg, leaderWriter dns.ResponseWriter, up *gatedUpstream) []*captureWriter {
	t.Helper()
	writers := make([]*captureWriter, len(queries))
	for i := range writers {
		writers[i] = &captureWriter{}
	}
	if leaderWriter != nil {
		writers[0] = nil
	}

	leaderQ := queries[0]
	leaderW := leaderWriter
	if leaderW == nil {
		leaderW = writers[0]
	}
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		s.ServeDNS(leaderW, leaderQ)
	}()

	waitSignal(t, up.started, 1, "leader upstream start")

	var wg sync.WaitGroup
	for i := 1; i < len(queries); i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s.ServeDNS(writers[i], queries[i])
		}(i)
	}

	fk := newFlightKey(leaderQ, request.KeyOf(leaderQ))
	waitInflightWaiters(t, &s.inflight, fk, len(queries)-1)
	close(up.release)

	waitDone(t, leaderDone, "leader ServeDNS")
	waitGroup(t, &wg, "follower ServeDNS")
	return writers
}

func TestServeDNSInflightCoalescesCacheableMisses(t *testing.T) {
	const n = 8
	up := &gatedUpstream{
		msg:     testAnswerMsg("coalesce.example.", 60),
		started: make(chan struct{}, n),
		release: make(chan struct{}),
	}
	s := newTestServer(up, testCacheSettings(), nil)

	queries := make([]*dns.Msg, n)
	for i := range queries {
		queries[i] = testQuery("coalesce.example.", dns.TypeA, uint16(1000+i))
	}
	writers := runConcurrentQueries(t, s, queries, nil, up)

	if calls := up.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
	for i, q := range queries {
		got := decodeWriter(t, writers[i])
		if got.Id != q.Id {
			t.Errorf("response %d id = %d, want %d", i, got.Id, q.Id)
		}
		if got.Rcode != dns.RcodeSuccess || len(got.Answer) != 1 {
			t.Errorf("response %d rcode=%d answers=%d", i, got.Rcode, len(got.Answer))
		}
		a, ok := got.Answer[0].(*dns.A)
		if !ok || !a.A.Equal(net.IPv4(192, 0, 2, 10)) {
			t.Errorf("response %d answer = %v", i, got.Answer)
		}
	}
	assertNoInflight(t, &s.inflight)

	// The leader populated the cache once for all coalesced requests.
	key := request.KeyOf(queries[0])
	if _, ok := s.c.lookup(key, time.Now()); !ok {
		t.Fatal("coalesced success response was not cached")
	}
}

func TestServeDNSInflightCoalescesNonCacheable(t *testing.T) {
	const n = 5
	up := &gatedUpstream{
		msg:     testAnswerMsg("nocache.example.", 0),
		started: make(chan struct{}, n),
		release: make(chan struct{}),
	}
	s := newTestServer(up, testCacheSettings(), nil)

	queries := make([]*dns.Msg, n)
	for i := range queries {
		queries[i] = testQuery("nocache.example.", dns.TypeA, uint16(2000+i))
	}
	writers := runConcurrentQueries(t, s, queries, nil, up)

	if calls := up.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
	for i, q := range queries {
		got := decodeWriter(t, writers[i])
		if got.Id != q.Id || len(got.Answer) != 1 {
			t.Fatalf("response %d id=%d answers=%d", i, got.Id, len(got.Answer))
		}
		if ttl := got.Answer[0].Header().Ttl; ttl != 0 {
			t.Fatalf("response %d TTL = %d, want 0", i, ttl)
		}
	}
	if _, ok := s.c.lookup(request.KeyOf(queries[0]), time.Now()); ok {
		t.Fatal("non-cacheable response was cached")
	}
	assertNoInflight(t, &s.inflight)
}

func TestServeDNSInflightSplitsByQueryVariant(t *testing.T) {
	type variant struct {
		name string
		edit func(q *dns.Msg)
	}
	variants := []variant{
		{"qtype", func(q *dns.Msg) { q.Question[0].Qtype = dns.TypeAAAA }},
		{"qclass", func(q *dns.Msg) { q.Question[0].Qclass = dns.ClassCHAOS }},
		{"rd", func(q *dns.Msg) { q.RecursionDesired = false }},
		{"cd", func(q *dns.Msg) { q.CheckingDisabled = true }},
		{"ad", func(q *dns.Msg) { q.AuthenticatedData = true }},
		{"edns-presence", func(q *dns.Msg) { q.SetEdns0(1232, false) }},
		{"opcode", func(q *dns.Msg) { q.Opcode = dns.OpcodeNotify }},
	}
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			settings := testCacheSettings()
			settings.MaxTTL = 0
			settings.MaxNCacheTTL = 0
			up := &gatedUpstream{
				msg:     testAnswerMsg("variant.example.", 60),
				started: make(chan struct{}, 2),
				release: make(chan struct{}),
			}
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(up.release) }) }
			defer release()

			s := newTestServer(up, settings, nil)
			q1 := testQuery("variant.example.", dns.TypeA, 1)
			q2 := testQuery("variant.example.", dns.TypeA, 2)
			tc.edit(q2)

			w1 := &captureWriter{}
			w2 := &captureWriter{}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				s.ServeDNS(w1, q1)
			}()
			go func() {
				defer wg.Done()
				s.ServeDNS(w2, q2)
			}()

			// If the two queries incorrectly shared a flight, only one
			// upstream call would start and this wait would time out.
			waitSignal(t, up.started, 2, "separate upstream calls")
			release()
			waitGroup(t, &wg, "variant queries")

			if calls := up.calls.Load(); calls != 2 {
				t.Fatalf("upstream calls = %d, want 2", calls)
			}
			if got := decodeWriter(t, w1); got.Id != 1 {
				t.Fatalf("q1 response id = %d", got.Id)
			}
			if got := decodeWriter(t, w2); got.Id != 2 {
				t.Fatalf("q2 response id = %d", got.Id)
			}
		})
	}

	for _, tc := range []struct {
		name  string
		edits [2]func(q *dns.Msg)
	}{
		{"do", [2]func(q *dns.Msg){
			func(q *dns.Msg) { q.SetEdns0(1232, false) },
			func(q *dns.Msg) { q.SetEdns0(1232, true) },
		}},
		{"edns-size", [2]func(q *dns.Msg){
			func(q *dns.Msg) { q.SetEdns0(1232, false) },
			func(q *dns.Msg) { q.SetEdns0(4096, false) },
		}},
		{"edns-version", [2]func(q *dns.Msg){
			func(q *dns.Msg) { q.SetEdns0(1232, false) },
			func(q *dns.Msg) {
				q.SetEdns0(1232, false)
				q.IsEdns0().SetVersion(1)
			},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := testCacheSettings()
			settings.MaxTTL = 0
			settings.MaxNCacheTTL = 0
			up := &gatedUpstream{
				msg:     testAnswerMsg("variant2.example.", 60),
				started: make(chan struct{}, 2),
				release: make(chan struct{}),
			}
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(up.release) }) }
			defer release()

			s := newTestServer(up, settings, nil)
			q1 := testQuery("variant2.example.", dns.TypeA, 11)
			q2 := testQuery("variant2.example.", dns.TypeA, 12)
			tc.edits[0](q1)
			tc.edits[1](q2)

			w1 := &captureWriter{}
			w2 := &captureWriter{}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				s.ServeDNS(w1, q1)
			}()
			go func() {
				defer wg.Done()
				s.ServeDNS(w2, q2)
			}()

			waitSignal(t, up.started, 2, "separate upstream calls")
			release()
			waitGroup(t, &wg, "variant queries")

			if calls := up.calls.Load(); calls != 2 {
				t.Fatalf("upstream calls = %d, want 2", calls)
			}
		})
	}
}

func TestFlightKeyNormalizesName(t *testing.T) {
	qUpper := testQuery("WWW.Example.COM.", dns.TypeA, 1)
	qLower := testQuery("www.example.com.", dns.TypeA, 2)
	if newFlightKey(qUpper, request.KeyOf(qUpper)) != newFlightKey(qLower, request.KeyOf(qLower)) {
		t.Fatal("mixed-case query name did not normalize into the same flight key")
	}
}

func TestServeDNSInflightUpstreamErrorSERVFAIL(t *testing.T) {
	const n = 4
	up := &gatedUpstream{
		err:     errors.New("upstream down"),
		started: make(chan struct{}, n),
		release: make(chan struct{}),
	}
	s := newTestServer(up, testCacheSettings(), nil)

	queries := make([]*dns.Msg, n)
	for i := range queries {
		queries[i] = testQuery("servfail.example.", dns.TypeA, uint16(3000+i))
	}
	writers := runConcurrentQueries(t, s, queries, nil, up)

	if calls := up.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
	for i, q := range queries {
		got := decodeWriter(t, writers[i])
		if got.Id != q.Id {
			t.Errorf("response %d id = %d, want %d", i, got.Id, q.Id)
		}
		if got.Rcode != dns.RcodeServerFailure {
			t.Errorf("response %d rcode = %d, want SERVFAIL", i, got.Rcode)
		}
	}
	assertNoInflight(t, &s.inflight)

	// SERVFAIL is not cached: the next query resolves upstream again.
	w := &captureWriter{}
	s.ServeDNS(w, testQuery("servfail.example.", dns.TypeA, 3100))
	if calls := up.calls.Load(); calls != 2 {
		t.Fatalf("upstream calls after SERVFAIL = %d, want 2", calls)
	}
}

func TestServeDNSInflightLeaderWriteErrorStillServesWaiters(t *testing.T) {
	const n = 4
	up := &gatedUpstream{
		msg:     testAnswerMsg("writeerr.example.", 60),
		started: make(chan struct{}, n),
		release: make(chan struct{}),
	}
	s := newTestServer(up, testCacheSettings(), nil)
	lw := &failWriter{err: errors.New("write failed")}

	queries := make([]*dns.Msg, n)
	for i := range queries {
		queries[i] = testQuery("writeerr.example.", dns.TypeA, uint16(4000+i))
	}
	writers := runConcurrentQueries(t, s, queries, lw, up)

	if got := lw.writes.Load(); got != 1 {
		t.Fatalf("leader writes = %d, want 1", got)
	}
	if calls := up.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
	for i := 1; i < n; i++ {
		got := decodeWriter(t, writers[i])
		if got.Id != queries[i].Id {
			t.Errorf("waiter %d id = %d, want %d", i, got.Id, queries[i].Id)
		}
		if got.Rcode != dns.RcodeSuccess || len(got.Answer) != 1 {
			t.Errorf("waiter %d rcode=%d answers=%d", i, got.Rcode, len(got.Answer))
		}
	}
	if _, ok := s.c.lookup(request.KeyOf(queries[0]), time.Now()); ok {
		t.Fatal("response was cached even though leader write failed")
	}
	assertNoInflight(t, &s.inflight)

	// Existing behavior preserved: a failed write does not populate cache.
	w := &captureWriter{}
	s.ServeDNS(w, testQuery("writeerr.example.", dns.TypeA, 4100))
	if calls := up.calls.Load(); calls != 2 {
		t.Fatalf("upstream calls after failed-write leader = %d, want 2", calls)
	}
}

func TestServeDNSInflightPackFailureReleasesWaiters(t *testing.T) {
	const n = 4
	up := &gatedUpstream{
		started: make(chan struct{}, n),
		release: make(chan struct{}),
		serve: func(*request.Request) (*dns.Msg, error) {
			m := testAnswerMsg("packfail.example.", 60)
			m.Rcode = -1 // dns.Msg.Pack rejects invalid rcodes
			return m, nil
		},
	}
	s := newTestServer(up, testCacheSettings(), nil)

	queries := make([]*dns.Msg, n)
	for i := range queries {
		queries[i] = testQuery("packfail.example.", dns.TypeA, uint16(5000+i))
	}
	writers := runConcurrentQueries(t, s, queries, nil, up)

	if calls := up.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
	for i, w := range writers {
		if got := capturedLen(w); got != 0 {
			t.Fatalf("response %d wrote %d bytes after pack failure, want 0", i, got)
		}
	}
	assertNoInflight(t, &s.inflight)
}

func TestServeDNSInflightLeaderPanicReleasesWaiters(t *testing.T) {
	const n = 4
	up := &gatedUpstream{
		started:    make(chan struct{}, n),
		release:    make(chan struct{}),
		panicValue: "upstream panic",
	}
	s := newTestServer(up, testCacheSettings(), nil)

	queries := make([]*dns.Msg, n)
	for i := range queries {
		queries[i] = testQuery("panic.example.", dns.TypeA, uint16(6000+i))
	}
	writers := make([]*captureWriter, n)
	for i := range writers {
		writers[i] = &captureWriter{}
	}

	var recovered any
	leaderDone := make(chan struct{})
	go func() {
		defer close(leaderDone)
		defer func() { recovered = recover() }()
		s.ServeDNS(writers[0], queries[0])
	}()

	waitSignal(t, up.started, 1, "leader upstream start")

	var wg sync.WaitGroup
	for i := 1; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s.ServeDNS(writers[i], queries[i])
		}(i)
	}
	fk := newFlightKey(queries[0], request.KeyOf(queries[0]))
	waitInflightWaiters(t, &s.inflight, fk, n-1)
	close(up.release)

	waitDone(t, leaderDone, "panicking leader")
	waitGroup(t, &wg, "waiters after leader panic")

	if recovered != "upstream panic" {
		t.Fatalf("recovered = %v, want upstream panic", recovered)
	}
	if calls := up.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
	for i, w := range writers {
		if got := capturedLen(w); got != 0 {
			t.Fatalf("response %d wrote %d bytes after leader panic, want 0", i, got)
		}
	}
	assertNoInflight(t, &s.inflight)
}

func TestInflightGroupZeroValueAndWaiters(t *testing.T) {
	var g inflightGroup
	key := flightKey{key: request.Key{Name: "zero.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET, HasQuestion: true}}

	leaderCall, leader := g.join(key)
	if !leader {
		t.Fatal("first join was not leader")
	}
	waiterCall, waiterLeader := g.join(key)
	if waiterLeader || waiterCall != leaderCall {
		t.Fatal("second join did not attach to existing call")
	}
	if leaderCall.waiters != 1 {
		t.Fatalf("waiters = %d, want 1", leaderCall.waiters)
	}

	wire := []byte{0x12, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	g.finish(key, leaderCall, inflightResult{wire: wire, ok: true})
	waiterCall.wg.Wait()
	if !waiterCall.result.ok || len(waiterCall.result.wire) != len(wire) {
		t.Fatalf("waiter result = %+v", waiterCall.result)
	}
	assertNoInflight(t, &g)

	// A fresh call with the same key can start after completion.
	next, leader := g.join(key)
	if !leader {
		t.Fatal("join after finish was not leader")
	}
	g.finish(key, next, inflightResult{})
	next.wg.Wait()
	if next.result.ok {
		t.Fatal("failed result should not be ok")
	}
}

var _ upstream.Upstream = (*gatedUpstream)(nil)
