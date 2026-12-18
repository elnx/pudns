package server

import (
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

type countingUpstream struct {
	calls atomic.Int64
	msg   *dns.Msg
}

func (u *countingUpstream) ServeDNS(r *request.Request) (*dns.Msg, error) {
	u.calls.Add(1)
	m := u.msg.Copy()
	m.Id = r.R.Id
	if len(m.Question) > 0 && len(r.R.Question) > 0 {
		m.Question[0] = r.R.Question[0]
	}
	return m, nil
}

func (u *countingUpstream) Name() string { return "counting" }

type captureWriter struct {
	mu  sync.Mutex
	raw []byte
}

func (w *captureWriter) LocalAddr() net.Addr  { return nil }
func (w *captureWriter) RemoteAddr() net.Addr { return nil }
func (w *captureWriter) WriteMsg(m *dns.Msg) error {
	raw, err := m.Pack()
	if err != nil {
		return err
	}
	w.mu.Lock()
	w.raw = append(w.raw[:0], raw...)
	w.mu.Unlock()
	return nil
}
func (w *captureWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	w.raw = append(w.raw[:0], b...)
	w.mu.Unlock()
	return len(b), nil
}
func (w *captureWriter) Close() error        { return nil }
func (w *captureWriter) TsigStatus() error   { return nil }
func (w *captureWriter) TsigTimersOnly(bool) {}
func (w *captureWriter) Hijack()             {}
func (w *captureWriter) msg(t *testing.T) *dns.Msg {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	m := new(dns.Msg)
	if err := m.Unpack(w.raw); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestServeDNSCache(t *testing.T) {
	resp := new(dns.Msg)
	resp.SetQuestion("www.example.com.", dns.TypeA)
	resp.Response = true
	resp.RecursionAvailable = true
	resp.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(93, 184, 216, 34),
		},
	}
	up := &countingUpstream{msg: resp}
	s := &Server{
		upsrteams: map[string]upstream.Upstream{"up": up},
		rules:     map[string]upstream.Upstream{"default": up},
		c:         newResponseCache(config.DefaultCacheSettings(), 0),
	}

	query := func(id uint16) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion("www.example.com.", dns.TypeA)
		q.Id = id
		return q
	}

	w := &captureWriter{}
	s.ServeDNS(w, query(1111))
	got := w.msg(t)
	if got.Id != 1111 || len(got.Answer) != 1 {
		t.Fatalf("first response id=%d answers=%d", got.Id, len(got.Answer))
	}
	if calls := up.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}

	w = &captureWriter{}
	s.ServeDNS(w, query(2222))
	got = w.msg(t)
	if got.Id != 2222 {
		t.Fatalf("cached response id = %d, want 2222", got.Id)
	}
	if calls := up.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls after cache hit = %d, want 1", calls)
	}

	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			cw := &captureWriter{}
			s.ServeDNS(cw, query(id))
			m := new(dns.Msg)
			if err := m.Unpack(cw.raw); err != nil {
				t.Errorf("unpack: %v", err)
				return
			}
			if m.Id != id {
				t.Errorf("concurrent response id = %d, want %d", m.Id, id)
			}
			if len(m.Answer) != 1 {
				t.Errorf("concurrent answers = %d, want 1", len(m.Answer))
			}
		}(uint16(3000 + i))
	}
	wg.Wait()
	if calls := up.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls after concurrent hits = %d, want 1", calls)
	}
}

func testCacheSettings() config.CacheSettings {
	return config.CacheSettings{
		MaxTTL:       time.Hour,
		MaxNCacheTTL: 60 * time.Second,
		MaxSize:      1024 * 1024,
	}
}

func newTestServer(up upstream.Upstream, settings config.CacheSettings, now *time.Time) *Server {
	c := newResponseCache(settings, 0)
	if now != nil {
		c.now = func() time.Time { return *now }
	}
	return &Server{
		upsrteams: map[string]upstream.Upstream{"up": up},
		rules:     map[string]upstream.Upstream{"default": up},
		c:         c,
	}
}

func soaRRttl(ns string, ttl, minttl uint32) *dns.SOA {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns:      ns,
		Mbox:    "hostmaster.example.com.",
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  minttl,
	}
}

func TestServeDNSPositiveTTLCapAndDecrement(t *testing.T) {
	resp := new(dns.Msg)
	resp.SetQuestion("www.example.com.", dns.TypeA)
	resp.Response = true
	resp.RecursionAvailable = true
	resp.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 7200},
			A:   net.IPv4(93, 184, 216, 34),
		},
	}
	up := &countingUpstream{msg: resp}
	now := time.Unix(1000, 0)
	s := newTestServer(up, testCacheSettings(), &now)

	q := new(dns.Msg)
	q.SetQuestion("www.example.com.", dns.TypeA)
	q.Id = 1

	w := &captureWriter{}
	s.ServeDNS(w, q)
	first := w.msg(t)
	if got := first.Answer[0].Header().Ttl; got != 3600 {
		t.Fatalf("first answer TTL = %d, want 3600", got)
	}

	now = now.Add(5 * time.Second)
	w = &captureWriter{}
	q2 := new(dns.Msg)
	q2.SetQuestion("www.example.com.", dns.TypeA)
	q2.Id = 2
	s.ServeDNS(w, q2)
	second := w.msg(t)
	if second.Id != 2 {
		t.Fatalf("cached id = %d, want 2", second.Id)
	}
	if got := second.Answer[0].Header().Ttl; got != 3595 {
		t.Fatalf("cached answer TTL = %d, want 3595", got)
	}
	if calls := up.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
}

func TestServeDNSNegativeNXDOMAIN(t *testing.T) {
	resp := new(dns.Msg)
	resp.SetQuestion("nx.example.com.", dns.TypeA)
	resp.Response = true
	resp.Rcode = dns.RcodeNameError
	resp.Ns = []dns.RR{soaRRttl("ns.example.com.", 3600, 300)}

	up := &countingUpstream{msg: resp}
	now := time.Unix(2000, 0)
	s := newTestServer(up, testCacheSettings(), &now)

	q := new(dns.Msg)
	q.SetQuestion("nx.example.com.", dns.TypeA)
	q.Id = 1
	w := &captureWriter{}
	s.ServeDNS(w, q)
	first := w.msg(t)
	if first.Rcode != dns.RcodeNameError {
		t.Fatalf("first rcode = %d", first.Rcode)
	}
	soa, ok := first.Ns[0].(*dns.SOA)
	if !ok {
		t.Fatalf("first authority = %T", first.Ns[0])
	}
	if soa.Hdr.Ttl != 60 {
		t.Fatalf("first SOA TTL = %d, want 60 (max_ncache_ttl cap)", soa.Hdr.Ttl)
	}

	now = now.Add(10 * time.Second)
	q2 := new(dns.Msg)
	q2.SetQuestion("nx.example.com.", dns.TypeAAAA)
	q2.Id = 2
	w = &captureWriter{}
	s.ServeDNS(w, q2)
	second := w.msg(t)
	if second.Id != 2 || second.Rcode != dns.RcodeNameError {
		t.Fatalf("cached response id=%d rcode=%d", second.Id, second.Rcode)
	}
	if len(second.Question) != 1 || second.Question[0].Qtype != dns.TypeAAAA {
		t.Fatalf("cached question = %v, want AAAA", second.Question)
	}
	soa, ok = second.Ns[0].(*dns.SOA)
	if !ok {
		t.Fatalf("cached authority = %T", second.Ns[0])
	}
	if soa.Hdr.Ttl != 50 {
		t.Fatalf("cached SOA TTL = %d, want 50", soa.Hdr.Ttl)
	}
	if calls := up.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1 (NXDOMAIN covers all qtypes)", calls)
	}
}

func TestServeDNSNegativeNODATA(t *testing.T) {
	resp := new(dns.Msg)
	resp.SetQuestion("nodata.example.com.", dns.TypeA)
	resp.Response = true
	resp.Ns = []dns.RR{soaRRttl("ns.example.com.", 300, 120)}

	up := &countingUpstream{msg: resp}
	now := time.Unix(3000, 0)
	s := newTestServer(up, testCacheSettings(), &now)

	q := new(dns.Msg)
	q.SetQuestion("nodata.example.com.", dns.TypeA)
	q.Id = 1
	w := &captureWriter{}
	s.ServeDNS(w, q)
	first := w.msg(t)
	if first.Rcode != dns.RcodeSuccess || len(first.Answer) != 0 {
		t.Fatalf("first response rcode=%d answers=%d", first.Rcode, len(first.Answer))
	}
	soa := first.Ns[0].(*dns.SOA)
	if soa.Hdr.Ttl != 60 {
		t.Fatalf("first SOA TTL = %d, want 60", soa.Hdr.Ttl)
	}

	// Same qtype hits NODATA cache.
	w = &captureWriter{}
	q2 := new(dns.Msg)
	q2.SetQuestion("nodata.example.com.", dns.TypeA)
	q2.Id = 2
	s.ServeDNS(w, q2)
	second := w.msg(t)
	if second.Id != 2 || len(second.Answer) != 0 {
		t.Fatalf("cached NODATA id=%d answers=%d", second.Id, len(second.Answer))
	}

	// Different qtype must miss.
	w = &captureWriter{}
	q3 := new(dns.Msg)
	q3.SetQuestion("nodata.example.com.", dns.TypeAAAA)
	q3.Id = 3
	s.ServeDNS(w, q3)
	if calls := up.calls.Load(); calls != 2 {
		t.Fatalf("upstream calls = %d, want 2", calls)
	}
}

func TestServeDNSNegativeWithoutSOANotCached(t *testing.T) {
	resp := new(dns.Msg)
	resp.SetQuestion("nx.example.com.", dns.TypeA)
	resp.Response = true
	resp.Rcode = dns.RcodeNameError

	up := &countingUpstream{msg: resp}
	s := newTestServer(up, testCacheSettings(), nil)

	query := func() {
		q := new(dns.Msg)
		q.SetQuestion("nx.example.com.", dns.TypeA)
		w := &captureWriter{}
		s.ServeDNS(w, q)
	}
	query()
	query()
	if calls := up.calls.Load(); calls != 2 {
		t.Fatalf("upstream calls = %d, want 2 (negative without SOA must not be cached)", calls)
	}
}

func TestResponseCacheMaxSizeEviction(t *testing.T) {
	makeWire := func(name string) ([]byte, request.Key) {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		m.Response = true
		m.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(93, 184, 216, 34),
			},
		}
		packed, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return packed, request.KeyOf(m)
	}

	wire1, key1 := makeWire("a.example.")
	wire2, key2 := makeWire("b.example.")
	_, offsets, err := scanWire(wire1)
	if err != nil {
		t.Fatal(err)
	}
	entrySize := int64(len(wire1) + len(key1.Name) + len(offsets)*8 + cacheEntryOverhead)

	c := newResponseCache(config.CacheSettings{
		MaxTTL:       time.Hour,
		MaxNCacheTTL: time.Minute,
		MaxSize:      entrySize,
	}, 0)
	now := time.Unix(4000, 0)
	c.now = func() time.Time { return now }

	c.set(key1, wire1, time.Minute, false)
	if _, ok := c.get(key1); !ok {
		t.Fatal("first entry missing")
	}
	c.set(key2, wire2, time.Minute, false)
	if _, ok := c.get(key1); ok {
		t.Fatal("first entry should be evicted by max_size")
	}
	if _, ok := c.get(key2); !ok {
		t.Fatal("second entry missing")
	}
}
