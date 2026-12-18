package server

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/config"
	"github.com/elnx/pudns/internal/match"
	"github.com/elnx/pudns/internal/request"
	"github.com/elnx/pudns/internal/upstream"
)

func TestServeDNSCompressedCacheWire(t *testing.T) {
	resp := new(dns.Msg)
	resp.SetQuestion("www.example.com.", dns.TypeA)
	resp.Response = true
	resp.RecursionAvailable = true
	resp.Answer = []dns.RR{
		&dns.CNAME{
			Hdr:    dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
			Target: "cdn.example.com.",
		},
		&dns.A{
			Hdr: dns.RR_Header{Name: "cdn.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
			A:   net.IPv4(192, 0, 2, 1),
		},
		&dns.A{
			Hdr: dns.RR_Header{Name: "cdn.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
			A:   net.IPv4(192, 0, 2, 2),
		},
	}
	uncompressed, err := resp.Pack()
	if err != nil {
		t.Fatal(err)
	}

	up := &countingUpstream{msg: resp}
	now := time.Unix(500, 0)
	s := newTestServer(up, testCacheSettings(), &now)

	q := testQuery("www.example.com.", dns.TypeA, 1)
	w := &captureWriter{}
	s.ServeDNS(w, q)
	got := w.msg(t)
	if got.Id != 1 || len(got.Answer) != 3 {
		t.Fatalf("first response id=%d answers=%d", got.Id, len(got.Answer))
	}
	if ttl := got.Answer[0].Header().Ttl; ttl != 300 {
		t.Fatalf("first CNAME TTL = %d, want 300", ttl)
	}

	key := request.KeyOf(q)
	entry, ok := s.c.lookup(key, now)
	if !ok {
		t.Fatal("compressed response missing from cache")
	}
	if len(entry.wire) >= len(uncompressed) {
		t.Fatalf("compressed wire len=%d, want < uncompressed len=%d", len(entry.wire), len(uncompressed))
	}
	if cap(entry.wire) != len(entry.wire) {
		t.Fatalf("cached wire cap=%d, want exact len=%d", cap(entry.wire), len(entry.wire))
	}
	wantSize := int64(len(entry.wire) + len(entry.key.Name) + len(entry.ttlOffsets)*2 + cacheEntryOverhead)
	if int64(entry.size) != wantSize {
		t.Fatalf("cache entry size=%d, want %d (trimmed compressed wire)", entry.size, wantSize)
	}
	qtypeOff, offsets, err := scanWire(entry.wire)
	if err != nil {
		t.Fatalf("scanWire on compressed cached response: %v", err)
	}
	if qtypeOff < 0 || entry.qtypeOffset != uint16(qtypeOff) {
		t.Fatalf("qtypeOffset=%d entry.qtypeOffset=%d", qtypeOff, entry.qtypeOffset)
	}
	wantOffsets := 3
	if len(offsets) != wantOffsets || len(entry.ttlOffsets) != wantOffsets {
		t.Fatalf("ttlOffsets=%d entry.ttlOffsets=%d, want %d", len(offsets), len(entry.ttlOffsets), wantOffsets)
	}

	// Compressed cached wire still supports ID and TTL decrement on hits.
	now = now.Add(10 * time.Second)
	q2 := testQuery("www.example.com.", dns.TypeA, 2)
	w2 := &captureWriter{}
	s.ServeDNS(w2, q2)
	got2 := w2.msg(t)
	if got2.Id != 2 || len(got2.Answer) != 3 {
		t.Fatalf("cached response id=%d answers=%d", got2.Id, len(got2.Answer))
	}
	wantTTLs := []uint32{290, 110, 110}
	for i, want := range wantTTLs {
		if ttl := got2.Answer[i].Header().Ttl; ttl != want {
			t.Fatalf("cached answer %d TTL = %d, want %d", i, ttl, want)
		}
	}
	if calls := up.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
}

func TestServeDNSCompressedNXDOMAINCache(t *testing.T) {
	resp := new(dns.Msg)
	resp.SetQuestion("nx.example.com.", dns.TypeA)
	resp.Response = true
	resp.Rcode = dns.RcodeNameError
	resp.Ns = []dns.RR{
		&dns.SOA{
			Hdr:     dns.RR_Header{Name: "nx.example.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600},
			Ns:      "ns.example.com.",
			Mbox:    "hostmaster.example.com.",
			Serial:  1,
			Refresh: 3600,
			Retry:   600,
			Expire:  86400,
			Minttl:  300,
		},
	}
	uncompressed, err := resp.Pack()
	if err != nil {
		t.Fatal(err)
	}

	up := &countingUpstream{msg: resp}
	now := time.Unix(600, 0)
	s := newTestServer(up, testCacheSettings(), &now)

	q := testQuery("nx.example.com.", dns.TypeA, 1)
	w := &captureWriter{}
	s.ServeDNS(w, q)
	first := w.msg(t)
	if first.Rcode != dns.RcodeNameError {
		t.Fatalf("first rcode = %d", first.Rcode)
	}
	if soa := first.Ns[0].(*dns.SOA); soa.Hdr.Ttl != 60 {
		t.Fatalf("first SOA TTL = %d, want 60", soa.Hdr.Ttl)
	}

	key := request.KeyOf(q)
	entry, ok := s.c.lookup(key, now)
	if !ok {
		t.Fatal("compressed NXDOMAIN response missing from cache")
	}
	if !entry.nxdomain {
		t.Fatal("NXDOMAIN entry has nxdomain=false")
	}
	if len(entry.wire) >= len(uncompressed) {
		t.Fatalf("compressed NXDOMAIN wire len=%d, want < uncompressed len=%d", len(entry.wire), len(uncompressed))
	}
	if cap(entry.wire) != len(entry.wire) {
		t.Fatalf("cached NXDOMAIN wire cap=%d, want exact len=%d", cap(entry.wire), len(entry.wire))
	}
	if _, offsets, err := scanWire(entry.wire); err != nil || len(offsets) != 1 {
		t.Fatalf("scanWire compressed NXDOMAIN: offsets=%d err=%v", len(offsets), err)
	}

	// The NXDOMAIN cache hit must still rewrite QTYPE and decrement TTL.
	now = now.Add(10 * time.Second)
	q2 := testQuery("nx.example.com.", dns.TypeAAAA, 2)
	w2 := &captureWriter{}
	s.ServeDNS(w2, q2)
	second := w2.msg(t)
	if second.Id != 2 || second.Rcode != dns.RcodeNameError {
		t.Fatalf("cached NXDOMAIN id=%d rcode=%d", second.Id, second.Rcode)
	}
	if len(second.Question) != 1 || second.Question[0].Qtype != dns.TypeAAAA {
		t.Fatalf("cached NXDOMAIN question = %v, want AAAA", second.Question)
	}
	if soa := second.Ns[0].(*dns.SOA); soa.Hdr.Ttl != 50 {
		t.Fatalf("cached NXDOMAIN SOA TTL = %d, want 50", soa.Hdr.Ttl)
	}
	if calls := up.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
}

func TestServerNewPrebindsRulesAndFallback(t *testing.T) {
	dir := t.TempDir()
	cnList := filepath.Join(dir, "cn.txt")
	missingList := filepath.Join(dir, "missing.txt")
	if err := os.WriteFile(cnList, []byte("example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(missingList, []byte("missing.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := fmt.Sprintf(`
upstream "cn" {
  type = "udp"
  addr = "127.0.0.1:1"
}
upstream "def" {
  type = "udp"
  addr = "127.0.0.1:2"
}
match "cn" {
  type = "in_domain_list"
  path = %q
}
match "missing" {
  type = "in_domain_list"
  path = %q
}
match "second" {
  type = "in_domain_list"
  path = %q
}
rules = {
  cn:      "cn"
  missing: "does_not_exist"
  second:  "cn"
  default: "def"
}
`, cnList, missingList, missingList)
	cfg, err := config.Parse([]byte(src), "test.hcl")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s.boundRules == nil || len(s.boundRules) != 3 {
		t.Fatalf("boundRules = %+v, want 3 compiled bindings", s.boundRules)
	}
	if s.boundRules[0].upstream == nil || s.boundRules[0].upstream != s.upsrteams["cn"] {
		t.Fatal("first rule was not bound to cn upstream")
	}
	if s.boundRules[1].upstream != nil {
		t.Fatal("missing-upstream rule should bind to nil")
	}
	if s.boundRules[2].upstream != s.upsrteams["cn"] {
		t.Fatal("third rule was not bound to cn upstream")
	}
	if s.defaultUpstream == nil || s.defaultUpstream != s.upsrteams["def"] {
		t.Fatal("defaultUpstream was not bound to default upstream")
	}

	cnUp := &countingUpstream{msg: testAnswerMsg("example.com.", 60)}
	secondUp := &countingUpstream{msg: testAnswerMsg("second.example.com.", 60)}
	defUp := &countingUpstream{msg: testAnswerMsg("default.example.com.", 60)}
	wrongUp := &countingUpstream{msg: testAnswerMsg("wrong.example.com.", 60)}
	s.boundRules[0].upstream = cnUp
	s.boundRules[2].upstream = secondUp
	s.defaultUpstream = defUp
	// Legacy rules intentionally point at wrongUp so a fallback regression
	// would call the wrong upstream.
	s.rules["cn"] = wrongUp
	s.rules["second"] = wrongUp
	s.rules["default"] = defUp

	serve := func(name string, id uint16) {
		t.Helper()
		w := &captureWriter{}
		s.ServeDNS(w, testQuery(name, dns.TypeA, id))
		_ = w.msg(t)
	}

	serve("www.example.com.", 1)
	if cnUp.calls.Load() != 1 || wrongUp.calls.Load() != 0 || defUp.calls.Load() != 0 || secondUp.calls.Load() != 0 {
		t.Fatalf("matched rule calls: cn=%d wrong=%d default=%d second=%d",
			cnUp.calls.Load(), wrongUp.calls.Load(), defUp.calls.Load(), secondUp.calls.Load())
	}

	// First matching rule has no upstream: must fall back to default, not
	// continue to the later matching rule.
	serve("missing.com.", 2)
	if defUp.calls.Load() != 1 || secondUp.calls.Load() != 0 || wrongUp.calls.Load() != 0 {
		t.Fatalf("missing-upstream fallback calls: default=%d second=%d wrong=%d",
			defUp.calls.Load(), secondUp.calls.Load(), wrongUp.calls.Load())
	}

	serve("nomatch.example.", 3)
	if defUp.calls.Load() != 2 || wrongUp.calls.Load() != 0 {
		t.Fatalf("no-match calls: default=%d wrong=%d", defUp.calls.Load(), wrongUp.calls.Load())
	}
}

type staticMatch struct {
	name  string
	match bool
}

func (m staticMatch) Name() string                  { return m.name }
func (m staticMatch) IsMatch(*request.Request) bool { return m.match }

func TestServerLiteralRuleFallback(t *testing.T) {
	upSecond := &countingUpstream{msg: testAnswerMsg("second.example.", 60)}
	upThird := &countingUpstream{msg: testAnswerMsg("third.example.", 60)}
	upDefault := &countingUpstream{msg: testAnswerMsg("default.example.", 60)}

	s := &Server{
		matchers: []match.Match{
			staticMatch{name: "first", match: false},
			staticMatch{name: "second", match: true},
			staticMatch{name: "third", match: true},
		},
		rules: map[string]upstream.Upstream{
			"second":  upSecond,
			"third":   upThird,
			"default": upDefault,
		},
		c: newResponseCache(testCacheSettings(), 0),
	}
	w := &captureWriter{}
	s.ServeDNS(w, testQuery("legacy.example.", dns.TypeA, 1))
	_ = w.msg(t)
	if upSecond.calls.Load() != 1 || upThird.calls.Load() != 0 || upDefault.calls.Load() != 0 {
		t.Fatalf("legacy rule calls: second=%d third=%d default=%d",
			upSecond.calls.Load(), upThird.calls.Load(), upDefault.calls.Load())
	}

	sMissing := &Server{
		matchers: []match.Match{
			staticMatch{name: "missing", match: true},
			staticMatch{name: "second", match: true},
		},
		rules: map[string]upstream.Upstream{
			"second":  upSecond,
			"default": upDefault,
		},
		c: newResponseCache(testCacheSettings(), 0),
	}
	w = &captureWriter{}
	sMissing.ServeDNS(w, testQuery("legacy-missing.example.", dns.TypeA, 2))
	_ = w.msg(t)
	if upDefault.calls.Load() != 1 || upSecond.calls.Load() != 1 {
		t.Fatalf("legacy missing fallback calls: default=%d second=%d",
			upDefault.calls.Load(), upSecond.calls.Load())
	}
}

func TestServerNewCapturesDebug(t *testing.T) {
	old := slog.Default()
	defer slog.SetDefault(old)

	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug})))
	debugServer, err := New(&config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if !debugServer.debug {
		t.Fatal("New with debug logger did not capture debug=true")
	}
	if (&Server{}).debug {
		t.Fatal("Server literal debug zero value must be false")
	}

	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo})))
	infoServer, err := New(&config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if infoServer.debug {
		t.Fatal("New with info logger did not capture debug=false")
	}
}
