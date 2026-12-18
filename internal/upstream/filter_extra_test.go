package upstream

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

func TestFilteredQueryCopyDoesNotMutateExtraBacking(t *testing.T) {
	orig := new(dns.Msg)
	orig.SetQuestion("www.google.com.", dns.TypeA)
	orig.Extra = make([]dns.RR, 1, 4)
	orig.Extra[0] = &dns.TXT{
		Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeTXT, Class: dns.ClassINET},
		Txt: []string{"keep"},
	}

	copied := filteredQueryCopy(orig)
	if !copied.CheckingDisabled {
		t.Fatal("filtered copy missing CD")
	}
	opt := copied.IsEdns0()
	if opt == nil || !opt.Do() || opt.UDPSize() != dns.DefaultMsgSize {
		t.Fatalf("filtered copy OPT = %#v", opt)
	}
	if len(copied.Extra) != 1 {
		t.Fatalf("filtered copy Extra len = %d, want 1", len(copied.Extra))
	}

	if orig.CheckingDisabled {
		t.Fatal("original CD was mutated")
	}
	if len(orig.Extra) != 1 {
		t.Fatalf("original Extra len = %d, want 1", len(orig.Extra))
	}
	if orig.Extra[0].Header().Rrtype != dns.TypeTXT {
		t.Fatalf("original Extra backing array was overwritten with %s", dns.TypeToString[orig.Extra[0].Header().Rrtype])
	}
	if txt, ok := orig.Extra[0].(*dns.TXT); !ok || len(txt.Txt) != 1 || txt.Txt[0] != "keep" {
		t.Fatalf("original Extra[0] = %#v", orig.Extra[0])
	}
	if len(orig.Question) != 1 || orig.Question[0].Name != "www.google.com." {
		t.Fatalf("original Question mutated: %#v", orig.Question)
	}
}

func startFilteredTCPResponder(t *testing.T) (addr string, accepts, queries *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepts = new(atomic.Int64)
	queries = new(atomic.Int64)
	acceptDone := make(chan struct{})
	var handlers sync.WaitGroup

	go func() {
		defer close(acceptDone)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			handlers.Add(1)
			go func(conn net.Conn) {
				defer handlers.Done()
				defer conn.Close()
				co := &dns.Conn{Conn: conn}
				first := true
				for {
					req, err := co.ReadMsg()
					if err != nil {
						return
					}
					queries.Add(1)
					if !req.CheckingDisabled || req.IsEdns0() == nil || !req.IsEdns0().Do() {
						return
					}
					if first {
						first = false
						// A short stream frame must be counted as malformed
						// and skipped, then the valid response accepted.
						if _, err := conn.Write([]byte{0, 3, 1, 2, 3}); err != nil {
							return
						}
					}
					resp := replyWithAnswer(req, net.IPv4(93, 184, 216, 34))
					resp.CheckingDisabled = true
					resp.SetEdns0(dns.DefaultMsgSize, true)
					if err := co.WriteMsg(resp); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		<-acceptDone
		handlers.Wait()
	})
	return ln.Addr().String(), accepts, queries
}

func TestServeDNSUserFilterTCPReuseAndMalformedFrame(t *testing.T) {
	addr, accepts, queries := startFilteredTCPResponder(t)

	up, err := NewTCPClient(&Config{
		Name:   "filter-tcp",
		Type:   "tcp",
		Addr:   addr,
		Filter: FilterUser,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	defer c.Close()

	q := new(dns.Msg)
	q.SetQuestion("www.google.com.", dns.TypeA)
	q.Id = dns.Id()

	for range 2 {
		m, err := up.ServeDNS(&request.Request{R: q})
		if err != nil {
			t.Fatal(err)
		}
		if m.CheckingDisabled || m.IsEdns0() != nil {
			t.Fatal("filtered response was not sanitized")
		}
		if len(m.Answer) != 1 {
			t.Fatalf("answers = %d, want 1", len(m.Answer))
		}
	}
	if q.CheckingDisabled || q.IsEdns0() != nil {
		t.Fatal("original request was mutated")
	}
	if got := accepts.Load(); got != 1 {
		t.Fatalf("TCP accepts = %d, want 1 reused connection", got)
	}
	if got := queries.Load(); got != 2 {
		t.Fatalf("TCP queries = %d, want 2", got)
	}
	if got := c.stats.count(reasonMalformedPacket); got != 1 {
		t.Fatalf("malformed_packet counter = %d, want 1", got)
	}
	if got := c.pools[0].idleCount(); got != 1 {
		t.Fatalf("idle connections = %d, want 1", got)
	}
}

func TestDropCounterConcurrent(t *testing.T) {
	reasons := []string{
		reasonMalformedPacket,
		reasonIDMismatch,
		reasonInvalidResponse,
		reasonQuestionMismatch,
		reasonCDNotEchoed,
		reasonMissingEDNS,
	}
	const goroutines = 8
	const perGoroutine = 1000

	d := newDropCounter()
	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := range perGoroutine {
				d.record(reasons[(g+i)%len(reasons)])
			}
		}(g)
	}
	wg.Wait()

	var sum uint64
	for _, reason := range reasons {
		sum += d.count(reason)
	}
	if want := uint64(goroutines * perGoroutine); sum != want {
		t.Fatalf("sum of reason counters = %d, want %d", sum, want)
	}
	if got := d.total.Load(); got != sum {
		t.Fatalf("total = %d, want %d", got, sum)
	}

	total, reasonTotal := d.record("unknown_reason")
	if total != sum+1 || reasonTotal != 0 {
		t.Fatalf("unknown record = (%d, %d), want (%d, 0)", total, reasonTotal, sum+1)
	}
	if got := d.count("unknown_reason"); got != 0 {
		t.Fatalf("unknown count = %d, want 0", got)
	}
	var nilCounter *dropCounter
	if got := nilCounter.count(reasonMalformedPacket); got != 0 {
		t.Fatalf("nil counter count = %d, want 0", got)
	}
}
