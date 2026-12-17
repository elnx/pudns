package server

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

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
		c:         newResponseCache(600*time.Second, 0),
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
