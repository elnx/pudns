package upstream

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

func replyWithAnswer(req *dns.Msg, ip net.IP) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionDesired = true
	m.RecursionAvailable = true
	m.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   ip,
		},
	}
	return m
}

func sendMsg(srv *net.UDPConn, peer *net.UDPAddr, m *dns.Msg) error {
	raw, err := m.Pack()
	if err != nil {
		return err
	}
	_, err = srv.WriteToUDP(raw, peer)
	return err
}

func TestPrepareFilteredQuery(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("www.google.com.", dns.TypeA)
	q.Extra = []dns.RR{&dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}}

	prepareFilteredQuery(q)

	if !q.CheckingDisabled {
		t.Fatal("CheckingDisabled not set")
	}
	opt := q.IsEdns0()
	if opt == nil {
		t.Fatal("EDNS0 OPT not set")
	}
	if !opt.Do() {
		t.Fatal("DO bit not set")
	}
	if opt.UDPSize() != dns.DefaultMsgSize {
		t.Fatalf("UDPSize = %d, want %d", opt.UDPSize(), dns.DefaultMsgSize)
	}
	if len(q.Extra) != 1 {
		t.Fatalf("Extra length = %d, want 1", len(q.Extra))
	}
}

func TestServeDNSUserFilter(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	q := new(dns.Msg)
	q.SetQuestion("www.google.com.", dns.TypeA)
	q.Id = dns.Id()

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		n, peer, err := srv.ReadFromUDP(buf)
		if err != nil {
			done <- err
			return
		}
		req := new(dns.Msg)
		if err := req.Unpack(buf[:n]); err != nil {
			done <- err
			return
		}
		if !req.CheckingDisabled || req.IsEdns0() == nil || !req.IsEdns0().Do() {
			done <- fmt.Errorf("forwarded query missing CD or EDNS DO")
			return
		}

		// Malformed short packet.
		if _, err := srv.WriteToUDP([]byte{1, 2, 3}, peer); err != nil {
			done <- err
			return
		}
		time.Sleep(2 * time.Millisecond)

		// Truncated message with no question section: fails question matching.
		badHeader := make([]byte, 12)
		badHeader[0] = byte(req.Id >> 8)
		badHeader[1] = byte(req.Id)
		badHeader[2] = 0x80
		badHeader[5] = 1
		if _, err := srv.WriteToUDP(badHeader, peer); err != nil {
			done <- err
			return
		}
		time.Sleep(2 * time.Millisecond)

		badID := replyWithAnswer(req, net.IPv4(1, 1, 1, 1))
		badID.Id = req.Id + 1
		badID.CheckingDisabled = true
		badID.SetEdns0(dns.DefaultMsgSize, true)
		if err := sendMsg(srv, peer, badID); err != nil {
			done <- err
			return
		}
		time.Sleep(2 * time.Millisecond)

		invalid := replyWithAnswer(req, net.IPv4(2, 2, 2, 2))
		invalid.Response = false
		invalid.CheckingDisabled = true
		invalid.SetEdns0(dns.DefaultMsgSize, true)
		if err := sendMsg(srv, peer, invalid); err != nil {
			done <- err
			return
		}
		time.Sleep(2 * time.Millisecond)

		wrongQuestion := replyWithAnswer(req, net.IPv4(3, 3, 3, 3))
		wrongQuestion.Question[0] = dns.Question{Name: "example.net.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
		wrongQuestion.CheckingDisabled = true
		wrongQuestion.SetEdns0(dns.DefaultMsgSize, true)
		if err := sendMsg(srv, peer, wrongQuestion); err != nil {
			done <- err
			return
		}
		time.Sleep(2 * time.Millisecond)

		noCD := replyWithAnswer(req, net.IPv4(4, 4, 4, 4))
		noCD.CheckingDisabled = false
		noCD.SetEdns0(dns.DefaultMsgSize, true)
		if err := sendMsg(srv, peer, noCD); err != nil {
			done <- err
			return
		}
		time.Sleep(2 * time.Millisecond)

		nonOPTOpt := replyWithAnswer(req, net.IPv4(5, 5, 5, 5))
		nonOPTOpt.CheckingDisabled = true
		nonOPTOpt.Extra = []dns.RR{
			&dns.TXT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"x"}},
		}
		if err := sendMsg(srv, peer, nonOPTOpt); err != nil {
			done <- err
			return
		}
		time.Sleep(2 * time.Millisecond)

		genuine := replyWithAnswer(req, net.IPv4(93, 184, 216, 34))
		genuine.CheckingDisabled = true
		genuine.SetEdns0(dns.DefaultMsgSize, true)
		if err := sendMsg(srv, peer, genuine); err != nil {
			done <- err
			return
		}
		done <- nil
	}()

	cfg := &Config{
		Name:   "oversea",
		Type:   "udp",
		Addr:   srv.LocalAddr().String(),
		Filter: FilterUser,
	}
	up, err := NewUDPClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	stats := up.(*client).stats

	m, err := up.ServeDNS(&request.Request{R: q})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	checks := map[string]uint64{
		reasonMalformedPacket:  1,
		reasonIDMismatch:       1,
		reasonInvalidResponse:  1,
		reasonQuestionMismatch: 2,
		reasonCDNotEchoed:      1,
		reasonMissingEDNS:      1,
	}
	for reason, want := range checks {
		if got := stats.count(reason); got != want {
			t.Errorf("%s counter = %d, want %d", reason, got, want)
		}
	}

	if q.CheckingDisabled || q.IsEdns0() != nil {
		t.Fatal("original request was mutated")
	}
	if m.CheckingDisabled || m.IsEdns0() != nil {
		t.Fatal("filtered response was not sanitized")
	}
	if len(m.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(m.Answer))
	}
	a, ok := m.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("expected A answer, got %T", m.Answer[0])
	}
	if !a.A.Equal(net.IPv4(93, 184, 216, 34)) {
		t.Fatalf("got answer %v, want genuine response", a.A)
	}
}

func TestServeDNSUserFilterTimeout(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	q := new(dns.Msg)
	q.SetQuestion("www.google.com.", dns.TypeA)
	q.Id = dns.Id()

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		n, peer, err := srv.ReadFromUDP(buf)
		if err != nil {
			done <- err
			return
		}
		req := new(dns.Msg)
		if err := req.Unpack(buf[:n]); err != nil {
			done <- err
			return
		}
		forged := replyWithAnswer(req, net.IPv4(1, 2, 3, 4))
		forged.CheckingDisabled = false
		forged.SetEdns0(dns.DefaultMsgSize, true)
		done <- sendMsg(srv, peer, forged)
	}()

	cfg := &Config{
		Name:   "oversea",
		Type:   "udp",
		Addr:   srv.LocalAddr().String(),
		Filter: FilterUser,
	}
	up, err := NewUDPClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	c.c.Timeout = 100 * time.Millisecond

	if _, err := up.ServeDNS(&request.Request{R: q}); err == nil {
		t.Fatal("expected timeout error when only forged responses arrive")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := c.stats.count(reasonCDNotEchoed); got != 1 {
		t.Fatalf("cd_not_echoed counter = %d, want 1", got)
	}
}

func TestServeDNSKernelFilter(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	q := new(dns.Msg)
	q.SetQuestion("www.google.com.", dns.TypeA)
	q.Id = dns.Id()

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		n, peer, err := srv.ReadFromUDP(buf)
		if err != nil {
			done <- err
			return
		}
		req := new(dns.Msg)
		if err := req.Unpack(buf[:n]); err != nil {
			done <- err
			return
		}
		if !req.CheckingDisabled || req.IsEdns0() == nil {
			done <- fmt.Errorf("kernel filter query missing CD or EDNS")
			return
		}
		reply := replyWithAnswer(req, net.IPv4(93, 184, 216, 34))
		reply.CheckingDisabled = true
		reply.SetEdns0(dns.DefaultMsgSize, true)
		done <- sendMsg(srv, peer, reply)
	}()

	cfg := &Config{
		Name:   "oversea",
		Type:   "udp",
		Addr:   srv.LocalAddr().String(),
		Filter: FilterKernel,
	}
	up, err := NewUDPClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	m, err := up.ServeDNS(&request.Request{R: q})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if q.CheckingDisabled || q.IsEdns0() != nil {
		t.Fatal("original request was mutated")
	}
	if m.CheckingDisabled || m.IsEdns0() != nil {
		t.Fatal("filtered response was not sanitized")
	}
	if len(m.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(m.Answer))
	}
}

func TestValidateFilterAtStartup(t *testing.T) {
	if _, err := New(&Config{
		Name:   "oversea",
		Type:   "udp",
		Addr:   "127.0.0.1:53",
		Filter: "bogus",
	}); err == nil {
		t.Fatal("expected error for unknown filter")
	}

	for _, f := range []string{FilterNone, FilterKernel, FilterUser} {
		if _, err := New(&Config{
			Name:   "oversea",
			Type:   "udp",
			Addr:   "127.0.0.1:53",
			Filter: f,
		}); err != nil {
			t.Errorf("filter %q rejected: %v", f, err)
		}
	}
}

func TestServeDNSUserFilterRetriesOnTimeout(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	q := new(dns.Msg)
	q.SetQuestion("www.google.com.", dns.TypeA)
	q.Id = dns.Id()

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		// First query is intentionally dropped to simulate a lost UDP packet.
		if _, _, err := srv.ReadFromUDP(buf); err != nil {
			done <- err
			return
		}
		n, peer, err := srv.ReadFromUDP(buf)
		if err != nil {
			done <- err
			return
		}
		req := new(dns.Msg)
		if err := req.Unpack(buf[:n]); err != nil {
			done <- err
			return
		}
		if !req.CheckingDisabled || req.IsEdns0() == nil {
			done <- fmt.Errorf("retried query missing CD or EDNS")
			return
		}
		reply := replyWithAnswer(req, net.IPv4(142, 251, 152, 119))
		reply.CheckingDisabled = true
		reply.SetEdns0(dns.DefaultMsgSize, true)
		done <- sendMsg(srv, peer, reply)
	}()

	cfg := &Config{
		Name:   "oversea",
		Type:   "udp",
		Addr:   srv.LocalAddr().String(),
		Filter: FilterUser,
	}
	up, err := NewUDPClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	c.c.Timeout = 50 * time.Millisecond
	c.attempts = 2

	m, err := up.ServeDNS(&request.Request{R: q})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(m.Answer) != 1 {
		t.Fatalf("expected 1 answer after retry, got %d", len(m.Answer))
	}
	if a := m.Answer[0].(*dns.A); !a.A.Equal(net.IPv4(142, 251, 152, 119)) {
		t.Fatalf("got answer %v", a.A)
	}
}
