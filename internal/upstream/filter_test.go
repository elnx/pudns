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

func dropCount(reason string) uint64 {
	dropStats.Lock()
	defer dropStats.Unlock()
	return dropStats.byReason[reason]
}

func TestMimicBind9(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("www.google.com.", dns.TypeA)
	q.Extra = []dns.RR{&dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}}

	mimicBind9(&request.Request{R: q})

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
		if !req.CheckingDisabled || req.IsEdns0() == nil {
			done <- fmt.Errorf("forwarded query missing CD or EDNS")
			return
		}

		send := func(m *dns.Msg) error {
			raw, err := m.Pack()
			if err != nil {
				return err
			}
			_, err = srv.WriteToUDP(raw, peer)
			return err
		}

		badID := replyWithAnswer(req, net.IPv4(1, 1, 1, 1))
		badID.Id = req.Id + 1
		badID.CheckingDisabled = true
		badID.SetEdns0(dns.DefaultMsgSize, true)
		if err := send(badID); err != nil {
			done <- err
			return
		}

		noCD := replyWithAnswer(req, net.IPv4(2, 2, 2, 2))
		noCD.CheckingDisabled = false
		noCD.SetEdns0(dns.DefaultMsgSize, true)
		if err := send(noCD); err != nil {
			done <- err
			return
		}

		noOPT := replyWithAnswer(req, net.IPv4(3, 3, 3, 3))
		noOPT.CheckingDisabled = true
		noOPT.Extra = nil
		if err := send(noOPT); err != nil {
			done <- err
			return
		}

		time.Sleep(10 * time.Millisecond)
		genuine := replyWithAnswer(req, net.IPv4(93, 184, 216, 34))
		genuine.CheckingDisabled = true
		genuine.SetEdns0(dns.DefaultMsgSize, true)
		if err := send(genuine); err != nil {
			done <- err
			return
		}
		done <- nil
	}()

	beforeID := dropCount(reasonIDMismatch)
	beforeCD := dropCount(reasonCDNotEchoed)
	beforeEDNS := dropCount(reasonMissingEDNS)

	cfg := &Config{
		Name:   "oversea",
		Type:   "udp",
		Addr:   srv.LocalAddr().String(),
		Filter: "user",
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

	if got := dropCount(reasonIDMismatch); got != beforeID+1 {
		t.Fatalf("id_mismatch counter = %d, want %d", got, beforeID+1)
	}
	if got := dropCount(reasonCDNotEchoed); got != beforeCD+1 {
		t.Fatalf("cd_not_echoed counter = %d, want %d", got, beforeCD+1)
	}
	if got := dropCount(reasonMissingEDNS); got != beforeEDNS+1 {
		t.Fatalf("missing_edns counter = %d, want %d", got, beforeEDNS+1)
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

func TestUnknownFilter(t *testing.T) {
	cfg := &Config{
		Name:   "oversea",
		Type:   "udp",
		Addr:   "127.0.0.1:53",
		Filter: "bogus",
	}
	up, err := NewUDPClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	if _, err := up.ServeDNS(&request.Request{R: q}); err == nil {
		t.Fatal("expected error for unknown filter")
	}
}
