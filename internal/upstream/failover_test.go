package upstream

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

func startResponder(t *testing.T, handler func(*dns.Msg) *dns.Msg) (*net.UDPConn, *atomic.Int64, <-chan error) {
	t.Helper()
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 512)
		_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, peer, err := srv.ReadFromUDP(buf)
		if err != nil {
			done <- err
			return
		}
		calls.Add(1)
		req := new(dns.Msg)
		if err := req.Unpack(buf[:n]); err != nil {
			done <- err
			return
		}
		resp := handler(req)
		if resp == nil {
			done <- nil
			return
		}
		raw, err := resp.Pack()
		if err != nil {
			done <- err
			return
		}
		_, err = srv.WriteToUDP(raw, peer)
		done <- err
	}()
	return srv, &calls, done
}

func failoverQuery() *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion("www.example.com.", dns.TypeA)
	return q
}

func TestServeDNSFailoverOnServfail(t *testing.T) {
	first, firstCalls, firstDone := startResponder(t, func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		return m
	})
	defer first.Close()
	second, secondCalls, secondDone := startResponder(t, func(req *dns.Msg) *dns.Msg {
		return replyWithAnswer(req, net.IPv4(93, 184, 216, 34))
	})
	defer second.Close()

	cfg := &Config{
		Name:  "oversea",
		Type:  "udp",
		Addrs: []string{first.LocalAddr().String(), second.LocalAddr().String()},
	}
	up, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	m, err := up.ServeDNS(&request.Request{R: failoverQuery()})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if err := <-secondDone; err != nil {
		t.Fatal(err)
	}
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("rcode=%d answers=%d", m.Rcode, len(m.Answer))
	}
	if firstCalls.Load() != 1 || secondCalls.Load() != 1 {
		t.Fatalf("calls first=%d second=%d, want 1/1", firstCalls.Load(), secondCalls.Load())
	}
}

func TestServeDNSFailoverOnTimeout(t *testing.T) {
	first, firstCalls, firstDone := startResponder(t, func(*dns.Msg) *dns.Msg {
		return nil // drop packet
	})
	defer first.Close()
	second, secondCalls, secondDone := startResponder(t, func(req *dns.Msg) *dns.Msg {
		reply := replyWithAnswer(req, net.IPv4(142, 251, 152, 119))
		reply.CheckingDisabled = req.CheckingDisabled
		if req.IsEdns0() != nil {
			reply.SetEdns0(dns.DefaultMsgSize, true)
		}
		return reply
	})
	defer second.Close()

	cfg := &Config{
		Name:   "oversea",
		Type:   "udp",
		Filter: FilterUser,
		Addrs:  []string{first.LocalAddr().String(), second.LocalAddr().String()},
	}
	up, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	c.c.Timeout = 50 * time.Millisecond

	m, err := up.ServeDNS(&request.Request{R: failoverQuery()})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if err := <-secondDone; err != nil {
		t.Fatal(err)
	}
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("rcode=%d answers=%d", m.Rcode, len(m.Answer))
	}
	if firstCalls.Load() != 1 || secondCalls.Load() != 1 {
		t.Fatalf("calls first=%d second=%d, want 1/1", firstCalls.Load(), secondCalls.Load())
	}
}

func TestAddressesValidation(t *testing.T) {
	cases := []Config{
		{Name: "u", Type: "udp"},
		{Name: "u", Type: "udp", Addr: "8.8.8.8:53", Addrs: []string{"8.8.4.4:53"}},
		{Name: "u", Type: "udp", Addr: "invalid"},
	}
	for i, cfg := range cases {
		if _, err := New(&cfg); err == nil {
			t.Errorf("case %d: expected address validation error", i)
		}
	}
	if _, err := New(&Config{Name: "u", Type: "udp", Addr: "8.8.8.8:53"}); err != nil {
		t.Errorf("valid single addr rejected: %v", err)
	}
	if _, err := New(&Config{Name: "u", Type: "udp", Addrs: []string{"8.8.4.4:53", "8.8.8.8:53"}}); err != nil {
		t.Errorf("valid addr list rejected: %v", err)
	}
}
