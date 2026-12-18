package upstream

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

func TestUDPConnectionReuse(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	peers := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, dns.DefaultMsgSize)
		for {
			n, peer, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := new(dns.Msg)
			if err := req.Unpack(buf[:n]); err != nil {
				return
			}
			resp := replyWithAnswer(req, net.IPv4(93, 184, 216, 34))
			raw, err := resp.Pack()
			if err != nil {
				return
			}
			if _, err := srv.WriteToUDP(raw, peer); err != nil {
				return
			}
			peers <- peer.String()
		}
	}()
	defer func() {
		_ = srv.Close()
		<-done
	}()

	up, err := NewUDPClient(&Config{
		Name: "udp-reuse",
		Type: "udp",
		Addr: srv.LocalAddr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	defer c.Close()

	for range 2 {
		m, err := up.ServeDNS(&request.Request{R: failoverQuery()})
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Answer) != 1 {
			t.Fatalf("answers = %d, want 1", len(m.Answer))
		}
	}

	first := <-peers
	second := <-peers
	if first != second {
		t.Fatalf("UDP peer changed between queries: %q -> %q", first, second)
	}
	if got := c.pools[0].idleCount(); got != 1 {
		t.Fatalf("idle connections = %d, want 1", got)
	}
}

func TestConnPoolBounded(t *testing.T) {
	p := newConnPool(2)
	var pairs [][2]net.Conn
	for range 3 {
		a, b := net.Pipe()
		pairs = append(pairs, [2]net.Conn{a, b})
		p.put(&dns.Conn{Conn: a})
	}
	defer func() {
		for _, pair := range pairs {
			_ = pair[1].Close()
		}
	}()

	if got := p.idleCount(); got != 2 {
		t.Fatalf("idle count = %d, want 2", got)
	}
	if co := p.get(); co == nil {
		t.Fatal("expected first pooled connection")
	} else {
		_ = co.Close()
	}
	if co := p.get(); co == nil {
		t.Fatal("expected second pooled connection")
	} else {
		_ = co.Close()
	}
	if co := p.get(); co != nil {
		_ = co.Close()
		t.Fatal("expected empty pool")
	}

	p.put(&dns.Conn{Conn: pairs[0][1]})
	p.closeAll()
	if co := p.get(); co != nil {
		_ = co.Close()
		t.Fatal("expected closed pool to return nil")
	}
	p.put(&dns.Conn{Conn: pairs[1][1]})
	if got := p.idleCount(); got != 0 {
		t.Fatalf("idle count after close = %d, want 0", got)
	}
}

func startTCPTestResponder(t *testing.T) (addr string, accepts, queries *atomic.Int64) {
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
				for {
					req, err := co.ReadMsg()
					if err != nil {
						return
					}
					queries.Add(1)
					resp := replyWithAnswer(req, net.IPv4(93, 184, 216, 34))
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

func TestTCPConnectionReuse(t *testing.T) {
	addr, accepts, queries := startTCPTestResponder(t)

	up, err := NewTCPClient(&Config{
		Name: "tcp-reuse",
		Type: "tcp",
		Addr: addr,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	defer c.Close()

	for range 2 {
		m, err := up.ServeDNS(&request.Request{R: failoverQuery()})
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Answer) != 1 {
			t.Fatalf("answers = %d, want 1", len(m.Answer))
		}
	}

	deadline := time.Now().Add(time.Second)
	for queries.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := accepts.Load(); got != 1 {
		t.Fatalf("TCP accepts = %d, want 1 reused connection", got)
	}
	if got := queries.Load(); got != 2 {
		t.Fatalf("TCP queries = %d, want 2", got)
	}
	if got := c.pools[0].idleCount(); got != 1 {
		t.Fatalf("idle connections = %d, want 1", got)
	}
}
