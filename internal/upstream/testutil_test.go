package upstream

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type loopUDPResponder struct {
	conn  *net.UDPConn
	calls atomic.Int64
	done  chan struct{}
}

func startLoopUDPResponder(t *testing.T, handler func(*dns.Msg) *dns.Msg) *loopUDPResponder {
	t.Helper()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}

	r := &loopUDPResponder{conn: conn, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		buf := make([]byte, dns.DefaultMsgSize)
		for {
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			r.calls.Add(1)
			req := new(dns.Msg)
			if err := req.Unpack(buf[:n]); err != nil {
				continue
			}
			resp := handler(req)
			if resp == nil {
				continue
			}
			raw, err := resp.Pack()
			if err != nil {
				continue
			}
			if _, err := conn.WriteToUDP(raw, peer); err != nil {
				return
			}
		}
	}()

	t.Cleanup(func() {
		_ = conn.Close()
		<-r.done
	})
	return r
}

func (r *loopUDPResponder) Addr() string {
	return r.conn.LocalAddr().String()
}

func (r *loopUDPResponder) Calls() int64 {
	return r.calls.Load()
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Unix(1_000_000, 0)}
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	f.t = f.t.Add(d)
	f.mu.Unlock()
}
