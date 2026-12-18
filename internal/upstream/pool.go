package upstream

import (
	"sync"

	"github.com/miekg/dns"
)

// maxIdleConnsPerAddr bounds idle connections kept for each upstream address.
const maxIdleConnsPerAddr = 16

// connPool is a small LIFO pool of idle DNS connections. Connections are only
// leased to one request at a time; a single dns.Conn must never be used by two
// goroutines concurrently.
type connPool struct {
	mu     sync.Mutex
	idle   []*dns.Conn
	max    int
	closed bool
}

func newConnPool(max int) *connPool {
	if max <= 0 {
		max = maxIdleConnsPerAddr
	}
	return &connPool{max: max}
}

func (p *connPool) get() *dns.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || len(p.idle) == 0 {
		return nil
	}
	n := len(p.idle) - 1
	co := p.idle[n]
	p.idle[n] = nil
	p.idle = p.idle[:n]
	return co
}

func (p *connPool) put(co *dns.Conn) {
	if co == nil {
		return
	}
	p.mu.Lock()
	if p.closed || len(p.idle) >= p.max {
		p.mu.Unlock()
		_ = co.Close()
		return
	}
	p.idle = append(p.idle, co)
	p.mu.Unlock()
}

func (p *connPool) closeAll() {
	p.mu.Lock()
	p.closed = true
	idle := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, co := range idle {
		_ = co.Close()
	}
}

func (p *connPool) idleCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.idle)
}
