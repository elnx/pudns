package upstream

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

type client struct {
	config *Config

	// DoT related config
	TLSServerName string `hcl:"tls_server_name,optional"`

	// AntiPollution enables heuristic filtering of plain UDP replies.
	AntiPollution bool `hcl:"anti_pollution,optional"`

	c *dns.Client
}

// Name implements upstream.Name
func (c *client) Name() string {
	return c.config.Name
}

// ServeDNS implements upstream.ServeDNS
func (c *client) ServeDNS(r *request.Request) (m *dns.Msg, err error) {
	if c.AntiPollution && c.c.Net == "udp" {
		m, err = c.exchangeUDPFiltered(r)
	} else {
		m, _, err = c.c.Exchange(r.R, c.config.Addr)
	}
	if err != nil {
		log.Printf("serve dns: %v", err)
		return nil, err
	}
	return m, nil
}

const defaultUDPTimeout = 2 * time.Second

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, dns.MaxMsgSize)
		return &b
	},
}

func (c *client) exchangeUDPFiltered(r *request.Request) (*dns.Msg, error) {
	addr, err := net.ResolveUDPAddr("udp", c.config.Addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	timeout := c.c.Timeout
	if timeout <= 0 {
		timeout = c.c.ReadTimeout
	}
	if timeout <= 0 {
		timeout = defaultUDPTimeout
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}

	out, err := r.R.Pack()
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(out); err != nil {
		return nil, err
	}

	bufPtr := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bufPtr)
	buf := *bufPtr

	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		m := new(dns.Msg)
		if err := m.Unpack(pkt); err != nil {
			continue
		}
		if m.Id != r.R.Id || !m.Response || !matchesQuestion(m, r.R) {
			continue
		}
		if shouldDropResponse(m, pkt) {
			log.Printf("drop suspicious response from %s for %s", c.config.Addr, r.Name())
			continue
		}
		return m, nil
	}
}

func matchesQuestion(m, q *dns.Msg) bool {
	if len(q.Question) == 0 {
		return true
	}
	if len(m.Question) != len(q.Question) {
		return false
	}
	for i := range q.Question {
		a, b := m.Question[i], q.Question[i]
		if a.Qtype != b.Qtype || a.Qclass != b.Qclass || !strings.EqualFold(a.Name, b.Name) {
			return false
		}
	}
	return true
}

// NewTCPClient create a new tcp client.
func NewTCPClient(cfg *Config) (u Upstream, err error) {
	c := &client{config: cfg}
	c.c = &dns.Client{
		Net: "tcp",
	}
	return c, nil
}

// NewDoTClient create a new dot client
func NewDoTClient(cfg *Config) (u Upstream, err error) {
	c := &client{config: cfg}

	if cfg.Options != nil {
		var diags hcl.Diagnostics
		diags = gohcl.DecodeBody(cfg.Options, nil, c)
		if diags.HasErrors() {
			return nil, fmt.Errorf("new dot client: %w", diags)
		}
	}

	c.c = &dns.Client{
		Net: "tcp-tls",
		TLSConfig: &tls.Config{
			ServerName: c.TLSServerName,
		},
	}
	return c, nil
}

// NewUDPClient create a new udp client.
func NewUDPClient(cfg *Config) (u Upstream, err error) {
	c := &client{config: cfg}

	if cfg.Options != nil {
		var diags hcl.Diagnostics
		diags = gohcl.DecodeBody(cfg.Options, nil, c)
		if diags.HasErrors() {
			return nil, fmt.Errorf("new udp client: %w", diags)
		}
	}

	c.c = &dns.Client{Net: "udp"}
	return c, nil
}
