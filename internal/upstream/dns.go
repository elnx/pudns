package upstream

import (
	"crypto/tls"
	"fmt"
	"log/slog"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

// defaultAttempts is the number of tries for a UDP upstream query before
// returning an error (one initial attempt plus one retry).
const defaultAttempts = 2

type client struct {
	config *Config

	// DoT related config
	TLSServerName string `hcl:"tls_server_name,optional"`

	c        *dns.Client
	stats    *dropCounter
	attempts int
}

// Name implements upstream.Name
func (c *client) Name() string {
	return c.config.Name
}

// ServeDNS implements upstream.ServeDNS
func (c *client) ServeDNS(r *request.Request) (m *dns.Msg, err error) {
	if r.R == nil {
		return nil, fmt.Errorf("nil dns request")
	}

	switch c.config.Filter {
	case FilterNone:
		m, err = exchangeWithRetry(c.c, r.R, c.config.Addr, c.attempts)
	case FilterKernel:
		// Filtering is expected to happen in the kernel via the neatdns
		// iptables/BPF rules; the query shape matches BIND9's forwarder.
		q := r.R.Copy()
		prepareFilteredQuery(q)
		m, err = exchangeWithRetry(c.c, q, c.config.Addr, c.attempts)
		if err == nil {
			sanitizeFilteredResponse(m, r.R)
		}
	case FilterUser:
		q := r.R.Copy()
		prepareFilteredQuery(q)
		m, _, err = exchangeWithFilterRetry(c.c, q, c.config.Addr, c.stats, c.attempts)
		if err == nil {
			sanitizeFilteredResponse(m, r.R)
		}
	default:
		err = fmt.Errorf("unexpected filter: %s", c.config.Filter)
	}
	if err != nil {
		slog.Error("serve dns", "upstream", c.config.Addr, "filter", c.config.Filter, "err", err)
		return nil, err
	}
	return m, nil
}

// NewTCPClient create a new tcp client.
func NewTCPClient(cfg *Config) (u Upstream, err error) {
	c := &client{
		config:   cfg,
		stats:    newDropCounter(),
		c:        &dns.Client{Net: "tcp"},
		attempts: defaultAttempts,
	}
	return c, nil
}

// NewDoTClient create a new dot client
func NewDoTClient(cfg *Config) (u Upstream, err error) {
	c := &client{
		config:   cfg,
		stats:    newDropCounter(),
		attempts: defaultAttempts,
	}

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
	c := &client{
		config:   cfg,
		stats:    newDropCounter(),
		c:        &dns.Client{Net: "udp"},
		attempts: defaultAttempts,
	}
	return c, nil
}
