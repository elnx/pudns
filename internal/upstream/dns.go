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

type client struct {
	config *Config

	// DoT related config
	TLSServerName string `hcl:"tls_server_name,optional"`

	c     *dns.Client
	stats *dropCounter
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
		m, _, err = c.c.Exchange(r.R, c.config.Addr)
	case FilterKernel:
		// Filtering is expected to happen in the kernel via the neatdns
		// iptables/BPF rules; the query shape matches BIND9's forwarder.
		q := r.R.Copy()
		prepareFilteredQuery(q)
		m, _, err = c.c.Exchange(q, c.config.Addr)
		if err == nil {
			sanitizeFilteredResponse(m, r.R)
		}
	case FilterUser:
		q := r.R.Copy()
		prepareFilteredQuery(q)
		m, _, err = exchangeWithFilter(c.c, q, c.config.Addr, c.stats)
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
		config: cfg,
		stats:  newDropCounter(),
		c:      &dns.Client{Net: "tcp"},
	}
	return c, nil
}

// NewDoTClient create a new dot client
func NewDoTClient(cfg *Config) (u Upstream, err error) {
	c := &client{
		config: cfg,
		stats:  newDropCounter(),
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
		config: cfg,
		stats:  newDropCounter(),
		c:      &dns.Client{Net: "udp"},
	}
	return c, nil
}
