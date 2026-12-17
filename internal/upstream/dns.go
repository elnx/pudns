package upstream

import (
	"crypto/tls"
	"fmt"
	"log/slog"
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

	c *dns.Client
}

// Name implements upstream.Name
func (c *client) Name() string {
	return c.config.Name
}

// mimicBind9 makes the forwarded query look like BIND9's recursive query:
// CD=1 and an EDNS0 OPT with DO=1. Poisoned replies typically fail to echo
// these fields.
func mimicBind9(r *request.Request) {
	r.R.CheckingDisabled = true
	r.R.Extra = r.R.Extra[:0]
	r.R.SetEdns0(dns.DefaultMsgSize, true)
}

// ServeDNS implements upstream.ServeDNS
func (c *client) ServeDNS(r *request.Request) (m *dns.Msg, err error) {
	switch c.config.Filter {
	case "":
		m, _, err = c.c.Exchange(r.R, c.config.Addr)
	case "kernel":
		mimicBind9(r)
		m, _, err = c.c.Exchange(r.R, c.config.Addr)
	case "user":
		mimicBind9(r)
		m, _, err = exchangeWithFilter(c.c, r.R, c.config.Addr)
	default:
		return nil, fmt.Errorf("unexpected filter: %s", c.config.Filter)
	}
	if err != nil {
		slog.Error("serve dns", "err", err)
		return nil, err
	}
	return m, nil
}

func exchangeWithFilter(c *dns.Client, m *dns.Msg, a string) (*dns.Msg, time.Duration, error) {
	co, err := c.Dial(a)
	if err != nil {
		return nil, 0, err
	}
	defer co.Close()

	opt := m.IsEdns0()
	if opt != nil && opt.UDPSize() >= dns.MinMsgSize {
		co.UDPSize = opt.UDPSize()
	} else if c.UDPSize >= dns.MinMsgSize {
		co.UDPSize = c.UDPSize
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	t := time.Now()
	co.SetWriteDeadline(t.Add(timeout))
	co.SetReadDeadline(t.Add(timeout))
	co.TsigSecret, co.TsigProvider = c.TsigSecret, c.TsigProvider

	if err = co.WriteMsg(m); err != nil {
		return nil, 0, err
	}
	slog.Debug("upstream query sent",
		"upstream", a,
		"id", m.Id,
		"cd", m.CheckingDisabled,
		"edns", opt != nil)

	for {
		r, err := co.ReadMsg()
		if err != nil {
			return nil, time.Since(t), err
		}

		slog.Debug("upstream response received",
			"upstream", a,
			"id", r.Id,
			"query_id", m.Id,
			"cd", r.CheckingDisabled,
			"answers", len(r.Answer),
			"extra", len(r.Extra),
			"rcode", dns.RcodeToString[r.Rcode])

		var reason string
		switch {
		case r.Id != m.Id:
			reason = reasonIDMismatch
		case !r.CheckingDisabled:
			reason = reasonCDNotEchoed
		case len(r.Extra) == 0:
			reason = reasonMissingEDNS
		}
		if reason != "" {
			total, reasonTotal := recordDrop(reason)
			slog.Debug("drop suspicious response",
				"upstream", a,
				"id", r.Id,
				"reason", reason,
				"total", total,
				"reason_total", reasonTotal)
			continue
		}

		slog.Debug("upstream response accepted",
			"upstream", a,
			"id", r.Id,
			"answers", len(r.Answer),
			"extra", len(r.Extra))
		return r, time.Since(t), nil
	}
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
	c.c = &dns.Client{Net: "udp"}
	return c, nil
}
