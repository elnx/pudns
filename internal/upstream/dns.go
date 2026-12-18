package upstream

import (
	"crypto/tls"
	"fmt"
	"log/slog"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/logging"
	"github.com/elnx/pudns/internal/request"
)

// defaultAttempts is the minimum number of tries for a query. A single
// address is retried once; with multiple addresses all addresses are tried
// before any address is repeated.
const defaultAttempts = 2

type client struct {
	config *Config

	// DoT related config
	TLSServerName string `hcl:"tls_server_name,optional"`

	c        *dns.Client
	stats    *dropCounter
	addrs    []string
	attempts int
}

// Name implements upstream.Name
func (c *client) Name() string {
	return c.config.Name
}

func isFailoverResponse(m *dns.Msg) bool {
	if m == nil {
		return true
	}
	return m.Rcode == dns.RcodeServerFailure || m.Rcode == dns.RcodeRefused
}

// ServeDNS implements upstream.ServeDNS. Multiple addresses are tried in
// order; a timeout, transport error, SERVFAIL or REFUSED moves to the next
// address. With one address the query is retried once by default.
func (c *client) ServeDNS(r *request.Request) (*dns.Msg, error) {
	if r.R == nil {
		return nil, fmt.Errorf("nil dns request")
	}

	query := r.R
	if c.config.Filter != FilterNone {
		query = r.R.Copy()
		prepareFilteredQuery(query)
	}

	attempts := c.attempts
	if attempts < 1 {
		attempts = 1
	}
	if len(c.addrs) > attempts {
		attempts = len(c.addrs)
	}

	var lastResp *dns.Msg
	var lastErr error

	for attempt := 0; attempt < attempts; attempt++ {
		addr := c.addrs[attempt%len(c.addrs)]
		var m *dns.Msg
		var err error

		switch c.config.Filter {
		case FilterNone:
			m, _, err = c.c.Exchange(query, addr)
		case FilterKernel:
			m, _, err = c.c.Exchange(query, addr)
		case FilterUser:
			m, _, err = exchangeWithFilter(c.c, query, addr, c.stats)
		default:
			err = fmt.Errorf("unexpected filter: %s", c.config.Filter)
		}

		if err == nil && c.config.Filter != FilterNone {
			sanitizeFilteredResponse(m, r.R)
		}

		if err == nil && !isFailoverResponse(m) {
			return m, nil
		}

		if err != nil {
			lastErr = err
		} else {
			lastResp = m
		}

		if logging.Enabled(slog.LevelDebug) {
			attrs := []any{
				"upstream", addr,
				"attempt", attempt + 1,
				"max_attempts", attempts,
			}
			if err != nil {
				attrs = append(attrs, "err", err)
			} else {
				attrs = append(attrs, "rcode", dns.RcodeToString[m.Rcode])
			}
			slog.Debug("upstream attempt failed", attrs...)
		}
	}

	if lastResp != nil {
		return lastResp, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no upstream addresses")
	}
	slog.Error("serve dns", "upstreams", c.addrs, "filter", c.config.Filter, "err", lastErr)
	return nil, lastErr
}

// NewTCPClient create a new tcp client.
func NewTCPClient(cfg *Config) (u Upstream, err error) {
	addrs, err := cfg.Addresses()
	if err != nil {
		return nil, err
	}
	c := &client{
		config:   cfg,
		stats:    newDropCounter(),
		addrs:    addrs,
		c:        &dns.Client{Net: "tcp"},
		attempts: defaultAttempts,
	}
	return c, nil
}

// NewDoTClient create a new dot client
func NewDoTClient(cfg *Config) (u Upstream, err error) {
	addrs, err := cfg.Addresses()
	if err != nil {
		return nil, err
	}
	c := &client{
		config:   cfg,
		stats:    newDropCounter(),
		addrs:    addrs,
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
	addrs, err := cfg.Addresses()
	if err != nil {
		return nil, err
	}
	c := &client{
		config:   cfg,
		stats:    newDropCounter(),
		addrs:    addrs,
		c:        &dns.Client{Net: "udp"},
		attempts: defaultAttempts,
	}
	return c, nil
}
