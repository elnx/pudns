package upstream

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"time"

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

	c          *dns.Client
	stats      *dropCounter
	addrs      []string
	attempts   int
	hedgeDelay time.Duration
	pools      []*connPool
	health     *healthTracker
}

// Name implements upstream.Name
func (c *client) Name() string {
	return c.config.Name
}

// Close closes all idle pooled connections. In-flight requests are not
// interrupted; their connections are closed when the request finishes.
func (c *client) Close() error {
	for _, p := range c.pools {
		if p != nil {
			p.closeAll()
		}
	}
	return nil
}

func isFailoverResponse(m *dns.Msg) bool {
	if m == nil {
		return true
	}
	return m.Rcode == dns.RcodeServerFailure || m.Rcode == dns.RcodeRefused
}

func attemptCount(c *client) int {
	attempts := c.attempts
	if attempts < 1 {
		attempts = 1
	}
	if len(c.addrs) > attempts {
		attempts = len(c.addrs)
	}
	return attempts
}

// ServeDNS implements upstream.ServeDNS. Multiple addresses are tried in
// order; a timeout, transport error, SERVFAIL or REFUSED moves to the next
// address. With one address the query is retried once by default. Healthy
// addresses keep configured order; failed addresses are temporarily moved
// behind healthy ones. When hedge_delay is configured, secondary addresses are
// started after the delay while an earlier attempt is still pending.
func (c *client) ServeDNS(r *request.Request) (*dns.Msg, error) {
	if r.R == nil {
		return nil, fmt.Errorf("nil dns request")
	}

	query := r.R
	if c.config.Filter != FilterNone {
		query = filteredQueryCopy(r.R)
	}

	attempts := attemptCount(c)
	var orderBuf [8]int
	order := c.health.orderInto(orderBuf[:])
	if len(order) == 0 {
		return nil, fmt.Errorf("no upstream addresses")
	}

	if c.hedgeDelay > 0 && attempts > 1 && len(order) > 1 {
		return c.serveHedged(r, query, attempts, order)
	}

	debug := logging.Enabled(slog.LevelDebug)
	var lastResp *dns.Msg
	var lastErr error

	for attempt := range attempts {
		idx := order[attempt%len(order)]
		addr := c.addrs[idx]

		m, rtt, err := c.exchange(idx, addr, query)
		if err == nil && c.config.Filter != FilterNone {
			sanitizeFilteredResponse(m, r.R)
		}

		if err == nil && !isFailoverResponse(m) {
			c.health.recordSuccess(idx, rtt)
			return m, nil
		}
		c.health.recordFailure(idx)

		if err != nil {
			lastErr = err
		} else {
			lastResp = m
		}

		if debug {
			attrs := []any{
				"upstream", addr,
				"attempt", attempt + 1,
				"max_attempts", attempts,
			}
			if err != nil {
				attrs = append(attrs, "err", err)
			} else if m != nil {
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

// acquire leases an idle connection for idx or dials a new one. A connection
// returned by the pool must only be used by the calling goroutine.
func (c *client) acquire(ctx context.Context, idx int, addr string) (*dns.Conn, error) {
	if idx >= 0 && idx < len(c.pools) {
		if co := c.pools[idx].get(); co != nil {
			return co, nil
		}
	}
	if ctx == nil {
		return c.c.Dial(addr)
	}
	return c.c.DialContext(ctx, addr)
}

func (c *client) exchangeOnConn(co *dns.Conn, addr string, m *dns.Msg) (*dns.Msg, time.Duration, error) {
	switch c.config.Filter {
	case FilterNone, FilterKernel:
		return c.c.ExchangeWithConn(m, co)
	case FilterUser:
		return exchangeWithFilter(c.c, co, m, addr, c.stats)
	default:
		return nil, 0, fmt.Errorf("unexpected filter: %s", c.config.Filter)
	}
}

func (c *client) exchange(idx int, addr string, m *dns.Msg) (*dns.Msg, time.Duration, error) {
	co, err := c.acquire(nil, idx, addr)
	if err != nil {
		return nil, 0, err
	}

	resp, rtt, err := c.exchangeOnConn(co, addr, m)
	if err != nil {
		_ = co.Close()
		return nil, rtt, err
	}
	if idx >= 0 && idx < len(c.pools) {
		c.pools[idx].put(co)
	} else {
		_ = co.Close()
	}
	return resp, rtt, nil
}

func newClient(cfg *Config, addrs []string, dc *dns.Client, timeout, hedge time.Duration) *client {
	if dc.Net == "" {
		dc.Net = "udp"
	}
	dc.Timeout = timeout
	c := &client{
		config:     cfg,
		c:          dc,
		stats:      newDropCounter(),
		addrs:      addrs,
		attempts:   defaultAttempts,
		hedgeDelay: hedge,
		health:     newHealthTracker(len(addrs)),
		pools:      make([]*connPool, len(addrs)),
	}
	for i := range c.pools {
		c.pools[i] = newConnPool(maxIdleConnsPerAddr)
	}
	return c
}

// NewTCPClient create a new tcp client.
func NewTCPClient(cfg *Config) (u Upstream, err error) {
	addrs, err := cfg.Addresses()
	if err != nil {
		return nil, err
	}
	timeout, hedge, err := cfg.resolveTiming()
	if err != nil {
		return nil, err
	}
	return newClient(cfg, addrs, &dns.Client{Net: "tcp"}, timeout, hedge), nil
}

// NewDoTClient create a new dot client
func NewDoTClient(cfg *Config) (u Upstream, err error) {
	addrs, err := cfg.Addresses()
	if err != nil {
		return nil, err
	}
	timeout, hedge, err := cfg.resolveTiming()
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

	dc := &dns.Client{
		Net: "tcp-tls",
		TLSConfig: &tls.Config{
			ServerName:         c.TLSServerName,
			ClientSessionCache: tls.NewLRUClientSessionCache(32),
		},
	}
	dc.Timeout = timeout
	c.c = dc
	c.hedgeDelay = hedge
	c.health = newHealthTracker(len(addrs))
	c.pools = make([]*connPool, len(addrs))
	for i := range c.pools {
		c.pools[i] = newConnPool(maxIdleConnsPerAddr)
	}
	return c, nil
}

// NewUDPClient create a new udp client.
func NewUDPClient(cfg *Config) (u Upstream, err error) {
	addrs, err := cfg.Addresses()
	if err != nil {
		return nil, err
	}
	timeout, hedge, err := cfg.resolveTiming()
	if err != nil {
		return nil, err
	}
	return newClient(cfg, addrs, &dns.Client{Net: "udp"}, timeout, hedge), nil
}
