package upstream

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/miekg/dns"
	"github.com/zclconf/go-cty/cty"

	"github.com/elnx/pudns/internal/hclutil"
	"github.com/elnx/pudns/internal/request"
)

// defaultTimeout matches miekg/dns's default request timeout for upstreams
// that do not configure an explicit timeout.
const defaultTimeout = 2 * time.Second

// Upstream will actually handle a dns request.
type Upstream interface {
	ServeDNS(r *request.Request) (m *dns.Msg, err error)

	Name() string
}

// Config is the upstream config for pudns
type Config struct {
	Name    string   `hcl:",label"`
	Type    string   `hcl:"type"`
	Filter  string   `hcl:"filter,optional"`
	Options hcl.Body `hcl:",remain"`

	// Addr is used for programmatic construction and single-address legacy
	// configs. AddrExpr receives the HCL `addr` attribute, which accepts
	// either a string or a list of strings.
	Addr     string
	AddrExpr hcl.Expression `hcl:"addr,optional"`
	Addrs    []string       `hcl:"addrs,optional"`

	// Timeout and HedgeDelay are programmatic timing settings. The HCL forms
	// (timeout = "1s", hedge_delay = "50ms") are decoded through the
	// expressions below and validated in resolveTiming.
	Timeout        time.Duration
	TimeoutExpr    hcl.Expression `hcl:"timeout,optional"`
	HedgeDelay     time.Duration
	HedgeDelayExpr hcl.Expression `hcl:"hedge_delay,optional"`
}

// Addresses returns the normalized upstream addresses. It supports:
//   - addr = "host:port" (legacy single address)
//   - addr = ["host1:port", "host2:port"] (ordered failover list)
//   - addrs = ["host1:port", "host2:port"]
func (c *Config) Addresses() ([]string, error) {
	var addrs []string

	if c.AddrExpr != nil {
		vals, err := hclutil.DecodeStringOrList(c.AddrExpr)
		if err != nil {
			return nil, fmt.Errorf("upstream %s: addr: %w", c.Name, err)
		}
		addrs = append(addrs, vals...)
	}
	if c.Addr != "" {
		if len(addrs) > 0 {
			return nil, fmt.Errorf("upstream %s: addr configured more than once", c.Name)
		}
		addrs = append(addrs, c.Addr)
	}
	if len(c.Addrs) > 0 {
		if len(addrs) > 0 {
			return nil, fmt.Errorf("upstream %s: use either addr or addrs, not both", c.Name)
		}
		addrs = append(addrs, c.Addrs...)
	}

	if len(addrs) == 0 {
		return nil, fmt.Errorf("upstream %s: addr is required", c.Name)
	}

	out := addrs[:0]
	for _, raw := range addrs {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			return nil, fmt.Errorf("upstream %s: empty address", c.Name)
		}
		if host, port, err := net.SplitHostPort(addr); err != nil || host == "" || port == "" {
			if err == nil {
				err = fmt.Errorf("missing host or port")
			}
			return nil, fmt.Errorf("upstream %s: invalid address %q: %w", c.Name, raw, err)
		}
		out = append(out, addr)
	}
	return out, nil
}

// resolveTiming validates and resolves timeout and hedge_delay settings.
// Omitted timeout defaults to 2s; omitted hedge_delay disables hedging.
func (c *Config) resolveTiming() (timeout, hedge time.Duration, err error) {
	timeout = defaultTimeout
	timeoutSet := false
	if c.Timeout != 0 {
		if c.Timeout < 0 {
			return 0, 0, fmt.Errorf("upstream %s: timeout must be positive", c.Name)
		}
		timeout = c.Timeout
		timeoutSet = true
	}
	if c.TimeoutExpr != nil {
		d, set, derr := decodeDurationExpr(c.Name, "timeout", c.TimeoutExpr)
		if derr != nil {
			return 0, 0, derr
		}
		if set {
			if timeoutSet {
				return 0, 0, fmt.Errorf("upstream %s: timeout configured more than once", c.Name)
			}
			if d <= 0 {
				return 0, 0, fmt.Errorf("upstream %s: timeout must be positive", c.Name)
			}
			timeout = d
			timeoutSet = true
		}
	}

	hedge = 0
	hedgeSet := false
	if c.HedgeDelay != 0 {
		if c.HedgeDelay < 0 {
			return 0, 0, fmt.Errorf("upstream %s: hedge_delay must not be negative", c.Name)
		}
		hedge = c.HedgeDelay
		hedgeSet = true
	}
	if c.HedgeDelayExpr != nil {
		d, set, derr := decodeDurationExpr(c.Name, "hedge_delay", c.HedgeDelayExpr)
		if derr != nil {
			return 0, 0, derr
		}
		if set {
			if hedgeSet {
				return 0, 0, fmt.Errorf("upstream %s: hedge_delay configured more than once", c.Name)
			}
			if d < 0 {
				return 0, 0, fmt.Errorf("upstream %s: hedge_delay must not be negative", c.Name)
			}
			hedge = d
		}
	}
	return timeout, hedge, nil
}

func decodeDurationExpr(name, field string, expr hcl.Expression) (time.Duration, bool, error) {
	v, diags := expr.Value(nil)
	if diags.HasErrors() {
		return 0, false, fmt.Errorf("upstream %s: %s: evaluate expression: %s", name, field, diags.Error())
	}
	if v.IsNull() {
		return 0, false, nil
	}
	if v.Type() != cty.String {
		return 0, false, fmt.Errorf("upstream %s: %s: expected duration string, got %s", name, field, v.Type().FriendlyName())
	}
	d, err := parseDurationString(v.AsString())
	if err != nil {
		return 0, false, fmt.Errorf("upstream %s: %s: %w", name, field, err)
	}
	return d, true, nil
}

func parseDurationString(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	d, err := time.ParseDuration(s)
	if err != nil {
		// Also accept plain seconds as strings, matching cache duration config.
		if secs, serr := strconv.ParseUint(s, 10, 32); serr == nil {
			d = time.Duration(secs) * time.Second
			err = nil
		}
	}
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	return d, nil
}

// New will create a new upstream
func New(cfg *Config) (up Upstream, err error) {
	if err := validateFilter(cfg.Filter); err != nil {
		return nil, err
	}
	switch cfg.Type {
	case "udp":
		return NewUDPClient(cfg)
	case "tcp":
		return NewTCPClient(cfg)
	case "dot":
		return NewDoTClient(cfg)
	default:
		return nil, fmt.Errorf("not supported upstream type: %s", cfg.Type)
	}
}
