package upstream

import (
	"fmt"
	"net"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/hclutil"
	"github.com/elnx/pudns/internal/request"
)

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
