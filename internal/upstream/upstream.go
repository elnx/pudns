package upstream

import (
	"fmt"

	"github.com/hashicorp/hcl/v2"
	"github.com/miekg/dns"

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
	Addr    string   `hcl:"addr"`
	Filter  string   `hcl:"filter,optional"`
	Options hcl.Body `hcl:",remain"`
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
