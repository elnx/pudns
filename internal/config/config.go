package config

import (
	"fmt"
	"os"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/elnx/pudns/internal/hclutil"
	"github.com/elnx/pudns/internal/logging"
	"github.com/elnx/pudns/internal/match"
	"github.com/elnx/pudns/internal/upstream"
)

// DefaultListen is used when no listen attribute is configured.
const DefaultListen = "[::]:53"

// Config is the main config for pudns
type Config struct {
	ListenExpr hcl.Expression     `hcl:"listen,optional"`
	LogLevel   string             `hcl:"log_level,optional"`
	Cache      *CacheConfig       `hcl:"cache,block"`
	Upstreams  []*upstream.Config `hcl:"upstream,block"`
	Matches    []*match.Config    `hcl:"match,block"`
	Rules      map[string]string  `hcl:"rules"`

	listenAddrs []string
}

// ListenAddresses returns the configured listen addresses, defaulting to
// [::]:53 when listen is omitted.
func (c *Config) ListenAddresses() []string {
	if len(c.listenAddrs) == 0 {
		return []string{DefaultListen}
	}
	out := make([]string, len(c.listenAddrs))
	copy(out, c.listenAddrs)
	return out
}

// Parse will parse file content into valid config.
func Parse(src []byte, filename string) (c *Config, err error) {
	var diags hcl.Diagnostics

	file, diags := hclsyntax.ParseConfig(src, filename, hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		return nil, fmt.Errorf("config parse: %w", diags)
	}

	c = &Config{}

	diags = gohcl.DecodeBody(file.Body, nil, c)
	if diags.HasErrors() {
		return nil, fmt.Errorf("config parse: %w", diags)
	}

	if _, err := c.CacheSettings(); err != nil {
		return nil, fmt.Errorf("config parse: %w", err)
	}
	if _, err := logging.ParseLevel(c.LogLevel); err != nil {
		return nil, fmt.Errorf("config parse: log_level: %w", err)
	}

	listenAddrs, err := hclutil.DecodeStringOrList(c.ListenExpr)
	if err != nil {
		return nil, fmt.Errorf("config parse: listen: %w", err)
	}
	if listenAddrs == nil {
		listenAddrs = []string{DefaultListen}
	}
	if len(listenAddrs) == 0 {
		return nil, fmt.Errorf("config parse: listen: must not be empty")
	}
	for i, addr := range listenAddrs {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			return nil, fmt.Errorf("config parse: listen: empty address")
		}
		listenAddrs[i] = addr
	}
	c.listenAddrs = listenAddrs

	return c, nil
}

// Load will load content from file and parse into config.
func Load(filename string) (c *Config, err error) {
	content, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("config load: %w", err)
	}

	return Parse(content, filename)
}
