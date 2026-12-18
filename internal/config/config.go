package config

import (
	"fmt"
	"os"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/elnx/pudns/internal/match"
	"github.com/elnx/pudns/internal/upstream"
)

// Config is the main config for pudns
type Config struct {
	Listen    string             `hcl:"listen"`
	Cache     *CacheConfig       `hcl:"cache,block"`
	Upstreams []*upstream.Config `hcl:"upstream,block"`
	Matches   []*match.Config    `hcl:"match,block"`
	Rules     map[string]string  `hcl:"rules"`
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
