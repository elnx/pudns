package upstream_test

import (
	"testing"
	"time"

	"github.com/elnx/pudns/internal/config"
	"github.com/elnx/pudns/internal/upstream"
)

func parseConfig(t *testing.T, src string) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(src), "test.hcl")
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	return cfg
}

func TestConfigParseUpstreamTiming(t *testing.T) {
	cfg := parseConfig(t, `
listen = "127.0.0.1:53"
upstream "u" {
  type        = "udp"
  addr        = "127.0.0.1:53"
  timeout     = "1s"
  hedge_delay = "50ms"
}
rules = { default: "u" }
`)
	if len(cfg.Upstreams) != 1 {
		t.Fatalf("upstreams = %d, want 1", len(cfg.Upstreams))
	}
	up, err := upstream.New(cfg.Upstreams[0])
	if err != nil {
		t.Fatalf("upstream.New: %v", err)
	}
	if closer, ok := up.(interface{ Close() error }); ok {
		_ = closer.Close()
	}

	// tls_server_name must still reach DoT config alongside timing fields.
	dotCfg := parseConfig(t, `
listen = "127.0.0.1:53"
upstream "dot" {
  type            = "dot"
  addr            = "127.0.0.1:853"
  tls_server_name = "test.local"
  timeout         = "1s"
  hedge_delay     = "10ms"
}
rules = { default: "dot" }
`)
	dotUp, err := upstream.New(dotCfg.Upstreams[0])
	if err != nil {
		t.Fatalf("upstream.New dot: %v", err)
	}
	if closer, ok := dotUp.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
}

func TestConfigParseUpstreamTimingInvalidAtNew(t *testing.T) {
	cases := map[string]string{
		"timeout bogus":     `timeout = "bogus"`,
		"timeout negative":  `timeout = "-1s"`,
		"timeout zero":      `timeout = "0s"`,
		"timeout nonstring": `timeout = 123`,
		"hedge bogus":       `hedge_delay = "later"`,
		"hedge negative":    `hedge_delay = "-1ms"`,
	}
	for name, attr := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := config.Parse([]byte(`
listen = "127.0.0.1:53"
upstream "u" {
  type = "udp"
  addr = "127.0.0.1:53"
  `+attr+`
}
rules = { default: "u" }
`), "test.hcl")
			if err != nil {
				// Rejecting during config parse is acceptable as well.
				return
			}
			up, err := upstream.New(cfg.Upstreams[0])
			if err == nil {
				if closer, ok := up.(interface{ Close() error }); ok {
					_ = closer.Close()
				}
				t.Fatalf("expected validation error for %s", attr)
			}
		})
	}
}

func TestConfigParseUpstreamTimingProgrammatic(t *testing.T) {
	up, err := upstream.New(&upstream.Config{
		Name:       "u",
		Type:       "udp",
		Addr:       "127.0.0.1:53",
		Timeout:    250 * time.Millisecond,
		HedgeDelay: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("upstream.New: %v", err)
	}
	if closer, ok := up.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
}
