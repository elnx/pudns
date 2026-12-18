package upstream

import (
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

type timingTestWrapper struct {
	Upstreams []*Config `hcl:"upstream,block"`
}

func decodeTimingConfig(t *testing.T, src string) *Config {
	t.Helper()
	file, diags := hclsyntax.ParseConfig([]byte(src), "test.hcl", hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		t.Fatalf("parse HCL: %v", diags)
	}
	var wrapper timingTestWrapper
	if diags := gohcl.DecodeBody(file.Body, nil, &wrapper); diags.HasErrors() {
		t.Fatalf("decode HCL: %v", diags)
	}
	if len(wrapper.Upstreams) != 1 {
		t.Fatalf("upstreams = %d, want 1", len(wrapper.Upstreams))
	}
	return wrapper.Upstreams[0]
}

func TestUpstreamTimingDefaults(t *testing.T) {
	cfg := decodeTimingConfig(t, `upstream "u" {
  type = "udp"
  addr = "127.0.0.1:5353"
}`)
	up, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer up.(*client).Close()
	c := up.(*client)
	if c.c.Timeout != defaultTimeout {
		t.Fatalf("timeout = %v, want %v", c.c.Timeout, defaultTimeout)
	}
	if c.hedgeDelay != 0 {
		t.Fatalf("hedgeDelay = %v, want 0", c.hedgeDelay)
	}
}

func TestUpstreamTimingHCLValid(t *testing.T) {
	cfg := decodeTimingConfig(t, `upstream "u" {
  type        = "udp"
  addr        = "127.0.0.1:5353"
  timeout     = "1s"
  hedge_delay = "50ms"
}`)
	up, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer up.(*client).Close()
	c := up.(*client)
	if c.c.Timeout != time.Second {
		t.Fatalf("timeout = %v, want 1s", c.c.Timeout)
	}
	if c.hedgeDelay != 50*time.Millisecond {
		t.Fatalf("hedgeDelay = %v, want 50ms", c.hedgeDelay)
	}

	// Plain seconds are accepted like cache durations.
	cfg = decodeTimingConfig(t, `upstream "u" {
  type    = "udp"
  addr    = "127.0.0.1:5353"
  timeout = "3"
}`)
	up, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer up.(*client).Close()
	if c := up.(*client); c.c.Timeout != 3*time.Second {
		t.Fatalf("plain seconds timeout = %v, want 3s", c.c.Timeout)
	}
}

func TestUpstreamTimingHCLInvalid(t *testing.T) {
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
			cfg := decodeTimingConfig(t, `upstream "u" {
  type = "udp"
  addr = "127.0.0.1:5353"
  `+attr+`
}`)
			up, err := New(cfg)
			if err == nil {
				if c, ok := up.(*client); ok {
					_ = c.Close()
				}
				t.Fatalf("expected error for %s", attr)
			}
		})
	}
}

func TestUpstreamTimingProgrammatic(t *testing.T) {
	up, err := New(&Config{
		Name:       "u",
		Type:       "udp",
		Addr:       "127.0.0.1:5353",
		Timeout:    75 * time.Millisecond,
		HedgeDelay: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	defer c.Close()
	if c.c.Timeout != 75*time.Millisecond {
		t.Fatalf("timeout = %v, want 75ms", c.c.Timeout)
	}
	if c.hedgeDelay != 5*time.Millisecond {
		t.Fatalf("hedgeDelay = %v, want 5ms", c.hedgeDelay)
	}

	for _, cfg := range []*Config{
		{Name: "u", Type: "udp", Addr: "127.0.0.1:5353", Timeout: -time.Second},
		{Name: "u", Type: "udp", Addr: "127.0.0.1:5353", HedgeDelay: -time.Millisecond},
	} {
		if _, err := New(cfg); err == nil {
			t.Fatalf("expected error for config %+v", cfg)
		}
	}
}

func TestConfiguredTimeoutApplied(t *testing.T) {
	for _, filter := range []string{FilterNone, FilterUser} {
		t.Run("filter="+filter, func(t *testing.T) {
			srv := startLoopUDPResponder(t, func(*dns.Msg) *dns.Msg {
				return nil // drop
			})
			up, err := NewUDPClient(&Config{
				Name:    "timeout",
				Type:    "udp",
				Addr:    srv.Addr(),
				Filter:  filter,
				Timeout: 30 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			c := up.(*client)
			defer c.Close()
			c.attempts = 1

			start := time.Now()
			_, err = up.ServeDNS(&request.Request{R: failoverQuery()})
			elapsed := time.Since(start)
			if err == nil {
				t.Fatal("expected timeout error")
			}
			if elapsed < 15*time.Millisecond {
				t.Fatalf("elapsed = %v, timeout did not apply", elapsed)
			}
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("elapsed = %v, want configured 30ms timeout instead of 2s default", elapsed)
			}
		})
	}
}
