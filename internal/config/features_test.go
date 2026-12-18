package config

import (
	"reflect"
	"testing"
)

func TestListenAddressesDefault(t *testing.T) {
	cfg, err := Parse([]byte("rules = {}\n"), "test.hcl")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"[::]:53"}
	if got := cfg.ListenAddresses(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ListenAddresses() = %v, want %v", got, want)
	}
}

func TestListenAddressesStringAndList(t *testing.T) {
	cases := []struct {
		src  string
		want []string
	}{
		{`listen = "127.0.0.1:5353"`, []string{"127.0.0.1:5353"}},
		{`listen = ["[::]:53", "0.0.0.0:53"]`, []string{"[::]:53", "0.0.0.0:53"}},
	}
	for _, tc := range cases {
		cfg, err := Parse([]byte(tc.src+"\nrules = {}\n"), "test.hcl")
		if err != nil {
			t.Fatalf("parse %q: %v", tc.src, err)
		}
		if got := cfg.ListenAddresses(); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ListenAddresses() = %v, want %v", got, tc.want)
		}
	}
}

func TestListenAddressesInvalid(t *testing.T) {
	cases := []string{
		`listen = []`,
		`listen = ""`,
		`listen = ["127.0.0.1:53", ""]`,
		`listen = 123`,
	}
	for _, src := range cases {
		if _, err := Parse([]byte(src+"\nrules = {}\n"), "test.hcl"); err == nil {
			t.Errorf("expected error for %q", src)
		}
	}
}

func TestUpstreamAddressesHCL(t *testing.T) {
	cases := []struct {
		block string
		want  []string
	}{
		{`upstream "u" {
  type = "udp"
  addr = "8.8.8.8:53"
}`, []string{"8.8.8.8:53"}},
		{`upstream "u" {
  type = "udp"
  addr = ["8.8.4.4:53", "8.8.8.8:53"]
}`, []string{"8.8.4.4:53", "8.8.8.8:53"}},
		{`upstream "u" {
  type = "udp"
  addrs = ["8.8.4.4:53", "8.8.8.8:53"]
}`, []string{"8.8.4.4:53", "8.8.8.8:53"}},
	}
	for _, tc := range cases {
		cfg, err := Parse([]byte("listen = \"127.0.0.1:53\"\n"+tc.block+"\nrules = { default: \"u\" }\n"), "test.hcl")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if len(cfg.Upstreams) != 1 {
			t.Fatalf("upstreams = %d, want 1", len(cfg.Upstreams))
		}
		got, err := cfg.Upstreams[0].Addresses()
		if err != nil {
			t.Fatalf("Addresses(): %v", err)
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Addresses() = %v, want %v", got, tc.want)
		}
	}
}

func TestUpstreamAddressesInvalid(t *testing.T) {
	blocks := []string{
		`upstream "u" { type = "udp" }`,
		`upstream "u" {
  type = "udp"
  addr = []
}`,
		`upstream "u" {
  type = "udp"
  addr = "bad-address"
}`,
		`upstream "u" {
  type = "udp"
  addr = "8.8.8.8:53"
  addrs = ["8.8.4.4:53"]
}`,
	}
	for _, block := range blocks {
		cfg, err := Parse([]byte("listen = \"127.0.0.1:53\"\n"+block+"\nrules = {}\n"), "test.hcl")
		if err != nil {
			// Structural parse errors are fine too.
			continue
		}
		if _, err := cfg.Upstreams[0].Addresses(); err == nil {
			t.Errorf("expected invalid upstream addresses for %q", block)
		}
	}
}

func TestLogLevelConfig(t *testing.T) {
	cases := []struct {
		src  string
		want string
	}{
		{`rules = {}`, ""},
		{`log_level = "debug"` + "\n" + `rules = {}`, "debug"},
		{`log_level = "trace"` + "\n" + `rules = {}`, "trace"},
		{`log_level = "error"` + "\n" + `rules = {}`, "error"},
	}
	for _, tc := range cases {
		cfg, err := Parse([]byte(tc.src+"\n"), "test.hcl")
		if err != nil {
			t.Fatalf("parse %q: %v", tc.src, err)
		}
		if cfg.LogLevel != tc.want {
			t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, tc.want)
		}
	}
	if _, err := Parse([]byte("log_level = \"loud\"\nrules = {}\n"), "test.hcl"); err == nil {
		t.Fatal("expected error for invalid log_level")
	}
}
