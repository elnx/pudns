package main

import (
	"log/slog"
	"testing"

	"github.com/elnx/pudns/internal/logging"
	"github.com/elnx/pudns/internal/server"
)

func TestResolveLogLevel(t *testing.T) {
	cases := []struct {
		config    string
		verbosity int
		want      slog.Level
	}{
		{"", 0, slog.LevelInfo},
		{"debug", 0, slog.LevelDebug},
		{"trace", 0, logging.LevelTrace},
		{"error", 0, slog.LevelError},
		{"error", 1, slog.LevelDebug},    // -v overrides config
		{"trace", 1, slog.LevelDebug},    // explicit CLI level wins
		{"error", 2, logging.LevelTrace}, // -vv overrides config
	}
	for _, tc := range cases {
		got, err := resolveLogLevel(tc.config, tc.verbosity)
		if err != nil {
			t.Errorf("resolveLogLevel(%q, %d): %v", tc.config, tc.verbosity, err)
			continue
		}
		if got != tc.want {
			t.Errorf("resolveLogLevel(%q, %d) = %v, want %v", tc.config, tc.verbosity, got, tc.want)
		}
	}
}

func TestLoadEmbeddedDefaultConfig(t *testing.T) {
	cfg, err := loadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Upstreams) == 0 || len(cfg.Matches) == 0 {
		t.Fatalf("default config missing upstreams/matches: %+v", cfg)
	}
	addrs := cfg.ListenAddresses()
	if len(addrs) != 1 || addrs[0] != "[::]:53" {
		t.Fatalf("default listen = %v, want [[::]:53]", addrs)
	}
	// server.New loads the domain lists, including embedded assets.
	if _, err := server.New(cfg); err != nil {
		t.Fatalf("server.New(default config): %v", err)
	}
}
