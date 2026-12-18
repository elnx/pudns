package config

import (
	"testing"
	"time"
)

func TestCacheSettingsDefaults(t *testing.T) {
	cfg, err := Parse([]byte(`listen = "127.0.0.1:53"
rules = {}
`), "test.hcl")
	if err != nil {
		t.Fatal(err)
	}
	got, err := cfg.CacheSettings()
	if err != nil {
		t.Fatal(err)
	}
	want := CacheSettings{
		MaxTTL:       time.Hour,
		MaxNCacheTTL: 60 * time.Second,
		MaxSize:      1024 * 1024 * 1024,
	}
	if got != want {
		t.Fatalf("default cache settings = %+v, want %+v", got, want)
	}
}

func TestCacheSettingsCustom(t *testing.T) {
	cfg, err := Parse([]byte(`listen = "127.0.0.1:53"
cache {
  max_ttl        = "30m"
  max_ncache_ttl = "15s"
  max_size       = "16m"
}
rules = {}
`), "test.hcl")
	if err != nil {
		t.Fatal(err)
	}
	got, err := cfg.CacheSettings()
	if err != nil {
		t.Fatal(err)
	}
	want := CacheSettings{
		MaxTTL:       30 * time.Minute,
		MaxNCacheTTL: 15 * time.Second,
		MaxSize:      16 * 1024 * 1024,
	}
	if got != want {
		t.Fatalf("custom cache settings = %+v, want %+v", got, want)
	}
}

func TestCacheSettingsSecondsString(t *testing.T) {
	cfg, err := Parse([]byte(`listen = "127.0.0.1:53"
cache {
  max_ttl        = "3600"
  max_ncache_ttl = "60"
}
rules = {}
`), "test.hcl")
	if err != nil {
		t.Fatal(err)
	}
	got, err := cfg.CacheSettings()
	if err != nil {
		t.Fatal(err)
	}
	if got.MaxTTL != time.Hour || got.MaxNCacheTTL != 60*time.Second {
		t.Fatalf("got %+v", got)
	}
}

func TestCacheSettingsInvalid(t *testing.T) {
	cases := []string{
		`cache { max_ttl = "bad" }`,
		`cache { max_ttl = "-1s" }`,
		`cache { max_ncache_ttl = "-1s" }`,
		`cache { max_size = "0" }`,
		`cache { max_size = "-1m" }`,
		`cache { max_size = "abc" }`,
	}
	for _, block := range cases {
		_, err := Parse([]byte(`listen = "127.0.0.1:53"
`+block+`
rules = {}
`), "test.hcl")
		if err == nil {
			t.Errorf("expected error for %q", block)
		}
	}
}
