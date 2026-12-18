package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Cache defaults follow neatdns's BIND configuration:
// max-cache-ttl 3600, max-ncache-ttl 60 and max-cache-size 1024m.
const (
	DefaultMaxTTL       = time.Hour
	DefaultMaxNCacheTTL = 60 * time.Second
	DefaultMaxCacheSize = 1024 * 1024 * 1024
)

// CacheConfig controls response cache behavior. All fields are optional and
// fall back to the neatdns-compatible defaults.
type CacheConfig struct {
	MaxTTL       string `hcl:"max_ttl,optional"`
	MaxNCacheTTL string `hcl:"max_ncache_ttl,optional"`
	MaxSize      string `hcl:"max_size,optional"`
}

// CacheSettings is the validated cache configuration.
type CacheSettings struct {
	MaxTTL       time.Duration
	MaxNCacheTTL time.Duration
	MaxSize      int64
}

// DefaultCacheSettings returns the neatdns-compatible defaults.
func DefaultCacheSettings() CacheSettings {
	return CacheSettings{
		MaxTTL:       DefaultMaxTTL,
		MaxNCacheTTL: DefaultMaxNCacheTTL,
		MaxSize:      DefaultMaxCacheSize,
	}
}

// CacheSettings resolves cache settings, applying defaults for omitted fields.
func (c *Config) CacheSettings() (CacheSettings, error) {
	if c.Cache == nil {
		return DefaultCacheSettings(), nil
	}

	settings := DefaultCacheSettings()
	var err error

	if c.Cache.MaxTTL != "" {
		settings.MaxTTL, err = parseCacheDuration("max_ttl", c.Cache.MaxTTL)
		if err != nil {
			return CacheSettings{}, err
		}
	}
	if c.Cache.MaxNCacheTTL != "" {
		settings.MaxNCacheTTL, err = parseCacheDuration("max_ncache_ttl", c.Cache.MaxNCacheTTL)
		if err != nil {
			return CacheSettings{}, err
		}
	}
	if c.Cache.MaxSize != "" {
		settings.MaxSize, err = parseCacheSize(c.Cache.MaxSize)
		if err != nil {
			return CacheSettings{}, err
		}
	}

	return settings, nil
}

func parseCacheDuration(name, raw string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		// Also accept plain seconds as strings, e.g. "3600".
		if secs, serr := strconv.ParseUint(strings.TrimSpace(raw), 10, 32); serr == nil {
			d = time.Duration(secs) * time.Second
			err = nil
		}
	}
	if err != nil {
		return 0, fmt.Errorf("cache %s: invalid duration %q: %w", name, raw, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("cache %s: must not be negative", name)
	}
	return d, nil
}

func parseCacheSize(raw string) (int64, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0, fmt.Errorf("cache max_size: empty value")
	}

	mult := int64(1)
	for _, suffix := range []struct {
		name string
		mult int64
	}{
		{"gb", 1024 * 1024 * 1024},
		{"g", 1024 * 1024 * 1024},
		{"mb", 1024 * 1024},
		{"m", 1024 * 1024},
		{"kb", 1024},
		{"k", 1024},
		{"b", 1},
	} {
		if strings.HasSuffix(s, suffix.name) {
			mult = suffix.mult
			s = strings.TrimSuffix(s, suffix.name)
			break
		}
	}

	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("cache max_size: invalid size %q: %w", raw, err)
	}
	if n <= 0 {
		return 0, fmt.Errorf("cache max_size: must be positive")
	}
	if n > (1<<63-1)/mult {
		return 0, fmt.Errorf("cache max_size: %q overflows", raw)
	}
	return n * mult, nil
}
