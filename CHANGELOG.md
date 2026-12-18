# Change Log

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/)
and this project adheres to [Semantic Versioning](https://semver.org/).

## [v1.2.0] - 2026-12-18

### Added

- Sharded response cache with CLOCK/second-chance approximate LRU eviction
  and per-shard janitor cleanup
- Cache-miss singleflight coalescing for concurrent identical queries
- Bounded connection pooling and TLS session caching for UDP/TCP/DoT
  upstreams
- Upstream `timeout` and optional `hedge_delay` configuration, plus passive
  health tracking with failure cooldown
- Push-triggered release workflow forcibly refreshes the daily release even
  when the China domain lists are unchanged

### Changed

- Compact cache entries with intrusive lists, `uint16` TTL offsets, calibrated
  `max_size` accounting, fast ASCII lowercase keys, and single `time.Now` per
  request on the cache path
- Forwarded responses use DNS compression and exact-length cache wire storage
- `filter = "user"` uses a filtered shallow query copy and pooled receive
  buffers
- `Server.New` prebinds matcher-to-upstream rules and captures debug logging
  at startup

## [v1.0.0] - 2026-12-18

### Added

- Embedded default config (`conf/default.hcl`) and China domain lists so
  `pudns` and `pudns -test <domain>` run without external files
- Configurable cache policy with BIND/neatdns-compatible defaults and
  RFC 2308 negative caching
- Anti-pollution user filter (`CD`/`EDNS0`) and kernel BPF/iptables mode
- Multi-address upstream failover and multiple UDP listen addresses
- HCL `log_level` with CLI `-v`/`-vv` override
- CLI `-test` mode and structured `log/slog` logging
- Makefile build, cross-platform `dist`, `conf`, `bench` and live upstream
  test targets

### Changed

- Restructured packages under `internal/` and removed `pkg/`
- Optimized hot paths with wire-format cache and zero-allocation matching
- Renamed project to `pudns` and standardized Go 1.27 / updated dependencies

### Removed

- Removed unused `bogus-nxdomain` list from the default configuration

## [v0.2.0] - 2020-04-05

### Added

- upstream: Add dot support

### Changed

- match: Remove debug log
- upstream: Set return code to server failure while meet error
- match/domain_list: Use builtin map instead of immutable radix tree

### Fixed

- match/domain_list: Fix subdomain not found
- deployment/systemd: Fix exec start typo

## v0.1.0 - 2020-04-05

### Added

- Add udp/tcp upstream
- Add domain list match
- Add simple dns server

[v0.2.0]: https://github.com/elnx/pudns/compare/v0.1.0...v0.2.0
