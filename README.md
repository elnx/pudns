# pudns

PuDNS is atomic simple DNS server without plugins, all power builtin.

## Status

PuDNS's config format could be changed at any time before v1.0.0 released.

## Install

### Linux with systemd (manual install)

Build or download a release binary, then install the binary, the systemd
unit, sysusers/tmpfiles definitions and the default config:

```bash
make build
sudo install -Dm755 bin/pudns /usr/bin/pudns
sudo install -Dm644 deployment/systemd/pudns.service /usr/lib/systemd/system/pudns.service
sudo install -Dm644 deployment/systemd/pudns-sysusers.conf /usr/lib/sysusers.d/pudns.conf
sudo install -Dm644 deployment/systemd/pudns-tmpfiles.conf /usr/lib/tmpfiles.d/pudns.conf
sudo install -Dm644 conf/default.hcl /etc/pudns/pudns.hcl
sudo systemd-sysusers
sudo systemd-tmpfiles --create
sudo systemctl daemon-reload
sudo systemctl enable --now pudns
```

The service runs as the unprivileged `pudns` user with only
`CAP_NET_BIND_SERVICE`, reads `/etc/pudns/pudns.hcl`, and stores its state
directory at `/var/lib/pudns`. `conf/default.hcl` references the domain lists
through `embedded:` paths, so the installed config still uses the lists
embedded in the binary; point `path` at local files to use external lists (see
`conf/example.hcl`). Runtime reload is not supported: after editing the config
or replacing the binary, run `systemctl restart pudns`.

## Usage

```bash
pudns [-config /path/to/pudns.hcl] [-v|-vv]
```

Without `-config`, pudns uses the embedded `conf/default.hcl` configuration
(China domain lists embedded as well), so the binary is self-contained and can
be started without any external files. `-test` also works without `-config`.
`conf/example.hcl` is a non-embedded example using the local files under
`conf/`; run it from the repository root with
`pudns -config conf/example.hcl` (list paths are relative to the working
directory).

The log level can be configured in HCL with `log_level = "info"` (values:
`error`, `warn`, `info`, `debug`, `trace`; default `info`). Repeated `-v`
flags on the command line override the config value: `-v` selects `debug`,
`-vv` selects `trace`. Debug logs include per-query, rule matching, cache hit,
and anti-pollution drop logs with reason and cumulative counters; trace adds
per-packet detail.

Without `-test`, pudns starts the DNS server. With `-test`, it starts a
temporary UDP listener on a loopback ephemeral port, sends one A-record query
through the normal server path, logs each step, prints the response, and exits:

```bash
pudns -config /path/to/pudns.hcl -test www.google.com
```

## Releases

The repository has a GitHub Actions workflow
(`.github/workflows/daily-release.yml`) that runs at 00:00 Beijing time, and
can also be triggered manually or by pushes to `main`. It fetches the latest
`accelerated-domains.china.raw.txt`,
`apple.china.raw.txt` and `google.china.raw.txt` lists from
`felixonmars/dnsmasq-china-list`, rebuilds the embedded binaries for Linux,
macOS and Windows (x64/arm64), and publishes a release tagged with the latest
version tag plus the Beijing date, for example `v1.2.0-20261219`. Scheduled
and manual runs skip creating a new release when the lists are unchanged; a
push to `main` always forces a release refresh, even if the lists match.

## Config

### Listen addresses

`listen` accepts a single address or a list of addresses. When omitted it
defaults to `[::]:53`. Each address gets its own UDP listener; a query can
arrive on any of them.

```hcl
# default if omitted
listen = "[::]:53"

# multiple listeners
listen = ["[::]:53", "0.0.0.0:53"]
```

### Upstream failover

`addr` accepts a single address or an ordered list of addresses (the
`addrs = [...]` alias is also accepted). For a query, each address is tried in
order; timeout, transport error, `SERVFAIL` and `REFUSED` move on to the next
address. A single address is retried once, while multiple addresses are each
tried once before any repeat.

```hcl
upstream "oversea" {
  type        = "udp"
  addr        = ["8.8.8.8:53", "8.8.4.4:53"]
  filter      = "user"
  timeout     = "1s"   # optional per-attempt timeout (default 2s)
  hedge_delay = "50ms" # optional: start next address after delay (default disabled)
}
```

Healthy addresses are tried in configured order. An address that repeatedly
fails is temporarily moved behind healthy ones and retried after a short
cooldown. When `hedge_delay` is greater than zero and multiple addresses are
configured, the next address is started concurrently if the earlier attempt is
still pending after the delay; the first valid response wins. Hedging can send
duplicate upstream queries, so it is disabled by default. `timeout` accepts
Go duration strings such as `"500ms"` or `"2s"` (and plain seconds as a
string). Upstream connections (UDP, TCP and DoT) are reused via bounded pools.

### Cache

The response cache follows BIND/neatdns semantics and is configurable with
optional `cache` block. All fields default to the same values used by neatdns
(`max-cache-ttl 3600`, `max-ncache-ttl 60`, `max-cache-size 1024m`):

```hcl
cache {
  max_ttl        = "1h"    # positive cache upper bound (default 1h / 3600s)
  max_ncache_ttl = "60s"   # negative cache upper bound (default 60s)
  max_size       = "1024m" # approximate cache memory limit (default 1024m)
}
```

Cache behavior:

- Positive responses: cached for the minimum RR TTL across the response
  (excluding OPT), capped by `max_ttl`. Returned TTLs are capped by `max_ttl`
  and decremented on cache hits.
- Negative responses use RFC 2308: only NXDOMAIN and NODATA responses carrying
  an Authority SOA are cached. Negative TTL is
  `min(SOA TTL, SOA MINIMUM, max_ncache_ttl)`; negative responses without SOA
  are not cached.
- NXDOMAIN entries match every QTYPE for the same name/class; NODATA entries
  are QTYPE-specific. Returned negative SOA TTLs are decremented on hits.
- `max_size` bounds approximate cache memory usage using calibrated entry
  accounting; entries are evicted with CLOCK/second-chance approximate LRU
  when a shard exceeds its budget, and expired entries are lazily removed and
  periodically swept per shard. Each shard has an equal share of the budget,
  so skewed workloads may evict from a hot shard before the global total is
  reached.

### Forward all dns query to upstream

```hcl
listen = "127.0.0.1:53"

upstream "default" {
  type = "dot"
  addr = "185.222.222.222:853"
  tls_server_name = "public-dns-a.dns.sb"
}

rules = {
  default: "default"
}
```

### Accelerate chinese domains

```hcl
listen = "127.0.0.1:53"


upstream "oversea" {
  type = "dot"
  addr = "185.222.222.222:853"
  tls_server_name = "public-dns-a.dns.sb"
}

upstream "mainland" {
  type = "udp"
  addr = "114.114.114.114:53"
}

match "to_mainland" {
  type = "in_domain_list"
  # get this file from https://github.com/felixonmars/dnsmasq-china-list
  path = "/etc/pudns/accelerated-domains.china.raw.txt"
}

rules = {
  to_mainland: "mainland",
  default: "oversea"
}
```

### Plain UDP upstream with anti-pollution filter

When using a plain UDP upstream, enable the user-space filter:

```hcl
upstream "oversea" {
  type   = "udp"
  addr   = "8.8.8.8:53"
  filter = "user"
}
```

The `user` filter sends queries with `CD=1` and an EDNS0 OPT record with
`DO=1`, then only accepts replies that keep the matching ID, echo `CD=1`, and
include an OPT record. Other replies are skipped and logged with a drop
reason until a genuine reply arrives or the query times out. DoT upstreams
remain the more robust option because they authenticate the transport.

### Kernel filter mode (neatdns iptables/BPF rules)

`filter = "kernel"` assumes the host already has neatdns's iptables/BPF
rules installed; pudns does not install or emulate them itself. The Go side
sends the same query shape as BIND9 (`CD=1`, EDNS0 `DO=1`) and relies on
the kernel rules to drop polluted replies before they reach the UDP socket.

Required iptables configuration (same rules as `neatdns/.docker/pre-run`;
adjust the upstream source IPs to match your configured upstreams):

```bash
iptables -N UPSTREAM
iptables -A INPUT -s 8.8.4.4 -j UPSTREAM
iptables -A INPUT -s 8.8.8.8 -j UPSTREAM
iptables -A UPSTREAM -p udp -m udp --sport 53 -m bpf --bytecode "55,40 0 0 20,21 0 52 53,32 0 0 36,21 0 7 1,40 0 0 30,21 0 48 33792,32 0 0 32,21 0 46 65537,40 0 0 24,20 0 0 11,5 0 0 10,21 0 42 0,32 0 0 32,21 3 0 65537,21 0 39 65536,40 0 0 30,21 23 37 33152,40 0 0 30,84 0 0 65487,21 25 0 34176,40 0 0 24,7 0 0 0,64 0 0 4,21 6 0 704850048,21 12 0 3222011905,21 0 28 536936448,64 0 0 8,21 0 26 0,64 0 0 12,21 10 24 0,64 0 0 4294967294,37 22 0 255,53 0 21 64,64 0 0 12,21 0 19 4207849484,64 0 0 16,21 3 17 9694,64 0 0 10,37 15 0 255,53 0 14 64,32 0 0 4,21 11 0 0,21 11 0 16384,84 0 0 65535,21 8 9 16384,40 0 0 6,21 0 7 0,40 0 0 24,7 0 0 0,64 0 0 6,21 0 3 65537,64 0 0 10,21 0 1 60,6 0 0 1,6 0 0 0" -j DROP
iptables -A UPSTREAM -p tcp -m tcp --sport 53 --tcp-flags RST RST -j DROP
```

This requires Linux with iptables `-m bpf` support and root or
`CAP_NET_ADMIN`. With these rules the filtering effect matches neatdns:
polluted UDP replies and forged TCP RSTs from upstream port 53 are dropped by
the kernel.

```hcl
upstream "oversea" {
  type   = "udp"
  addr   = "8.8.8.8:53"
  filter = "kernel"
}
```

### Comparison with neatdns BPF rules

- `filter = "kernel"` uses neatdns's exact BPF packet-filtering rules via
  iptables, so its filtering effect is consistent with neatdns. Note that the
  rules are signature-based and depend on the deployed iptables ruleset.
- `filter = "user"` does not reuse neatdns's BPF rules; it is a pure
  userspace protocol filter based on `CD`/`EDNS` echo checks, requiring no
  privileges and working across platforms. In live tests against 8.8.8.8 it
  drops forged replies and accepts the genuine answer.
- `filter = ""` disables anti-pollution filtering.
- DoT upstreams remain the strongest option because TLS authenticates the
  transport rather than relying on heuristics.

## Acknowledgements

- [Xuanwo/atomdns](https://github.com/Xuanwo/atomdns): the original project
  that pudns is derived from.
- [ustclug/neatdns](https://github.com/ustclug/neatdns): reference for the
  China domain split strategy, cache defaults, and anti-pollution packet
  filtering design.
