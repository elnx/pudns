# pudns

PuDNS is atomic simple DNS server without plugins, all power builtin.

## Status

PuDNS's config format could be changed at any time before v1.0.0 released.

## Install

### Archlinux with AUR

```go
yay -S pudns
```

## Usage

```bash
pudns -config /path/to/pudns.hcl [-v|-vv]
```

Log levels are controlled by repeated `-v` flags: default is `info`, `-v`
enables debug logs (including anti-pollution packet drop logs with reason and
cumulative counters), and `-vv` enables trace logs.

Without `-test`, pudns starts the DNS server. With `-test`, it starts a
temporary UDP listener on a loopback ephemeral port, sends one A-record query
through the normal server path, logs each step, prints the response, and exits:

```bash
pudns -config /path/to/pudns.hcl -test www.google.com
```

## Config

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
