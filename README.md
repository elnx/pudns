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
pudns /path/to/pudns.hcl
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

When using a plain UDP upstream, enable the response signature filter to
discard replies matching known DNS pollution patterns:

```hcl
upstream "oversea" {
  type = "udp"
  addr = "8.8.8.8:53"
  anti_pollution = true
}
```

The filter inspects UDP responses in userspace and skips suspicious packets,
waiting for a genuine response until timeout. DoT upstreams remain the more
robust option because they authenticate the transport.
