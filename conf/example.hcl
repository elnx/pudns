# Example config using local domain list files instead of embedded assets.
# Run from the repository root with: pudns -config conf/example.hcl

listen    = ["127.0.0.2:53" ]
log_level = "info"

cache {
  max_ttl        = "1h"
  max_ncache_ttl = "60s"
  max_size       = "1024m"
}

upstream "oversea" {
  type   = "udp"
  addr   = ["8.8.8.8:53", "8.8.4.4:53"]
  filter = "user"
}

upstream "mainland" {
  type = "udp"
  addr = "114.114.114.114:53"
}

match "accelerated" {
  type = "in_domain_list"
  path = "conf/accelerated-domains.china.raw.txt"
}

match "apple" {
  type = "in_domain_list"
  path = "conf/apple.china.raw.txt"
}

match "google" {
  type = "in_domain_list"
  path = "conf/google.china.raw.txt"
}

rules = {
  accelerated: "mainland",
  apple:       "mainland",
  google:      "mainland",
  default:     "oversea"
}
