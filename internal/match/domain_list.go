package match

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/miekg/dns"

	"github.com/elnx/pudns"
	"github.com/elnx/pudns/internal/request"
)

type domainList struct {
	config *Config

	Path string `hcl:"path"`

	m map[string]struct{}
}

func newDomainList(cfg *Config) (d *domainList, err error) {
	d = &domainList{config: cfg}

	var diags hcl.Diagnostics
	diags = gohcl.DecodeBody(cfg.Options, nil, d)
	if diags.HasErrors() {
		return nil, fmt.Errorf("new domain list: %w", diags)
	}

	var file io.ReadCloser
	if strings.HasPrefix(d.Path, "embedded:") {
		name := strings.TrimPrefix(d.Path, "embedded:")
		file, err = pudns.DefaultAssets.Open(name)
	} else {
		file, err = os.Open(d.Path)
	}
	if err != nil {
		return nil, fmt.Errorf("new domain list: %w", err)
	}
	defer file.Close()

	s := bufio.NewScanner(file)
	d.m = make(map[string]struct{})

	var domain string
	for s.Scan() {
		domain = dns.Fqdn(s.Text())

		d.m[domain] = struct{}{}
	}

	return d, nil
}

func (d *domainList) IsMatch(r *request.Request) bool {
	return d.in(r.Name())
}

func (d *domainList) Name() string {
	return d.config.Name
}

func (d *domainList) in(domain string) bool {
	for i := 0; i < len(domain); {
		if _, ok := d.m[domain[i:]]; ok {
			return true
		}
		dot := strings.IndexByte(domain[i:], '.')
		if dot < 0 {
			return false
		}
		i += dot + 1
	}
	return false
}

// NewInDomainList will create a match which return true while request domain is in domain list.
func NewInDomainList(cfg *Config) (m Match, err error) {
	d, err := newDomainList(cfg)
	if err != nil {
		return nil, fmt.Errorf("new in domain list: %w", err)
	}

	return d, nil
}
