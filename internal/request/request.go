// Package request abstracts a client's request so that we can handle them in an unified way. This package borrows a lot from coredns/request.
package request

import (
	"strings"

	"github.com/miekg/dns"
)

// Key identifies a request for response caching.
type Key struct {
	Name        string // lowercase qname
	Qtype       uint16
	HasQuestion bool
}

// KeyOf builds a cache key directly from a DNS message without allocating a Request.
func KeyOf(r *dns.Msg) Key {
	if r == nil || len(r.Question) == 0 {
		return Key{Name: "."}
	}
	q := r.Question[0]
	return Key{Name: strings.ToLower(q.Name), Qtype: q.Qtype, HasQuestion: true}
}

// Request contains some connection state and is useful in plugin.
type Request struct {
	R *dns.Msg

	name string // lowercase qname.
	id   string
}

// Name will return the request's domain name
func (r *Request) Name() string {
	if r.name != "" {
		return r.name
	}
	if r.R == nil {
		r.name = "."
		return "."
	}
	if len(r.R.Question) == 0 {
		r.name = "."
		return "."
	}

	r.name = strings.ToLower(r.R.Question[0].Name)
	return r.name
}

// Type will return this request's type in string.
func (r *Request) Type() string {
	if len(r.R.Question) == 0 {
		return ""
	}
	return dns.Type(r.R.Question[0].Qtype).String()
}

// ID will return the unique ID of this request
func (r *Request) ID() string {
	if r.id != "" {
		return r.id
	}
	r.id = r.Name() + " " + r.Type()
	return r.id
}
