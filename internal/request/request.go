// Package request abstracts a client's request so that we can handle them in an unified way. This package borrows a lot from coredns/request.
package request

import (
	"strings"
	"unicode/utf8"

	"github.com/miekg/dns"
)

// Key identifies a request for response caching.
type Key struct {
	Name        string // lowercase qname
	Qtype       uint16
	Qclass      uint16
	HasQuestion bool
	NXDomain    bool // NXDOMAIN entries match any qtype for the same name/class
}

// lowerName lowercases a DNS name. Lowercase ASCII names are returned
// without allocating; names containing non-ASCII bytes fall back to
// strings.ToLower to preserve Unicode behavior.
func lowerName(s string) string {
	for i := range len(s) {
		c := s[i]
		if c >= utf8.RuneSelf {
			return strings.ToLower(s)
		}
		if c >= 'A' && c <= 'Z' {
			return lowerNameFromUpper(s, i)
		}
	}
	return s
}

func lowerNameFromUpper(s string, first int) string {
	var b strings.Builder
	b.Grow(len(s))
	b.WriteString(s[:first])
	for i := first; i < len(s); i++ {
		c := s[i]
		if c >= utf8.RuneSelf {
			return strings.ToLower(s)
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// KeyOf builds a cache key directly from a DNS message without allocating a Request.
func KeyOf(r *dns.Msg) Key {
	if r == nil || len(r.Question) == 0 {
		return Key{Name: "."}
	}
	q := r.Question[0]
	return Key{Name: lowerName(q.Name), Qtype: q.Qtype, Qclass: q.Qclass, HasQuestion: true}
}

// AsNXDomain returns the NXDOMAIN cache key for the request name and class.
func (k Key) AsNXDomain() Key {
	return Key{Name: k.Name, Qclass: k.Qclass, HasQuestion: k.HasQuestion, NXDomain: true}
}

// Request contains some connection state and is useful in plugin.
type Request struct {
	R *dns.Msg

	name string // lowercase qname.
	id   string
}

// New returns a Request wrapping r. If name is non-empty it is used as the
// request's lowercase qname, avoiding recomputing it from r; names are still
// normalized so mixed-case callers keep the lowercase invariant. If name is
// empty, Name computes it from r on first use.
func New(r *dns.Msg, name string) *Request {
	if name != "" {
		name = lowerName(name)
	}
	return &Request{R: r, name: name}
}

// NewLower returns a Request wrapping r, trusting name as the already
// lowercased qname (for example request.KeyOf(r).Name). It skips
// normalization so callers that already hold a normalized key do not scan the
// name again. If name is empty, Name computes it from r on first use.
func NewLower(r *dns.Msg, name string) *Request {
	return &Request{R: r, name: name}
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

	r.name = lowerName(r.R.Question[0].Name)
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
