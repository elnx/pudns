package request

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func msgWithName(name string) *dns.Msg {
	return &dns.Msg{Question: []dns.Question{{
		Name:   name,
		Qtype:  dns.TypeA,
		Qclass: dns.ClassINET,
	}}}
}

func TestKeyOf(t *testing.T) {
	canonical := Key{Name: "www.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET, HasQuestion: true}
	lower := KeyOf(msgWithName("www.example.com."))
	if lower != canonical {
		t.Fatalf("unexpected lowercase key: %+v", lower)
	}

	for _, name := range []string{
		"WWW.Example.COM.",
		"WwW.eXaMpLe.CoM.",
		"www.EXAMPLE.com.",
	} {
		if got := KeyOf(msgWithName(name)); got != lower {
			t.Errorf("KeyOf(%q) = %+v, want %+v", name, got, lower)
		}
	}

	for _, tc := range []struct {
		name string
		msg  *dns.Msg
	}{
		{"nil", nil},
		{"no question", new(dns.Msg)},
	} {
		if got := KeyOf(tc.msg); got != (Key{Name: "."}) {
			t.Errorf("KeyOf(%s) = %+v, want {Name:.}", tc.name, got)
		}
	}
}

func TestKeyOfNonASCIIFallback(t *testing.T) {
	for _, name := range []string{
		"ÄBC.Example.COM.",
		"www.éXAMPLE.com.",
		"WWW.ÉXAMPLE.COM.",
		"www.例え.com.",
	} {
		m := msgWithName(name)
		got := KeyOf(m)
		want := strings.ToLower(name)
		if got.Name != want {
			t.Errorf("KeyOf(%q).Name = %q, want %q", name, got.Name, want)
		}
		if got.Qtype != dns.TypeA || got.Qclass != dns.ClassINET || !got.HasQuestion {
			t.Errorf("KeyOf(%q) lost question fields: %+v", name, got)
		}
	}
}

func TestRequestNameAndNew(t *testing.T) {
	if got := (&Request{}).Name(); got != "." {
		t.Errorf("Request{}.Name() = %q, want .", got)
	}
	if got := (&Request{R: new(dns.Msg)}).Name(); got != "." {
		t.Errorf("Request{empty}.Name() = %q, want .", got)
	}

	for _, tc := range []struct {
		name string
		want string
	}{
		{"www.example.com.", "www.example.com."},
		{"WWW.Example.COM.", "www.example.com."},
		{"ÄBC.Example.COM.", strings.ToLower("ÄBC.Example.COM.")},
	} {
		r := &Request{R: msgWithName(tc.name)}
		if got := r.Name(); got != tc.want {
			t.Errorf("Request{R: %q}.Name() = %q, want %q", tc.name, got, tc.want)
		}
	}

	// Constructor with precomputed lowercase name reuses it and preserves
	// Name/Type/ID behavior for a mixed-case message.
	mixed := msgWithName("WWW.Example.COM.")
	r := New(mixed, "www.example.com.")
	if got := r.Name(); got != "www.example.com." {
		t.Errorf("New precomputed Name() = %q", got)
	}
	if got := r.Type(); got != "A" {
		t.Errorf("New Type() = %q, want A", got)
	}
	if got := r.ID(); got != "www.example.com. A" {
		t.Errorf("New ID() = %q, want %q", got, "www.example.com. A")
	}

	// Constructor normalizes a mixed-case name argument.
	r = New(mixed, "WWW.Example.COM.")
	if got := r.Name(); got != "www.example.com." {
		t.Errorf("New mixed-case Name() = %q, want www.example.com.", got)
	}
	if got := r.ID(); got != "www.example.com. A" {
		t.Errorf("New mixed-case ID() = %q, want %q", got, "www.example.com. A")
	}

	// NewLower trusts a pre-lowercased name and keeps the same behavior.
	r = NewLower(mixed, "www.example.com.")
	if got := r.Name(); got != "www.example.com." {
		t.Errorf("NewLower Name() = %q, want www.example.com.", got)
	}
	if got := r.Type(); got != "A" {
		t.Errorf("NewLower Type() = %q, want A", got)
	}
	if got := r.ID(); got != "www.example.com. A" {
		t.Errorf("NewLower ID() = %q, want %q", got, "www.example.com. A")
	}

	// NewLower with an empty name falls back to computing from R.
	r = NewLower(mixed, "")
	if got := r.Name(); got != "www.example.com." {
		t.Errorf("NewLower empty name Name() = %q, want www.example.com.", got)
	}

	// Empty precomputed name falls back to computing from R.
	r = New(mixed, "")
	if got := r.Name(); got != "www.example.com." {
		t.Errorf("New empty name Name() = %q, want www.example.com.", got)
	}

	// Request literal remains compatible.
	r = &Request{R: mixed}
	if got := r.Name(); got != "www.example.com." {
		t.Errorf("literal Name() = %q, want www.example.com.", got)
	}
	if got := r.ID(); got != "www.example.com. A" {
		t.Errorf("literal ID() = %q, want %q", got, "www.example.com. A")
	}
}

func TestLowerNameAllocs(t *testing.T) {
	m := msgWithName("www.example.com.")
	var key Key
	if allocs := testing.AllocsPerRun(100, func() {
		key = KeyOf(m)
	}); allocs != 0 {
		t.Errorf("KeyOf lowercase allocs = %v, want 0", allocs)
	}
	_ = key

	r := &Request{R: m}
	var name string
	if allocs := testing.AllocsPerRun(100, func() {
		r.name = ""
		name = r.Name()
	}); allocs != 0 {
		t.Errorf("Request.Name lowercase allocs = %v, want 0", allocs)
	}
	_ = name
}
