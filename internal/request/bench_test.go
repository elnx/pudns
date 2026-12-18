package request

import (
	"testing"

	"github.com/miekg/dns"
)

var (
	benchKey    Key
	benchString string
)

func benchMsg(qname string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(qname, dns.TypeA)
	return m
}

func BenchmarkKeyOfLowercase(b *testing.B) {
	m := benchMsg("www.example.com.")
	b.ReportAllocs()
	for b.Loop() {
		benchKey = KeyOf(m)
	}
}

func BenchmarkKeyOfMixedCase(b *testing.B) {
	m := benchMsg("WWW.Example.COM.")
	b.ReportAllocs()
	for b.Loop() {
		benchKey = KeyOf(m)
	}
}

func BenchmarkKeyOfNonASCII(b *testing.B) {
	m := benchMsg("www.éxample.com.")
	b.ReportAllocs()
	for b.Loop() {
		benchKey = KeyOf(m)
	}
}

func BenchmarkRequestNameLowercase(b *testing.B) {
	m := benchMsg("www.example.com.")
	r := &Request{R: m}
	b.ReportAllocs()
	for b.Loop() {
		r.name = ""
		benchString = r.Name()
	}
}

func BenchmarkRequestNameMixedCase(b *testing.B) {
	m := benchMsg("WWW.Example.COM.")
	r := &Request{R: m}
	b.ReportAllocs()
	for b.Loop() {
		r.name = ""
		benchString = r.Name()
	}
}

func BenchmarkRequestNewLower(b *testing.B) {
	m := benchMsg("www.example.com.")
	b.ReportAllocs()
	for b.Loop() {
		r := NewLower(m, "www.example.com.")
		benchKey.Name = r.Name()
	}
}
