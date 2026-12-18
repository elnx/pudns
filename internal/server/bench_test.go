package server

import (
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/config"
	"github.com/elnx/pudns/internal/request"
	"github.com/elnx/pudns/internal/upstream"
)

func init() {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))
}

type benchWriter struct{}

func (benchWriter) LocalAddr() net.Addr         { return nil }
func (benchWriter) RemoteAddr() net.Addr        { return nil }
func (benchWriter) WriteMsg(m *dns.Msg) error   { _, err := m.Pack(); return err }
func (benchWriter) Write(b []byte) (int, error) { return len(b), nil }
func (benchWriter) Close() error                { return nil }
func (benchWriter) TsigStatus() error           { return nil }
func (benchWriter) TsigTimersOnly(bool)         {}
func (benchWriter) Hijack()                     {}

type benchUpstream struct {
	msg *dns.Msg
}

func (u benchUpstream) ServeDNS(*request.Request) (*dns.Msg, error) { return u.msg, nil }
func (u benchUpstream) Name() string                                { return "bench" }

func newBenchServer() (*Server, *dns.Msg, *dns.Msg) {
	q := new(dns.Msg)
	q.SetQuestion("www.google.com.", dns.TypeA)

	resp := new(dns.Msg)
	resp.SetReply(q)
	resp.RecursionAvailable = true
	resp.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "www.google.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(142, 250, 74, 46),
		},
	}

	up := benchUpstream{msg: resp}
	s := &Server{
		upsrteams: map[string]upstream.Upstream{"bench": up},
		matchers:  nil,
		rules:     map[string]upstream.Upstream{"default": up},
		c:         newResponseCache(config.DefaultCacheSettings(), time.Minute),
	}
	return s, q, resp
}

func BenchmarkServeDNSCacheHit(b *testing.B) {
	s, q, resp := newBenchServer()
	packed, err := resp.Pack()
	if err != nil {
		b.Fatal(err)
	}
	s.c.set(request.KeyOf(q), packed, time.Hour, false)
	w := benchWriter{}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		s.ServeDNS(w, q)
	}
}

func BenchmarkServeDNSCacheMiss(b *testing.B) {
	s, q, _ := newBenchServer()
	w := benchWriter{}
	key := request.KeyOf(q)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		s.c.delete(key)
		s.ServeDNS(w, q)
	}
}

func BenchmarkServeDNSCacheHitParallel(b *testing.B) {
	s, q, resp := newBenchServer()
	packed, err := resp.Pack()
	if err != nil {
		b.Fatal(err)
	}
	s.c.set(request.KeyOf(q), packed, time.Hour, false)

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		w := benchWriter{}
		for pb.Next() {
			s.ServeDNS(w, q)
		}
	})
}

func BenchmarkServeDNSCacheMissNonCacheable(b *testing.B) {
	s, q, resp := newBenchServer()
	resp.Answer[0].Header().Ttl = 0
	up := benchUpstream{msg: resp}
	s = &Server{
		upsrteams: map[string]upstream.Upstream{"bench": up},
		rules:     map[string]upstream.Upstream{"default": up},
		c:         newResponseCache(config.DefaultCacheSettings(), time.Minute),
	}
	w := benchWriter{}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		s.ServeDNS(w, q)
	}
}

func BenchmarkInflightJoinFinish(b *testing.B) {
	var g inflightGroup
	g.init()
	key := flightKey{
		key: request.Key{Name: "www.google.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET, HasQuestion: true},
		rd:  true,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		call, leader := g.join(key)
		if !leader {
			b.Fatal("unexpected existing flight")
		}
		g.finish(key, call, inflightResult{})
	}
}

var benchWire []byte

func compressibleBenchMsg() *dns.Msg {
	resp := new(dns.Msg)
	resp.SetQuestion("www.example.com.", dns.TypeA)
	resp.Response = true
	resp.RecursionAvailable = true
	resp.Answer = []dns.RR{
		&dns.CNAME{
			Hdr:    dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
			Target: "cdn.example.com.",
		},
		&dns.A{
			Hdr: dns.RR_Header{Name: "cdn.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
			A:   net.IPv4(192, 0, 2, 1),
		},
		&dns.A{
			Hdr: dns.RR_Header{Name: "cdn.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
			A:   net.IPv4(192, 0, 2, 2),
		},
	}
	return resp
}

func BenchmarkResponsePackCompression(b *testing.B) {
	for _, tc := range []struct {
		name     string
		compress bool
	}{
		{"uncompressed", false},
		{"compressed", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			m := compressibleBenchMsg()
			m.Compress = tc.compress
			key := request.KeyOf(m)
			wire, err := m.Pack()
			if err != nil {
				b.Fatal(err)
			}
			_, offsets, err := scanWire(wire)
			if err != nil {
				b.Fatal(err)
			}
			entrySize := len(wire) + len(key.Name) + len(offsets)*2 + cacheEntryOverhead
			b.ReportAllocs()
			for b.Loop() {
				var err error
				benchWire, err = m.Pack()
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(wire)), "wire-B")
			b.ReportMetric(float64(entrySize), "entry-B")
		})
	}
}
