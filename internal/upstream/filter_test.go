package upstream

import (
	"net"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

func mustPack(t *testing.T, m *dns.Msg) []byte {
	t.Helper()
	raw, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func replyWithAnswer(q *dns.Msg, ip net.IP) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	m.RecursionDesired = true
	m.RecursionAvailable = true
	m.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   ip,
		},
	}
	return m
}

func TestShouldDropResponse(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)

	t.Run("normal compressed reply", func(t *testing.T) {
		m := replyWithAnswer(q, net.IPv4(93, 184, 216, 34))
		m.Compress = true
		raw := mustPack(t, m)
		if shouldDropResponse(m, raw) {
			t.Fatal("normal response was dropped")
		}
	})

	t.Run("authoritative recursive reply without ns", func(t *testing.T) {
		m := replyWithAnswer(q, net.IPv4(1, 2, 3, 4))
		m.Authoritative = true
		m.Compress = true
		raw := mustPack(t, m)
		if !shouldDropResponse(m, raw) {
			t.Fatal("authoritative reply without authority records was not dropped")
		}
	})

	t.Run("authoritative authenticated data reply", func(t *testing.T) {
		m := replyWithAnswer(q, net.IPv4(1, 2, 3, 4))
		m.Authoritative = true
		m.AuthenticatedData = true
		m.Compress = true
		raw := mustPack(t, m)
		if !shouldDropResponse(m, raw) {
			t.Fatal("AD authoritative reply was not dropped")
		}
	})

	t.Run("authoritative reply with authority record", func(t *testing.T) {
		m := replyWithAnswer(q, net.IPv4(1, 2, 3, 4))
		m.Authoritative = true
		m.Compress = true
		m.Ns = []dns.RR{
			&dns.NS{
				Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60},
				Ns:  "ns.example.com.",
			},
		}
		raw := mustPack(t, m)
		if shouldDropResponse(m, raw) {
			t.Fatal("authoritative reply with authority record was dropped")
		}
	})

	t.Run("uncompressed repeated answer name", func(t *testing.T) {
		m := replyWithAnswer(q, net.IPv4(93, 184, 216, 34))
		m.Compress = false
		raw := mustPack(t, m)
		if !shouldDropResponse(m, raw) {
			t.Fatal("uncompressed repeated answer name was not dropped")
		}
	})

	t.Run("known poisoned answer", func(t *testing.T) {
		m := replyWithAnswer(q, net.IP(knownPoisonedIPv4))
		m.Compress = true
		raw := mustPack(t, m)
		if !shouldDropResponse(m, raw) {
			t.Fatal("known poisoned answer was not dropped")
		}
	})

	t.Run("error reply", func(t *testing.T) {
		m := new(dns.Msg)
		m.SetRcode(q, dns.RcodeServerFailure)
		m.RecursionAvailable = true
		m.Compress = true
		raw := mustPack(t, m)
		if shouldDropResponse(m, raw) {
			t.Fatal("error reply was dropped")
		}
	})
}

func TestUDPAntiPollutionWaitsForGenuineResponse(t *testing.T) {
	srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.Id = dns.Id()

	forged := replyWithAnswer(q, net.IPv4(1, 2, 3, 4))
	forged.Authoritative = true
	forged.Compress = true

	genuine := replyWithAnswer(q, net.IPv4(93, 184, 216, 34))
	genuine.Compress = true

	go func() {
		buf := make([]byte, 512)
		n, peer, err := srv.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req := new(dns.Msg)
		if err := req.Unpack(buf[:n]); err != nil {
			return
		}
		forged.Id = req.Id
		genuine.Id = req.Id
		forgedRaw, err := forged.Pack()
		if err != nil {
			return
		}
		if _, err := srv.WriteToUDP(forgedRaw, peer); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
		genuineRaw, err := genuine.Pack()
		if err != nil {
			return
		}
		_, _ = srv.WriteToUDP(genuineRaw, peer)
	}()

	src := []byte(`anti_pollution = true`)
	file, diags := hclsyntax.ParseConfig(src, "test.hcl", hcl.Pos{Line: 1, Column: 1})
	if diags.HasErrors() {
		t.Fatal(diags)
	}
	cfg := &Config{
		Name:    "oversea",
		Type:    "udp",
		Addr:    srv.LocalAddr().String(),
		Options: file.Body,
	}
	up, err := NewUDPClient(cfg)
	if err != nil {
		t.Fatal(err)
	}

	m, err := up.ServeDNS(&request.Request{R: q})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %d", len(m.Answer))
	}
	a, ok := m.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("expected A answer, got %T", m.Answer[0])
	}
	if !a.A.Equal(net.IPv4(93, 184, 216, 34)) {
		t.Fatalf("got answer %v, want genuine response", a.A)
	}
}
