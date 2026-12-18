package upstream

import (
	"net"
	"testing"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

// benchUDPServer answers each query with a pre-packed template, patching only
// the transaction ID from the query. It keeps server-side allocation out of
// the client benchmark path.
type benchUDPServer struct {
	conn *net.UDPConn
}

func startBenchUDPServer(tb testing.TB, template []byte) *benchUDPServer {
	tb.Helper()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		tb.Fatal(err)
	}

	resp := make([]byte, len(template))
	copy(resp, template)
	req := make([]byte, dns.DefaultMsgSize)
	done := make(chan struct{})

	go func() {
		defer close(done)
		for {
			n, peer, err := conn.ReadFromUDP(req)
			if err != nil {
				return
			}
			if n >= 2 {
				resp[0], resp[1] = req[0], req[1]
			}
			if _, err := conn.WriteToUDP(resp, peer); err != nil {
				return
			}
		}
	}()

	tb.Cleanup(func() {
		_ = conn.Close()
		<-done
	})

	return &benchUDPServer{conn: conn}
}

func benchResponseTemplate(tb testing.TB, filtered bool) []byte {
	tb.Helper()

	q := new(dns.Msg)
	q.SetQuestion("www.example.com.", dns.TypeA)
	q.Id = 0x1234
	if filtered {
		q.CheckingDisabled = true
		q.SetEdns0(dns.DefaultMsgSize, true)
	}

	resp := replyWithAnswer(q, net.IPv4(93, 184, 216, 34))
	resp.Id = q.Id
	if filtered {
		resp.CheckingDisabled = true
		resp.SetEdns0(dns.DefaultMsgSize, true)
	}

	wire, err := resp.Pack()
	if err != nil {
		tb.Fatal(err)
	}
	return wire
}

func benchQuery() *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion("www.example.com.", dns.TypeA)
	q.Id = 0x1234
	return q
}

func benchmarkUDP(b *testing.B, filter string) {
	b.Helper()

	srv := startBenchUDPServer(b, benchResponseTemplate(b, filter == FilterUser))
	cfg := &Config{
		Name:   "bench",
		Type:   "udp",
		Addr:   srv.conn.LocalAddr().String(),
		Filter: filter,
	}
	up, err := NewUDPClient(cfg)
	if err != nil {
		b.Fatal(err)
	}
	if closer, ok := up.(interface{ Close() error }); ok {
		defer closer.Close()
	}

	req := &request.Request{R: benchQuery()}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		m, err := up.ServeDNS(req)
		if err != nil {
			b.Fatal(err)
		}
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
			b.Fatalf("unexpected response: rcode=%d answers=%d", m.Rcode, len(m.Answer))
		}
	}
}

func BenchmarkUpstreamUDPPooled(b *testing.B) {
	benchmarkUDP(b, FilterNone)
}

func BenchmarkUpstreamUDPFilterUser(b *testing.B) {
	benchmarkUDP(b, FilterUser)
}
