package upstream

import (
	"os"
	"testing"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

// Live network test/benchmark against 8.8.8.8. Opt-in only because it depends
// on external connectivity and can be affected by packet loss or blocking.
const networkTestEnv = "PUDNS_NETWORK_TEST"

func newNetworkGoogleUpstream(tb testing.TB) Upstream {
	tb.Helper()
	up, err := New(&Config{
		Name:   "oversea",
		Type:   "udp",
		Addr:   "8.8.8.8:53",
		Filter: FilterUser,
	})
	if err != nil {
		tb.Fatal(err)
	}
	return up
}

func queryGoogle(up Upstream) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion("google.com.", dns.TypeA)
	return up.ServeDNS(&request.Request{R: q})
}

func TestNetworkGoogleFilter(t *testing.T) {
	if os.Getenv(networkTestEnv) != "1" {
		t.Skip("set " + networkTestEnv + "=1 to run the live 8.8.8.8 filter test")
	}

	up := newNetworkGoogleUpstream(t)
	m, err := queryGoogle(up)
	if err != nil {
		t.Fatalf("resolve google.com via 8.8.8.8 with user filter: %v", err)
	}
	if m.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[m.Rcode])
	}

	foundA := false
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok && a.A != nil {
			foundA = true
			break
		}
	}
	if !foundA {
		t.Fatalf("no A answer for google.com, got %d answers", len(m.Answer))
	}
	t.Logf("google.com resolved via 8.8.8.8: %d answers", len(m.Answer))
}

func BenchmarkNetworkGoogleFilter(b *testing.B) {
	if os.Getenv(networkTestEnv) != "1" {
		b.Skip("set " + networkTestEnv + "=1 to run the live 8.8.8.8 filter benchmark")
	}

	up := newNetworkGoogleUpstream(b)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		m, err := queryGoogle(up)
		if err != nil {
			b.Fatal(err)
		}
		if m.Rcode != dns.RcodeSuccess {
			b.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[m.Rcode])
		}
	}
}
