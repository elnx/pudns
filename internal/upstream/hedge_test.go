package upstream

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

func waitCalls(t *testing.T, want int64, responders ...*loopUDPResponder) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		ok := true
		for _, r := range responders {
			if r.Calls() != want {
				ok = false
				break
			}
		}
		if ok {
			return
		}
		if time.Now().After(deadline) {
			for i, r := range responders {
				t.Logf("responder %d calls = %d", i, r.Calls())
			}
			t.Fatalf("timed out waiting for calls=%d", want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestHedgeDisabledVsEnabled(t *testing.T) {
	run := func(t *testing.T, hedge time.Duration) time.Duration {
		t.Helper()
		primary := startLoopUDPResponder(t, func(*dns.Msg) *dns.Msg {
			return nil // drop
		})
		secondary := startLoopUDPResponder(t, func(req *dns.Msg) *dns.Msg {
			return replyWithAnswer(req, net.IPv4(192, 0, 2, 2))
		})

		up, err := NewUDPClient(&Config{
			Name:       "hedge",
			Type:       "udp",
			Addrs:      []string{primary.Addr(), secondary.Addr()},
			Timeout:    300 * time.Millisecond,
			HedgeDelay: hedge,
		})
		if err != nil {
			t.Fatal(err)
		}
		c := up.(*client)
		defer c.Close()

		start := time.Now()
		m, err := up.ServeDNS(&request.Request{R: failoverQuery()})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		if a := m.Answer[0].(*dns.A); !a.A.Equal(net.IPv4(192, 0, 2, 2)) {
			t.Fatalf("got %v, want secondary answer", a.A)
		}
		waitCalls(t, 1, primary, secondary)
		return elapsed
	}

	disabled := run(t, 0)
	if disabled < 250*time.Millisecond {
		t.Fatalf("hedge disabled returned after %v, want primary timeout wait", disabled)
	}

	enabled := run(t, 15*time.Millisecond)
	if enabled < 10*time.Millisecond {
		t.Fatalf("hedge enabled returned too early: %v", enabled)
	}
	if enabled >= 200*time.Millisecond {
		t.Fatalf("hedge enabled returned after %v, want secondary before primary timeout", enabled)
	}
}

func TestHedgeStartsNextOnImmediateFailover(t *testing.T) {
	primary := startLoopUDPResponder(t, func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		return m
	})
	secondary := startLoopUDPResponder(t, func(req *dns.Msg) *dns.Msg {
		return replyWithAnswer(req, net.IPv4(192, 0, 2, 2))
	})

	up, err := NewUDPClient(&Config{
		Name:       "hedge-failover",
		Type:       "udp",
		Addrs:      []string{primary.Addr(), secondary.Addr()},
		Timeout:    500 * time.Millisecond,
		HedgeDelay: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	defer c.Close()

	start := time.Now()
	m, err := up.ServeDNS(&request.Request{R: failoverQuery()})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if a := m.Answer[0].(*dns.A); !a.A.Equal(net.IPv4(192, 0, 2, 2)) {
		t.Fatalf("got %v, want secondary answer", a.A)
	}
	if elapsed >= 250*time.Millisecond {
		t.Fatalf("fast failover waited for hedge delay: %v", elapsed)
	}
	if primary.Calls() != 1 || secondary.Calls() != 1 {
		t.Fatalf("calls primary=%d secondary=%d, want 1/1", primary.Calls(), secondary.Calls())
	}
}

func TestHedgeReturnsPrimaryWhenSecondaryFails(t *testing.T) {
	primary := startLoopUDPResponder(t, func(req *dns.Msg) *dns.Msg {
		time.Sleep(80 * time.Millisecond)
		return replyWithAnswer(req, net.IPv4(192, 0, 2, 1))
	})
	secondary := startLoopUDPResponder(t, func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		return m
	})

	up, err := NewUDPClient(&Config{
		Name:       "hedge-late-primary",
		Type:       "udp",
		Addrs:      []string{primary.Addr(), secondary.Addr()},
		Timeout:    500 * time.Millisecond,
		HedgeDelay: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	defer c.Close()

	start := time.Now()
	m, err := up.ServeDNS(&request.Request{R: failoverQuery()})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if a := m.Answer[0].(*dns.A); !a.A.Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("got %v, want primary answer", a.A)
	}
	if elapsed < 50*time.Millisecond || elapsed >= 400*time.Millisecond {
		t.Fatalf("elapsed = %v, want wait for primary success", elapsed)
	}
	waitCalls(t, 1, primary, secondary)
}

func TestHedgeAttemptsBoundAndLastFailoverResponse(t *testing.T) {
	primary := startLoopUDPResponder(t, func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		return m
	})
	secondary := startLoopUDPResponder(t, func(req *dns.Msg) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeRefused)
		return m
	})

	up, err := NewUDPClient(&Config{
		Name:       "hedge-bound",
		Type:       "udp",
		Addrs:      []string{primary.Addr(), secondary.Addr()},
		Timeout:    500 * time.Millisecond,
		HedgeDelay: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	defer c.Close()

	m, err := up.ServeDNS(&request.Request{R: failoverQuery()})
	if err != nil {
		t.Fatal(err)
	}
	if m == nil || m.Rcode != dns.RcodeRefused {
		t.Fatalf("response = %v, want last failover response REFUSED", m)
	}
	waitCalls(t, 1, primary, secondary)
}

func TestHedgeRepeatedFilterQueries(t *testing.T) {
	primary := startLoopUDPResponder(t, func(*dns.Msg) *dns.Msg {
		return nil // drop
	})
	secondary := startLoopUDPResponder(t, func(req *dns.Msg) *dns.Msg {
		if !req.CheckingDisabled || req.IsEdns0() == nil || !req.IsEdns0().Do() {
			return nil
		}
		resp := replyWithAnswer(req, net.IPv4(192, 0, 2, 2))
		resp.CheckingDisabled = true
		resp.SetEdns0(dns.DefaultMsgSize, true)
		return resp
	})

	up, err := NewUDPClient(&Config{
		Name:       "hedge-filter",
		Type:       "udp",
		Filter:     FilterUser,
		Addrs:      []string{primary.Addr(), secondary.Addr()},
		Timeout:    200 * time.Millisecond,
		HedgeDelay: time.Microsecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	defer c.Close()

	for range 5 {
		q := failoverQuery()
		start := time.Now()
		m, err := up.ServeDNS(&request.Request{R: q})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		if elapsed >= 150*time.Millisecond {
			t.Fatalf("hedged filter query took %v", elapsed)
		}
		if len(m.Answer) != 1 {
			t.Fatalf("answers = %d, want 1", len(m.Answer))
		}
		if q.CheckingDisabled || q.IsEdns0() != nil {
			t.Fatal("original request was mutated")
		}
	}
	deadline := time.Now().Add(time.Second)
	for secondary.Calls() < 5 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := secondary.Calls(); got != 5 {
		t.Fatalf("secondary calls = %d, want 5", got)
	}
	if got := primary.Calls(); got > 5 {
		t.Fatalf("primary calls = %d, want at most 5", got)
	}
}
