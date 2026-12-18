package upstream

import (
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/request"
)

func TestHealthTrackerOrderAndEWMA(t *testing.T) {
	clock := newFakeClock()
	h := newHealthTracker(3)
	h.now = clock.Now
	h.cooldown = 50 * time.Millisecond

	var buf [8]int
	order := append([]int(nil), h.orderInto(buf[:])...)
	if !slices.Equal(order, []int{0, 1, 2}) {
		t.Fatalf("initial order = %v, want [0 1 2]", order)
	}

	h.recordFailure(1)
	order = append(order[:0], h.orderInto(buf[:])...)
	if !slices.Equal(order, []int{0, 1, 2}) {
		t.Fatalf("order after one failure = %v, want configured order", order)
	}

	h.recordFailure(1)
	order = append(order[:0], h.orderInto(buf[:])...)
	if !slices.Equal(order, []int{0, 2, 1}) {
		t.Fatalf("order after cooldown = %v, want [0 2 1]", order)
	}
	if got := h.snapshot(1).cooldownUntil; !got.Equal(clock.Now().Add(50 * time.Millisecond)) {
		t.Fatalf("cooldownUntil = %v, want %v", got, clock.Now().Add(50*time.Millisecond))
	}

	clock.Advance(49 * time.Millisecond)
	order = append(order[:0], h.orderInto(buf[:])...)
	if !slices.Equal(order, []int{0, 2, 1}) {
		t.Fatalf("order before cooldown expiry = %v, want [0 2 1]", order)
	}
	clock.Advance(time.Millisecond)
	order = append(order[:0], h.orderInto(buf[:])...)
	if !slices.Equal(order, []int{0, 1, 2}) {
		t.Fatalf("order after cooldown expiry = %v, want [0 1 2]", order)
	}

	h.recordSuccess(1, 10*time.Millisecond)
	st := h.snapshot(1)
	if st.consecutiveFailures != 0 || !st.cooldownUntil.IsZero() {
		t.Fatalf("success did not reset health: %+v", st)
	}
	if !st.hasRTT || st.ewmaRTT != 10*time.Millisecond {
		t.Fatalf("initial EWMA = %v (has=%v), want 10ms", st.ewmaRTT, st.hasRTT)
	}
	h.recordSuccess(1, 20*time.Millisecond)
	st = h.snapshot(1)
	wantEWMA := 10*time.Millisecond + (20*time.Millisecond-10*time.Millisecond)/8
	if st.ewmaRTT != wantEWMA {
		t.Fatalf("EWMA = %v, want %v", st.ewmaRTT, wantEWMA)
	}
	if st.totalSuccesses != 2 {
		t.Fatalf("totalSuccesses = %d, want 2", st.totalSuccesses)
	}
}

func TestHealthyAddressesKeepConfiguredOrder(t *testing.T) {
	primary := startLoopUDPResponder(t, func(req *dns.Msg) *dns.Msg {
		return replyWithAnswer(req, net.IPv4(192, 0, 2, 1))
	})
	secondary := startLoopUDPResponder(t, func(req *dns.Msg) *dns.Msg {
		return replyWithAnswer(req, net.IPv4(192, 0, 2, 2))
	})

	up, err := NewUDPClient(&Config{
		Name:  "health-order",
		Type:  "udp",
		Addrs: []string{primary.Addr(), secondary.Addr()},
	})
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	defer c.Close()

	for range 3 {
		m, err := up.ServeDNS(&request.Request{R: failoverQuery()})
		if err != nil {
			t.Fatal(err)
		}
		a, ok := m.Answer[0].(*dns.A)
		if !ok || !a.A.Equal(net.IPv4(192, 0, 2, 1)) {
			t.Fatalf("unexpected answer %#v, want primary", m.Answer)
		}
	}
	if primary.Calls() != 3 || secondary.Calls() != 0 {
		t.Fatalf("calls primary=%d secondary=%d, want 3/0", primary.Calls(), secondary.Calls())
	}
	st := c.health.snapshot(0)
	if st.totalSuccesses != 3 || st.consecutiveFailures != 0 || !st.hasRTT {
		t.Fatalf("primary health = %+v", st)
	}
}

func TestFailedPrimaryDemotedThenRecovers(t *testing.T) {
	var primaryHealthy atomic.Bool
	primary := startLoopUDPResponder(t, func(req *dns.Msg) *dns.Msg {
		if !primaryHealthy.Load() {
			return nil
		}
		return replyWithAnswer(req, net.IPv4(192, 0, 2, 1))
	})
	secondary := startLoopUDPResponder(t, func(req *dns.Msg) *dns.Msg {
		return replyWithAnswer(req, net.IPv4(192, 0, 2, 2))
	})

	up, err := NewUDPClient(&Config{
		Name:  "health-failover",
		Type:  "udp",
		Addrs: []string{primary.Addr(), secondary.Addr()},
	})
	if err != nil {
		t.Fatal(err)
	}
	c := up.(*client)
	defer c.Close()

	clock := newFakeClock()
	c.health.now = clock.Now
	c.health.cooldown = 100 * time.Millisecond
	c.c.Timeout = 10 * time.Millisecond

	query := func() *dns.Msg {
		t.Helper()
		m, err := up.ServeDNS(&request.Request{R: failoverQuery()})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	// Two failures reach the threshold and put the primary in cooldown.
	for range 2 {
		m := query()
		if a := m.Answer[0].(*dns.A); !a.A.Equal(net.IPv4(192, 0, 2, 2)) {
			t.Fatalf("got %v, want secondary while primary is down", a.A)
		}
	}
	if primary.Calls() != 2 || secondary.Calls() != 2 {
		t.Fatalf("calls after failures primary=%d secondary=%d, want 2/2", primary.Calls(), secondary.Calls())
	}
	st := c.health.snapshot(0)
	if st.consecutiveFailures != 2 {
		t.Fatalf("consecutiveFailures = %d, want 2", st.consecutiveFailures)
	}
	if !st.cooldownUntil.Equal(clock.Now().Add(100 * time.Millisecond)) {
		t.Fatalf("cooldownUntil = %v", st.cooldownUntil)
	}

	// While primary is cooling down, secondary is tried first and succeeds.
	m := query()
	if a := m.Answer[0].(*dns.A); !a.A.Equal(net.IPv4(192, 0, 2, 2)) {
		t.Fatalf("got %v, want secondary during cooldown", a.A)
	}
	if primary.Calls() != 2 || secondary.Calls() != 3 {
		t.Fatalf("calls during cooldown primary=%d secondary=%d, want 2/3", primary.Calls(), secondary.Calls())
	}

	// After cooldown expires and primary recovers, configured order returns.
	primaryHealthy.Store(true)
	clock.Advance(100 * time.Millisecond)
	m = query()
	if a := m.Answer[0].(*dns.A); !a.A.Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("got %v, want recovered primary", a.A)
	}
	if primary.Calls() != 3 || secondary.Calls() != 3 {
		t.Fatalf("calls after recovery primary=%d secondary=%d, want 3/3", primary.Calls(), secondary.Calls())
	}
	st = c.health.snapshot(0)
	if st.consecutiveFailures != 0 || !st.cooldownUntil.IsZero() || st.totalSuccesses != 1 || !st.hasRTT {
		t.Fatalf("primary health after recovery = %+v", st)
	}

	m = query()
	if a := m.Answer[0].(*dns.A); !a.A.Equal(net.IPv4(192, 0, 2, 1)) {
		t.Fatalf("got %v, want primary after recovery settled", a.A)
	}
	if primary.Calls() != 4 || secondary.Calls() != 3 {
		t.Fatalf("calls after recovery settled primary=%d secondary=%d, want 4/3", primary.Calls(), secondary.Calls())
	}
}
