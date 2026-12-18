package upstream

import (
	"sync"
	"time"
)

const (
	defaultFailureThreshold = 2
	defaultFailureCooldown  = 5 * time.Second
)

// addrHealth holds passive health state for one configured upstream address.
type addrHealth struct {
	consecutiveFailures int
	totalFailures       uint64
	totalSuccesses      uint64
	hasRTT              bool
	ewmaRTT             time.Duration
	cooldownUntil       time.Time
}

// healthTracker tracks per-address failures and EWMA RTT. Healthy addresses
// keep their configured order; addresses in cooldown are moved after healthy
// ones until their cooldown expires or a query succeeds.
type healthTracker struct {
	mu               sync.Mutex
	now              func() time.Time
	states           []addrHealth
	failureThreshold int
	cooldown         time.Duration
}

func newHealthTracker(n int) *healthTracker {
	return &healthTracker{
		now:              time.Now,
		states:           make([]addrHealth, n),
		failureThreshold: defaultFailureThreshold,
		cooldown:         defaultFailureCooldown,
	}
}

// orderInto writes the current attempt order into buf when it is large enough,
// otherwise allocates. Healthy addresses first in configured order, then
// cooled-down addresses in configured order.
func (h *healthTracker) orderInto(buf []int) []int {
	h.mu.Lock()
	defer h.mu.Unlock()

	n := len(h.states)
	if n == 0 {
		return nil
	}
	var order []int
	if cap(buf) >= n {
		order = buf[:n]
	} else {
		order = make([]int, n)
	}

	now := h.now()
	k := 0
	for i := range n {
		if !now.Before(h.states[i].cooldownUntil) {
			order[k] = i
			k++
		}
	}
	for i := range n {
		if now.Before(h.states[i].cooldownUntil) {
			order[k] = i
			k++
		}
	}
	return order
}

func (h *healthTracker) recordSuccess(i int, rtt time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if i < 0 || i >= len(h.states) {
		return
	}
	st := &h.states[i]
	st.consecutiveFailures = 0
	st.totalSuccesses++
	st.cooldownUntil = time.Time{}
	if !st.hasRTT {
		st.ewmaRTT = rtt
		st.hasRTT = true
		return
	}
	// EWMA with weight 1/8 on the new sample.
	st.ewmaRTT += (rtt - st.ewmaRTT) / 8
}

func (h *healthTracker) recordFailure(i int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if i < 0 || i >= len(h.states) {
		return
	}
	st := &h.states[i]
	st.consecutiveFailures++
	st.totalFailures++
	if st.consecutiveFailures >= h.failureThreshold && h.cooldown > 0 {
		st.cooldownUntil = h.now().Add(h.cooldown)
	}
}

func (h *healthTracker) snapshot(i int) addrHealth {
	h.mu.Lock()
	defer h.mu.Unlock()
	if i < 0 || i >= len(h.states) {
		return addrHealth{}
	}
	return h.states[i]
}
