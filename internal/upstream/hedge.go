package upstream

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/logging"
	"github.com/elnx/pudns/internal/request"
)

// attemptHandle coordinates aborting an in-flight hedged attempt and prevents
// an aborted connection from being returned to the idle pool.
type attemptHandle struct {
	mu      sync.Mutex
	co      *dns.Conn
	cancel  context.CancelFunc
	aborted bool
}

func (h *attemptHandle) attach(co *dns.Conn) bool {
	h.mu.Lock()
	if h.aborted {
		h.mu.Unlock()
		_ = co.Close()
		return false
	}
	h.co = co
	h.mu.Unlock()
	return true
}

func (h *attemptHandle) detach() (reusable, aborted bool) {
	h.mu.Lock()
	h.co = nil
	reusable = !h.aborted
	aborted = h.aborted
	cancel := h.cancel
	h.cancel = nil
	h.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return reusable, aborted
}

func (h *attemptHandle) abort() {
	h.mu.Lock()
	h.aborted = true
	co := h.co
	h.co = nil
	cancel := h.cancel
	h.cancel = nil
	h.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if co != nil {
		_ = co.Close()
	}
}

type attemptResult struct {
	attempt int
	idx     int
	resp    *dns.Msg
	rtt     time.Duration
	err     error
	aborted bool
}

type attemptOutcome struct {
	resp *dns.Msg
	err  error
}

func (c *client) runHedgedAttempt(ctx context.Context, handle *attemptHandle, attempt, idx int, addr string, msg, orig *dns.Msg, results chan<- attemptResult) {
	co, err := c.acquire(ctx, idx, addr)
	if err != nil {
		_, aborted := handle.detach()
		results <- attemptResult{attempt: attempt, idx: idx, err: err, aborted: aborted}
		return
	}
	if !handle.attach(co) {
		results <- attemptResult{attempt: attempt, idx: idx, err: context.Canceled, aborted: true}
		return
	}

	resp, rtt, err := c.exchangeOnConn(co, addr, msg)
	reusable, aborted := handle.detach()
	if err == nil && c.config.Filter != FilterNone {
		sanitizeFilteredResponse(resp, orig)
	}
	if err != nil {
		_ = co.Close()
	} else if reusable {
		c.pools[idx].put(co)
	} else {
		_ = co.Close()
	}
	results <- attemptResult{
		attempt: attempt,
		idx:     idx,
		resp:    resp,
		rtt:     rtt,
		err:     err,
		aborted: aborted,
	}
}

// serveHedged starts the first attempt immediately and launches later
// addresses after hedgeDelay while earlier attempts are still pending. A fast
// failure starts the next attempt immediately. The first valid non-failover
// response wins; losing in-flight attempts are aborted and waited on before
// returning so no goroutines or connections leak.
func (c *client) serveHedged(r *request.Request, query *dns.Msg, attempts int, order []int) (*dns.Msg, error) {
	results := make(chan attemptResult, attempts)
	outcomes := make([]attemptOutcome, attempts)
	handles := make([]*attemptHandle, attempts)

	var wg sync.WaitGroup
	delay := c.hedgeDelay
	if delay <= 0 {
		delay = time.Millisecond
	}

	launched := 0
	inFlight := 0
	var timer *time.Timer
	var timerC <-chan time.Time

	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
			timerC = nil
		}
	}
	defer stopTimer()

	launch := func() {
		attempt := launched
		launched++
		idx := order[attempt%len(order)]
		addr := c.addrs[idx]
		// Each attempt gets its own message so concurrent Pack calls (and
		// OPT extended-rcode updates) never race on a shared *dns.Msg.
		msg := query.Copy()
		ctx, cancel := context.WithCancel(context.Background())
		h := &attemptHandle{cancel: cancel}
		handles[attempt] = h
		wg.Add(1)
		inFlight++
		go func() {
			defer wg.Done()
			c.runHedgedAttempt(ctx, h, attempt, idx, addr, msg, r.R, results)
		}()
	}

	schedule := func() {
		if launched >= attempts {
			return
		}
		if timer == nil {
			timer = time.NewTimer(delay)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(delay)
		}
		timerC = timer.C
	}

	abortAll := func() {
		for _, h := range handles {
			if h != nil {
				h.abort()
			}
		}
	}

	finalize := func() (*dns.Msg, error) {
		var lastResp *dns.Msg
		var lastErr error
		for i := range outcomes {
			if outcomes[i].resp != nil {
				lastResp = outcomes[i].resp
			}
			if outcomes[i].err != nil {
				lastErr = outcomes[i].err
			}
		}
		if lastResp != nil {
			return lastResp, nil
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("no upstream addresses")
		}
		slog.Error("serve dns", "upstreams", c.addrs, "filter", c.config.Filter, "err", lastErr)
		return nil, lastErr
	}

	debug := logging.Enabled(slog.LevelDebug)

	launch()
	if launched < attempts {
		schedule()
	}

	for {
		select {
		case res := <-results:
			inFlight--
			outcomes[res.attempt] = attemptOutcome{resp: res.resp, err: res.err}

			if !res.aborted {
				if res.err == nil && !isFailoverResponse(res.resp) {
					c.health.recordSuccess(res.idx, res.rtt)
					stopTimer()
					abortAll()
					wg.Wait()
					return res.resp, nil
				}
				c.health.recordFailure(res.idx)

				if debug {
					attrs := []any{
						"upstream", c.addrs[res.idx],
						"attempt", res.attempt + 1,
						"max_attempts", attempts,
					}
					if res.err != nil {
						attrs = append(attrs, "err", res.err)
					} else if res.resp != nil {
						attrs = append(attrs, "rcode", dns.RcodeToString[res.resp.Rcode])
					}
					slog.Debug("upstream attempt failed", attrs...)
				}
			}

			if inFlight == 0 {
				if launched < attempts {
					stopTimer()
					launch()
					if launched < attempts {
						schedule()
					} else {
						stopTimer()
					}
					continue
				}
				stopTimer()
				wg.Wait()
				return finalize()
			}

		case <-timerC:
			timer = nil
			timerC = nil
			if inFlight > 0 && launched < attempts {
				launch()
				if launched < attempts {
					schedule()
				}
			}
		}
	}
}
