package upstream

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/logging"
)

const (
	FilterNone   = ""
	FilterKernel = "kernel"
	FilterUser   = "user"
)

func validateFilter(f string) error {
	switch f {
	case FilterNone, FilterKernel, FilterUser:
		return nil
	default:
		return fmt.Errorf("unexpected filter: %q", f)
	}
}

const (
	reasonMalformedPacket  = "malformed_packet"
	reasonIDMismatch       = "id_mismatch"
	reasonInvalidResponse  = "invalid_response"
	reasonQuestionMismatch = "question_mismatch"
	reasonCDNotEchoed      = "cd_not_echoed"
	reasonMissingEDNS      = "missing_edns"
)

type dropCounter struct {
	mu       sync.Mutex
	total    uint64
	byReason map[string]uint64
}

func newDropCounter() *dropCounter {
	return &dropCounter{byReason: make(map[string]uint64)}
}

func (d *dropCounter) record(reason string) (total, reasonTotal uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.total++
	d.byReason[reason]++
	return d.total, d.byReason[reason]
}

func (d *dropCounter) count(reason string) uint64 {
	if d == nil {
		return 0
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.byReason[reason]
}

// prepareFilteredQuery makes an upstream query match the shape BIND9 sends
// as a recursive forwarder: CD=1 and an EDNS0 OPT record carrying DO=1.
// Forged pollution replies usually fail to echo these fields.
func prepareFilteredQuery(m *dns.Msg) {
	m.CheckingDisabled = true
	m.Extra = m.Extra[:0]
	m.SetEdns0(dns.DefaultMsgSize, true)
}

// sanitizeFilteredResponse prevents upstream-only filter fields from leaking
// back to clients or into the response cache.
func sanitizeFilteredResponse(resp, orig *dns.Msg) {
	if resp == nil || orig == nil {
		return
	}
	resp.CheckingDisabled = orig.CheckingDisabled
	if orig.IsEdns0() == nil {
		extra := resp.Extra[:0]
		for _, rr := range resp.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				extra = append(extra, rr)
			}
		}
		resp.Extra = extra
	}
}

func sameQuestions(a, b *dns.Msg) bool {
	if len(a.Question) != len(b.Question) {
		return false
	}
	for i := range a.Question {
		qa, qb := a.Question[i], b.Question[i]
		if qa.Qtype != qb.Qtype || qa.Qclass != qb.Qclass || !strings.EqualFold(qa.Name, qb.Name) {
			return false
		}
	}
	return true
}

func filterDropReason(resp, query *dns.Msg) string {
	if resp.Id != query.Id {
		return reasonIDMismatch
	}
	if !resp.Response || resp.Opcode != dns.OpcodeQuery {
		return reasonInvalidResponse
	}
	if !sameQuestions(resp, query) {
		return reasonQuestionMismatch
	}
	if !resp.CheckingDisabled {
		return reasonCDNotEchoed
	}
	if resp.IsEdns0() == nil {
		return reasonMissingEDNS
	}
	return ""
}

func isTimeoutError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// exchangeWithRetry retries a plain UDP exchange after a timeout. UDP DNS is
// lossy, and a single lost packet should not turn a query into SERVFAIL.
func exchangeWithRetry(c *dns.Client, q *dns.Msg, a string, attempts int) (*dns.Msg, error) {
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		m, _, err := c.Exchange(q, a)
		if err == nil {
			return m, nil
		}
		lastErr = err
		if !isTimeoutError(err) || attempt+1 >= attempts {
			break
		}
		if logging.Enabled(slog.LevelDebug) {
			slog.Debug("upstream timeout, retrying",
				"upstream", a,
				"attempt", attempt+1,
				"max_attempts", attempts)
		}
	}
	return nil, lastErr
}

func exchangeWithFilter(c *dns.Client, m *dns.Msg, a string, stats *dropCounter) (*dns.Msg, time.Duration, error) {
	co, err := c.Dial(a)
	if err != nil {
		return nil, 0, err
	}
	defer co.Close()

	opt := m.IsEdns0()
	if opt != nil && opt.UDPSize() >= dns.MinMsgSize {
		co.UDPSize = opt.UDPSize()
	} else if c.UDPSize >= dns.MinMsgSize {
		co.UDPSize = c.UDPSize
	}

	writeTimeout, readTimeout := c.WriteTimeout, c.ReadTimeout
	if c.Timeout > 0 {
		writeTimeout, readTimeout = c.Timeout, c.Timeout
	}
	if writeTimeout <= 0 {
		writeTimeout = 2 * time.Second
	}
	if readTimeout <= 0 {
		readTimeout = 2 * time.Second
	}
	t := time.Now()
	co.SetWriteDeadline(t.Add(writeTimeout))
	co.SetReadDeadline(t.Add(readTimeout))
	co.TsigSecret, co.TsigProvider = c.TsigSecret, c.TsigProvider

	if err = co.WriteMsg(m); err != nil {
		return nil, 0, err
	}
	if logging.Enabled(slog.LevelDebug) {
		slog.Debug("upstream query sent",
			"upstream", a,
			"id", m.Id,
			"cd", m.CheckingDisabled,
			"edns", opt != nil)
	}

	for {
		pkt, err := co.ReadMsgHeader(nil)
		if errors.Is(err, dns.ErrShortRead) {
			total, reasonTotal := stats.record(reasonMalformedPacket)
			if logging.Enabled(slog.LevelDebug) {
				slog.Debug("drop malformed response",
					"upstream", a,
					"reason", reasonMalformedPacket,
					"total", total,
					"reason_total", reasonTotal)
			}
			continue
		}
		if err != nil {
			return nil, time.Since(t), err
		}

		r := new(dns.Msg)
		if err := r.Unpack(pkt); err != nil {
			total, reasonTotal := stats.record(reasonMalformedPacket)
			if logging.Enabled(slog.LevelDebug) {
				slog.Debug("drop malformed response",
					"upstream", a,
					"bytes", len(pkt),
					"err", err,
					"reason", reasonMalformedPacket,
					"total", total,
					"reason_total", reasonTotal)
			}
			continue
		}

		if logging.Enabled(logging.LevelTrace) {
			slog.Log(context.Background(), logging.LevelTrace, "upstream response detail",
				"upstream", a,
				"wire_len", len(pkt),
				"id", r.Id,
				"qr", r.Response,
				"opcode", r.Opcode,
				"aa", r.Authoritative,
				"tc", r.Truncated,
				"rd", r.RecursionDesired,
				"ra", r.RecursionAvailable,
				"ad", r.AuthenticatedData,
				"cd", r.CheckingDisabled,
				"rcode", dns.RcodeToString[r.Rcode],
				"questions", len(r.Question),
				"answers", len(r.Answer),
				"authority", len(r.Ns),
				"extra", len(r.Extra))
		}
		if logging.Enabled(slog.LevelDebug) {
			slog.Debug("upstream response received",
				"upstream", a,
				"id", r.Id,
				"query_id", m.Id,
				"cd", r.CheckingDisabled,
				"answers", len(r.Answer),
				"extra", len(r.Extra),
				"rcode", dns.RcodeToString[r.Rcode])
		}

		if reason := filterDropReason(r, m); reason != "" {
			total, reasonTotal := stats.record(reason)
			if logging.Enabled(slog.LevelDebug) {
				slog.Debug("drop suspicious response",
					"upstream", a,
					"id", r.Id,
					"reason", reason,
					"total", total,
					"reason_total", reasonTotal)
			}
			continue
		}

		if logging.Enabled(slog.LevelDebug) {
			slog.Debug("upstream response accepted",
				"upstream", a,
				"id", r.Id,
				"answers", len(r.Answer),
				"extra", len(r.Extra))
		}
		return r, time.Since(t), nil
	}
}

// exchangeWithFilterRetry retries the user-space filtered exchange on UDP
// timeouts. Each attempt uses the same query (and message ID); late replies
// from a previous attempt are still validated by the normal filter logic.
func exchangeWithFilterRetry(c *dns.Client, m *dns.Msg, a string, stats *dropCounter, attempts int) (*dns.Msg, time.Duration, error) {
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	var total time.Duration
	for attempt := 0; attempt < attempts; attempt++ {
		resp, dur, err := exchangeWithFilter(c, m, a, stats)
		total += dur
		if err == nil {
			return resp, total, nil
		}
		lastErr = err
		if !isTimeoutError(err) || attempt+1 >= attempts {
			break
		}
		if logging.Enabled(slog.LevelDebug) {
			slog.Debug("upstream timeout, retrying",
				"upstream", a,
				"attempt", attempt+1,
				"max_attempts", attempts)
		}
	}
	return nil, total, lastErr
}
