package upstream

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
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

const numDropReasons = 6

// reasonIndex maps a drop reason string to its fixed counter index.
// Unknown reasons return -1.
func reasonIndex(reason string) int {
	switch reason {
	case reasonMalformedPacket:
		return 0
	case reasonIDMismatch:
		return 1
	case reasonInvalidResponse:
		return 2
	case reasonQuestionMismatch:
		return 3
	case reasonCDNotEchoed:
		return 4
	case reasonMissingEDNS:
		return 5
	default:
		return -1
	}
}

type dropCounter struct {
	total   atomic.Uint64
	reasons [numDropReasons]atomic.Uint64
}

func newDropCounter() *dropCounter {
	return &dropCounter{}
}

// record increments total and, when reason is known, its reason counter.
// Unknown reasons increment only total and report a reason total of 0.
func (d *dropCounter) record(reason string) (total, reasonTotal uint64) {
	total = d.total.Add(1)
	idx := reasonIndex(reason)
	if idx < 0 {
		return total, 0
	}
	return total, d.reasons[idx].Add(1)
}

func (d *dropCounter) count(reason string) uint64 {
	if d == nil {
		return 0
	}
	idx := reasonIndex(reason)
	if idx < 0 {
		return 0
	}
	return d.reasons[idx].Load()
}

// prepareFilteredQuery makes an upstream query match the shape BIND9 sends
// as a recursive forwarder: CD=1 and an EDNS0 OPT record carrying DO=1.
// Forged pollution replies usually fail to echo these fields.
func prepareFilteredQuery(m *dns.Msg) {
	m.CheckingDisabled = true
	m.Extra = m.Extra[:0]
	m.SetEdns0(dns.DefaultMsgSize, true)
}

// filteredQueryCopy creates an upstream-only filtered query without deep
// copying sections that are only read. Question/Answer/Ns are shared
// read-only; Extra is replaced with a fresh slice so preparing the filtered
// query can never overwrite the caller's Extra backing array.
func filteredQueryCopy(m *dns.Msg) *dns.Msg {
	q := *m
	q.Extra = nil
	prepareFilteredQuery(&q)
	return &q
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

const (
	filterReadBufSize = dns.DefaultMsgSize
	filterHeaderSize  = 12
)

type filterBuf struct {
	b []byte
}

var filterBufPool = sync.Pool{
	New: func() any {
		return &filterBuf{b: make([]byte, filterReadBufSize)}
	},
}

func acquireFilterBuf(size int) *filterBuf {
	if size <= filterReadBufSize {
		return filterBufPool.Get().(*filterBuf)
	}
	return &filterBuf{b: make([]byte, size)}
}

func releaseFilterBuf(fb *filterBuf) {
	if cap(fb.b) != filterReadBufSize {
		return
	}
	fb.b = fb.b[:filterReadBufSize]
	filterBufPool.Put(fb)
}

// readFilterPacket reads and unpacks one DNS message using a pooled buffer.
// The buffer is always returned only after Unpack has completed. A short
// packet reports malformed=true with unpackErr=nil, matching miekg/dns's
// ErrShortRead handling; a full packet that fails Unpack reports unpackErr.
func readFilterPacket(co *dns.Conn, udp bool, udpSize uint16) (msg *dns.Msg, n int, malformed bool, unpackErr, err error) {
	if udp {
		size := int(udpSize)
		if size < dns.MinMsgSize {
			size = dns.MinMsgSize
		}
		fb := acquireFilterBuf(size)
		read, rerr := co.Read(fb.b[:size])
		if rerr != nil {
			releaseFilterBuf(fb)
			return nil, 0, false, nil, rerr
		}
		n = read
		if n < filterHeaderSize {
			releaseFilterBuf(fb)
			return nil, n, true, nil, nil
		}
		msg = new(dns.Msg)
		uerr := msg.Unpack(fb.b[:n])
		releaseFilterBuf(fb)
		if uerr != nil {
			return nil, n, true, uerr, nil
		}
		return msg, n, false, nil, nil
	}

	var lenBuf [2]byte
	if _, rerr := io.ReadFull(co.Conn, lenBuf[:]); rerr != nil {
		return nil, 0, false, nil, rerr
	}
	length := int(binary.BigEndian.Uint16(lenBuf[:]))
	fb := acquireFilterBuf(length)
	if _, rerr := io.ReadFull(co.Conn, fb.b[:length]); rerr != nil {
		releaseFilterBuf(fb)
		return nil, 0, false, nil, rerr
	}
	n = length
	if n < filterHeaderSize {
		releaseFilterBuf(fb)
		return nil, n, true, nil, nil
	}
	msg = new(dns.Msg)
	uerr := msg.Unpack(fb.b[:n])
	releaseFilterBuf(fb)
	if uerr != nil {
		return nil, n, true, uerr, nil
	}
	return msg, n, false, nil, nil
}

func exchangeWithFilter(c *dns.Client, co *dns.Conn, m *dns.Msg, a string, stats *dropCounter) (*dns.Msg, time.Duration, error) {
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
		writeTimeout = defaultTimeout
	}
	if readTimeout <= 0 {
		readTimeout = defaultTimeout
	}
	t := time.Now()
	co.SetWriteDeadline(t.Add(writeTimeout))
	co.SetReadDeadline(t.Add(readTimeout))
	co.TsigSecret, co.TsigProvider = c.TsigSecret, c.TsigProvider

	debug := logging.Enabled(slog.LevelDebug)
	trace := logging.Enabled(logging.LevelTrace)

	if err := co.WriteMsg(m); err != nil {
		return nil, 0, err
	}
	if debug {
		slog.Debug("upstream query sent",
			"upstream", a,
			"id", m.Id,
			"cd", m.CheckingDisabled,
			"edns", opt != nil)
	}

	udp := !strings.HasPrefix(c.Net, "tcp")
	for {
		r, pktLen, malformed, unpackErr, err := readFilterPacket(co, udp, co.UDPSize)
		if err != nil {
			return nil, time.Since(t), err
		}
		if malformed {
			total, reasonTotal := stats.record(reasonMalformedPacket)
			if debug {
				if unpackErr != nil {
					slog.Debug("drop malformed response",
						"upstream", a,
						"bytes", pktLen,
						"err", unpackErr,
						"reason", reasonMalformedPacket,
						"total", total,
						"reason_total", reasonTotal)
				} else {
					slog.Debug("drop malformed response",
						"upstream", a,
						"reason", reasonMalformedPacket,
						"total", total,
						"reason_total", reasonTotal)
				}
			}
			continue
		}

		if trace {
			slog.Log(context.Background(), logging.LevelTrace, "upstream response detail",
				"upstream", a,
				"wire_len", pktLen,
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
		if debug {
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
			if debug {
				slog.Debug("drop suspicious response",
					"upstream", a,
					"id", r.Id,
					"reason", reason,
					"total", total,
					"reason_total", reasonTotal)
			}
			continue
		}

		if debug {
			slog.Debug("upstream response accepted",
				"upstream", a,
				"id", r.Id,
				"answers", len(r.Answer),
				"extra", len(r.Extra))
		}
		return r, time.Since(t), nil
	}
}
