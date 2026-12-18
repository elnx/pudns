package server

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/elnx/pudns/internal/config"
	"github.com/elnx/pudns/internal/logging"
	"github.com/elnx/pudns/internal/match"
	"github.com/elnx/pudns/internal/request"
	"github.com/elnx/pudns/internal/upstream"
)

type boundRule struct {
	name     string
	matcher  match.Match
	upstream upstream.Upstream
}

// Server is the dns server.
type Server struct {
	upsrteams map[string]upstream.Upstream // upstream_name -> upstream
	matchers  []match.Match
	rules     map[string]upstream.Upstream // match rules -> upstream

	// boundRules is built by New so the miss path does not map-lookup rule
	// names for every matcher. A nil slice means a literal Server was
	// constructed directly; ServeDNS then falls back to matchers/rules.
	boundRules      []boundRule
	defaultUpstream upstream.Upstream

	c        *responseCache
	debug    bool
	inflight inflightGroup
}

// New will create a new dns server
func New(cfg *config.Config) (s *Server, err error) {
	cacheSettings, err := cfg.CacheSettings()
	if err != nil {
		return nil, fmt.Errorf("cache settings: %w", err)
	}
	s = &Server{
		c:     newResponseCache(cacheSettings, time.Minute),
		debug: logging.Enabled(slog.LevelDebug),
	}
	s.inflight.init()

	// Setup streams
	s.upsrteams = make(map[string]upstream.Upstream)
	for _, v := range cfg.Upstreams {
		up, err := upstream.New(v)
		if err != nil {
			return nil, fmt.Errorf("upsteam new: %w", err)
		}
		s.upsrteams[up.Name()] = up
	}

	// Setup matches.
	s.matchers = make([]match.Match, 0, len(cfg.Matches))
	for _, v := range cfg.Matches {
		m, err := match.New(v)
		if err != nil {
			return nil, fmt.Errorf("match new: %w", err)
		}
		s.matchers = append(s.matchers, m)
	}

	// Setup rules.
	s.rules = make(map[string]upstream.Upstream)
	for k, v := range cfg.Rules {
		s.rules[k] = s.upsrteams[v]
	}
	s.defaultUpstream = s.rules["default"]
	s.boundRules = make([]boundRule, len(s.matchers))
	for i, m := range s.matchers {
		name := m.Name()
		s.boundRules[i] = boundRule{
			name:     name,
			matcher:  m,
			upstream: s.rules[name],
		}
	}
	return s, nil
}

// ServeDNS implements dns.Handler
func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	debug := s.debug
	if debug {
		slog.Debug("query", "question", r.Question)
	}

	now := s.c.now()
	key := request.KeyOf(r)
	entry, ok := s.c.lookup(key, now)
	if ok {
		if err := writeCachedResponse(w, entry, r.Id, key.Qtype, now); err != nil {
			slog.Error("write msg", "err", err)
			return
		}
		if debug {
			slog.Debug("cache hit", "name", key.Name, "qtype", key.Qtype, "nxdomain", entry.nxdomain)
		}
		return
	}

	fk := newFlightKey(r, key)
	call, leader := s.inflight.join(fk)
	if !leader {
		call.wg.Wait()
		res := call.result
		if !res.ok {
			return
		}
		if err := writeWireResponse(w, res.wire, r.Id); err != nil {
			slog.Error("write msg", "err", err)
			return
		}
		if debug {
			slog.Debug("singleflight hit", "name", key.Name, "qtype", key.Qtype)
		}
		return
	}

	published := false
	defer func() {
		if !published {
			s.inflight.finish(fk, call, inflightResult{})
		}
	}()

	req := request.NewLower(r, key.Name)
	up := s.matchUpstream(req)
	m, err := up.ServeDNS(req)
	if err != nil {
		m = new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
	}
	m.Compress = true

	cacheKey, ttl, nxdomain, cacheable := s.classifyForCache(m, key)

	packed, err := packResponse(m)
	if err != nil {
		slog.Error("dns response pack failed", "err", err)
		return
	}

	_, writeErr := w.Write(packed)
	if writeErr != nil {
		slog.Error("dns response write failed", "err", writeErr)
	} else if cacheable {
		s.c.setAt(cacheKey, packed, ttl, nxdomain, now)
	}

	published = true
	s.inflight.finish(fk, call, inflightResult{wire: packed, ok: true})
}

// matchUpstream selects the first matching rule's upstream and falls back to
// the default upstream when no rule matches or that binding is missing.
func (s *Server) matchUpstream(req *request.Request) upstream.Upstream {
	if s.boundRules != nil {
		for i := range s.boundRules {
			b := &s.boundRules[i]
			if !b.matcher.IsMatch(req) {
				continue
			}
			if s.debug {
				slog.Debug("rule matched", "rule", b.name, "upstream", upstreamName(b.upstream))
			}
			if b.upstream != nil {
				return b.upstream
			}
			break
		}
		if s.debug {
			slog.Debug("no rules matched", "upstream", upstreamName(s.defaultUpstream))
		}
		return s.defaultUpstream
	}

	// Legacy path for Server literals constructed without New.
	var up upstream.Upstream
	for _, m := range s.matchers {
		if !m.IsMatch(req) {
			continue
		}
		up = s.rules[m.Name()]
		if s.debug {
			slog.Debug("rule matched", "rule", m.Name(), "upstream", upstreamName(up))
		}
		break
	}
	if up == nil {
		up = s.rules["default"]
		if s.debug {
			slog.Debug("no rules matched", "upstream", upstreamName(up))
		}
	}
	return up
}

func upstreamName(up upstream.Upstream) string {
	if up == nil {
		return ""
	}
	return up.Name()
}

// classifyForCache applies the cache TTL policy and caps returned TTLs.
// Positive cache TTL is the minimum RR TTL capped by max_ttl. Negative cache
// follows RFC 2308: TTL is min(SOA TTL, SOA MINIMUM) capped by
// max_ncache_ttl; NXDOMAIN applies to all qtypes for the name, NODATA is
// qtype specific; negative responses without SOA are not cached.
func (s *Server) classifyForCache(m *dns.Msg, queryKey request.Key) (key request.Key, ttl time.Duration, nxdomain bool, ok bool) {
	maxTTLSec := durationSeconds(s.c.maxTTL)
	maxNCacheSec := durationSeconds(s.c.maxNCacheTTL)

	switch m.Rcode {
	case dns.RcodeNameError, dns.RcodeSuccess:
	default:
		return queryKey, 0, false, false
	}

	if m.Rcode == dns.RcodeSuccess && len(m.Answer) > 0 {
		if maxTTLSec == 0 {
			return queryKey, 0, false, false
		}
		minTTL, found := rawMinRRTTL(m.Answer, m.Ns, m.Extra)
		if !found || minTTL == 0 {
			return queryKey, 0, false, false
		}
		if minTTL > maxTTLSec {
			minTTL = maxTTLSec
		}
		if minTTL == 0 {
			return queryKey, 0, false, false
		}
		capRRTTLs(m.Answer, maxTTLSec)
		capRRTTLs(m.Ns, maxTTLSec)
		capRRTTLs(m.Extra, maxTTLSec)
		return queryKey, time.Duration(minTTL) * time.Second, false, true
	}

	// Negative response (NXDOMAIN or NODATA): require a SOA record.
	soa := findSOA(m.Ns)
	if soa == nil || maxNCacheSec == 0 {
		return queryKey, 0, false, false
	}

	negTTL := soa.Hdr.Ttl
	if soa.Minttl < negTTL {
		negTTL = soa.Minttl
	}
	if maxNCacheSec < negTTL {
		negTTL = maxNCacheSec
	}
	if otherMin, found := rawMinRRTTL(m.Answer, m.Ns, m.Extra); found && otherMin < negTTL {
		negTTL = otherMin
	}
	if negTTL == 0 {
		return queryKey, 0, false, false
	}

	// RFC 2308: the SOA TTL in the response/cache is the negative TTL.
	if soa.Hdr.Ttl > negTTL {
		soa.Hdr.Ttl = negTTL
	}
	capBound := maxTTLSec
	if capBound < negTTL {
		capBound = negTTL
	}
	capRRTTLs(m.Answer, capBound)
	capRRTTLs(m.Ns, capBound)
	capRRTTLs(m.Extra, capBound)

	if m.Rcode == dns.RcodeNameError {
		return queryKey.AsNXDomain(), time.Duration(negTTL) * time.Second, true, true
	}
	return queryKey, time.Duration(negTTL) * time.Second, false, true
}

func durationSeconds(d time.Duration) uint32 {
	if d <= 0 {
		return 0
	}
	secs := d / time.Second
	const maxSeconds = uint32(^uint32(0))
	if secs > time.Duration(maxSeconds) {
		return maxSeconds
	}
	return uint32(secs)
}

func findSOA(rrs []dns.RR) *dns.SOA {
	for _, rr := range rrs {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa
		}
	}
	return nil
}

// rawMinRRTTL returns the minimum non-OPT RR TTL across sections.
func rawMinRRTTL(sections ...[]dns.RR) (uint32, bool) {
	var min uint32
	found := false
	for _, rrs := range sections {
		for _, rr := range rrs {
			if rr == nil || rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			ttl := rr.Header().Ttl
			if !found || ttl < min {
				min = ttl
				found = true
			}
		}
	}
	return min, found
}

func capRRTTLs(rrs []dns.RR, max uint32) {
	for _, rr := range rrs {
		if rr == nil || rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		if rr.Header().Ttl > max {
			rr.Header().Ttl = max
		}
	}
}

var wireBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 4096)
		return &b
	},
}

func getWireBuf(n int) (buf []byte, bp *[]byte, pooled bool) {
	bp = wireBufPool.Get().(*[]byte)
	buf = *bp
	if cap(buf) < n {
		wireBufPool.Put(bp)
		return make([]byte, n), nil, false
	}
	return buf[:n], bp, true
}

func putWireBuf(buf []byte, bp *[]byte, pooled bool) {
	if !pooled {
		return
	}
	buf = buf[:cap(buf)]
	*bp = buf
	wireBufPool.Put(bp)
}

// packResponse packs m using a pooled scratch buffer and returns an
// exact-length owned copy. Pack/PackBuffer normally size the backing array for
// the uncompressed message even when compression shrinks the result; copying
// to len(packed) keeps cached and in-flight wire storage compact. The copy is
// also required before the scratch buffer returns to the pool.
func packResponse(m *dns.Msg) ([]byte, error) {
	bp := wireBufPool.Get().(*[]byte)
	buf := *bp
	packed, err := m.PackBuffer(buf[:cap(buf)])
	if err != nil {
		buf = buf[:cap(buf)]
		*bp = buf
		wireBufPool.Put(bp)
		return nil, err
	}
	exact := make([]byte, len(packed))
	copy(exact, packed)
	buf = buf[:cap(buf)]
	*bp = buf
	wireBufPool.Put(bp)
	return exact, nil
}

func writeCachedResponse(w dns.ResponseWriter, e cacheEntry, id, qtype uint16, now time.Time) error {
	wire := e.wire
	buf, bp, pooled := getWireBuf(len(wire))
	copy(buf, wire)

	buf[0] = byte(id >> 8)
	buf[1] = byte(id)
	if e.nxdomain && e.qtypeOffset != noQtypeOffset {
		off := int(e.qtypeOffset)
		if off+2 <= len(buf) {
			binary.BigEndian.PutUint16(buf[off:off+2], qtype)
		}
	}

	if elapsedSec := now.Unix() - e.storedSec; elapsedSec > 0 {
		secs := uint32(^uint32(0))
		if elapsedSec <= int64(^uint32(0)) {
			secs = uint32(elapsedSec)
		}
		for _, o := range e.ttlOffsets {
			off := int(o)
			if off+4 > len(buf) {
				continue
			}
			cur := binary.BigEndian.Uint32(buf[off : off+4])
			if cur > secs {
				cur -= secs
			} else {
				cur = 0
			}
			binary.BigEndian.PutUint32(buf[off:off+4], cur)
		}
	}

	_, err := w.Write(buf)
	putWireBuf(buf, bp, pooled)
	return err
}
