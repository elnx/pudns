package server

import (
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

// Server is the dns server.
type Server struct {
	upsrteams map[string]upstream.Upstream // upstream_name -> upstream
	matchers  []match.Match
	rules     map[string]upstream.Upstream // match rules -> upstream

	c *responseCache
}

// New will create a new dns server
func New(cfg *config.Config) (s *Server, err error) {
	s = &Server{
		c: newResponseCache(600*time.Second, time.Minute),
	}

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
	return s, nil
}

// ServeDNS implements dns.Handler
func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	debug := logging.Enabled(slog.LevelDebug)
	if debug {
		slog.Debug("query", "question", r.Question)
	}

	key := request.KeyOf(r)
	if wire, ok := s.c.get(key); ok {
		if err := writeCachedResponse(w, wire, r.Id); err != nil {
			slog.Error("write msg", "err", err)
			return
		}
		if debug {
			slog.Debug("cache hit", "name", key.Name, "qtype", key.Qtype)
		}
		return
	}

	req := &request.Request{R: r}
	var up upstream.Upstream
	for _, m := range s.matchers {
		if !m.IsMatch(req) {
			continue
		}
		up = s.rules[m.Name()]
		if debug {
			ruleName := ""
			if up != nil {
				ruleName = up.Name()
			}
			slog.Debug("rule matched", "rule", m.Name(), "upstream", ruleName)
		}
		break
	}
	if up == nil {
		up = s.rules["default"]
		if debug {
			slog.Debug("no rules matched", "upstream", up.Name())
		}
	}

	m, err := up.ServeDNS(req)
	if err != nil {
		m = new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
	}

	packed, err := m.Pack()
	if err != nil {
		slog.Error("dns response pack failed", "err", err)
		return
	}
	if _, err := w.Write(packed); err != nil {
		slog.Error("dns response write failed", "err", err)
		return
	}

	if m.Rcode == dns.RcodeServerFailure {
		return
	}

	ttl := time.Duration(0)
	if len(m.Answer) > 0 {
		ttl = time.Duration(m.Answer[0].Header().Ttl) * time.Second
	}
	s.c.set(key, packed, ttl)
}

var wireBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 4096)
		return &b
	},
}

func writeCachedResponse(w dns.ResponseWriter, wire []byte, id uint16) error {
	bp := wireBufPool.Get().(*[]byte)
	buf := *bp
	pooled := true
	if cap(buf) < len(wire) {
		wireBufPool.Put(bp)
		buf = make([]byte, len(wire))
		pooled = false
	} else {
		buf = buf[:len(wire)]
	}
	copy(buf, wire)
	buf[0] = byte(id >> 8)
	buf[1] = byte(id)
	_, err := w.Write(buf)
	if pooled {
		buf = buf[:cap(buf)]
		*bp = buf
		wireBufPool.Put(bp)
	}
	return err
}
