package upstream

import (
	"bytes"
	"encoding/binary"
	"strings"

	"github.com/miekg/dns"
)

// knownPoisonedIPv4 is the 0xFACEB00C A-record answer used as a signature
// in neatdns's BPF anti-pollution filter.
var knownPoisonedIPv4 = []byte{250, 206, 176, 12}

// shouldDropResponse reports whether a raw DNS response carries features
// known from forged replies injected by on-path DNS pollution devices.
// It implements the DNS-payload part of neatdns's BPF filter, which runs
// in userspace instead of netfilter.
func shouldDropResponse(m *dns.Msg, raw []byte) bool {
	if m == nil || len(raw) < 12 {
		return true
	}

	flags := binary.BigEndian.Uint16(raw[2:4])
	nsCount := binary.BigEndian.Uint16(raw[8:10])

	// Recursive response marked authoritative without authority records.
	// Matches flags (QR=1, opcode=0, AA=1, TC=0, RD=1, RA=1, rcode=0,
	// ignoring AD/CD) == 0x8580 with NSCOUNT=0.
	if flags&0xffcf == 0x8580 && nsCount == 0 {
		return true
	}

	// Single-answer NOERROR reply whose answer owner repeats the question
	// name verbatim instead of using a compression pointer. Injected
	// replies often duplicate the name.
	if isUncompressedRepeatedAnswer(m, raw) {
		return true
	}

	// Known forged A-record answer.
	for _, rr := range m.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			continue
		}
		if ip4 := a.A.To4(); ip4 != nil && bytes.Equal(ip4, knownPoisonedIPv4) {
			return true
		}
	}

	return false
}

func isUncompressedRepeatedAnswer(m *dns.Msg, raw []byte) bool {
	if !m.Response || m.Authoritative || m.Truncated || m.Rcode != dns.RcodeSuccess {
		return false
	}
	if !m.RecursionDesired || !m.RecursionAvailable {
		return false
	}
	if len(m.Question) != 1 || len(m.Answer) != 1 || len(m.Ns) != 0 {
		return false
	}

	qEnd, qLabels, ok := readLabels(raw, 12)
	if !ok || qEnd+4 >= len(raw) {
		return false
	}

	// Skip QTYPE and QCLASS to reach the answer owner name.
	aStart := qEnd + 4
	if raw[aStart]&0xc0 == 0xc0 {
		return false
	}

	_, aLabels, ok := readLabels(raw, aStart)
	if !ok || len(aLabels) != len(qLabels) {
		return false
	}
	for i := range qLabels {
		if !strings.EqualFold(aLabels[i], qLabels[i]) {
			return false
		}
	}
	return true
}

// readLabels parses an uncompressed DNS name at off and returns the offset
// immediately after it along with its labels. Compression pointers and
// malformed names return ok=false.
func readLabels(raw []byte, off int) (int, []string, bool) {
	start := off
	var labels []string
	for {
		if off >= len(raw) {
			return 0, nil, false
		}
		l := int(raw[off])
		off++
		if l == 0 {
			return off, labels, true
		}
		if l&0xc0 != 0 || off+l > len(raw) {
			return 0, nil, false
		}
		labels = append(labels, string(raw[off:off+l]))
		off += l
		if off-start > 255 {
			return 0, nil, false
		}
	}
}
