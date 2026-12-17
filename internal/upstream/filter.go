package upstream

import "sync"

const (
	reasonIDMismatch  = "id_mismatch"
	reasonCDNotEchoed = "cd_not_echoed"
	reasonMissingEDNS = "missing_edns"
)

var dropStats = struct {
	sync.Mutex
	total    uint64
	byReason map[string]uint64
}{
	byReason: make(map[string]uint64),
}

func recordDrop(reason string) (total, reasonTotal uint64) {
	dropStats.Lock()
	defer dropStats.Unlock()
	dropStats.total++
	dropStats.byReason[reason]++
	return dropStats.total, dropStats.byReason[reason]
}
