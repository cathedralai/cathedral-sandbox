// host_guard.go: sweeper spec PR 7 (docs/specs/sweeper.md 3.2, room
// layer). With host_room_guard on, a hotel on a VM host that is over at
// full touch takes no new room while the host's usable memory is under
// F = max(16 GiB, 10 min at its fall rate). The reading is the host memory
// watch that the host probe brings (host_probe.go). A host that is not
// over at full touch is never guarded: its guests cannot exceed what it can
// back. A stale reading never blocks: the hotel keeps mem_full_pct alone and
// the probe loop raises one OPS-ALERT. A closed host opens again only at
// F + 4 GiB, so a reading that sits near F does not flip the hotels between
// reads.
//
// b.cfg.HostRoomGuard is read without b.mu, as hostProbeEvery reads
// HostProbeSeconds: b.cfg never changes after start, because a reload refuses
// both fields (configReloadable, TestHostRoomGuardNeedsARestart).
package main

import (
	"fmt"
	"log"
	"sort"
	"strings"
	"time"
)

const (
	hostGuardFloor    = 16 << 30          // bytes
	hostGuardLead     = 600.0             // seconds
	hostWatchStale    = 180 * time.Second // the watch's own STALE line
	hostGuardStaleMin = 60 * time.Second
	hostGuardReopen   = 4 << 30 // bytes over F before a closed host opens again
)

// hostRisk is one host memory watch reading; overcommit, available and
// floor are bytes, rate is bytes per second.
type hostRisk struct {
	host       string
	fresh      bool
	overcommit float64
	available  float64
	rate       float64
	floor      float64
	held       bool // the host's last good read closed it (hostProbe.held)
}

// closed: over at full touch with usable memory under F, or under F + 4 GiB
// while the last good read had closed the host.
func (r hostRisk) closed() bool {
	line := r.floor
	if r.held {
		line += hostGuardReopen
	}
	return r.fresh && r.overcommit > 0 && r.available < line
}

// latchHostGuard records whether this read closes the host, for the next
// read's hysteresis. Called once per good read. Caller holds b.hostProbes.mu.
func (b *broker) latchHostGuard(id string, p *hostProbe, now time.Time) {
	if !b.cfg.HostRoomGuard {
		return
	}
	p.held = riskOf(id, p, now, b.hostReadStale()).closed()
}

func (b *broker) guardNow() time.Time {
	if b.vms != nil {
		return b.vms.now()
	}
	return time.Now()
}

func (b *broker) hostReadStale() time.Duration {
	// At a 60 s probe interval a 60 s limit would call every read stale just
	// before the next one lands.
	return max(hostGuardStaleMin, 2*b.hostProbeEvery())
}

// riskOf reads p's host memory watch; a reading that is too old, marked
// STALE or missing its numbers is not fresh and never closes a host.
func riskOf(id string, p *hostProbe, now time.Time, stale time.Duration) hostRisk {
	r := hostRisk{host: id}
	if p == nil || p.okAt.IsZero() || now.Sub(p.okAt) > stale {
		return r
	}
	w, _ := p.doc["watch"].(map[string]any)
	if w == nil {
		return r
	}
	at, ok := w["at"].(float64)
	if !ok || now.Sub(time.Unix(0, int64(at*1e9))) > hostWatchStale {
		return r
	}
	if level, _ := w["level"].(string); level == "STALE" {
		return r
	}
	overcommit, okOver := w["overcommit"].(float64)
	available, okAvail := w["available"].(float64)
	if !okOver || !okAvail {
		return r
	}
	rate, _ := w["rate"].(float64)
	r.fresh = true
	r.overcommit = overcommit
	r.available = available
	r.rate = rate
	r.floor = max(hostGuardFloor, hostGuardLead*max(rate, 0))
	r.held = p.held
	return r
}

func sortedProbeIDs(last map[string]*hostProbe) []string {
	ids := make([]string, 0, len(last))
	for id := range last {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (b *broker) hostRiskFor(hotelID string, now time.Time) (hostRisk, bool) {
	b.hostProbes.mu.Lock()
	defer b.hostProbes.mu.Unlock()
	stale := b.hostReadStale()
	for _, id := range sortedProbeIDs(b.hostProbes.last) {
		p := b.hostProbes.last[id]
		if p == nil {
			continue
		}
		kits, _ := p.doc["kits"].([]map[string]any)
		for _, k := range kits {
			if name, _ := k["name"].(string); name == hotelID {
				return riskOf(id, p, now, stale), true
			}
		}
	}
	return hostRisk{}, false
}

func (b *broker) hostGuardCloses(h *hotel) bool {
	if !b.cfg.HostRoomGuard {
		return false
	}
	r, ok := b.hostRiskFor(h.cfg.ID, b.guardNow())
	return ok && r.closed()
}

// hostGuardState reports the host's guard state. Caller holds
// b.hostProbes.mu.
func (b *broker) hostGuardState(id string, p *hostProbe, now time.Time) string {
	r := riskOf(id, p, now, b.hostReadStale())
	switch {
	case !r.fresh:
		return "blind"
	case r.closed():
		return "closed"
	default:
		return "open"
	}
}

func (b *broker) hostGuardNotices(now time.Time) []string {
	if !b.cfg.HostRoomGuard {
		return nil
	}
	b.hostProbes.mu.Lock()
	defer b.hostProbes.mu.Unlock()
	stale := b.hostReadStale()
	var out []string
	for _, id := range sortedProbeIDs(b.hostProbes.last) {
		p := b.hostProbes.last[id]
		if p == nil {
			continue
		}
		kits, _ := p.doc["kits"].([]map[string]any)
		if len(kits) == 0 {
			continue
		}
		names := make([]string, 0, len(kits))
		for _, k := range kits {
			if name, _ := k["name"].(string); name != "" {
				names = append(names, name)
			}
		}
		state := b.hostGuardState(id, p, now)
		if state == p.guard {
			continue
		}
		prev := p.guard
		p.guard = state
		r := riskOf(id, p, now, stale)
		switch {
		case state == "closed":
			out = append(out, fmt.Sprintf("HOST GUARD CLOSED: host %s is over at full touch by %.1f GiB with %.1f GiB usable, under %.1f GiB (10 min at %.1f GiB/min): hotels %s take no new room until %.1f GiB usable",
				id, r.overcommit/(1<<30), r.available/(1<<30), r.floor/(1<<30), r.rate/(1<<30)*60, strings.Join(names, ", "), (r.floor+hostGuardReopen)/(1<<30)))
		case state == "open" && prev != "":
			out = append(out, fmt.Sprintf("HOST GUARD OPEN: host %s: %.1f GiB usable, hotels %s take rooms again",
				id, r.available/(1<<30), strings.Join(names, ", ")))
		case state == "blind":
			read := "never read"
			if !p.okAt.IsZero() {
				read = fmt.Sprintf("read %.0f s ago", now.Sub(p.okAt).Seconds())
			}
			out = append(out, fmt.Sprintf("HOST GUARD BLIND: host %s has no fresh memory reading (%s, or no current watch); hotels %s fall back to mem_full_pct",
				id, read, strings.Join(names, ", ")))
		}
	}
	return out
}

func (b *broker) hostGuardAlerts() {
	for _, text := range b.hostGuardNotices(b.guardNow()) {
		if b.alerts != nil {
			b.alerts.send("OPS-ALERT", b.alerts.opsChat, text, nil, nil)
		} else {
			log.Printf("[OPS-ALERT] %s", text)
		}
	}
}
