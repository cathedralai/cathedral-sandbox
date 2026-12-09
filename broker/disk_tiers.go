// Disk tiers (AB#1182): what the broker does on a hotel as its disk fills,
// read from the room_data_used_pct the hotel already reports.
//
//	pool_stop_used_pct     no ready-room refill here (pool.go); set, refill
//	                       starts again only 5 points under it. Nil: 80,
//	                       on again under 80, as before (poolDiskFullPct).
//	pool_release_used_pct  release this hotel's idle ready rooms: proven,
//	                       never claimed, not claiming. Nil: off.
//	disk_admit_used_pct    no new room here (disk.go, exists).
//	ready_rooms_cap        per key, the most ready rooms this hotel holds.
//	disk_tier_alerts       one OPS-ALERT line per crossing of the pool stop
//	                       line or the create line, and one when the hotel
//	                       is diskTierClearPts under it again. Off by default.
//	disk_warn_used_pct     early OPS-ALERT line when room_data_used_pct reaches
//	                       this value (e.g. 70), clearing diskTierClearPts
//	                       under it. Nil: off by default.
//
// A release always writes one OPS-ALERT line (it is off unless set). Every
// field defaults to today's behaviour, and a config reload changes it. The
// broker only reads the disk number; it never deletes a room's disk, an
// image or a snapshot, and never touches a claimed room.
package main

import (
	"fmt"
	"log"
	"math"
)

// diskTierClearPts: a tier's alert clears this many points under its line,
// so a hotel near a line does not alert every health tick.
const diskTierClearPts = 5.0

// diskTierState is what the alerts last said for one hotel. Guarded by b.mu.
type diskTierState struct {
	warned        bool // said: room disk reached disk_warn_used_pct
	poolStopped   bool // said: no ready-room refill here
	createStopped bool // said: no new room here
}

// checkPoolTierConfig validates the AB#1182 fields of a config file hotel.
// rr is the config's ready_rooms (nil: no pool).
func checkPoolTierConfig(hc hotelConfig, rr *readyRoomsConfig) error {
	bad := func(p *float64) bool { return p != nil && (math.IsNaN(*p) || *p < 1 || *p > 99) }
	switch {
	case bad(hc.PoolStopUsedPct):
		return fmt.Errorf("pool_stop_used_pct must be absent (%v) or 1 to 99", poolDiskFullPct)
	case bad(hc.PoolReleaseUsedPct):
		return fmt.Errorf("pool_release_used_pct must be absent (off) or 1 to 99")
	case bad(hc.DiskWarnUsedPct):
		return fmt.Errorf("disk_warn_used_pct must be absent (off) or 1 to 99")
	case hc.PoolReleaseUsedPct != nil && *hc.PoolReleaseUsedPct < poolStopLineOf(hc):
		// Under the stop line, a released room would be made again at once.
		return fmt.Errorf("pool_release_used_pct must be at least the pool stop line (%v)", poolStopLineOf(hc))
	}
	keys := map[string]bool{}
	if rr != nil {
		for _, k := range rr.Keys {
			keys[k.Template] = true
		}
	}
	for name, n := range hc.ReadyRoomsCap {
		if !keys[name] {
			return fmt.Errorf("ready_rooms_cap names %q, which is not a ready_rooms key", name)
		}
		if n < 0 || n > poolTargetMax {
			return fmt.Errorf("ready_rooms_cap %q must be between 0 and %d", name, poolTargetMax)
		}
	}
	if p := hc.PoolSlotShare; p != nil && (math.IsNaN(*p) || *p <= 0 || *p > 0.50) {
		return fmt.Errorf("pool_slot_share must be absent (0.20) or in (0, 0.50]")
	}
	if p := hc.PoolMemShare; p != nil && (math.IsNaN(*p) || *p <= 0 || *p > 0.25) {
		return fmt.Errorf("pool_mem_share must be absent (0.05) or in (0, 0.25]")
	}
	if p := hc.PoolKeepFreeMemGiB; p != nil && (math.IsNaN(*p) || *p < 0) {
		return fmt.Errorf("pool_keep_free_mem_gib must be absent (off) or >= 0")
	}
	return nil
}

// poolStopLineOf is hc's pool stop line: pool_stop_used_pct, else 80.
func poolStopLineOf(hc hotelConfig) float64 {
	if p := hc.PoolStopUsedPct; p != nil {
		return *p
	}
	return poolDiskFullPct
}

// poolDiskStoppedNow reports whether h's disk stops ready-room refill now
// without mutating ph.diskStop. Caller holds b.mu.
func poolDiskStoppedNow(h *hotel, ph *poolHotel) bool {
	if h.roomDataPct == nil {
		return false
	}
	pct, line := *h.roomDataPct, poolStopLineOf(h.cfg)
	if pct >= line {
		return true
	}
	if h.cfg.PoolStopUsedPct == nil || pct < line-diskTierClearPts {
		return false
	}
	return ph.diskStop
}

// poolDiskStoppedLocked reports whether h's disk stops ready-room refill
// now. Unset pool_stop_used_pct: at 80 or more, as before. Set: refill stops
// at the line and starts again only diskTierClearPts under it, so a hotel
// near the line does not stop and start every health tick. No reading
// stops nothing. Caller holds b.mu.
func (b *broker) poolDiskStoppedLocked(h *hotel, ph *poolHotel) bool {
	ph.diskStop = poolDiskStoppedNow(h, ph)
	return ph.diskStop
}

// poolTargetLocked is key name's ready-room target on h: the per_hotel
// setting, lowered to h's ready_rooms_cap for the key when it has one.
// Caller holds b.mu.
func (b *broker) poolTargetLocked(h *hotel, name string) int {
	return poolTargetWithBase(h, name, b.pool.settings.target(name))
}

func poolTargetWithBase(h *hotel, name string, t int) int {
	if len(h.cfg.ReadyRoomsCap) > 0 {
		if c, ok := h.cfg.ReadyRoomsCap[name]; ok && c < t {
			return c
		}
	}
	return t
}

// poolDiskReleaseLocked turns h's idle ready rooms stale (deleted by the
// pool's own proven-only rule) when h's disk is at or over its
// pool_release_used_pct, and writes one OPS-ALERT line naming them. Only a
// ready room is touched: a claiming room is quarantined while its claim is
// in flight (ready_rooms.go), and a claimed room is no pool room. It
// returns how many it released. Caller holds b.mu.
func (b *broker) poolDiskReleaseLocked(h *hotel, ph *poolHotel) int {
	line := h.cfg.PoolReleaseUsedPct
	if line == nil || h.roomDataPct == nil || *h.roomDataPct < *line {
		return 0
	}
	n := 0
	why := fmt.Sprintf("released: room disk %.1f%% at or over pool_release_used_pct %.0f%%", *h.roomDataPct, *line)
	for _, pr := range sortedPoolRooms(ph) {
		if pr.state == poolReady {
			pr.state, pr.why = poolStale, why
			n++
		}
	}
	if n > 0 {
		b.opsAlert(fmt.Sprintf("DISK TIER %s: released %d idle ready rooms (never claimed, no customer work): room disk %.1f%% at or over the release line %.0f%%; no ready-room refill here until under %.0f%%",
			hotelAlertName(h), n, *h.roomDataPct, *line, poolStopLineOf(h.cfg)))
	}
	return n
}

// noteDiskTiersLocked writes the disk tier alerts of h after a health answer
// stored its room_data_used_pct: one line when the disk reaches
// disk_warn_used_pct (off unless set), and (with disk_tier_alerts) when it
// reaches the pool stop line or the create line (disk_admit_used_pct), plus
// one clear line when diskTierClearPts under again. No reading changes
// nothing. Caller holds b.mu.
func (b *broker) noteDiskTiersLocked(h *hotel) {
	if h.roomDataPct == nil {
		return
	}
	pct, st := *h.roomDataPct, &h.diskTiers
	if p := h.cfg.DiskWarnUsedPct; p != nil {
		line := *p
		switch {
		case !st.warned && pct >= line:
			st.warned = true
			b.opsAlert(fmt.Sprintf("DISK TIER %s: room disk %.1f%% at or over the warn line %.0f%% (disk_warn_used_pct); %d rooms here keep running",
				hotelAlertName(h), pct, line, len(h.rooms)))
		case st.warned && pct < line-diskTierClearPts:
			st.warned = false
			b.opsAlert(fmt.Sprintf("DISK TIER %s: room disk %.1f%%, %.0f points under the warn line %.0f%%: disk warn cleared",
				hotelAlertName(h), pct, diskTierClearPts, line))
		}
	}
	if !h.cfg.DiskTierAlerts {
		return
	}
	if b.pool != nil {
		line := poolStopLineOf(h.cfg)
		switch {
		case !st.poolStopped && pct >= line:
			st.poolStopped = true
			held := 0
			if b.pool.hotels[h.cfg.ID] != nil {
				held = b.pool.countsLocked(h.cfg.ID).ready
			}
			b.opsAlert(fmt.Sprintf("DISK TIER %s: room disk %.1f%% at or over the ready-room line %.0f%%: no ready-room refill here; %d ready rooms held here",
				hotelAlertName(h), pct, line, held))
		case st.poolStopped && pct < line-diskTierClearPts:
			st.poolStopped = false
			b.opsAlert(fmt.Sprintf("DISK TIER %s: room disk %.1f%%, %.0f points under the ready-room line %.0f%%: ready-room refill here again",
				hotelAlertName(h), pct, diskTierClearPts, line))
		}
	}
	if p := h.cfg.DiskAdmitUsedPct; p != nil {
		line := *p
		switch {
		case !st.createStopped && pct >= line:
			st.createStopped = true
			hip := ""
			if hp := h.cfg.HippiusAdmitUsedPct; hp != nil && *hp > line {
				hip = fmt.Sprintf(" (Hippius fallback rooms still until %.0f%%)", *hp)
			}
			b.opsAlert(fmt.Sprintf("DISK TIER %s: room disk %.1f%% at or over the create line %.0f%% (disk_admit_used_pct): no new rooms here%s, they go to other hotels; %d rooms here keep running",
				hotelAlertName(h), pct, line, hip, len(h.rooms)))
		case st.createStopped && pct < line-diskTierClearPts:
			st.createStopped = false
			b.opsAlert(fmt.Sprintf("DISK TIER %s: room disk %.1f%%, %.0f points under the create line %.0f%%: new rooms here again",
				hotelAlertName(h), pct, diskTierClearPts, line))
		}
	}
}

// opsAlert writes one OPS-ALERT line: the ops chat and the log, or the log
// alone without an alerter. Safe under b.mu.
func (b *broker) opsAlert(text string) {
	if b.alerts != nil {
		b.alerts.send("OPS-ALERT", b.alerts.opsChat, text, nil, nil)
		return
	}
	log.Printf("[OPS-ALERT] %s", text)
}
