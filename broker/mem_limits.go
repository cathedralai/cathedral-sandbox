// Memory admission by room limits.
//
// slots, mem_full_pct and the hotel quota read what rooms use or what the
// hotel sized, not the limits the rooms may grow to. On 4 Dec 2026 nc-sealed-2,
// a 128 GiB guest, took 35 rooms whose memory limits added up to 228 GiB (a
// burst of 8 GiB CI rooms while the other sealed hotels were drained or
// capped). When the rooms grew into their limits the guest ran out of memory
// and every room on it ended.
//
// A hotel with "mem_limit_reserve_gib" set takes a room only while
//
//	sum(limits of its rooms and of the creates queued or in flight) + new limit <= ram_gib - reserve
//
// A room's limit is resources.memory_gib, or the hotel default (4 GiB) when
// absent. Every room the hotel lists counts, whoever owns it: ready rooms
// (a claim lets one grow to its limit) and rooms being deleted (they hold
// memory until the hotel kills them). The reserve covers what is not a room:
// the guest kernel (KHO scratch took about 49 GiB on 7.0 kernels), dockerd and
// the hotel API.
//
// It fails closed: after a start, until the first room list answers (the
// rooms already there are not known), and with no ram_gib in the config, the
// hotel takes no room. A rule an operator turned on never switches itself
// off. Off (the default, nil), placement is exactly as before. It stacks with
// mem_quota_admit: the smaller room count wins.
//
// It is a pick-time check on the same path as the memory quota
// (capByMemQuota), so create, retry, queue move and pool creates all obey it.
// A create holds its memory from pick until its room is listed (holdCreate),
// so two creates cannot both take the last of it.
package main

import (
	"fmt"
	"math"
	"time"
)

const maxMemLimitReserveGiB = 1024 // a larger reserve is a typo, not a guest

// checkMemLimitReserve refuses a reserve outside 0..1024, and a reserve on a
// hotel with no ram_gib to subtract it from.
func checkMemLimitReserve(hc hotelConfig) error {
	p := hc.MemLimitReserveGiB
	if p == nil {
		return nil
	}
	if math.IsNaN(*p) || *p < 0 || *p > maxMemLimitReserveGiB {
		return fmt.Errorf("mem_limit_reserve_gib must be absent or 0 to %d", maxMemLimitReserveGiB)
	}
	if hc.RAMGiB <= 0 {
		return fmt.Errorf("mem_limit_reserve_gib needs ram_gib")
	}
	return nil
}

func sameReserve(a, b *float64) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

// memLimitsHeld is the memory limits of h's listed rooms plus the creates
// queued or in flight. Caller holds b.mu.
func (h *hotel) memLimitsHeld() int {
	n := h.memPending
	for _, rm := range h.rooms {
		n += roomMemGiB(rm.memGiB)
	}
	return n
}

// memLimitBudgetGiB is the ceiling for sum(limits) under the limit rule:
// factor × effective RAM − reserve. Effective RAM is the lower of config
// ram_gib and reported usable (when fresh). Factor is 1 with auto_slots off,
// else auto_slots.limit_factor (default 2). Caller holds b.mu.
func (h *hotel) memLimitBudgetGiB(now time.Time) float64 {
	reserve := 0.0
	if h.cfg.MemLimitReserveGiB != nil {
		reserve = *h.cfg.MemLimitReserveGiB
	}
	ram := float64(h.cfg.RAMGiB)
	if rep := reportedCapacityOf(h, now); rep.Fresh && rep.RAMGiB > 0 {
		usable := rep.RAMGiB - rep.KernelHeldGiB - math.Max(autoSlotsReserveFloorGiB, autoSlotsReservePct*rep.RAMGiB)
		if usable > 0 && usable < ram {
			ram = usable
		} else if h.cfg.RAMGiB <= 0 && usable > 0 {
			ram = usable
		}
	}
	factor := 1.0
	if h.cfg.AutoSlots.mode() != autoSlotsModeOff {
		factor = h.cfg.AutoSlots.factor()
	}
	return factor*ram - reserve
}

// memLimitsFree is the memory h may still give rooms under the limit rule.
// ok is false when the rule is off. With the rule on and the room list unread
// or no ram_gib (and no fresh report), nothing is free. Caller holds b.mu.
func (h *hotel) memLimitsFree() (free float64, ok bool) {
	reserve := h.cfg.MemLimitReserveGiB
	if reserve == nil {
		return 0, false
	}
	if h.roomsUnchecked || (h.cfg.RAMGiB <= 0 && !reportedCapacityOf(h, time.Now()).Fresh) {
		return 0, true
	}
	return h.memLimitBudgetGiB(time.Now()) - float64(h.memLimitsHeld()), true
}

// capByMemLimits is f capped at the rooms of memGiB (0: the hotel default)
// that h's limit rule still takes; f unchanged when the rule is off. Caller
// holds b.mu.
func (h *hotel) capByMemLimits(f, memGiB int) int {
	free, ok := h.memLimitsFree()
	if !ok {
		return f
	}
	return min(f, max(int(math.Floor(free/float64(roomMemGiB(memGiB)))), 0))
}
