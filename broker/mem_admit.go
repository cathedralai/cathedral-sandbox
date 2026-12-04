// Memory admission by room limits.
//
// A hotel's slots and mem_full_pct read memory use, not the limits its rooms
// may grow to. On 4 Dec 2026 nc-sealed-2, a 128 GiB guest with low use, took
// 35 rooms whose memory limits added up to 228 GiB (a burst of 8 GiB CI rooms
// while the other sealed hotels were drained or capped). When the rooms grew
// into their limits, the guest ran out of memory.
//
// A hotel with "mem_admit_headroom_gib" set takes a room only while the
// memory limits of its rooms plus the new room's limit fit its memory less
// that headroom:
//
//	sum(limits of rooms, queued and creating creates) + new limit <= MemTotal - headroom
//
// A room's limit is its resources.memory_gib; absent, the hotel default
// (defaultRoomMemGiB). Every room the hotel lists counts: every guest's, the
// pool's ready rooms (a claim lets one grow to its limit) and rooms being
// deleted (they hold memory until the hotel kills them). MemTotal is the
// guest's own, from its health (machine.ram_gib). The headroom covers what
// is not a room: the guest kernel, dockerd and the hotel API.
//
// With no MemTotal reading yet, or after a start before the first room list
// answers (h.rooms is empty then, so the rooms already there would not
// count), the hotel takes no room: a rule an operator turned on never turns
// itself off. max_slots and mem_full_pct stay in force as the other guards.
// Nil: no limit rule, the behaviour before.
//
// The check runs in pickIn under b.mu with the queue and slot counts, and a
// create holds its limit on the hotel from pick until its room is listed or
// the create ends (holdCreate), so two creates can never both take the last
// of one hotel's memory. A create no hotel has the memory for gets the
// ordinary no-room answer.
//
// The hotel's memory quota, always on.
//
// A hotel refuses a create that would take its resident memory past its
// quota, limits.memory_gib (cathedral/sandbox_api.py evaluate_quota: 429
// project_quota_exhausted). room-kit sizes that quota at slots x 4 GiB, so a
// hotel of 8 GiB rooms runs out of quota with half its slots free. On 4 Dec
// 2026 chi-ur had 8 of 16 slots free and 64 of 64 GiB booked: every desktop
// create there came back 429 while the broker counted 8 free rooms.
//
// The sync loop reads GET /v1/quota on every pass, and a hotel takes a room
// only while the room's limit fits what its quota has left:
//
//	new limit <= limits.memory_gib - usage.memory_gib - max(limits held - limits listed at the read, 0)
//
// "limits held" is memLimitsHeld (listed rooms and creates in flight), so a
// room made since the read counts until the next read. A room deleted since
// the read still counts until then, and a create in flight at the read that
// the hotel had already taken counts twice: a moment's refusal, never an
// over-booking. The hotel enforces the quota anyway, so the rule only keeps
// back creates it would refuse. With no good read (an error, or an answer
// without limits.memory_gib) the rule is off for the hotel, as before, and
// the hotel still refuses by itself. Where both rules apply, the smaller
// free memory wins.
package main

import (
	"fmt"
	"math"
	"strconv"
)

const (
	defaultRoomMemGiB = 4    // the hotel's memory_gib when a create sends none (cathedral/sandbox_api.py Resources)
	maxMemHeadroomGiB = 1024 // a larger headroom is a typo, not a guest
)

// memGiBOf reads resources.memory_gib from a create body or a hotel room
// document. 0: absent or not a number (the hotel default).
func memGiBOf(resources any) int {
	m, ok := resources.(map[string]any)
	if !ok {
		return 0
	}
	switch v := m["memory_gib"].(type) {
	case float64:
		if v > 0 && v < math.MaxInt32 {
			return int(math.Ceil(v))
		}
	case int:
		return max(v, 0)
	}
	return 0
}

// roomMemGiB is the memory limit a room of memGiB holds: memGiB, or the hotel
// default when it is unknown.
func roomMemGiB(memGiB int) int {
	if memGiB <= 0 {
		return defaultRoomMemGiB
	}
	return memGiB
}

// memLimitsHeld is the memory limits of h's rooms plus the creates queued or
// creating there and the listed rooms failed creates left behind. Caller
// holds b.mu.
func (h *hotel) memLimitsHeld() int {
	n := h.memPending + h.leftoverMemGiB
	for _, rm := range h.rooms {
		n += roomMemGiB(rm.memGiB)
	}
	return n
}

// memAdmitFree is the memory h may still give rooms under the rule. ok is
// false when the rule is off; free is then 0. A hotel with the rule on and
// no MemTotal reading, or with its room list unread since a start, has
// nothing free. Caller holds b.mu.
func (h *hotel) memAdmitFree() (free float64, ok bool) {
	headroom := h.cfg.MemAdmitHeadroomGiB
	if headroom == nil {
		return 0, false
	}
	if h.roomsUnchecked || h.memTotalGiB <= 0 {
		return 0, true
	}
	return h.memTotalGiB - *headroom - float64(h.memLimitsHeld()), true
}

// noteQuotaMem keeps the memory quota of a /v1/quota answer and the limits of
// the rooms listed with it. A failed read, or an answer without a positive
// limits.memory_gib, clears it: the quota rule is then off for h. Caller
// holds b.mu.
func (h *hotel) noteQuotaMem(limits, usage map[string]float64, ok bool) {
	lim := limits["memory_gib"]
	if !ok || !(lim > 0) || math.IsInf(lim, 1) {
		h.quotaMemGiB, h.quotaMemUsedGiB, h.quotaListedGiB = 0, 0, 0
		return
	}
	h.quotaMemGiB, h.quotaMemUsedGiB = lim, 0
	if u := usage["memory_gib"]; u > 0 && !math.IsInf(u, 1) {
		h.quotaMemUsedGiB = u
	}
	h.quotaListedGiB = float64(h.memLimitsHeld() - h.memPending)
}

// quotaMemFree is the memory h's quota has left for new rooms. ok is false
// when there is no quota reading. Caller holds b.mu.
func (h *hotel) quotaMemFree() (free float64, ok bool) {
	if h.quotaMemGiB <= 0 {
		return 0, false
	}
	since := math.Max(float64(h.memLimitsHeld())-h.quotaListedGiB, 0) // rooms and creates since the read
	return h.quotaMemGiB - h.quotaMemUsedGiB - since, true
}

// memFree is the memory h may still give rooms: the smaller of what the
// limit rule and the quota leave. ok is false when neither applies. Caller
// holds b.mu.
func (h *hotel) memFree() (free float64, ok bool) {
	free, ok = h.memAdmitFree()
	if q, qok := h.quotaMemFree(); qok && (!ok || q < free) {
		free, ok = q, true
	}
	return free, ok
}

// memFits reports whether h may take a room of memGiB (0: the hotel default)
// now. Caller holds b.mu.
func (b *broker) memFits(h *hotel, memGiB int) bool {
	free, ok := h.memFree()
	return !ok || float64(roomMemGiB(memGiB)) <= free
}

// memFreeRooms caps a free room count at the rooms of the default memory
// that still fit h (f unchanged when no memory rule applies), so the
// capacity reads never offer a room the placer would refuse. Caller holds
// b.mu.
func (b *broker) memFreeRooms(h *hotel, f int) int {
	return memCap(h, f, defaultRoomMemGiB)
}

// roomSizesGiB are the room memory sizes the capacity reads count free rooms
// for (free_rooms_by_size): the 2 GiB paid room, the 4 GiB default, the
// 8 GiB desktop and CI room, and 16 GiB.
var roomSizesGiB = []int{2, 4, 8, 16}

// memFreeRoomsBySize is memFreeRooms for each of roomSizesGiB, keyed by the
// size in GiB. Caller holds b.mu.
func (b *broker) memFreeRoomsBySize(h *hotel, f int) map[string]int {
	out := make(map[string]int, len(roomSizesGiB))
	for _, s := range roomSizesGiB {
		out[strconv.Itoa(s)] = memCap(h, f, s)
	}
	return out
}

// memCap is f capped at the rooms of sizeGiB that still fit h's free memory.
// Caller holds b.mu.
func memCap(h *hotel, f, sizeGiB int) int {
	free, ok := h.memFree()
	if !ok {
		return f
	}
	return min(f, max(int(math.Floor(free/float64(sizeGiB))), 0))
}

// checkMemAdmitConfig validates mem_admit_headroom_gib (config file or join).
func checkMemAdmitConfig(p *float64) error {
	if p != nil && (math.IsNaN(*p) || *p < 0 || *p > maxMemHeadroomGiB) {
		return fmt.Errorf("mem_admit_headroom_gib must be absent (no memory limit rule) or 0 to %d", maxMemHeadroomGiB)
	}
	return nil
}

// memAdmitDoc is the operator readback of h's memory rules: the headroom,
// the guest MemTotal it reads and the limits it holds (null when the rule is
// off or there is no reading), and the hotel's memory quota. Caller holds
// b.mu.
func memAdmitDoc(h *hotel, d map[string]any) {
	var headroom, total, free any
	if p := h.cfg.MemAdmitHeadroomGiB; p != nil {
		headroom = *p
		if f, _ := h.memAdmitFree(); h.memTotalGiB > 0 && !h.roomsUnchecked {
			free = f
		}
	}
	if h.memTotalGiB > 0 {
		total = h.memTotalGiB
	}
	d["mem_admit_headroom_gib"] = headroom
	d["mem_total_gib"] = total
	d["mem_limits_gib"] = h.memLimitsHeld()
	d["mem_admit_free_gib"] = free
	// The hotel's memory quota at the last read; null with no reading.
	var qlim, qused, qfree any
	if f, ok := h.quotaMemFree(); ok {
		qlim, qused, qfree = h.quotaMemGiB, h.quotaMemUsedGiB, f
	}
	d["quota_mem_gib"] = qlim
	d["quota_mem_used_gib"] = qused
	d["quota_mem_free_gib"] = qfree
}
