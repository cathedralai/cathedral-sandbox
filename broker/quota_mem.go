// Memory admission by the hotel's own quota (docs/BROKER_ADMIT_BY_MEMORY.md).
//
// A hotel refuses a create that would take its resident memory past its
// quota, limits.memory_gib (cathedral/sandbox_api.py evaluate_quota: 429
// project_quota_exhausted). room-kit sizes that quota at slots x 4 GiB, so a
// hotel of 8 GiB rooms runs out of memory with half its slots free. On 4 Dec
// 2026 chi-ur had 8 of 16 slots free and 64 of 64 GiB booked: the broker
// counted 8 free rooms and every create there came back 429.
//
// A hotel with "mem_quota_admit": true takes a room only while the room's
// memory fits what its quota has left:
//
//	memory_gib <= limits.memory_gib - usage.memory_gib - held
//
// usage.memory_gib (every resident record: running, creating, frozen and
// deleting) comes from the /v1/quota read of the sync loop. held is what that
// read cannot see yet: the creates queued or in flight here (memPending,
// holdCreate) and the creates answered since the read was asked (memSent). A
// create both counted is a short false refusal, never an over-admit.
//
// A read is good for quotaMemStale from when it was asked. A failed read
// keeps the last good one until then: every create since its ask is held and
// no delete since is credited, so it only under-admits. With no good read
// (none yet, too old, or an answer without both memory fields) the hotel
// takes no room. That hotel only: the others keep placing.
//
// Off (the default), placement is exactly as before; the readback still
// shows the quota so an operator can compare before turning it on.
package main

import (
	"errors"
	"math"
	"strconv"
	"time"
)

const (
	defaultRoomMemGiB = 4        // the hotel's memory_gib when a create sends none (cathedral/sandbox_api.py Resources)
	quotaMemStale     = okWindow // a quota read older than this admits nothing
)

// roomSizesMemGiB are the room sizes the readback counts free rooms for:
// 1x2, 2x4, 4x8 and 8x16 by their memory.
var roomSizesMemGiB = []int{2, 4, 8, 16}

// quotaMemRead is the memory part of a hotel's last good /v1/quota answer.
type quotaMemRead struct {
	ok           bool // an answer with both memory fields; false: none yet, or the last answer had none
	limit, usage float64
	asked        time.Time // when the read was sent: a create answered before it is in usage
}

// memSend is a create sent to the hotel and answered at at.
type memSend struct {
	gib int
	at  time.Time
}

// memGiBOf reads resources.memory_gib from a create body or a pool template.
// 0: absent or not a positive number (the hotel default).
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

// roomMemGiB is the memory a room of memGiB holds: memGiB, or the hotel
// default when unknown.
func roomMemGiB(memGiB int) int {
	if memGiB <= 0 {
		return defaultRoomMemGiB
	}
	return memGiB
}

// noteQuotaMem keeps the memory of a /v1/quota answer asked at asked. A
// failed read (ok false) keeps the last good one; an answer without both
// memory fields clears it. Creates answered before the kept read leave
// memSent. Caller holds b.mu.
func (h *hotel) noteQuotaMem(limits, usage map[string]float64, ok bool, asked, now time.Time) {
	if ok {
		lim, hasLim := limits["memory_gib"]
		used, hasUsed := usage["memory_gib"]
		if hasLim && hasUsed && lim >= 0 && used >= 0 && !math.IsInf(lim, 0) && !math.IsInf(used, 0) {
			h.quotaMem = quotaMemRead{ok: true, limit: lim, usage: used, asked: asked}
		} else {
			h.quotaMem = quotaMemRead{}
		}
	}
	// Keep only what a read could still miss: answered at or after the kept
	// read's ask, and young enough that a good read could still be in force.
	keep := h.memSent[:0]
	for _, s := range h.memSent {
		if !s.at.Before(h.quotaMem.asked) && now.Sub(s.at) <= quotaMemStale {
			keep = append(keep, s)
		}
	}
	clear(h.memSent[len(keep):])
	h.memSent = keep
}

// createMayHoldRoom reports whether a create that ended with status and err
// may have a room on the hotel: a 2xx, a 5xx or a lost answer (the hotel may
// fail after it started the room). A create never sent (errHotelBusy,
// errCreateDeadline) or refused with a 4xx (the hotel's quota, validation and
// auth refusals come before any room) has none, so it holds no memory.
func createMayHoldRoom(status int, err error) bool {
	if errors.Is(err, errHotelBusy) || errors.Is(err, errCreateDeadline) {
		return false
	}
	return err != nil || status < 400 || status >= 500
}

// noteMemSent records that a create of memGiB sent to h was answered at at
// (createMayHoldRoom): its room counts until a quota read asked after at.
// Caller holds b.mu.
func (h *hotel) noteMemSent(memGiB int, at time.Time) {
	h.memSent = append(h.memSent, memSend{gib: roomMemGiB(memGiB), at: at})
}

// quotaMemHeld is the memory the last read cannot see: creates queued or in
// flight here, and creates answered since the read was asked. Caller holds
// b.mu.
func (h *hotel) quotaMemHeld() int {
	n := h.memPending
	for _, s := range h.memSent {
		if !s.at.Before(h.quotaMem.asked) {
			n += s.gib
		}
	}
	return n
}

// quotaMemFree is the memory h's quota has left for new rooms. ok is false
// with no good read young enough. Caller holds b.mu.
func (h *hotel) quotaMemFree(now time.Time) (free float64, ok bool) {
	q := h.quotaMem
	if !q.ok || now.Sub(q.asked) > quotaMemStale {
		return 0, false
	}
	return q.limit - q.usage - float64(h.quotaMemHeld()), true
}

// capByMemQuota is f capped at the rooms of memGiB (0: the hotel default)
// that h's memory quota still takes: 0 with no good read, f unchanged when
// h is not a mem_quota_admit hotel. Caller holds b.mu.
func (h *hotel) capByMemQuota(f, memGiB int, now time.Time) int {
	if f <= 0 {
		return f
	}
	f = h.capByMemLimits(f, memGiB) // the limit rule, when set (mem_limits.go)
	if !h.cfg.MemQuotaAdmit || f <= 0 {
		return f
	}
	free, ok := h.quotaMemFree(now)
	if !ok {
		return 0
	}
	return min(f, max(int(math.Floor(free/float64(roomMemGiB(memGiB)))), 0))
}

// memQuotaDoc is the operator readback of h's memory quota rule. The quota
// fields are null with no good read; free_rooms_by_mem_gib is what the
// capacity reads publish for each room size (reportedFreeSized). Caller
// holds b.mu.
func (b *broker) memQuotaDoc(h *hotel, now time.Time, mb *minerBudget, d map[string]any) {
	var limit, usage, free, age any
	if q := h.quotaMem; q.ok {
		limit, usage = q.limit, q.usage
		age = math.Round(now.Sub(q.asked).Seconds()*10) / 10
	}
	if f, ok := h.quotaMemFree(now); ok {
		free = f
	}
	d["mem_quota_admit"] = h.cfg.MemQuotaAdmit
	d["quota_mem_gib"] = limit
	d["quota_mem_used_gib"] = usage
	d["quota_mem_held_gib"] = h.quotaMemHeld()
	d["quota_mem_free_gib"] = free
	d["quota_mem_read_age_seconds"] = age
	bestFitDoc(h, d) // the limit rule's memory left (placement_bestfit.go)
	by := make(map[string]int, len(roomSizesMemGiB))
	for _, s := range roomSizesMemGiB {
		by[strconv.Itoa(s)] = b.reportedFreeSized(h, now, mb, s)
	}
	d["free_rooms_by_mem_gib"] = by
}
