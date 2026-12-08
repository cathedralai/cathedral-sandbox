// Disk budget of a hotel (AB#831).
//
// A room's disk is its resources.disk_gib (the hotel default is 10 GiB). The
// hotel enforces it (rootfs size and the /work quota), but its slots assume
// 10 GiB per room and scratch is thin, so nothing refused a room the scratch
// could not hold: a full scratch showed up as ENOSPC in the middle of a job.
//
// A hotel with "disk_extra_gib" set takes rooms above the base disk only
// while the extra of its rooms (disk_gib - 10 for each room above 10 GiB,
// counting rooms queued and creating) plus the new room's extra fits the
// budget, and while its last health reading of room_data_used_pct is under
// diskFullPct. Rooms of 10 GiB or less are never affected. A hotel without
// disk_extra_gib has no disk admission at all (the behaviour before AB#831).
//
// A hotel with "disk_admit_used_pct" set admits by real use instead (AB#831,
// 50 GiB default): every room's disk is its ceiling, not a reservation, so
// the room count stays bound by memory. It takes any room while its last
// room_data_used_pct is under the value and no room at all at or above it
// (sold out, not an error); disk_extra_gib is not counted there. With no
// reading yet it takes rooms of the base disk or less only.
//
// A disk-admit hotel with "scratch_gib" set (AB#1156, 100 and 150 GiB rooms)
// takes a room above bigRoomDiskGiB only while that room's whole disk fits in
// the scratch left under the admit line, less the whole disk of its other big
// rooms (live, queued and creating). A big room is a ceiling a customer is
// likely to fill: admitted by use alone, one full 100 GiB room is more than
// a 300 GiB scratch at 70% has left, and ENOSPC hits every room there.
// The big rooms' writes are in room_data_used_pct too, so they count twice:
// the rule refuses early, never fills over the line. Rooms of
// bigRoomDiskGiB or less keep the admit-by-use rule.
//
// A disk-admit hotel with scratch_gib and "disk_declared_admit": true
// (AB#1185) applies that whole-disk test to every room: a room of any size
// is taken only while its declared disk (the base 10 GiB when the create
// sends none) fits in the scratch left under the admit line, less the big
// rooms' disk and less the declared disk of the creates queued or creating
// (declPending, held from pick to create end or failure, so two creates
// cannot both take the last of it). A room up to bigRoomDiskGiB holds no
// disk once its create ends (its writes show in room_data_used_pct). Off
// (the default), rooms up to bigRoomDiskGiB keep the admit-by-use rule. A
// config reload switches it.
//
// The check runs in pickIn, under b.mu, with the queue and slot counts, so
// two big creates can never both take the last of one hotel's budget.
// When no hotel fits only because of disk, the create answers 429
// disk_sold_out with Retry-After.
package main

import (
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"
)

const (
	baseRoomDiskGiB       = 10   // the disk every hotel slot assumes; rooms at or under it never count
	diskFullPct           = 80.0 // room_data_used_pct at which a hotel takes no more big-disk rooms
	diskSoldOutRetryAfter = 60   // seconds; disk frees only as rooms end
	bigRoomDiskGiB        = 50   // the API's default disk; rooms above it need scratch_gib room on a disk-admit hotel
)

// noDiskCheck as a placement's diskGiB skips the disk check (withoutDisk).
const noDiskCheck = -1

// diskExtra is how much of a room's disk counts against a hotel budget.
func diskExtra(diskGiB int) int { return max(diskGiB-baseRoomDiskGiB, 0) }

// diskGiBOf reads resources.disk_gib from a create body or a hotel room
// document. 0: absent or not a number (the hotel default, 10 GiB).
func diskGiBOf(resources any) int {
	m, ok := resources.(map[string]any)
	if !ok {
		return 0
	}
	switch v := m["disk_gib"].(type) {
	case float64:
		if v > 0 && v < math.MaxInt32 {
			return int(math.Ceil(v))
		}
	case int:
		return max(v, 0)
	}
	return 0
}

// checkDiskConfig validates disk_extra_gib of a config file hotel or a join.
func checkDiskConfig(hc hotelConfig) error {
	if hc.DiskExtraGiB != nil && *hc.DiskExtraGiB < 0 {
		return fmt.Errorf("disk_extra_gib must be absent (no disk limit), 0 (rooms of %d GiB or less only) or more", baseRoomDiskGiB)
	}
	if p := hc.DiskAdmitUsedPct; p != nil && (math.IsNaN(*p) || *p < 1 || *p > 99) {
		return fmt.Errorf("disk_admit_used_pct must be absent (disk_extra_gib rule) or 1 to 99")
	}
	if g := hc.ScratchGiB; g != nil && (*g < 1 || *g > 1<<20) {
		return fmt.Errorf("scratch_gib must be absent (big rooms admitted by use) or 1 to %d", 1<<20)
	}
	if hc.DiskDeclaredAdmit && (hc.DiskAdmitUsedPct == nil || hc.ScratchGiB == nil) {
		return fmt.Errorf("disk_declared_admit needs disk_admit_used_pct and scratch_gib")
	}
	if p := hc.HippiusAdmitUsedPct; p != nil {
		switch {
		case math.IsNaN(*p) || *p < 1 || *p > 99:
			return fmt.Errorf("hippius_admit_used_pct must be absent or 1 to 99")
		case hc.DiskAdmitUsedPct == nil:
			return fmt.Errorf("hippius_admit_used_pct needs disk_admit_used_pct: a disk_extra_gib hotel always takes a %d GiB room", baseRoomDiskGiB)
		case *p < *hc.DiskAdmitUsedPct:
			return fmt.Errorf("hippius_admit_used_pct must be at least disk_admit_used_pct")
		}
	}
	return nil
}

// holdCreate takes (sign 1) or gives back (sign -1) the extra disk and the
// memory (quota_mem.go) of a create of pl on h while it is queued or
// creating. Caller holds b.mu.
func (h *hotel) holdCreate(pl placement, sign int) {
	h.memPending += sign * roomMemGiB(pl.memGiB)
	if pl.diskGiB > bigRoomDiskGiB {
		h.bigPending += sign * pl.diskGiB
	} else if pl.diskGiB >= 0 {
		// Held whether disk_declared_admit is on or off, so a reload that
		// switches it never unbalances a hold.
		h.declPending += sign * max(pl.diskGiB, baseRoomDiskGiB)
	}
	extra := diskExtra(pl.diskGiB)
	if extra == 0 {
		return
	}
	h.diskPending += sign * extra
}

// diskExtraUsed is the extra disk of h's rooms plus the creates queued or
// creating there. A room the sync loop adopts while its create is still in
// flight counts twice until the create returns: on purpose, as the error is
// a short false disk_sold_out, never a hotel filled over budget (skipping
// such rooms undercounted a started room of a failed create until its batch
// ended). A room the hotel killed after a delete is out of the room list
// but holds its disk until docker rm ends: the hotel reports that extra disk
// as removing_disk_gib (AB#863) and it counts here. Caller holds b.mu.
func (h *hotel) diskExtraUsed() int {
	n := h.diskPending + h.removingDiskGiB
	for _, rm := range h.rooms {
		n += diskExtra(rm.diskGiB)
	}
	return n
}

// bigDiskHeld is the whole disk of h's rooms above bigRoomDiskGiB plus such
// creates queued or creating. Caller holds b.mu.
func (h *hotel) bigDiskHeld() int {
	n := h.bigPending
	for _, rm := range h.rooms {
		if rm.diskGiB > bigRoomDiskGiB {
			n += rm.diskGiB
		}
	}
	return n
}

// bigRoomFree is the disk h can still give one room above bigRoomDiskGiB:
// the scratch left under its admit line less bigDiskHeld. ok is false when
// h has no scratch_gib, no admit line or no reading. Caller holds b.mu.
func (h *hotel) bigRoomFree() (gib int, ok bool) {
	if h.cfg.ScratchGiB == nil || h.cfg.DiskAdmitUsedPct == nil || h.roomDataPct == nil {
		return 0, false
	}
	left := float64(*h.cfg.ScratchGiB) * (*h.cfg.DiskAdmitUsedPct - *h.roomDataPct) / 100
	return int(math.Floor(left)) - h.bigDiskHeld(), true
}

// diskFits reports whether h may take a room of diskGiB now (0: the hotel
// default, noDiskCheck: always). Caller holds b.mu.
func (b *broker) diskFits(h *hotel, diskGiB int) bool {
	if diskGiB == noDiskCheck {
		return true
	}
	if b.diskProtectPausedLocked(h, time.Now()) {
		return false
	}
	extra := diskExtra(diskGiB)
	if limit := h.cfg.DiskAdmitUsedPct; limit != nil {
		if h.roomDataPct == nil {
			return extra == 0
		}
		if *h.roomDataPct >= *limit {
			return false
		}
		if (diskGiB > bigRoomDiskGiB || h.cfg.DiskDeclaredAdmit) && h.cfg.ScratchGiB != nil {
			if h.roomsUnchecked {
				// Loaded at start and no room list has answered yet: h.rooms
				// is empty, so the big rooms already there would not count.
				return false
			}
			free, _ := h.bigRoomFree()
			if h.cfg.DiskDeclaredAdmit {
				free -= h.declPending // the smaller creates in flight hold their disk too
			}
			return free >= max(diskGiB, baseRoomDiskGiB) // 0: the base disk (disk_declared_admit)
		}
		return true
	}
	budget := h.cfg.DiskExtraGiB
	if extra <= 0 || budget == nil {
		return true
	}
	if h.roomsUnchecked {
		// Loaded at start and no room list has answered yet: h.rooms is
		// empty, so the whole budget would look free.
		return false
	}
	if h.roomDataPct != nil && *h.roomDataPct >= diskFullPct {
		return false
	}
	return h.diskExtraUsed()+extra <= *budget
}

// diskFitsPlaced is diskFits for a pick of pl. A Hippius fallback room
// (pl.hippius, room_storage.go) has the base local disk and keeps its data
// on Hippius, so on a hotel with hippius_admit_used_pct it is still admitted
// up to that line when diskFits refuses a normal room at
// disk_admit_used_pct. Only the broker's line moves: the hotel's own disk
// checks (its 10 GiB pull floor, its 507 answers) still refuse a create
// they cannot take. Caller holds b.mu.
func (b *broker) diskFitsPlaced(h *hotel, pl placement) bool {
	if pl.diskGiB == noDiskCheck {
		return true
	}
	if b.imageStoreFullLatchedLocked(h, time.Now()) {
		return false
	}
	if b.diskFits(h, pl.diskGiB) {
		return true
	}
	line := h.cfg.HippiusAdmitUsedPct
	if !pl.hippius || diskExtra(pl.diskGiB) != 0 || line == nil || h.cfg.DiskAdmitUsedPct == nil || h.roomDataPct == nil {
		return false
	}
	return *h.roomDataPct < *line
}

// diskSoldOut is the answer when a hotel would take the create but none has
// the disk for it.
func diskSoldOut(diskGiB int) createResult {
	return createResult{status: 429, header: http.Header{"Retry-After": {strconv.Itoa(diskSoldOutRetryAfter)}},
		doc: errDoc("disk_sold_out", fmt.Sprintf("no hotel has %d GiB of disk free; try a smaller disk_gib or retry later", diskGiB))}
}

// diskSoldOutNeedsStorageNetwork is the 429 for a create whose disk would fit
// with Hippius, but whose network cannot reach it and did not allow the
// storage network. The customer's network setting is never changed unasked.
func diskSoldOutNeedsStorageNetwork(diskGiB int) createResult {
	return createResult{status: 429, header: http.Header{"Retry-After": {strconv.Itoa(diskSoldOutRetryAfter)}},
		doc: errDoc("disk_sold_out", fmt.Sprintf("no hotel has %d GiB of disk free. This size needs the encrypted storage network: "+
			"set storage_network to true to allow this room to reach s3.hippius.com on port 443 only, or use a smaller disk_gib or retry later", diskGiB))}
}

// guestDiskDoc is the guest's view of h's disk (AB#860): how full the data
// volume is and the line at which it takes no more rooms, null when unknown
// or unset. The budget and its use stay operator only. Caller holds b.mu.
func guestDiskDoc(h *hotel, d map[string]any) {
	var pct, admitPct any
	if h.roomDataPct != nil {
		pct = *h.roomDataPct
	}
	if h.cfg.DiskAdmitUsedPct != nil {
		admitPct = *h.cfg.DiskAdmitUsedPct
	}
	d["disk_used_pct"] = pct
	d["disk_admit_used_pct"] = admitPct
}

// diskDoc is the operator readback of h's disk budget. Caller holds b.mu.
func diskDoc(h *hotel, d map[string]any) {
	var budget, pct any
	if h.cfg.DiskExtraGiB != nil {
		budget = *h.cfg.DiskExtraGiB
	}
	if h.roomDataPct != nil {
		pct = *h.roomDataPct
	}
	var admitPct any
	if h.cfg.DiskAdmitUsedPct != nil {
		admitPct = *h.cfg.DiskAdmitUsedPct
	}
	d["disk_admit_used_pct"] = admitPct // null: the disk_extra_gib rule
	var hipPct any
	if h.cfg.HippiusAdmitUsedPct != nil {
		hipPct = *h.cfg.HippiusAdmitUsedPct
	}
	d["hippius_admit_used_pct"] = hipPct // null: disk_admit_used_pct for every room
	d["disk_extra_gib"] = budget         // null: no disk limit
	d["disk_extra_used_gib"] = h.diskExtraUsed()
	d["room_data_used_pct"] = pct // null: no reading yet
	var scratch, bigFree any
	if h.cfg.ScratchGiB != nil {
		scratch = *h.cfg.ScratchGiB
	}
	if free, ok := h.bigRoomFree(); ok {
		bigFree = free
	}
	d["scratch_gib"] = scratch       // null: big rooms admitted by use
	d["big_room_free_gib"] = bigFree // the largest room above 50 GiB it takes now; null: unknown or no rule
	d["big_room_held_gib"] = h.bigDiskHeld()
}

// diskFullDoc adds disk_full to a capacity row: whether h's disk admission
// refuses even the smallest room, the base disk (the same diskFits the placer
// runs for a base create). A hotel with a disk_extra_gib budget, even 0, always
// fits a base room, so only a hotel at or over disk_admit_used_pct is full. null
// when h has no room_data_used_pct reading yet, so a reader says unknown, never
// fine. Caller holds b.mu.
func (b *broker) diskFullDoc(h *hotel, d map[string]any) {
	if b.diskProtectPausedLocked(h, time.Now()) {
		d["disk_full"] = true
		return
	}
	if h.roomDataPct == nil {
		d["disk_full"] = nil
		return
	}
	d["disk_full"] = !b.diskFits(h, baseRoomDiskGiB)
}
