// Lend an idle reserved sealed hotel to the pool, and reclaim it only after a
// re-seal (docs/DEDICATED_SEALED.md, review of #309).
//
// A reserved hotel (reserved_for, capacity.go) is one guest's sealed machine.
// Inside one SEV-SNP guest only the room runtime separates rooms, so a pool
// guest and the owner must never share the machine, and nothing a pool guest
// left (memory, disk, workspaces) may stay in it when the owner comes back.
//
//	PATCH /v1/broker/hotels/<id> {"lend": true}
//
// lends a sealed hotel reserved for guest X. Only when X has no rooms and no
// creates in flight there (else 409 owner_rooms_active). The broker fetches
// and checks the hotel's attestation now (the admission check, with the AMD
// chain when amd_verifier is set) and records X as lent_from and the
// report's REPORT_ID as lent_report_id. reserved_for is cleared, so pool
// guests place there by their policies. From then on X's creates never go
// there: a create naming the hotel, or one that only it would match, gets
// 403 hotel_lent; X's other hotels work as before. No workspace is created on
// a lent hotel (reclaim destroys the machine, and the workspace with it).
//
//	PATCH /v1/broker/hotels/<id> {"reserved_for": "X"}
//
// on a lent hotel is the reclaim. It succeeds only when the hotel has no
// rooms and no creates in flight (else 409 rooms_active: set drain first),
// and a fresh attestation shows a REPORT_ID other than lent_report_id (else
// 409 reseal_required): the firmware sets REPORT_ID at SNP launch, so a new
// one means the old guest VM, with everything pool guests left in it, is
// gone.
//
// lent_report_id is the last launch pool rooms may have run in, not only the
// launch at lend time (#952). A lent hotel can be relaunched while lent (a
// roll, a reboot); the rooms placed after that run in the new launch, and a
// reclaim on that launch would hand the owner a machine pool guests used.
// So every room start on a lent hotel (hotel.place: a create, a pool create,
// a room the hotel lists) records the running launch: the last launch an
// attestation fetch saw, while the hotel was not seen down since, else
// "unknown" (fail closed: the next attestation fills it). createOne and the
// pool keeper write it to disk before the hotel call, and start no room
// there when it cannot be written. Every attestation fetch (the sync loop's,
// the lend's, the reclaim's own) also checks the launch it sees: a launch
// other than lent_report_id began after the broker last saw the launch
// before it, so a room started since then may run in it, and it becomes
// lent_report_id (observeLaunchLocked). That catches a relaunch the sync
// loop never saw as a down, even when the reclaim comes before any periodic
// pass. The first room start after each sighting also sets
// lent_rooms_pending (on disk before the hotel call; the next sighting
// clears it): after a restart it makes the first launch seen other than
// lent_report_id the new one. A relaunch with no room start (after drain,
// for the reclaim) does not move it, so the reclaim then passes.
//
// A reclaim sets reserved_for and clears lent_from and lent_report_id. Any
// guest may be named; the re-seal is what makes it safe. "reserved_for": null
// on a lent hotel is refused (409 hotel_lent): reclaim is the only way out.
//
// The lend state lives in the hotel fields lent_from and lent_report_id and
// survives a restart. A joined hotel keeps them in state_dir/hotels.json with
// the rest of its PATCH state. A hotel from the config file keeps them in
// state_dir/hotel-lends.json, and that state wins over the config file's
// reserved_for at load: a restart never gives a lent machine back to its
// owner. Lending a config hotel needs state_dir (else 409 no_state_dir). The
// config file itself cannot set the lend fields.
//
// Fail closed. A sealed hotel reserved for X whose room list shows a room of
// another guest (or an unlabeled room) is not X's alone. The sync loop then
// makes it lent from X with lent_report_id "unknown" and logs it loudly:
// X's creates get hotel_lent, never a room next to a stranger's. The next
// attestation records the running launch as the baseline, so the reclaim
// still needs drain and a re-seal. After a restart, a reserved hotel takes no
// rooms until its first room list has passed this check.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// lentReportUnknown is lent_report_id of a hotel the fail-closed check made
// lent: no REPORT_ID was recorded yet. Reclaim waits for a real one.
const lentReportUnknown = "unknown"

// lendsFile keeps the lend state of hotels from the config file.
const lendsFile = "hotel-lends.json"

type lendEntry struct {
	LentFrom     string `json:"lent_from"`
	LentReportID string `json:"lent_report_id"`
	RoomsPending bool   `json:"lent_rooms_pending,omitempty"` // hotelConfig.LentRoomsPending
}

// lentFrom is the guest the hotel is lent from, or "" when it is not lent.
func (h *hotel) lentFrom() string {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	return h.cfg.LentFrom
}

func (h *hotel) lentReportID() string {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	return h.cfg.LentReportID
}

// lendConfigError checks the lend fields of a hotel config: both or neither,
// and a lent hotel is not reserved at the same time.
func lendConfigError(hc hotelConfig) error {
	switch {
	case (hc.LentFrom == "") != (hc.LentReportID == ""):
		return errors.New("lent_from and lent_report_id go together")
	case hc.LentFrom != "" && hc.ReservedFor != "":
		return errors.New("a lent hotel has no reserved_for until it is reclaimed")
	}
	return nil
}

// ownerBusy is what keeps a lend from starting: the owner's rooms on h, and
// every create placed on h and not yet listed (a reserved hotel takes creates
// from its owner only, so they count as the owner's). Caller holds b.mu.
func ownerBusy(h *hotel, owner string) int {
	n := h.creating + h.queued + h.claims
	for _, rm := range h.rooms {
		if rm.guest == owner {
			n++
		}
	}
	return n
}

// launchReportID fetches h's attestation now and checks it as admission does
// (checkAttestation). It returns the REPORT_ID of the current SNP launch.
// The launch it sees is recorded (observeLaunchLocked), which may move a lent
// hotel's lent_report_id to it.
func (b *broker) launchReportID(ctx context.Context, h *hotel) (string, *apiErr) {
	b.mu.Lock()
	start, downs := time.Now(), h.downs // read before the fetch: the launch seen was running then
	b.mu.Unlock()
	res, err := b.checkAttestation(ctx, h)
	current := true
	if err == nil {
		b.mu.Lock()
		current = b.observeLaunchLocked(h, res.reportID, start, downs)
		b.mu.Unlock()
	}
	var fe attestFetchErr
	switch {
	case !current:
		return "", &apiErr{409, "hotel_changed", "hotel " + h.cfg.ID + "'s SNP launch changed during the attestation check; try again"}
	case errors.As(err, &fe):
		return "", &apiErr{502, "hotel_unreachable", "the hotel did not answer GET /room/attestation"}
	case err != nil:
		return "", &apiErr{422, "attestation_failed", "the hotel's SEV-SNP attestation did not pass: " + err.Error()}
	case res.reportID == "":
		return "", &apiErr{422, "attestation_failed", "the hotel's SEV-SNP report has no REPORT_ID"}
	}
	return res.reportID, nil
}

// lendChange is a lend or a reclaim that patchHotel applies with its other
// fields, all or none.
type lendChange struct {
	lend     bool   // lend the hotel from owner
	reclaim  bool   // give a lent hotel to owner (reserved_for)
	owner    string // lend: the guest it is reserved for; reclaim: the new owner
	reportID string // the REPORT_ID fetched for this change
	lentID   string // reclaim: the lent_report_id the check compared against
	reserve  bool   // the PATCH sets reserved_for (a reclaim, or a plain change of a hotel that is not lent)
}

// prepareLend checks a lend or a reclaim before patchHotel takes its locks.
// It fetches the attestation, so it runs with no lock held. reserve is the
// PATCH reserved_for (nil: not in the request; "": null).
func (b *broker) prepareLend(ctx context.Context, h *hotel, lend bool, reserve *string) (lendChange, *apiErr) {
	lent := h.lentFrom()
	c := lendChange{reserve: reserve != nil}
	switch {
	case lend && lent != "":
		return c, &apiErr{409, "hotel_lent", "hotel " + h.cfg.ID + " is already lent from " + lent}
	case lend:
		c.lend, c.owner = true, h.reservedFor()
		if c.owner == "" {
			return c, &apiErr{409, "hotel_not_reserved", "only a hotel reserved for a guest can be lent"}
		}
		if hotelClass(h) != classSealed {
			return c, &apiErr{409, "hotel_not_sealed", "only a sealed hotel can be lent: reclaim needs a new SNP launch"}
		}
		if !h.runtime && b.cfg.StateDir == "" {
			return c, &apiErr{409, "no_state_dir", "set state_dir in the config to lend a hotel from the config file: the lend must survive a restart"}
		}
	case reserve != nil && lent != "" && *reserve == "":
		return c, &apiErr{409, "hotel_lent", "hotel " + h.cfg.ID + " is lent from " + lent +
			" and already in the pool; to give it back, drain it, re-seal it and PATCH reserved_for"}
	case reserve != nil && lent != "":
		c.reclaim, c.owner, c.lentID = true, *reserve, h.lentReportID()
		if c.lentID == lentReportUnknown {
			return c, &apiErr{409, "reseal_required", "hotel " + h.cfg.ID + " was made lent by the fail-closed room check and has no REPORT_ID " +
				"yet; the broker records the running launch at its next attestation. Then drain, re-seal and reclaim"}
		}
	default:
		return c, nil
	}
	// Refuse a busy hotel before the attestation call; applyLend checks again.
	b.mu.Lock()
	e := c.busyErr(h)
	b.mu.Unlock()
	if e != nil {
		return c, e
	}
	id, e := b.launchReportID(ctx, h)
	if e != nil {
		return c, e
	}
	if c.reclaim {
		// The fetch may have moved the baseline to this launch: rooms started
		// after the broker last saw another launch (observeLaunchLocked).
		// patchHotel holds hotelsMutationMu, so the move is written here,
		// before the answer.
		b.mu.Lock()
		if h.lendSaveDue.Load() {
			if err := b.saveLendStateLocked(h); err != nil {
				log.Printf("LEND STATE NOT SAVED: hotel %s: %v; the sync loop tries again", h.cfg.ID, err)
			} else {
				h.lendSaveDue.Store(false)
			}
		}
		moved := h.lentReportID()
		b.mu.Unlock()
		if moved != c.lentID && moved == id {
			return c, &apiErr{409, "reseal_required", "hotel " + h.cfg.ID + " runs SNP launch " + short(id) + ", and rooms started after the broker last " +
				"saw another launch, so pool rooms may have run in it; drain, destroy and relaunch the sealed machine, then reclaim"}
		}
	}
	if c.reclaim && id == c.lentID {
		return c, &apiErr{409, "reseal_required", "hotel " + h.cfg.ID + " runs the SNP launch it was lent with (REPORT_ID " + short(id) +
			"); destroy and relaunch the sealed machine, then reclaim"}
	}
	c.reportID = id
	return c, nil
}

// busyErr is the refusal for rooms on h. Caller holds b.mu.
func (c lendChange) busyErr(h *hotel) *apiErr {
	// h.cfg is read directly: applyLend holds h.cfgMu, and b.mu guards PinOnly writes.
	if (c.lend || c.reclaim) && h.pinGuardedLocked() && !h.occupancyKnown() {
		return &apiErr{409, "rooms_active", pinUnknownMsg(h)}
	}
	switch {
	case c.lend:
		if n := ownerBusy(h, c.owner); n > 0 {
			return &apiErr{409, "owner_rooms_active", fmt.Sprintf("guest %s has %d rooms or creates on hotel %s; a hotel is lent only with none", c.owner, n, h.cfg.ID)}
		}
	case c.reclaim:
		if n := h.used() + h.claims; n > 0 {
			return &apiErr{409, "rooms_active", fmt.Sprintf("hotel %s has %d rooms, creates or calls; set drain first and wait until they are gone", h.cfg.ID, n)}
		}
	}
	return nil
}

// applyLend checks c again against the hotel as it is now and applies it.
// Caller holds b.mu and h.cfgMu (write).
func (c lendChange) applyLend(h *hotel) *apiErr {
	switch {
	case c.lend:
		if h.cfg.LentFrom != "" || h.cfg.ReservedFor != c.owner {
			return &apiErr{409, "hotel_changed", "hotel " + h.cfg.ID + " changed during the lend; try again"}
		}
	case c.reclaim:
		if h.cfg.LentFrom == "" || h.cfg.LentReportID != c.lentID {
			return &apiErr{409, "hotel_changed", "hotel " + h.cfg.ID + " changed during the reclaim; try again"}
		}
	case c.reserve && h.cfg.LentFrom != "":
		// Lent after prepareLend looked: a plain reserved_for must not skip the reclaim checks.
		return &apiErr{409, "hotel_changed", "hotel " + h.cfg.ID + " was lent meanwhile; try again"}
	default:
		return nil
	}
	if e := c.busyErr(h); e != nil {
		return e
	}
	if c.lend {
		h.cfg.LentFrom, h.cfg.LentReportID, h.cfg.ReservedFor, h.cfg.PinOnly = c.owner, c.reportID, "", false
		h.cfg.LentRoomsPending = false
		h.cfg.ReservationGeneration++ // reserved_for changed (reservations.go, AB#982); the ref stays the owner's
		log.Printf("hotel %s lent from %s (REPORT_ID %s)", h.cfg.ID, c.owner, short(c.reportID))
		return nil
	}
	log.Printf("hotel %s reclaimed for %s (REPORT_ID %s, lent with %s)", h.cfg.ID, c.owner, short(c.reportID), short(c.lentID))
	h.cfg.LentFrom, h.cfg.LentReportID, h.cfg.ReservedFor, h.cfg.PinOnly = "", "", c.owner, false
	h.cfg.LentRoomsPending = false
	h.cfg.ReservationGeneration++ // patchHotel sets the reclaim's reservation_ref (reservations.go, AB#982)
	return nil
}

// lentAway reports whether some hotel lent from the placement's guest would
// match pl if it were not lent: the guest's create then gets hotel_lent, not
// no_matching_hotel. A probe with no guest skips the lent check; a lent hotel
// has no reservation, so nothing else changes.
func (b *broker) lentAway(pl placement) bool {
	probe := pl
	probe.guest = ""
	for _, h := range b.hotelList() {
		if pl.guest != "" && h.lentFrom() == pl.guest && probe.selects(h) {
			return true
		}
	}
	return false
}

func errHotelLent(id string) *apiErr {
	return &apiErr{403, "hotel_lent", "hotel " + id + " is lent to the pool; your rooms go to your other hotels until it is reclaimed"}
}

// short is the first 16 characters of a REPORT_ID, for messages and logs.
func short(id string) string {
	if len(id) > 16 {
		return id[:16] + "..."
	}
	return id
}

// awaitsRoomCheck reports whether h is a reserved hotel whose rooms were not
// listed since start: it takes no rooms until the fail-closed check ran.
// Caller holds b.mu.
func (b *broker) awaitsRoomCheck(h *hotel) bool {
	return h.roomsUnchecked && h.reservedFor() != ""
}

// foreignRooms is the number of rooms on h that are not owner's. A room with
// no guest label counts: the broker labels every room it starts. Caller
// holds b.mu.
func foreignRooms(h *hotel, owner string) int {
	n := 0
	for _, rm := range h.rooms {
		if rm.guest != owner {
			n++
		}
	}
	return n
}

// reserveErr refuses to reserve a sealed hotel for owner while another
// guest's rooms or any create are on it. The fail-closed check below would
// make the hotel lent only at the next room list; until then the owner's
// creates would land next to those rooms and stay there. Caller holds b.mu
// and not h.cfgMu.
func reserveErr(h *hotel, owner string) *apiErr {
	cur := h.reservedFor()
	if owner == cur || hotelClass(h) != classSealed {
		return nil // the same owner is no change
	}
	if h.pinGuardedLocked() && !h.occupancyKnown() {
		// Release, a new owner and lend all open a pin_only hotel to shared
		// placement: its room count must be known first (pin_only.go).
		return &apiErr{409, "rooms_active", pinUnknownMsg(h)}
	}
	if owner == "" {
		// A release is a reserved_for change too (B5): it opens the hotel to
		// shared placement, so work the owner has in flight must be over.
		// The owner's own rooms may stay, as before.
		if n := h.creating + h.queued + h.claims; n > 0 {
			return &apiErr{409, "rooms_active", fmt.Sprintf("hotel %s has %d creates or calls in flight; wait until they end, then release it", h.cfg.ID, n)}
		}
		return nil
	}
	// h.claims: a prefetch or workspace create selected h before this change
	// and has not ended (pin_only.go, AB#982).
	if n := foreignRooms(h, owner) + h.creating + h.queued + h.claims; n > 0 {
		return &apiErr{409, "rooms_active", fmt.Sprintf("hotel %s has %d rooms, creates or calls that are not %s's; "+
			"drain it and wait until they are gone, then reserve it", h.cfg.ID, n, owner)}
	}
	return nil
}

// checkReservedRooms is the fail-closed check of the sync loop, after a room
// list. A sealed hotel reserved for X with a room of another guest becomes
// lent from X (lent_report_id unknown). It reports whether it changed h.
// Caller holds b.mu.
func (b *broker) checkReservedRooms(h *hotel) bool {
	owner := h.reservedFor()
	if owner == "" || hotelClass(h) != classSealed {
		return false
	}
	n := foreignRooms(h, owner)
	if n == 0 {
		return false
	}
	h.cfgMu.Lock()
	changed := h.cfg.ReservedFor == owner && h.cfg.LentFrom == ""
	if changed {
		h.cfg.LentFrom, h.cfg.LentReportID, h.cfg.ReservedFor, h.cfg.PinOnly = owner, lentReportUnknown, "", false
		h.cfg.LentRoomsPending = false
		h.cfg.ReservationGeneration++ // reserved_for changed (reservations.go, AB#982)
	}
	h.cfgMu.Unlock()
	if changed {
		log.Printf("FAIL CLOSED: hotel %s is reserved_for %s but lists %d rooms of other guests; it is now lent from %s "+
			"(%s gets 403 hotel_lent). To give it back: drain, re-seal, reclaim", h.cfg.ID, owner, n, owner, owner)
	}
	return changed
}

// launchObs is what the broker last saw of a hotel's SNP launch: every
// attestation fetch of the sync loop, a lend or a reclaim records it.
// Guarded by b.mu.
type launchObs struct {
	id     string    // REPORT_ID last seen
	at     time.Time // when id was last seen: the start of that fetch
	downs  uint64    // h.downs at the start of that fetch
	prevAt time.Time // when the launch before id was last seen; zero: none since the broker started, so rooms count from the start
	gone   []string  // launches seen before id, oldest first (at most maxGoneLaunches)
}

// maxGoneLaunches bounds launchObs.gone; a hotel relaunches a few times a day.
const maxGoneLaunches = 8

// runningLaunchLocked is the REPORT_ID of the SNP launch h runs now, as far
// as the broker can tell, or "" when it cannot: the last launch seen, while
// the sync loop has not seen the hotel go down since (a relaunch normally
// does). A relaunch it did not see is caught by observeLaunchLocked. Caller
// holds b.mu.
func (h *hotel) runningLaunchLocked() string {
	if o := h.launchObs; o.id != "" && o.downs == h.downs {
		return o.id
	}
	return ""
}

// observeLaunchLocked records that an attestation fetch that started at at,
// with h.downs then downs, saw launch id. On a lent hotel it first applies
// the #952 rule: a launch other than lent_report_id began after the broker
// last saw the launch before it, so a room that started after that sighting
// may run in it, and it becomes lent_report_id. With no earlier launch seen
// since the broker started, only rooms started since the start count: the
// rooms before it wrote their launch at their start (noteLentRoomLocked).
// After a restart, lent_rooms_pending stands for the rooms before it: set,
// the first launch seen other than the baseline moves it. An unknown
// baseline takes id (fillLentBaseline). A sighting that started after the
// last room start clears lent_rooms_pending: the rule has run for those
// rooms.
//
// A REPORT_ID never comes back, and a fetch can answer late: a sighting of a
// launch already replaced, or of a new launch by a fetch that started
// before the sighting on record, is stale. It is dropped and the result is
// false, so the baseline never moves back to an older launch (the caller
// asks again). Caller holds b.mu.
func (b *broker) observeLaunchLocked(h *hotel, id string, at time.Time, downs uint64) bool {
	o := &h.launchObs
	if slices.Contains(o.gone, id) || (o.id != "" && id != o.id && at.Before(o.at)) {
		return false
	}
	if id == "" {
		return true
	}
	began := o.at // id began after the launch before it was last seen
	if id == o.id {
		began = o.prevAt
	}
	h.cfgMu.Lock()
	if base := h.cfg.LentReportID; h.cfg.LentFrom != "" && base != id {
		move := base == lentReportUnknown
		if move {
			log.Printf("hotel %s: lent baseline REPORT_ID %s recorded", h.cfg.ID, short(id))
		} else if h.lentPlacedAt.After(began) || (began.IsZero() && h.cfg.LentRoomsPending) {
			move = true
			log.Printf("hotel %s (lent from %s): pool rooms may have run in launch %s (a room started after the broker last saw the launch before it); "+
				"reclaim needs a newer launch than this one (was %s)", h.cfg.ID, h.cfg.LentFrom, short(id), short(base))
		}
		if move {
			h.cfg.LentReportID = id
			h.lendSaveDue.Store(true)
		}
	}
	if h.cfg.LentRoomsPending && at.After(h.lentPlacedAt) {
		h.cfg.LentRoomsPending = false
		h.lendSaveDue.Store(true)
	}
	h.cfgMu.Unlock()
	switch {
	case id != o.id:
		if o.id != "" {
			o.gone = append(o.gone, o.id)
			if len(o.gone) > maxGoneLaunches {
				o.gone = o.gone[1:]
			}
			o.prevAt = o.at
		}
		o.id, o.at, o.downs = id, at, downs
	case at.After(o.at):
		o.at, o.downs = at, downs
	}
	return true
}

// noteLentRoomLocked runs for every room that takes a slot on h (place). On
// a lent hotel that room runs in the running launch, which becomes
// lent_report_id; "unknown" when the launch is not known (fail closed:
// fillLentBaseline and the next attestation fill it, and reclaim waits).
// The broker has not seen the launch since the room started, so it sets
// lent_rooms_pending: a restart before the next sighting still checks that
// launch (observeLaunchLocked). lendSaveDue asks saveLendIfDue to write
// either change. Caller holds b.mu.
func (h *hotel) noteLentRoomLocked() {
	h.cfgMu.Lock()
	defer h.cfgMu.Unlock()
	if h.cfg.LentFrom == "" {
		return
	}
	h.lentPlacedAt = time.Now()
	if !h.cfg.LentRoomsPending {
		h.cfg.LentRoomsPending = true // the first room start since the last sighting: one write
		h.lendSaveDue.Store(true)
	}
	want := h.runningLaunchLocked()
	if want == "" {
		want = lentReportUnknown
	}
	if h.cfg.LentReportID == want {
		return
	}
	log.Printf("hotel %s (lent from %s): a room starts in launch %s; reclaim now needs a newer launch than this one (was %s)",
		h.cfg.ID, h.cfg.LentFrom, short(want), short(h.cfg.LentReportID))
	h.cfg.LentReportID = want
	h.lendSaveDue.Store(true)
}

// saveLendIfDue writes h's lend state when a room start or an attestation
// moved its reclaim baseline (lendSaveDue). createOne and the pool keeper
// call it after place and before the hotel call, and send no create when it
// fails: the baseline is on disk before a room can run in that launch. The
// flag clears only after a write that worked (under b.mu, as every change
// that sets it), so a caller that finds it clear knows the baseline it saw
// is on disk; the sync loop tries a failed write again. Call with neither
// hotelsMutationMu nor b.mu held.
func (b *broker) saveLendIfDue(h *hotel) error {
	if !h.lendSaveDue.Load() {
		return nil
	}
	b.hotelsMutationMu.Lock()
	defer b.hotelsMutationMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	if !h.lendSaveDue.Load() {
		return nil // another caller wrote it
	}
	if err := b.saveLendStateLocked(h); err != nil {
		log.Printf("LEND STATE NOT SAVED: hotel %s: %v; no room starts there until it is", h.cfg.ID, err)
		return err
	}
	h.lendSaveDue.Store(false)
	return nil
}

// fillLentBaseline records the running launch's REPORT_ID for a hotel the
// fail-closed check made lent, or one whose room started in a launch the
// broker did not know (noteLentRoomLocked). A launch seen after that is the
// one pool rooms ran in, or a later one; either way reclaim needs a newer one.
func (b *broker) fillLentBaseline(ctx context.Context, h *hotel, healthOK bool) {
	_ = b.saveLendIfDue(h) // a baseline this sync step moved (a listed room, an attestation); logged, tried again next step
	if !healthOK || h.lentReportID() != lentReportUnknown {
		return
	}
	now := time.Now()
	b.mu.Lock()
	due := now.Sub(h.baselineTry) >= attestRetry
	if due {
		h.baselineTry = now
	}
	b.mu.Unlock()
	if !due {
		return
	}
	id, e := b.launchReportID(ctx, h)
	if e != nil {
		return // tried again at attestRetry; reclaim stays refused meanwhile
	}
	// The fetch filled the unknown baseline (observeLaunchLocked). This write
	// also keeps the fail-closed generation bump; lendSaveDue stays for the
	// next step's saveLendIfDue.
	if h.lentReportID() == id {
		b.saveLendStateLogged(h)
	}
}

// saveLendStateLocked writes the lend state of h where it survives a
// restart: state_dir/hotels.json for a joined hotel,
// state_dir/hotel-lends.json for a hotel from the config file. Callers hold
// b.mu and hotelsMutationMu, as for saveRuntimeHotelsLocked.
func (b *broker) saveLendStateLocked(h *hotel) error {
	if h.runtime {
		return b.saveRuntimeHotelsLocked()
	}
	return b.saveConfigLendsLocked()
}

// saveLendStateLogged is saveLendStateLocked for the sync loop, which holds
// no lock and has no caller to answer.
func (b *broker) saveLendStateLogged(h *hotel) {
	b.hotelsMutationMu.Lock()
	defer b.hotelsMutationMu.Unlock()
	b.mu.Lock()
	err := b.saveLendStateLocked(h)
	// The fail-closed check bumped the generation: a config file hotel keeps
	// it in the reservations file (reservations.go, AB#982).
	var rerr error
	if !h.runtime && b.cfg.StateDir != "" && b.noteConfigReservationLocked(h) {
		rerr = b.saveConfigReservationsLocked()
	}
	b.mu.Unlock()
	if err != nil {
		log.Printf("LEND STATE NOT SAVED: hotel %s: %v; a restart would lose it", h.cfg.ID, err)
	}
	if rerr != nil {
		log.Printf("hotel %s: %s not saved: %v; a restart would lose the generation bump", h.cfg.ID, reservationsFile, rerr)
	}
}

// saveConfigLendsLocked writes state_dir/hotel-lends.json: the lent hotels
// from the config file, and the entries of hotels not in the config now.
// Callers hold b.mu and hotelsMutationMu.
func (b *broker) saveConfigLendsLocked() error {
	if b.cfg.StateDir == "" {
		return errors.New("no state_dir")
	}
	out := map[string]lendEntry{}
	for id, e := range b.lendsOnDisk {
		out[id] = e
	}
	for _, h := range b.hotelList() {
		if h.runtime {
			continue
		}
		h.cfgMu.RLock()
		e := lendEntry{LentFrom: h.cfg.LentFrom, LentReportID: h.cfg.LentReportID, RoomsPending: h.cfg.LentRoomsPending}
		h.cfgMu.RUnlock()
		if e.LentFrom != "" {
			out[h.cfg.ID] = e
		}
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(b.cfg.StateDir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(b.cfg.StateDir, lendsFile+".tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(b.cfg.StateDir, lendsFile))
}

// loadConfigLends applies state_dir/hotel-lends.json to the hotels from the
// config file. The state wins over reserved_for: a lent hotel stays lent. A
// file that does not parse stops the broker: starting without it could give
// a lent machine back to its owner.
func (b *broker) loadConfigLends() error {
	if b.cfg.StateDir == "" {
		return nil
	}
	path := filepath.Join(b.cfg.StateDir, lendsFile)
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var entries map[string]lendEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return fmt.Errorf("%s does not parse (%v); fix or remove it only after the lent machines are re-sealed", path, err)
	}
	b.lendsOnDisk = map[string]lendEntry{}
	for id, e := range entries {
		if err := lendConfigError(hotelConfig{LentFrom: e.LentFrom, LentReportID: e.LentReportID}); err != nil || e.LentFrom == "" {
			return fmt.Errorf("%s: hotel %q: lent_from and lent_report_id must both be set", path, id)
		}
		h := b.hotelByID(id)
		if h == nil {
			b.lendsOnDisk[id] = e // kept for a hotel that comes back to the config file
			log.Printf("lend state for hotel %s kept: the hotel is not in the config file", id)
			continue
		}
		if r := h.cfg.ReservedFor; r != "" {
			log.Printf("hotel %s is lent from %s (state_dir); config reserved_for %s waits for a reclaim", id, e.LentFrom, r)
		}
		h.cfg.LentFrom, h.cfg.LentReportID, h.cfg.ReservedFor, h.cfg.PinOnly = e.LentFrom, e.LentReportID, "", false
		h.cfg.LentRoomsPending = e.RoomsPending
	}
	return nil
}
