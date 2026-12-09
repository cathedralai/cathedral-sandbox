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
// gone. reserved_for is set, lent_from and lent_report_id are cleared. Any
// guest may be named; the re-seal is what makes it safe. "reserved_for": null
// on a lent hotel is refused (409 hotel_lent): reclaim is the only way out.
//
// A lent hotel can be relaunched while lent (a roll, a reboot), and pool rooms
// then run in the new launch, so lent_report_id alone is not the launch to
// compare with (#952). The reclaim is anchored on the drain instead:
//
//   - PATCH {"drain": true} on a lent hotel applies the drain, then fetches a
//     fresh attestation and records its REPORT_ID as drain_launch_id. It is
//     on disk before the PATCH answers. If the fetch fails, or a create is in
//     flight when the drain is applied (a create, or a call that can start a
//     room: a probe, a prefetch), the drain still applies and
//     drain_launch_id is "unknown": the reclaim refuses until drain=true is
//     sent again with no create in flight and a fetch that works.
//   - Un-drain, a reclaim, a lend and a change of the config file's drain
//     clear drain_launch_id. Any un-drain and re-drain starts again.
//   - The reclaim passes only while the drain has been set since
//     drain_launch_id was recorded, with no rooms, creates or calls, and its
//     own fresh attestation shows a REPORT_ID other than drain_launch_id.
//
// Why it holds: a drained lent hotel starts no room (createOne and the pool
// keeper check the drain when they dispatch), so a launch that began after
// drain_launch_id never held a pool room, and the rooms of every earlier
// launch died with it. Restarts, relaunches the broker never saw and the
// order of attestation fetches do not matter.
//
// The lend state lives in the hotel fields lent_from, lent_report_id and
// drain_launch_id and survives a restart. A joined hotel keeps them in state_dir/hotels.json with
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
	"time"
)

// drainLaunchUnknown is drain_launch_id of a drain whose launch is not known:
// the fetch failed, or a create was in flight when the drain was applied.
const drainLaunchUnknown = "unknown"

// lentReportUnknown is lent_report_id of a hotel the fail-closed check made
// lent: no REPORT_ID was recorded yet. Reclaim waits for a real one.
const lentReportUnknown = "unknown"

// lendsFile keeps the lend state of hotels from the config file.
const lendsFile = "hotel-lends.json"

type lendEntry struct {
	LentFrom     string `json:"lent_from"`
	LentReportID string `json:"lent_report_id"`
	// DrainLaunchID: hotelConfig.DrainLaunchID. A file written by the earlier
	// per-room tracking may also have lent_rooms_pending; it is ignored.
	DrainLaunchID string `json:"drain_launch_id,omitempty"`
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

// drainLaunchID is the REPORT_ID the reclaim compares with (see the top of
// this file): "" when no drain has been set on the lent hotel.
func (h *hotel) drainLaunchID() string {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	return h.cfg.DrainLaunchID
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
func (b *broker) launchReportID(ctx context.Context, h *hotel) (string, *apiErr) {
	res, err := b.checkAttestation(ctx, h)
	var fe attestFetchErr
	switch {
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
	anchor   string // reclaim: the drain_launch_id the check compared against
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
		c.anchor = h.drainLaunchID()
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
	if c.reclaim {
		if e := c.anchorErr(h, h.cfgDrain()); e != nil {
			return c, e
		}
	}
	id, e := b.launchReportID(ctx, h)
	if e != nil {
		return c, e
	}
	if c.reclaim && id == c.anchor {
		return c, &apiErr{409, "reseal_required", "hotel " + h.cfg.ID + " runs the SNP launch it was drained in (REPORT_ID " + short(id) +
			"); destroy and relaunch the sealed machine, then reclaim"}
	}
	if c.reclaim && id == c.lentID {
		return c, &apiErr{409, "reseal_required", "hotel " + h.cfg.ID + " runs the SNP launch it was lent with (REPORT_ID " + short(id) +
			"); destroy and relaunch the sealed machine, then reclaim"}
	}
	c.reportID = id
	return c, nil
}

// anchorErr refuses a reclaim whose drain is not anchored: the hotel is not
// drained, or no launch was recorded when it was (anchor is the
// drain_launch_id read, drained the hotel's own drain).
func (c lendChange) anchorErr(h *hotel, drained bool) *apiErr {
	switch {
	case !drained:
		return &apiErr{409, "drain_required", "hotel " + h.cfg.ID + " is not drained: PATCH drain=true, wait until its rooms are gone, " +
			"destroy and relaunch the sealed machine, then reclaim"}
	case c.anchor == "" || c.anchor == drainLaunchUnknown:
		return &apiErr{409, "drain_required", "hotel " + h.cfg.ID + " has no recorded launch for its drain (it was set before this check, " +
			"or the attestation fetch failed, or a create was in flight); PATCH drain=true again with no create in flight, then relaunch and reclaim"}
	}
	return nil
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
		if h.cfg.LentFrom == "" || h.cfg.LentReportID != c.lentID || h.cfg.DrainLaunchID != c.anchor || !h.cfg.Drain {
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
		h.cfg.DrainLaunchID = ""      // a drain before the lend anchors nothing: rooms before it were the owner's
		h.cfg.ReservationGeneration++ // reserved_for changed (reservations.go, AB#982); the ref stays the owner's
		log.Printf("hotel %s lent from %s (REPORT_ID %s)", h.cfg.ID, c.owner, short(c.reportID))
		return nil
	}
	log.Printf("hotel %s reclaimed for %s (REPORT_ID %s, lent with %s)", h.cfg.ID, c.owner, short(c.reportID), short(c.lentID))
	h.cfg.LentFrom, h.cfg.LentReportID, h.cfg.ReservedFor, h.cfg.PinOnly = "", "", c.owner, false
	h.cfg.DrainLaunchID = ""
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
		h.cfg.DrainLaunchID = ""
		h.cfg.ReservationGeneration++ // reserved_for changed (reservations.go, AB#982)
	}
	h.cfgMu.Unlock()
	if changed {
		log.Printf("FAIL CLOSED: hotel %s is reserved_for %s but lists %d rooms of other guests; it is now lent from %s "+
			"(%s gets 403 hotel_lent). To give it back: drain, re-seal, reclaim", h.cfg.ID, owner, n, owner, owner)
	}
	return changed
}

// fillLentBaseline records the running launch's REPORT_ID for a hotel the
// fail-closed check made lent. A launch seen after that check is the one
// pool rooms ran in, or a later one; either way reclaim needs a newer one.
func (b *broker) fillLentBaseline(ctx context.Context, h *hotel, healthOK bool) {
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
	b.mu.Lock()
	h.cfgMu.Lock()
	set := h.cfg.LentReportID == lentReportUnknown
	if set {
		h.cfg.LentReportID = id
	}
	h.cfgMu.Unlock()
	b.mu.Unlock()
	if set {
		log.Printf("hotel %s: lent baseline REPORT_ID %s recorded", h.cfg.ID, short(id))
		b.saveLendStateLogged(h)
	}
}

// uncertainStartsLocked counts what may still start a room on h after a
// fetch: creates and queued creates, calls that can start one (a probe holds
// a claim), creates whose outcome is unknown (a lost reply, a record not yet
// reaped) and, until their create deadline, lost creates a proxy may still
// forward (noteLostCreate). Caller holds b.mu.
func (h *hotel) uncertainStartsLocked() int {
	n := h.creating + h.queued + h.claims + h.lostPending + len(h.unreaped)
	if time.Now().UnixNano() < h.lostCreateUntil.Load() {
		n++
	}
	return n
}

// restartCreateWindow is how long a new hotel object (a broker start, a
// join) may still have a create in flight that the broker no longer knows.
// A variable so tests can shorten it.
var restartCreateWindow = func() time.Duration { return hotelCreateTimeout + lostMargin }

// noteLostCreate records that a create sent to h (any POST /v1/sandboxes,
// from doHeadersMax) got no usable answer, so the hotel may still start its
// room until t. It keeps the drain anchor
// unknown (a hotel that is not pin_only forgets the request after an empty
// list). Never shortens.
func (h *hotel) noteLostCreate(t time.Time) {
	n := t.UnixNano()
	for {
		cur := h.lostCreateUntil.Load()
		if cur >= n || h.lostCreateUntil.CompareAndSwap(cur, n) {
			return
		}
	}
}

// setDrainAnchorLocked moves h's drain_launch_id after a PATCH set its fields.
// old is the config before the PATCH. It reports whether the caller must now
// fetch the launch (anchorDrain). Caller holds b.mu and h.cfgMu (write).
//
//   - not lent, or the PATCH un-drains: no anchor.
//   - drain=true on a lent hotel already drained with a known anchor: the
//     drain has held since, the anchor stays.
//   - else the anchor is "unknown" until anchorDrain records the launch, and
//     stays so when a create or call (h.claims: a probe can start a room) is in flight now: it was admitted before the
//     drain and may still start its room after the fetch.
func (h *hotel) setDrainAnchorLocked(old hotelConfig, drain *bool) (fetch bool) {
	switch {
	case h.cfg.LentFrom == "" || !h.cfg.Drain:
		h.cfg.DrainLaunchID = ""
		return false
	case drain == nil:
		return false
	case old.Drain && old.LentFrom != "" && old.DrainLaunchID != "" && old.DrainLaunchID != drainLaunchUnknown:
		return false
	}
	h.cfg.DrainLaunchID = drainLaunchUnknown
	if n := h.uncertainStartsLocked(); n > 0 {
		log.Printf("hotel %s: drain set with %d creates or calls in flight; its launch is not recorded: set drain again when they have ended", h.cfg.ID, n)
		return false
	}
	return true
}

// anchorDrain fetches h's attestation now, after the drain was applied, and
// records its REPORT_ID as drain_launch_id on disk. No room can start on the
// hotel since the drain, so no launch after this one ever holds a pool room.
// A fetch that fails leaves "unknown" and no error: the drain stands and the
// reclaim refuses until drain is set again. An error means the id could not be
// saved; it is then "unknown" in memory too. Caller holds hotelsMutationMu
// and no other lock.
func (b *broker) anchorDrain(ctx context.Context, h *hotel) error {
	id, e := b.launchReportID(ctx, h)
	if e != nil {
		log.Printf("hotel %s: drain_launch_id not recorded: %s (%s); set drain again", h.cfg.ID, e.code, e.msg)
		return nil
	}
	b.mu.Lock()
	h.cfgMu.Lock()
	if h.cfg.LentFrom == "" || !h.cfg.Drain || h.cfg.DrainLaunchID != drainLaunchUnknown || h.uncertainStartsLocked() > 0 {
		h.cfgMu.Unlock()
		b.mu.Unlock()
		return nil // changed meanwhile: the anchor stays unknown
	}
	h.cfg.DrainLaunchID = id
	h.cfgMu.Unlock()
	var rtSnap []hotelConfig
	var lendsSnap map[string]lendEntry
	if h.runtime {
		rtSnap = b.snapshotRuntimeHotelsLocked()
	} else {
		lendsSnap = b.snapshotConfigLendsLocked()
	}
	b.mu.Unlock()
	var err error
	if h.runtime {
		err = b.writeRuntimeHotels(rtSnap)
	} else {
		err = b.writeConfigLends(lendsSnap)
	}
	if err != nil {
		b.mu.Lock()
		h.cfgMu.Lock()
		h.cfg.DrainLaunchID = drainLaunchUnknown
		h.cfgMu.Unlock()
		b.mu.Unlock()
		return err
	}
	log.Printf("hotel %s (lent from %s): drained in launch %s; reclaim needs another one", h.cfg.ID, h.lentFrom(), short(id))
	return nil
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

// saveLendStateLogged snapshots under b.mu and writes lend + reservation state
// outside b.mu (under hotelsMutationMu) for the sync loop, which holds no lock
// and has no caller to answer.
func (b *broker) saveLendStateLogged(h *hotel) {
	b.hotelsMutationMu.Lock()
	defer b.hotelsMutationMu.Unlock()
	b.mu.Lock()
	var rtSnap []hotelConfig
	var lendsSnap map[string]lendEntry
	if h.runtime {
		rtSnap = b.snapshotRuntimeHotelsLocked()
	} else {
		lendsSnap = b.snapshotConfigLendsLocked()
	}
	// The fail-closed check bumped the generation: a config file hotel keeps
	// it in the reservations file (reservations.go, AB#982).
	var resSnap map[string]reservationRecord
	if !h.runtime && b.cfg.StateDir != "" && b.noteConfigReservationLocked(h) {
		resSnap = b.snapshotConfigReservationsLocked()
	}
	b.mu.Unlock()
	var err error
	if h.runtime {
		err = b.writeRuntimeHotels(rtSnap)
	} else {
		err = b.writeConfigLends(lendsSnap)
	}
	var rerr error
	if resSnap != nil {
		rerr = b.writeConfigReservations(resSnap)
	}
	if err != nil {
		log.Printf("LEND STATE NOT SAVED: hotel %s: %v; a restart would lose it", h.cfg.ID, err)
	}
	if rerr != nil {
		log.Printf("hotel %s: %s not saved: %v; a restart would lose the generation bump", h.cfg.ID, reservationsFile, rerr)
	}
}

// snapshotConfigLendsLocked copies the lent hotels from the config file so
// marshalling and disk write can run outside b.mu. Caller holds b.mu.
func (b *broker) snapshotConfigLendsLocked() map[string]lendEntry {
	out := make(map[string]lendEntry, len(b.lendsOnDisk))
	for id, e := range b.lendsOnDisk {
		out[id] = e
	}
	for _, h := range b.hotelList() {
		if h.runtime {
			continue
		}
		if l := h.lentFrom(); l != "" {
			out[h.cfg.ID] = lendEntry{LentFrom: l, LentReportID: h.lentReportID(), DrainLaunchID: h.drainLaunchID()}
		}
	}
	return out
}

// writeConfigLends writes state_dir/hotel-lends.json. Caller holds
// hotelsMutationMu and should not hold b.mu.
func (b *broker) writeConfigLends(out map[string]lendEntry) error {
	if b.cfg.StateDir == "" {
		return errors.New("no state_dir")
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

// saveConfigLendsLocked writes state_dir/hotel-lends.json: the lent hotels
// from the config file, and the entries of hotels not in the config now.
// Callers hold b.mu and hotelsMutationMu.
func (b *broker) saveConfigLendsLocked() error {
	return b.writeConfigLends(b.snapshotConfigLendsLocked())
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
	cleared := false
	var clearedHotels []*hotel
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
		h.cfg.DrainLaunchID = e.DrainLaunchID
		// An anchor stands only with a drain a PATCH saved (hotel-drains.json,
		// loaded before this): a drain from the config file, or one lost with
		// that record, says nothing about the time since the anchor.
		if rec, ok := b.drains[id]; e.DrainLaunchID != "" && !(ok && rec.Drain && h.cfg.Drain) {
			log.Printf("hotel %s: drain_launch_id dropped: no saved drain backs it; drain it again before the reclaim", id)
			h.cfg.DrainLaunchID = ""
			cleared = true
			clearedHotels = append(clearedHotels, h)
		}
	}
	if cleared {
		if err := b.saveConfigLendsLocked(); err != nil {
			// The stale anchor stays on disk. Keep every such hotel drained
			// until a write works: it must not reopen on a record a later
			// restart could trust again.
			log.Printf("%s not rewritten: %v; hotels with a dropped anchor stay drained", lendsFile, err)
			for _, h := range clearedHotels {
				h.cfg.Drain = true
			}
		}
	}
	return nil
}
