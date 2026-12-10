package main

// Claimed rooms: one mapping from the physical room to the customer's run
// (AB#894 phase 2 PR 4; design 8.1).
//
// A ready room is made by the pool guest and keeps that guest's hotel labels
// for its whole life: a claim changes only its lifetime at the hotel (design
// 5). Once a claim wins it, the broker's record is the customer's: rm.guest,
// the client id and the run are the customer's, and every path that finds
// rooms by their hotel labels or meters them by their physical id goes
// through the mapping. rm.id stays the physical <hotel>.<hotel room id>,
// because every hotel call needs it. A room with no mapping (every room until
// a person turns claims on) takes exactly the path it took before.

import (
	"context"
	"encoding/json"
	"log"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// roomMapping is a claimed room's customer run. It is set once, under b.mu,
// and never changed in place: a later change replaces the pointer.
type roomMapping struct {
	run            string            // the run id: the winning attempt's id (newUUID, no ".")
	customerLabels map[string]string // the create's labels as the customer sent them
	wonAt          time.Time         // the win: the room's customer-facing creation time
	vcpu, memGiB   int64             // the run's size, from the claim
	// The billing deadline's start (design 8.5, claims_deadline.go): the
	// latest durable grant (the claim's own lifetime from the won, or a later
	// granted record) and its lifetime, and the first confirmed hotel expiry
	// (the claim answer's expires_at; zero: none, no permission to bill).
	grant    time.Time
	lifetime int
	expires  time.Time
}

// runID is the run the usage meter records rm under: a claimed room's
// customer run, else its physical id, as before.
func (rm *room) runID() string {
	if rm.revoke != nil {
		return rm.id + ".cleanup" // revoked: later sightings are the cleanup's (claims_revoke.go)
	}
	if rm.mapping != nil {
		return rm.mapping.run
	}
	if rm.periodRun != "" {
		return rm.periodRun // once claimed, the pool's again (poolPeriodLocked)
	}
	return rm.id
}

// poolPeriodRun is the run id of a period that began at began in which the
// room physical, once claimed, is the pool's again: <hotel>.<room>:<unix ms>.
// It has a ".", so it is never a claim run (usageClaimRun) and the journal
// hold never keeps it. The coordinator's decision A named the shape
// <hotel>.<room>@<unix ms>; the API's importer refuses a run id with an "@"
// (polariscomputer polaris/services/cathedral_direct_meter.py, _RUN:
// letters, digits and "._:-" only), so the separator here is ":".
// TestPoolPeriodRunShape pins the shape against that rule.
func poolPeriodRun(physical string, began time.Time) string {
	return physical + ":" + strconv.FormatInt(began.UnixMilli(), 10)
}

// poolPeriodLocked gives rm its own run for a period in which it is the
// pool's again after a claim (decision A). After a win the room's physical
// run <hotel>.<room> has its ended reading, and the meter writes nothing more
// under an ended id (usageMeter.seenLocked), so without this the period is
// recorded nowhere, and once the ended id is forgotten the same id would
// start a second run. The period is a pool run: pool guest, never billable.
// It ends by absence when the room is mapped back (mapRoomLocked clears it)
// or is gone. named: the claim journal names this room and it was not mapped
// (set aside). Without that, the meter's ended physical run is the sign (the
// gap before a late open, when the journal is not read yet). A room never
// claimed has neither and keeps its physical run. Caller holds b.mu.
func (b *broker) poolPeriodLocked(rm *room, named bool, at time.Time) {
	if rm.mapping != nil || rm.guest != poolGuestID || rm.periodRun != "" {
		return
	}
	if named || b.usageMeter.runEnded(rm.id) {
		rm.periodRun = poolPeriodRun(rm.id, at)
	}
}

// viewLabels is the labels rm shows its guest and is matched against label
// filters by: a claimed room's customer labels, else the hotel's.
func (rm *room) viewLabels() map[string]string {
	if rm.mapping != nil {
		return rm.mapping.customerLabels
	}
	return rm.labels
}

// labelsMatch reports whether labels hold every filter as the hotel reads
// them (cathedral/sandbox_provider.py _parse_label_filters): "k=v" wants k
// with the value v, a bare "k" wants k with the empty value, and a key given
// twice takes its last value (parseLabelFilters, the same reading the broker
// gives ordinary rooms).
func labelsMatch(labels map[string]string, filters []string) bool {
	for k, v := range parseLabelFilters(filters) {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// mapRoomLocked makes rm, a pool room on h, guest's room under m: the
// customer's guest, client id (the run id), creation time (the win) and run,
// recorded under the customer for receipts and attestation after the room
// leaves the room map, and out of the pool's records. The win (PR 6) and the
// restart (replayClaims) both come here. Caller holds b.mu.
func (b *broker) mapRoomLocked(h *hotel, rm *room, guest string, m roomMapping) {
	if rm.uuid != "" && b.byUUID[rm.uuid] == rm {
		delete(b.byUUID, rm.uuid)
	}
	labels := make(map[string]string, len(m.customerLabels))
	for k, v := range m.customerLabels {
		labels[k] = v
	}
	m.customerLabels = labels
	rm.guest, rm.uuid, rm.born, rm.mapping = guest, m.run, m.wonAt, &m
	rm.bill = newClaimBilling(&m)
	b.billingDeadlineLocked(rm) // before the run's first sighting
	// Mapped back: the pool period, if it had one, ends by absence.
	rm.periodRun = ""
	delete(b.savedUUIDs, rm.id) // the journal's client id wins over client-state.json
	delete(b.savedUUIDGuests, rm.id)
	b.byUUID[rm.uuid] = rm
	b.markDirty()
	b.rememberGuestRoom(guest, h.cfg.ID, rm.hid)
	if b.pool != nil {
		delete(b.pool.hotel(h.cfg.ID).rooms, rm.hid)
	}
}

// claimMapping is one mapping the journal holds: a claimed room's customer
// and run, under the broker room id named in its won record.
type claimMapping struct {
	bid, guest string
	m          roomMapping
}

// replayClaims reads the journal once, before any sync (it runs inside
// loadBroker, or under b.mu when a late open succeeds), and rebuilds the claim
// state (claim_recovery.go). From a complete journal: the mapping of every
// won whose run has no later cancel or removed, the effective outcome of
// every key, and the pool rooms trusted history proves no customer's. From
// an incomplete one: no mapping, 409 request_outcome_unknown for every key a
// readable record names, and every room such a record names set aside. A won
// that does not parse, or two runs naming one room, maps nothing: such a room
// stays the pool's and its rules set it aside (never billed, never handed
// out, never deleted). The journal replays only once.
func (p *readyRooms) replayClaims() {
	p.replayed = true
	if p.journal == nil {
		return
	}
	h := newClaimHistory(p.journalState == "complete")
	if err := p.journal.replay(h.add); err != nil {
		log.Printf("ready rooms: claim journal replay: %v; no room is mapped", err)
		return
	}
	h.finish()
	if h.trusted {
		p.mappings = h.mappings()
		p.replayRevocations(h)
	}
	p.cleanups, p.setAside = h.cleanups, h.setAside
	p.installOutcomes(h.outcomes)
}

// revokedLive is a revocation whose room is not removed yet, from the
// journal: the broker holds the room revoked again (installRevocationsLocked).
type revokedLive struct {
	cm  claimMapping
	rec *claimRevokedRecord
}

// replayRevocations takes the revocations of a trusted history (design 4,
// "Revocations replay before the first sync"): every one is kept by broker
// room id for the exec poll and a repeated delete; one whose room is not
// removed keeps its mapping out of the adoptions and is installed revoked.
func (p *readyRooms) replayRevocations(h *claimHistory) {
	p.revocations = map[string]*revokedRoom{}
	p.revokedLive = nil
	for run, v := range h.revoked {
		cm, mapped := h.byRun[run]
		bid, guest := v.Room, v.Guest
		if mapped {
			bid, guest = cm.bid, cm.guest
		}
		if bid == "" {
			continue
		}
		p.revocations[bid] = &revokedRoom{guest: guest, run: run, at: time.UnixMilli(v.RevokedAt), removed: h.removed[run]}
		if mapped && !h.removed[run] {
			if got, ok := p.mappings[bid]; ok && got.m.run == run {
				delete(p.mappings, bid)
			}
			p.revokedLive = append(p.revokedLive, revokedLive{cm: cm, rec: v})
		}
	}
}

// installRevocationsLocked holds every revoked room the journal names and
// no 404 released, before the first sync: in its hotel's room map as the
// customer's revoked room (the fence, a repeated delete, its cap slot), its
// customer run ended at end_at if the meter still holds it open (the cutoff
// across a crash), and its cleanup worker started. The hotel hides a room it
// accepted the delete of, so no list would bring it back. A revocation whose
// hotel is not in the set stays in revokedLive: a hotel that joined at
// runtime is added only after the first call (loadRuntimeHotels), or joins
// again later, and replayRevocations already took its mapping out, so this
// entry is the room's only obligation. loadRuntimeHotels and a join call this
// again before the hotel's first sync (hotels.go). Caller holds b.mu or is
// the only goroutine (loadBroker).
func (b *broker) installRevocationsLocked() {
	p := b.pool
	if p == nil {
		return
	}
	live := p.revokedLive
	p.revokedLive = nil
	now := time.Now()
	for _, l := range live {
		hotelID, hid, _ := cutRoomID(l.cm.bid)
		h := b.hotelByID(hotelID)
		if h == nil {
			log.Printf("ready rooms: revoked room %s: hotel %s is not in the hotel set; its obligation waits for it", l.cm.bid, hotelID)
			p.revokedLive = append(p.revokedLive, l)
			continue
		}
		rm := h.rooms[hid]
		if rm == nil {
			rm = &room{hid: hid, id: l.cm.bid, h: h, state: stDeleting, since: now, born: l.cm.m.wonAt, slot: -1}
			h.rooms[hid] = rm
		}
		m := l.cm.m
		if rm.uuid != "" && b.byUUID[rm.uuid] == rm {
			delete(b.byUUID, rm.uuid) // adopted as the pool's before a late open
		}
		delete(p.hotel(hotelID).rooms, hid)
		rm.guest, rm.uuid, rm.mapping, rm.deleteSent, rm.periodRun = l.cm.guest, m.run, &m, true, ""
		if rm.state == stRunning {
			rm.state = stDeleting
		}
		at := time.UnixMilli(l.rec.RevokedAt)
		if rm.vanished.IsZero() {
			rm.vanished = at
		}
		b.byUUID[m.run] = rm
		accepted := l.rec.HotelAccepted != nil && *l.rec.HotelAccepted
		rm.revoke = &roomRevoke{at: at, since: now, wake: make(chan struct{}, 1), accepted: accepted, durable: true, ended: true}
		end := at
		if l.rec.EndAt > 0 {
			end = time.UnixMilli(l.rec.EndAt)
		}
		b.usageMeter.end(m.run, end, false) // a no-op once ended before the crash
		rv := rm.revoke
		rv.worker = true
		stop := p.stopCh()
		go b.revokeWorker(rm, rv, stop, currentRevokeBounds())
	}
}

// adoptMappedLocked maps a pool-labelled room the sync adopts after a
// restart to the customer its journal mapping names (design 2.6 step 3). It
// maps only while the usage meter holds that run open: for a run with an
// ended reading the meter writes nothing more (usageMeter.seenLocked), and
// one it does not know would start a second record of a run already
// answered, so either way the room stays the pool's, set aside by its rules,
// and is never handed back. The customer keeps the end of its run
// (endSetAsideClaimLocked). It reports whether it mapped rm. Caller holds
// b.mu.
func (b *broker) adoptMappedLocked(h *hotel, rm *room) bool {
	p := b.pool
	if p == nil || rm.guest != poolGuestID {
		return false
	}
	cm, ok := p.mappings[rm.id]
	if !ok {
		return false
	}
	delete(p.mappings, rm.id) // decided once
	if b.guests[cm.guest] == nil || !b.usageMeter.runOpen(cm.m.run) {
		log.Printf("ready rooms: room %s: its claim run %s is not open in the usage meter (or guest %s is gone); the room stays set aside", rm.id, cm.m.run, cm.guest)
		b.endSetAsideClaimLocked(h, rm, cm)
		b.poolPeriodLocked(rm, true, time.Now()) // set aside: the period sits on its own run
		// The state file names the claim run as this room's client id (the
		// mapping made it so). The room is the pool's again: register must
		// give it an id of its own, never the customer's.
		if b.savedUUIDs[rm.id] == cm.m.run {
			delete(b.savedUUIDs, rm.id)
		}
		return false
	}
	b.mapRoomLocked(h, rm, cm.guest, cm.m)
	return true
}

// endSetAsideClaimLocked writes, for the customer of a claimed room set aside
// at a restart because the meter had already ended its run (a delete answered
// just before the restart while the hotel still listed the room), the end
// record a delete of that room writes once the hotel lets it go: keyed the
// same (the broker room id, the run as client id, the customer's guest), so
// its GET answers 410 sandbox_gone and its usage view counts the run's hours
// (addClaimedUsage). The record holds only the customer's mapping, nothing of
// the pool's room. created_at is the win; gone_at is the meter's end of the
// run, the end the bill holds; the reason is unknown, because the meter keeps
// when a run ended, not why.
//
// No record when the guest is gone, nor when the meter holds no end of the
// run. The meter remembers an end for usageEndedKeep, the span endedKeep
// keeps a record, so a record for an end it has forgotten would be past its
// keep at once; a run it never ended has no end time the broker can state,
// and any time put in its place would show hours the bill does not hold.
// The customer's GET then stays 404, as before. Caller holds b.mu.
func (b *broker) endSetAsideClaimLocked(h *hotel, rm *room, cm claimMapping) {
	if b.guests[cm.guest] == nil {
		return
	}
	gone, ok := b.usageMeter.runEndedAt(cm.m.run)
	if !ok {
		return
	}
	// A record the customer already holds for this run (the room was let go
	// and is listed again) keeps its reason, and the live stream sends no
	// second room_gone.
	if ge := b.ended[cm.guest]; ge != nil {
		if old := ge.byID[rm.id]; old != nil && old.UUID == cm.m.run {
			return
		}
	}
	won := cm.m.wonAt.UTC()
	b.addEnded(&endRecord{ID: rm.id, UUID: cm.m.run, Guest: cm.guest, Hotel: h.cfg.ID, CreatedAt: &won, GoneAt: gone.UTC(), Reason: endUnknown,
		Claim: &endClaim{Labels: cm.m.customerLabels, VCPU: cm.m.vcpu, MemoryGiB: cm.m.memGiB}})
}

// usageClaimRun reports whether run is a claim run's id rather than a room's
// physical id. A claim run is the winning attempt's id, made by newUUID: 32
// hex digits and four hyphens, never a ".". Every other run the meter knows
// is a broker room id, <hotel>.<hotel room id> (usageSightingOf), which
// always has one. TestUsageClaimRunShapes pins both shapes.
func usageClaimRun(run string) bool {
	return run != "" && !strings.Contains(run, ".")
}

// endClaim is what an end record keeps of a claimed room for the guest's
// usage view once the room is gone.
type endClaim struct {
	Labels    map[string]string `json:"labels"`
	VCPU      int64             `json:"vcpu"`
	MemoryGiB int64             `json:"memory_gib"`
}

// claimedView puts a claimed room's customer labels and win time into its
// hotel document (the hotel keeps the pool's labels and the pool room's
// creation time). A room with no mapping is left as it is. The caller does
// not hold b.mu.
func (b *broker) claimedView(doc map[string]any, rm *room) {
	b.mu.Lock()
	m := rm.mapping
	b.mu.Unlock()
	if m == nil {
		return
	}
	labels := make(map[string]any, len(m.customerLabels))
	for k, v := range m.customerLabels {
		labels[k] = v
	}
	doc["labels"] = labels
	doc["created_at"] = m.wonAt.UTC().Format(time.RFC3339Nano)
}

// customerFilters is a guest's label filters without the broker's own guest
// label filter, which every room of the guest meets by definition (a claimed
// room's customer labels do not carry it).
func customerFilters(g *guestState, q url.Values) []string {
	var out []string
	for _, f := range q["label"] {
		if f != guestLabel+"="+g.cfg.ID {
			out = append(out, f)
		}
	}
	return out
}

// claimedRoomDocs is g's claimed rooms as their hotels document them, by
// hotel id (ids are the hotel's), with the customer's labels and the win
// time put in (claimedView): one pool-guest label list per hotel that holds
// such a room, kept to g's claimed rooms whose customer labels hold every
// label filter of q; q's other fields pass to the hotel. Nothing is asked
// when g has no claimed room, so a guest without one sees exactly today's
// answers. errs: hotels whose list failed. The caller does not hold b.mu.
func (b *broker) claimedRoomDocs(ctx context.Context, g *guestState, q url.Values) (map[string][]map[string]any, map[string]string) {
	filters := customerFilters(g, q)
	want := map[*hotel]map[string]*room{}
	b.mu.Lock()
	for _, h := range b.hotelList() {
		for hid, rm := range h.rooms {
			if rm.mapping != nil && rm.revoke == nil && rm.guest == g.cfg.ID && labelsMatch(rm.mapping.customerLabels, filters) {
				if want[h] == nil {
					want[h] = map[string]*room{}
				}
				want[h][hid] = rm
			}
		}
	}
	b.mu.Unlock()
	if len(want) == 0 {
		return nil, nil
	}
	pq := url.Values{}
	for k, v := range q {
		if k != "label" {
			pq[k] = v
		}
	}
	pq.Set("label", guestLabel+"="+poolGuestID)
	out := map[string][]map[string]any{}
	errs := map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for h, rooms := range want {
		if !g.limitsAllow(b, h.cfg.ID) {
			continue
		}
		wg.Add(1)
		go func(h *hotel, rooms map[string]*room) {
			defer wg.Done()
			status, _, body, err := h.do(ctx, "GET", "/v1/sandboxes", pq, nil, 30*time.Second)
			var doc struct {
				Sandboxes []map[string]any `json:"sandboxes"`
			}
			if err != nil || status != 200 || json.Unmarshal(body, &doc) != nil {
				mu.Lock()
				errs[h.cfg.ID] = "unavailable"
				mu.Unlock()
				return
			}
			var list []map[string]any
			for _, s := range doc.Sandboxes {
				id, _ := s["id"].(string)
				if rm := rooms[id]; rm != nil {
					b.claimedView(s, rm)
					list = append(list, s)
				}
			}
			mu.Lock()
			out[h.cfg.ID] = list
			mu.Unlock()
		}(h, rooms)
	}
	wg.Wait()
	return out, errs
}

// addClaimedUsage adds g's claimed rooms to its usage parts, by hotel. The
// hotel counts a room's hours from its own creation, which for a claimed room
// is the pool room's, so the broker counts these from the win: a room still
// in the room map up to now (or to when it was marked gone), an ended one
// from its end record while that record is kept. It is a view, not the bill:
// the usage meter is the bill. Groups follow the hotel's rule: group_by
// label.<key> (default label.job), "unlabelled" without that label. A part
// that is an error is left as it is. The caller does not hold b.mu.
func (b *broker) addClaimedUsage(parts map[string]any, g *guestState, q url.Values) {
	key := "job"
	if gb := q.Get("group_by"); gb != "" {
		if _, k, ok := strings.Cut(gb, "label."); ok {
			key = k
		} else {
			key = gb
		}
	}
	filters := customerFilters(g, q)
	type use struct {
		hotel        string
		labels       map[string]string
		vcpu, memGiB int64
		seconds      float64
	}
	var uses []use
	now := time.Now()
	live := map[string]bool{}
	b.mu.Lock()
	for _, h := range b.hotelList() {
		for _, rm := range h.rooms {
			m := rm.mapping
			if m == nil || rm.guest != g.cfg.ID {
				continue
			}
			end := now
			if !rm.vanished.IsZero() {
				end = rm.vanished
			}
			if rm.revoke != nil {
				end = rm.revoke.at // the revoke cut its run (claims_revoke.go)
			}
			live[rm.uuid] = true
			uses = append(uses, use{h.cfg.ID, m.customerLabels, m.vcpu, m.memGiB, end.Sub(m.wonAt).Seconds()})
		}
	}
	if ge := b.ended[g.cfg.ID]; ge != nil {
		for _, rec := range ge.order {
			if rec.Claim != nil && rec.CreatedAt != nil && !live[rec.UUID] {
				uses = append(uses, use{rec.Hotel, rec.Claim.Labels, rec.Claim.VCPU, rec.Claim.MemoryGiB, rec.GoneAt.Sub(*rec.CreatedAt).Seconds()})
			}
		}
	}
	b.mu.Unlock()
	for _, u := range uses {
		part, _ := parts[u.hotel].(map[string]any)
		groups, _ := part["groups"].(map[string]any)
		if groups == nil || !labelsMatch(u.labels, filters) {
			continue
		}
		name := u.labels[key]
		if name == "" {
			name = "unlabelled"
		}
		gr, _ := groups[name].(map[string]any)
		if gr == nil {
			gr = map[string]any{}
			groups[name] = gr
		}
		hours := max(u.seconds, 0) / 3600
		for k, add := range map[string]float64{"sandbox_hours": hours, "vcpu_hours": hours * float64(u.vcpu), "gib_hours": hours * float64(u.memGiB)} {
			v, _ := gr[k].(float64)
			gr[k] = v + add
		}
	}
}

// revokeClaimedRooms revokes, one by one, g's claimed rooms whose customer
// labels hold every filter: a bulk delete by label (handleBulkDelete) never
// reaches them at the hotel, where they carry the pool's labels. A room
// already revoked and not yet removed matches again and is answered as a
// repeated delete. claimed: each one's state by its client id (the compat
// id for a compat client, else the broker id): deleted, deleting or
// not_recorded (design 4's table); notRecorded: one was not recorded. The
// caller does not hold b.mu.
func (b *broker) revokeClaimedRooms(g *guestState, filters []string, compat bool) (claimed map[string]string, notRecorded bool) {
	type target struct {
		rm *room
		id string // the client's id of the room
	}
	var targets []target
	b.mu.Lock()
	for _, h := range b.hotelList() {
		for _, rm := range h.rooms {
			if rm.mapping != nil && rm.guest == g.cfg.ID && labelsMatch(rm.mapping.customerLabels, filters) {
				id := rm.id
				if compat {
					id = rm.mapping.run
				}
				targets = append(targets, target{rm, id})
			}
		}
	}
	b.mu.Unlock()
	if len(targets) == 0 {
		return nil, false
	}
	claimed = map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, tg := range targets {
		wg.Add(1)
		go func(tg target) {
			defer wg.Done()
			res := b.revokeClaimed(tg.rm, nil)
			mu.Lock()
			claimed[tg.id] = bulkClaimedState(res)
			notRecorded = notRecorded || !res.durable
			mu.Unlock()
		}(tg)
	}
	wg.Wait()
	return claimed, notRecorded
}

// mapLateLocked maps, in place, the claimed rooms the syncs adopted as the
// pool's while the claim journal could not be read (the late open): each
// pool-labelled room in a room map that the replay names, under the same rule
// as an adoption (adoptMappedLocked: only while the meter holds its run open;
// a run held by the meter during the gap, usageMeter.holdClaimRuns, is still
// open). Rooms not adopted yet are mapped when they are. Caller holds b.mu.
func (b *broker) mapLateLocked() {
	for _, h := range b.hotelList() {
		for _, rm := range h.rooms {
			if rm.guest == poolGuestID {
				b.adoptMappedLocked(h, rm)
			}
		}
	}
}
