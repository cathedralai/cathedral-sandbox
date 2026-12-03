package main

// Recovery for claims (AB#894 phase 2 PR 5, items 4 to 6; design 2.1, 2.6).
//
// One pass over the claim journal, before any sync and before the listener
// (replayClaims, inside loadBroker), rebuilds the claim state from history:
//
//   - Trusted history. On a complete journal every record is trusted. On an
//     incomplete one no record is: the journal yields only the readable
//     prefix of its chain (claims_journal.go), and whatever a record's later
//     cancel, outcome, revoked or granted said may be in the part that was
//     lost. Design 2.6 step 2 trusts a record only when every segment from it
//     to the acknowledged head is intact; a readable record of an incomplete
//     journal never is, because the journal stops yielding at the first loss.
//   - The effective outcome per request key (design 2.6, the same-key rule):
//     the won as later records left it. A trusted won replays its 201, a later
//     revoked carrying a 409 replays that 409, a trusted outcome replays
//     itself, and a later cancel leaves the key with no claim outcome (its
//     client got 503 sold_out, which no cache keeps). A key named by a
//     readable record of an incomplete journal gets one fixed answer, 409
//     request_outcome_unknown, never a 201. A key the journal does not name
//     falls to today's replay cache, as today.
//   - Ownership: mappings come from trusted wons only (claims_state.go).
//   - Positive evidence that a pool room is no customer's, from trusted
//     records only: a trusted won naming it as a superseded, abandoned or
//     failed attempt of its request, a trusted cancel of the claim that won
//     it, or a trusted abandoned naming it. Such a room is deleted by the pool
//     manager once its hotel has listed once (poolPlan). A room a live won
//     names as its winner is never one.
//   - Set aside: every pool room a readable record of an incomplete journal
//     names. The pool manager quarantines it at once: kept, never billable,
//     routable, listed or deleted, counted in its hotel's pool bound, ending
//     at its hotel expiry. A pool room no record names at all goes through
//     the receipts read (pool.go): set aside unless its receipts show only the
//     pool create.
//
// Recovery never writes a won it did not see, and nothing here writes to the
// journal or to the claims directory.
//
// Journal replacement: claims_replace.go.

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

// claimUnknownMessage is the text of the 409 request_outcome_unknown (design
// 2.6).
const claimUnknownMessage = "the broker cannot confirm what happened to this create after a restart; it is not billed any further; send the create again with a new Idempotency-Key"

// compatCreatePath is the compat create's route, part of its replay key.
const compatCreatePath = "/v1/sandboxes"

// claimReplayKey is the replay key (compatIdemRun's) of a create by guest
// with Idempotency-Key requestKey.
func claimReplayKey(guest, requestKey string) string {
	return guest + "|" + compatCreatePath + "|" + requestKey
}

// claimAnswerRecord is an answer as a claim record carries it: the status,
// the exact body bytes (base64 in JSON) and every X-Room-* header and the
// placement tier.
type claimAnswerRecord struct {
	Status  int                 `json:"status"`
	Body    []byte              `json:"body"`
	Headers map[string][]string `json:"headers"`
}

// claimOutcomeRecord is the body of an outcome record, and the request's new
// outcome inside a revoked (PR 7 writes it under these names).
type claimOutcomeRecord struct {
	Guest       string            `json:"guest"`
	RequestKey  string            `json:"request_key"`
	Fingerprint string            `json:"fingerprint"`
	At          int64             `json:"at"` // when it was answered first, ms; 0: unknown
	Answer      claimAnswerRecord `json:"answer"`
}

// claimRevokedRecord is the part of a revoked (design 2.1) recovery reads:
// the request's new outcome when a bulk delete caught a won create.
type claimRevokedRecord struct {
	RunID     string `json:"run_id"`
	Room      string `json:"room,omitempty"`   // the broker room id (PR 7)
	Guest     string `json:"guest,omitempty"`  // the customer (PR 7)
	RevokedAt int64  `json:"revoked_at"`       // ms
	EndAt     int64  `json:"end_at,omitempty"` // ms: the customer run's end (PR 7)
	// HotelAccepted: the hotel accepted the delete (a 204) before the record
	// was written (PR 7); nil in records written before.
	HotelAccepted *bool               `json:"hotel_accepted,omitempty"`
	Outcome       *claimOutcomeRecord `json:"outcome,omitempty"`
}

// claimAbandonedRecord is an abandoned. hotel and room name the attempt's
// pool room; without them it names no room.
type claimAbandonedRecord struct {
	AttemptID string `json:"attempt_id"`
	Hotel     string `json:"hotel"`
	Room      string `json:"room"` // the hotel's room id
	Why       string `json:"why"`
}

// rooms is every broker room id won w names: its winner and every attempt.
func (w *claimWonRecord) rooms() []string {
	out := []string{}
	if strings.Contains(w.Winner.Room, ".") {
		out = append(out, w.Winner.Room)
	}
	for _, a := range w.Attempts {
		if a.Hotel != "" && a.Room != "" {
			out = append(out, a.Hotel+"."+a.Room)
		}
	}
	return out
}

// claimHistory is what one pass over the journal rebuilds.
type claimHistory struct {
	trusted  bool
	wons     map[string]*claimWonRecord     // by run id: wons no later cancel took back
	keyRun   map[string]string              // replay key -> the run whose won or revoked set its outcome
	outcomes map[string]*claimAnswer        // replay key -> the effective outcome
	byRun    map[string]claimMapping        // trusted: the mappings, by run
	cleanups map[string]string              // broker room id -> the positive evidence
	setAside map[string]string              // broker room id -> why
	revoked  map[string]*claimRevokedRecord // trusted: revocations, by run (PR 7)
	removed  map[string]bool                // trusted: runs whose room a hotel GET 404 released (PR 7)
}

func newClaimHistory(trusted bool) *claimHistory {
	return &claimHistory{trusted: trusted, wons: map[string]*claimWonRecord{}, keyRun: map[string]string{},
		outcomes: map[string]*claimAnswer{}, byRun: map[string]claimMapping{}, cleanups: map[string]string{}, setAside: map[string]string{},
		revoked: map[string]*claimRevokedRecord{}, removed: map[string]bool{}}
}

// add takes one record, in seq order.
func (h *claimHistory) add(r claimRecord) error {
	switch r.Kind {
	case "won":
		h.won(r)
	case "granted":
		h.granted(r)
	case "outcome":
		var o claimOutcomeRecord
		if json.Unmarshal(r.Body, &o) != nil {
			log.Printf("ready rooms: claim journal record %d: an outcome that does not parse; ignored", r.Seq)
			return nil
		}
		h.outcome(&o, "")
	case "revoked":
		var v claimRevokedRecord
		if json.Unmarshal(r.Body, &v) != nil {
			log.Printf("ready rooms: claim journal record %d: a revoked that does not parse; ignored", r.Seq)
			return nil
		}
		if h.trusted && v.RunID != "" {
			if old := h.revoked[v.RunID]; old == nil || old.RevokedAt == 0 {
				h.revoked[v.RunID] = &v // the first revoke holds; a repeated delete writes the same one again
			} else if v.HotelAccepted != nil && *v.HotelAccepted {
				old.HotelAccepted = v.HotelAccepted
			}
		}
		if v.Outcome == nil {
			return nil
		}
		if w := h.wons[v.RunID]; w != nil {
			// The revoked's outcome belongs to the request its run won.
			if v.Outcome.Guest == "" {
				v.Outcome.Guest = w.Guest
			}
			if v.Outcome.RequestKey == "" {
				v.Outcome.RequestKey, v.Outcome.Fingerprint = w.RequestKey, w.Fingerprint
			}
		}
		if v.Outcome.At == 0 {
			v.Outcome.At = v.RevokedAt
		}
		h.outcome(v.Outcome, v.RunID)
	case "cancel", "removed":
		var x struct {
			RunID     string `json:"run_id"`
			AttemptID string `json:"attempt_id"`
		}
		if json.Unmarshal(r.Body, &x) != nil {
			return nil
		}
		if r.Kind == "removed" && h.trusted && x.RunID != "" {
			h.removed[x.RunID] = true
		}
		h.ended(r, x.RunID)
		if x.AttemptID != "" && x.AttemptID != x.RunID {
			h.ended(r, x.AttemptID)
		}
	case "abandoned":
		var a claimAbandonedRecord
		if json.Unmarshal(r.Body, &a) != nil || a.Hotel == "" || a.Room == "" {
			return nil
		}
		bid := a.Hotel + "." + a.Room
		if !h.trusted {
			h.setAside[bid] = fmt.Sprintf("named by claim journal record %d, which a loss in the journal leaves untrusted", r.Seq)
			return nil
		}
		h.cleanups[bid] = fmt.Sprintf("claim journal record %d abandons attempt %s", r.Seq, a.AttemptID)
	}
	return nil
}

// won takes a won record.
func (h *claimHistory) won(r claimRecord) {
	var w claimWonRecord
	if json.Unmarshal(r.Body, &w) != nil {
		log.Printf("ready rooms: claim journal record %d: a won that does not parse; its room is not mapped", r.Seq)
		return
	}
	at := time.Now()
	if w.Run.StartedAt > 0 {
		at = time.UnixMilli(w.Run.StartedAt)
	}
	if w.Run.RunID != "" {
		h.wons[w.Run.RunID] = &w
	}
	if !h.trusted {
		for _, bid := range w.rooms() {
			h.setAside[bid] = fmt.Sprintf("named by claim journal record %d, which a loss in the journal leaves untrusted", r.Seq)
		}
		h.unknown(w.Guest, w.RequestKey, w.Fingerprint, at)
		return
	}
	if w.Answer.Status == 0 {
		// A won without its answer cannot be replayed; the key must not buy a
		// second room either.
		h.unknown(w.Guest, w.RequestKey, w.Fingerprint, at)
	} else {
		h.set(w.Guest, w.RequestKey, w.Run.RunID, &claimAnswer{status: w.Answer.Status, body: w.Answer.Body,
			hdr: http.Header(w.Answer.Headers), fingerprint: w.Fingerprint, at: at})
	}
	if w.Guest == "" || w.Guest == poolGuestID || !usageClaimRun(w.Run.RunID) || w.Winner.AttemptID != w.Run.RunID ||
		!strings.Contains(w.Winner.Room, ".") || w.Run.StartedAt <= 0 {
		log.Printf("ready rooms: claim journal record %d: a won with no usable mapping; its room is not mapped", r.Seq)
		return
	}
	expires, _ := parseHotelTime(w.Run.ExpiresAt)
	h.byRun[w.Run.RunID] = claimMapping{bid: w.Winner.Room, guest: w.Guest, m: roomMapping{run: w.Run.RunID,
		customerLabels: w.CustomerLabels, wonAt: at, vcpu: w.Run.VCPU, memGiB: w.Run.MemoryGiB,
		grant: at.Add(time.Duration(w.Run.LifetimeSeconds) * time.Second), lifetime: w.Run.LifetimeSeconds, expires: expires}}
}

// granted takes a granted record: the latest grant of a mapped run holds
// (design 8.5), shorter or longer, whether or not its call was sent.
func (h *claimHistory) granted(r claimRecord) {
	var g claimGrantedRecord
	if json.Unmarshal(r.Body, &g) != nil || g.Deadline <= 0 {
		log.Printf("ready rooms: claim journal record %d: a granted that does not parse; ignored", r.Seq)
		return
	}
	cm, ok := h.byRun[g.RunID]
	if !ok || !h.trusted {
		return
	}
	cm.m.grant, cm.m.lifetime = time.UnixMilli(g.Deadline), g.LifetimeSeconds
	h.byRun[g.RunID] = cm
}

// outcome takes an outcome, or a revoked's outcome for run.
func (h *claimHistory) outcome(o *claimOutcomeRecord, run string) {
	at := time.Now()
	if o.At > 0 {
		at = time.UnixMilli(o.At)
	}
	if !h.trusted || o.Answer.Status == 0 {
		h.unknown(o.Guest, o.RequestKey, o.Fingerprint, at)
		return
	}
	h.set(o.Guest, o.RequestKey, run, &claimAnswer{status: o.Answer.Status, body: o.Answer.Body,
		hdr: http.Header(o.Answer.Headers), fingerprint: o.Fingerprint, at: at})
}

// ended takes a cancel or a removed of run.
func (h *claimHistory) ended(r claimRecord, run string) {
	if run == "" || !h.trusted {
		return // an untrusted won's rooms are set aside already
	}
	if r.Kind == "cancel" || r.Kind == "removed" {
		delete(h.byRun, run)
	}
	w := h.wons[run]
	if r.Kind != "cancel" || w == nil {
		return
	}
	// The won as its cancel left it: no claim outcome, its client got 503
	// sold_out; and every room it names is no customer's.
	k := claimReplayKey(w.Guest, w.RequestKey)
	if h.keyRun[k] == run {
		delete(h.outcomes, k)
		delete(h.keyRun, k)
	}
	for _, bid := range w.rooms() {
		h.cleanups[bid] = fmt.Sprintf("claim journal record %d cancels claim %s", r.Seq, run)
	}
	delete(h.wons, run)
}

// set makes a the effective outcome of guest's key, set by run ("" none).
func (h *claimHistory) set(guest, key, run string, a *claimAnswer) {
	if guest == "" || key == "" || strings.HasPrefix(key, claimAutoKeyPrefix) {
		return // no retry can name it
	}
	k := claimReplayKey(guest, key)
	h.outcomes[k], h.keyRun[k] = a, run
}

// unknown makes guest's key answer 409 request_outcome_unknown, with the
// fingerprint of the create that used it (another body still gets 422).
//
// No outcome record is written for it (design 2.6 as amended 2 Dec). The 409
// is rebuilt at every start from the same unchanged records of a read-only
// incomplete journal, and journal replacement (item 6, claims_replace.go)
// sets that history aside, so a written outcome would add nothing. A trusted
// won without its answer is rebuilt the same way from its unchanged record.
func (h *claimHistory) unknown(guest, key, fingerprint string, at time.Time) {
	c := &capture{hdr: http.Header{}, status: 200}
	compatErr(c, 409, "request_outcome_unknown", claimUnknownMessage, 0)
	h.set(guest, key, "", &claimAnswer{status: 409, body: c.buf.Bytes(), fingerprint: fingerprint, at: at, unknown: true})
}

// finish ends the pass: every superseded, abandoned or failed attempt of a
// live trusted won is a loser, and no room a live won names as its winner, or
// a mapping holds, is ever cleaned up.
func (h *claimHistory) finish() {
	if !h.trusted {
		return
	}
	for _, w := range h.wons {
		for _, a := range w.Attempts {
			if a.AttemptID == w.Winner.AttemptID || a.Hotel == "" || a.Room == "" {
				continue
			}
			switch a.Outcome {
			case "superseded", "abandoned", "failed":
				h.cleanups[a.Hotel+"."+a.Room] = fmt.Sprintf("a %s attempt of request %s, whose trusted won names %s", a.Outcome, w.RequestKey, w.Winner.Room)
			}
		}
	}
	for _, w := range h.wons {
		delete(h.cleanups, w.Winner.Room)
	}
	for _, cm := range h.byRun {
		delete(h.cleanups, cm.bid)
	}
}

// mappings is the trusted mappings by broker room id; a room two runs name
// is not mapped.
func (h *claimHistory) mappings() map[string]claimMapping {
	out := map[string]claimMapping{}
	twice := map[string]bool{}
	for _, cm := range h.byRun {
		if _, ok := out[cm.bid]; ok {
			twice[cm.bid] = true
		}
		out[cm.bid] = cm
	}
	for bid := range twice {
		delete(out, bid)
		log.Printf("ready rooms: room %s is named by two claim runs; it is not mapped", bid)
	}
	return out
}

// installOutcomes puts the recovered outcomes in the claim map. An outcome
// this process published already stays.
func (p *readyRooms) installOutcomes(out map[string]*claimAnswer) {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	if p.outcomes == nil {
		p.outcomes = map[string]*claimAnswer{}
	}
	for k, a := range out {
		if p.outcomes[k] == nil {
			p.outcomes[k] = a
		}
	}
}

// applyRecoveryLocked puts pool room pr, broker id bid, under what recovery
// found for it: set aside when an untrusted record names it; deletable when
// trusted history gives positive evidence it is no customer's and nothing
// proved it otherwise (it is unverified, or set aside by its receipts).
// Caller holds b.mu.
func (p *readyRooms) applyRecoveryLocked(h *hotel, bid string, pr *poolRoom, now time.Time) {
	if why, ok := p.setAside[bid]; ok {
		if pr.state != poolQuarantined {
			pr.state, pr.why, pr.proven = poolQuarantined, why, false
			log.Printf("ready rooms: hotel %s room %s set aside: %s", h.cfg.ID, pr.hid, why)
		}
		return
	}
	why, ok := p.cleanups[bid]
	if !ok || (pr.state != poolUnverified && pr.state != poolQuarantined) {
		return
	}
	delete(p.cleanups, bid)
	pr.state, pr.why, pr.proven, pr.since = poolStale, "recovery: "+why, true, now
	log.Printf("ready rooms: hotel %s room %s is no customer's (%s); deleted", h.cfg.ID, pr.hid, why)
}

// claimRecordsRead reports whether the claim journal has been read, so a
// claim outcome it holds is in the claim map. Until then a request on the
// phase 2 path with a key cannot know its key's outcome.
func (b *broker) claimRecordsRead() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pool.replayed
}

// claimsOpen reports whether a claim may run: only on an open, complete
// journal, which takes its won. Otherwise the create goes on as today's.
func (b *broker) claimsOpen() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pool.journalOK()
}
