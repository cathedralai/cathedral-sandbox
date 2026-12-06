package main

// The claim request record and the claim-path outcome rule (AB#894 phase 2
// PR 5, items 1 to 3; design 2.1, 2.2 step 6, 2.5). Off unless the guest has
// ready_rooms on: a guest without it, every cold create and today's replay
// cache for every key with no claim outcome take exactly the steps they took
// before.
//
// The phase 2 path. A compat create from a guest with ready_rooms on whose
// count is absent or 1 (design 1). Native creates go to handleCreate and
// never reach compatIdem; a count above 1 stays off the path. A request on
// the path carries a request record: its request key (the Idempotency-Key,
// or auto:<uuid> without one) and the sha256 of its body. The record stays in
// memory while the claim runs and reaches disk only inside the claim's won.
// The auto: prefix is the broker's own: a client Idempotency-Key that starts
// with it gets 400 invalid_idempotency_key on the path (compatIdemRun), since
// recovery keeps no outcome for such a key (claim_recovery.go, set) and a
// retry after a restart could otherwise claim a second room.
//
// The won (design 2.5). A claim winner's 201 is built first, in the cold
// create's shape with the winning attempt id as the room id, and the won
// carries it with every X-Room-* header and the placement tier. The handler
// waits for the won at most claimWonWait (5 s), whether or not the client is
// still there. Durable: the 201 leaves. Failed or timed out: an append error
// is indeterminate (claims_journal.go, "Caller rules"), so both take the same
// path: a cancel keyed by the run is enqueued and awaited with its own bound,
// the claimed room is deleted through the front, and the client gets 503
// sold_out with Retry-After: 1, which today's replay cache never keeps. The
// request never goes on to a cold create after its won was enqueued.
//
// The outcome rule (design 2.1, "Final answers on the claim path"). A claim's
// answer is never in today's replay cache. Once its won is durable, the
// owner publishes it in the claim map, removes the key's replay entry and
// closes the entry's done, as one step under b.compat.mu. The one-second save
// copies only closed entries still in the map (saveCompat), so it never sees
// a claim answer. Requests already blocked on the entry get the whole answer
// through it: status, body, every X-Room-* header and the placement tier.
// Classification is by origin: only an answer whose won is durable is a
// claim outcome here (PR 7 adds the 409 inside a revoked; recovery,
// claim_recovery.go, the 409 request_outcome_unknown). Every other answer of a request on the path
// (an admission refusal, a pre-win 409 deleted_during_create, a cold
// create's answer) goes through today's replay cache unchanged.
//
// The same-key order. Every keyed compat create looks at the claim map first,
// then at today's replay cache, as today. One that found neither looks at the
// claim map again, under b.compat.mu, before it becomes the key's owner: a
// retry that missed a claim answer just before its publication replays it
// rather than claiming a second room. Another body for a key with a claim
// outcome gets 422 idempotency_key_reused, which replaces nothing and is
// kept nowhere. The look does not depend on the request being on the path:
// a retry of a key that won a claim may come off it (the guest's ready_rooms
// turned off, or a count other than 1), and it must not make a second room
// under the key. A key with no claim outcome misses the claim map and goes on
// exactly as before.
//
// The claim itself is PR 6's (ready_rooms.go); answerClaimWin installs the
// claimed room and releases the request's reservation at the win.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"time"
)

// Bounds of the claim path's journal waits (design 2.5); vars for tests.
var (
	claimWonWait    = 5 * time.Second // a won, after which the claim is cancelled
	claimCancelWait = 5 * time.Second // the cancel's own bound
)

var (
	errClaimRecordTimeout      = errors.New("claim journal: not acknowledged in time")
	errClaimJournalUnavailable = errors.New("claim journal: not open, or incomplete")
)

// Test hooks: each runs at one point of the outcome rule so a test can make a
// race happen there. Production leaves them empty.
var (
	afterClaimLook   = func() {}             // a request on the path missed the claim map, before b.compat.mu
	beforeIdemWait   = func() {}             // a request is about to wait on another one's replay entry
	claimPublishStep = func(stage string) {} // inside the publish step under b.compat.mu: "filled", "removed"
)

// claimRequest is the request record of a create on the phase 2 path
// (design 2.1). The handler that owns the request is the only writer.
type claimRequest struct {
	key         string // the Idempotency-Key, or auto:<uuid> when there is none
	fingerprint string // sha256 of the request body, hex; salted by door on the native door
	// native: the request came by the native create (spec 2c). Its answers
	// and errors use the native envelope and its fingerprint is
	// nativeFingerprintOf.
	native bool
	// answer is set once the request's answer is a claim outcome, that is
	// once its won is durable.
	answer *claimAnswer
}

// claimAnswer is a claim outcome as a replay gives it.
type claimAnswer struct {
	status      int
	body        []byte
	hdr         http.Header // every X-Room-* header and X-Broker-Placement-Tier
	fingerprint string      // of the body of the request that won
	at          time.Time   // kept stateKeep from here, as today's replay answers
	// unknown: the fixed 409 request_outcome_unknown recovery rebuilds
	// (claim_recovery.go). Its text is the same for every request, so a
	// native retry gets it in the native envelope.
	unknown bool
}

// claimAttempt is one claim attempt of a request, as its won lists it.
type claimAttempt struct {
	AttemptID string `json:"attempt_id"`
	Hotel     string `json:"hotel"`
	Room      string `json:"room"`    // the hotel's room id
	Outcome   string `json:"outcome"` // won, superseded, abandoned or failed
}

// claimWin is a verified claim win (design 2.2 steps 3 to 6), as the claim
// path hands it over: everything the won and the 201 need.
type claimWin struct {
	h            *hotel
	hid          string            // the claimed room, the hotel's id
	attemptID    string            // the winning attempt: the run id and the client's room id
	attempts     []claimAttempt    // every attempt of the request, the winner included
	doc          map[string]any    // the room document the 201 shows (the claim answer's)
	hdr          http.Header       // the claim answer's headers: X-Room-Receipt is receipt 2
	tier         string            // the placement tier, as a cold create's; "" when none
	labels       map[string]string // the customer's labels
	vcpu, memGiB int64             // the run's size
	lifetime     int               // the lifetime the claim sent: the initial grant (design 8.5)
	receipt1     []byte            // the pool create's receipt, verified at pool create (design 6.5)
	receipt2     []byte            // the claim's receipt
}

// claimResult is what the claim path did with a create. Neither set: no
// claim, so the create goes on to today's createMany with the reservation it
// holds (design 2.2 step 8).
type claimResult struct {
	win *claimWin
	// end: the claim path ended the request before any win, as today's
	// create path would end it (design 2.4: a tombstone gives 409
	// deleted_during_create). Not a claim outcome: today's replay cache keeps
	// it.
	end *apiErr
}

// claimFunc is the claim path's entry (b.readyClaim).
type claimFunc func(ctx context.Context, g *guestState, req, native map[string]any, pl placement) claimResult

// claimAutoKeyPrefix starts the request key the broker makes for a create on
// the phase 2 path sent with no Idempotency-Key. No client key may start with
// it on the path (compatIdemRun).
const claimAutoKeyPrefix = "auto:"

// claimRequestOf is the request record of a create on the phase 2 path, or
// nil when the create is off it: the guest has no ready_rooms, the body is
// not a JSON object, or its count is set to anything but 1.
func (b *broker) claimRequestOf(g *guestState, key string, body []byte) *claimRequest {
	if b.pool == nil || !b.readyRoomsOn(g) {
		return nil
	}
	var req map[string]any
	if json.Unmarshal(body, &req) != nil || req == nil {
		return nil
	}
	if v, ok := req["count"]; ok && v != nil && v != 1.0 {
		return nil
	}
	if key == "" {
		key = claimAutoKeyPrefix + newUUID() // no retry can name it
	}
	return &claimRequest{key: key, fingerprint: claimFingerprintOf(body)}
}

// readyRoomsOn reports whether guest g has ready_rooms on now.
func (b *broker) readyRoomsOn(g *guestState) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return g.limits.ReadyRooms
}

// claimFingerprintOf is the fingerprint of a create body: the sha256 of its
// bytes, hex. A claim's won keeps it, and a retry under the key is compared
// with it whether or not the retry is on the phase 2 path.
func claimFingerprintOf(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// nativeFingerprintOf is the fingerprint of a native create body:
// sha256("native\x00" + body), hex (spec 2c section 2). The salt keeps the
// doors apart in the claim map, which keeps no door: the same key and body
// sent by the other door never match, so it answers 422, never the other
// door's answer.
func nativeFingerprintOf(body []byte) string {
	h := sha256.New()
	h.Write([]byte("native\x00"))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// errOut writes a claim-path error in the request's envelope (doorErr).
func (rq *claimRequest) errOut(w http.ResponseWriter, status int, code, msg string, retryAfter int) {
	doorErr(w, rq != nil && rq.native, status, code, msg, retryAfter)
}

// writeEnd answers a create the claim path ended (client gone, a delete by
// label, the create deadline) as today's create path of the request's door
// would: compat as compatCreate answers createMany's failure, native as
// finishCreate writes the result's headers and document.
func (rq *claimRequest) writeEnd(w http.ResponseWriter, out createResult) {
	if rq != nil && rq.native {
		// As today's native writer of a failed create (finishCreate): its
		// headers (create_timeout's Retry-After) and its document.
		for k, v := range out.header {
			w.Header()[k] = v
		}
		writeJSON(w, out.status, out.doc)
		return
	}
	writeCreateEnd(w, out)
}

// claimOutcome is the claim outcome of replay key k, or nil. It never takes
// b.mu or b.compat.mu.
func (p *readyRooms) claimOutcome(k string) *claimAnswer {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	a := p.outcomes[k]
	if a != nil && time.Since(a.at) > stateKeep {
		delete(p.outcomes, k)
		return nil
	}
	return a
}

// publishClaim puts a claim outcome in the claim map. Outcomes older than
// stateKeep leave it, at most once a minute. The caller holds b.compat.mu
// (the lock order is b.compat.mu, then outMu).
func (p *readyRooms) publishClaim(k string, a *claimAnswer) {
	p.outMu.Lock()
	defer p.outMu.Unlock()
	if p.outcomes == nil {
		p.outcomes = map[string]*claimAnswer{}
	}
	if now := time.Now(); now.Sub(p.outSwept) > time.Minute {
		for kk, x := range p.outcomes {
			if now.Sub(x.at) > stateKeep {
				delete(p.outcomes, kk)
			}
		}
		p.outSwept = now
	}
	p.outcomes[k] = a
}

// publishClaimAnswer ends owner entry e of replay key k with claim outcome a:
// the answer is filled in and published, the entry leaves the replay map,
// and only then is done closed, all under b.compat.mu, so no save ever
// copies a claim answer and every waiter blocked on e reads a whole one.
func (b *broker) publishClaimAnswer(k string, e *idemEntry, a *claimAnswer) {
	b.compat.mu.Lock()
	defer b.compat.mu.Unlock()
	e.status, e.body, e.claim = a.status, a.body, a
	b.pool.publishClaim(k, a)
	claimPublishStep("filled")
	if b.compat.idem[k] == e {
		delete(b.compat.idem, k)
	}
	claimPublishStep("removed")
	close(e.done)
}

// writeClaimReplay answers a request with claim outcome a: the same status,
// body and headers, or 422 when the request's body is another one.
func writeClaimReplay(w http.ResponseWriter, a *claimAnswer, fingerprint string) {
	writeClaimReplayDoor(w, a, fingerprint, false)
}

// writeClaimReplayDoor is writeClaimReplay for the request's door: the 422
// and the fixed 409 request_outcome_unknown in its envelope. A claim answer
// itself is replayed as it was sent; another door's answer never reaches a
// request, since the salted fingerprints differ (nativeFingerprintOf).
func writeClaimReplayDoor(w http.ResponseWriter, a *claimAnswer, fingerprint string, native bool) {
	if fingerprint != a.fingerprint {
		writeKeyReusedDoor(w, native)
		return
	}
	if native && a.unknown {
		writeErr(w, a.status, "request_outcome_unknown", claimUnknownMessage)
		return
	}
	writeClaimAnswer(w, a)
}

// writeKeyReused is the answer to another body under a key that has a claim
// outcome (design 2.6). The outcome stays as it was.
func writeKeyReused(w http.ResponseWriter) {
	writeKeyReusedDoor(w, false)
}

// writeKeyReusedDoor is writeKeyReused in the envelope of the request's
// door. The native door also gets it for a key first used by the other door
// or with another body, whether its answer was a claim or cold (spec 2c).
func writeKeyReusedDoor(w http.ResponseWriter, native bool) {
	doorErr(w, native, 422, "idempotency_key_reused", "this Idempotency-Key was used for a create with another body; send this create with a new Idempotency-Key", 0)
}

func writeClaimAnswer(w http.ResponseWriter, a *claimAnswer) {
	setClaimHeaders(w.Header(), a)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(a.status)
	_, _ = w.Write(a.body)
}

// setClaimHeaders puts a claim answer's X-Room-* and placement tier headers
// on dst.
func setClaimHeaders(dst http.Header, a *claimAnswer) {
	for k, v := range a.hdr {
		dst[k] = append([]string(nil), v...)
	}
}

// claimAnswerOf is the 201 of claim win c: the cold create's answer
// (compatCreate) with the winning attempt id as the room id, byte for byte
// what writeJSON would send.
func claimAnswerOf(c *claimWin, fingerprint string, at time.Time) *claimAnswer {
	hdr := http.Header{}
	copyRoomHeaders(hdr, c.hdr) // the signed receipt
	// The claimed room's hotel, as on a cold create.
	hdr.Set("X-Broker-Hotel", c.h.cfg.ID)
	view := compatView(c.doc, c.attemptID)
	if c.tier != "" {
		hdr.Set("X-Broker-Placement-Tier", c.tier)
		view["placement_tier"] = c.tier
	}
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(view)
	return &claimAnswer{status: 201, body: buf.Bytes(), hdr: hdr, fingerprint: fingerprint, at: at}
}

// poolReceiptHeader carries a claimed room's receipt 1 on the native claim
// answer (spec 2d G4), encoded as X-Room-Receipt is: base64url, padded.
const poolReceiptHeader = "X-Room-Pool-Receipt"

// nativeClaimAnswerOf is the 202 of claim win c on the native door (spec 2c
// 3.3): the cold native create's shape, with id the broker room id
// <hotel>.<room>, plus run_id, the winning attempt id. The usage meter's run
// names run_id, never the room id, so the customer needs it to match usage
// rows. For a guest with claim_names_sandbox on, the claim receipt's
// cathedral_sandbox_id names the create's cathedral_sandbox_id label when it
// is a lower-case UUID (claimSandboxIDOf), as a cold create's receipt does;
// otherwise it names run_id.
// Byte for byte what writeJSON would send.
//
// X-Room-Pool-Receipt is the room's receipt 1, the one the broker verified
// at pool create or recovery and the claim receipt's pooled_from names, so
// the caller can check the pair (spec 2d N2). It is set after the hotel's
// X-Room-* headers are copied: a hotel never supplies it. The answer is
// stored in the claim map and the won record, so both replays carry it.
func nativeClaimAnswerOf(c *claimWin, fingerprint string, at time.Time) *claimAnswer {
	hdr := http.Header{}
	copyRoomHeaders(hdr, c.hdr) // the signed claim receipt
	hdr.Del(poolReceiptHeader)
	if len(c.receipt1) > 0 {
		hdr.Set(poolReceiptHeader, base64.URLEncoding.EncodeToString(c.receipt1))
	}
	hdr.Set("X-Broker-Hotel", c.h.cfg.ID)
	doc := make(map[string]any, len(c.doc)+2)
	for k, v := range c.doc {
		doc[k] = v
	}
	doc["id"] = c.h.cfg.ID + "." + c.hid
	doc["run_id"] = c.attemptID
	if c.tier != "" {
		hdr.Set("X-Broker-Placement-Tier", c.tier)
		doc["placement_tier"] = c.tier
	}
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(doc)
	return &claimAnswer{status: 202, body: buf.Bytes(), hdr: hdr, fingerprint: fingerprint, at: at}
}

// claimWonRecord is the body of a won (design 2.1). Recovery reads it back
// whole (claim_recovery.go): the restart maps the room and replays the
// answer from it.
type claimWonRecord struct {
	RequestKey  string         `json:"request_key"`
	Fingerprint string         `json:"fingerprint"`
	Guest       string         `json:"guest"`
	Attempts    []claimAttempt `json:"attempts"`
	Winner      struct {
		AttemptID string `json:"attempt_id"`
		Room      string `json:"room"` // broker room id, <hotel>.<hotel room id>
	} `json:"winner"`
	Run struct {
		RunID           string `json:"run_id"`     // the winner's attempt id
		StartedAt       int64  `json:"started_at"` // the win, broker clock, ms
		VCPU            int64  `json:"vcpu"`
		MemoryGiB       int64  `json:"memory_gib"`
		LifetimeSeconds int    `json:"lifetime_seconds"` // the initial grant (design 8.5)
		// ExpiresAt is the hotel's expires_at from the claim answer: the first
		// confirmed expiry. Absent when the answer had none: no permission to
		// bill until one is confirmed (design 8.5).
		ExpiresAt string `json:"expires_at,omitempty"`
	} `json:"run"`
	CustomerLabels map[string]string `json:"customer_labels"`
	Receipts       struct {
		Receipt1 []byte `json:"receipt_1"` // base64
		Receipt2 []byte `json:"receipt_2"`
	} `json:"receipts"`
	Answer claimAnswerRecord `json:"answer"` // the body is the exact bytes sent
}

// winMapping is the mapping of claim c won at now: the customer's run, and
// its initial grant (the claim's own lifetime from the win) and first
// confirmed expiry (the claim answer's expires_at), as its won records them
// (design 8.5).
func winMapping(c *claimWin, now time.Time) roomMapping {
	exp, _ := c.doc["expires_at"].(string)
	expires, _ := parseHotelTime(exp)
	return roomMapping{run: c.attemptID, customerLabels: c.labels, wonAt: now, vcpu: c.vcpu, memGiB: c.memGiB,
		grant: now.Add(time.Duration(c.lifetime) * time.Second), lifetime: c.lifetime, expires: expires}
}

// claimWonBody is the won of request rq for guest g, won by c at at with
// answer a.
func claimWonBody(g *guestState, rq *claimRequest, c *claimWin, a *claimAnswer, at time.Time) ([]byte, error) {
	var rec claimWonRecord
	rec.RequestKey, rec.Fingerprint, rec.Guest, rec.Attempts = rq.key, rq.fingerprint, g.cfg.ID, c.attempts
	rec.Winner.AttemptID, rec.Winner.Room = c.attemptID, c.h.cfg.ID+"."+c.hid
	rec.Run.RunID, rec.Run.StartedAt, rec.Run.VCPU, rec.Run.MemoryGiB = c.attemptID, at.UnixMilli(), c.vcpu, c.memGiB
	rec.Run.LifetimeSeconds = c.lifetime
	rec.Run.ExpiresAt, _ = c.doc["expires_at"].(string)
	rec.CustomerLabels = c.labels
	rec.Receipts.Receipt1, rec.Receipts.Receipt2 = c.receipt1, c.receipt2
	rec.Answer.Status, rec.Answer.Body, rec.Answer.Headers = a.status, a.body, a.hdr
	return json.Marshal(rec)
}

// appendClaimRecord queues one record on the claim journal. Without a
// complete, open journal the channel carries errClaimJournalUnavailable.
func (b *broker) appendClaimRecord(kind string, body []byte) <-chan error {
	b.mu.Lock()
	var j *claimJournal
	if b.pool != nil && b.pool.journalOK() {
		j = b.pool.journal
	}
	b.mu.Unlock()
	if j == nil {
		done := make(chan error, 1)
		done <- errClaimJournalUnavailable
		close(done)
		return done
	}
	return j.append(claimRecord{Kind: kind, Body: body})
}

// waitClaimRecord waits for an appended record at most bound. nil: the
// record is acknowledged. An error is indeterminate: the record may still
// be durable (claims_journal.go, "Caller rules").
func waitClaimRecord(done <-chan error, bound time.Duration) error {
	t := time.NewTimer(bound)
	defer t.Stop()
	select {
	case err := <-done:
		return err
	case <-t.C:
		return errClaimRecordTimeout
	}
}

// answerClaimWin writes the won of claim win c, waits for it, and answers
// (design 2.2 step 6, 2.4, 2.5). The request waits for the won's result
// whether or not its client is still there.
//   - Not acknowledged in time (failed or timed out): the cancel path
//     (cancelClaim), the ordinary release, and 503 sold_out with
//     Retry-After: 1. That stays the decision in this process even if the
//     won turns out durable later: the room is never installed here, and the
//     queued cancel keeps it unadopted at recovery.
//   - Durable, and a delete by label matched the create meanwhile: the
//     after-win path (revokeWonClaim).
//   - Durable: in one b.mu critical section the room becomes the customer's
//     (mapRoomLocked), its customer run starts with its first reading, and
//     the reservation goes with the locked release. The answer leaves only
//     once that first reading is durable in the usage log (work order PR 6,
//     requirement of 21 Nov): PR 4 maps a room at a restart only when the
//     meter holds its run open.
func (b *broker) answerClaimWin(w http.ResponseWriter, g *guestState, rq *claimRequest, c *claimWin, own *claimReservation, tRecv time.Time) {
	now := time.Now()
	a := claimAnswerOf(c, rq.fingerprint, now)
	if rq.native {
		a = nativeClaimAnswerOf(c, rq.fingerprint, now)
	}
	body, err := claimWonBody(g, rq, c, a, now)
	if err == nil {
		err = waitClaimRecord(b.appendClaimRecord("won", body), claimWonWait)
	}
	if err != nil {
		log.Printf("ready rooms: claim %s of guest %s (room %s.%s): won not acknowledged: %v; the claim is cancelled", c.attemptID, g.cfg.ID, c.h.cfg.ID, c.hid, err)
		b.cancelClaim(c)
		own.release()
		rq.errOut(w, 503, "sold_out", "the room could not be recorded in time, so it was given back and nothing was billed; retry", 1)
		return
	}
	b.mu.Lock()
	if b.tombstoned(g.cfg.ID, labelsAny(c.labels), tRecv) {
		own.releaseLocked()
		// Installed with no reading, so it never bills, then revoked through
		// the one revoke of claimed rooms (claims_revoke.go).
		rm := c.h.rooms[c.hid]
		if rm == nil {
			rm = &room{hid: c.hid, id: c.h.cfg.ID + "." + c.hid, h: c.h, state: stRunning, since: now, born: now, slot: -1}
			c.h.rooms[c.hid] = rm
		}
		b.mapRoomLocked(c.h, rm, g.cfg.ID, winMapping(c, now))
		out := deletedDuringCreateOutcome(g, rq)
		calls := b.revokeLocked(rm, out) // in the same step: no sync sees it unrevoked
		b.mu.Unlock()
		b.revokeWonClaim(w, g, rq, c, rm, calls, out)
		return
	}
	rm := c.h.rooms[c.hid]
	if rm == nil || rm.state != stRunning {
		own.releaseLocked()
		b.mu.Unlock()
		log.Printf("ready rooms: claim %s of guest %s: room %s.%s left the room map before its install; the claim is cancelled", c.attemptID, g.cfg.ID, c.h.cfg.ID, c.hid)
		b.cancelClaim(c)
		rq.errOut(w, 503, "sold_out", "the room could not be handed over, so it was given back and nothing was billed; retry", 1)
		return
	}
	b.mapRoomLocked(c.h, rm, g.cfg.ID, winMapping(c, now))
	b.usageMeter.seen(usageSightingOf(c.h, rm, c.doc["resources"]), now) // the customer run's first reading
	own.releaseLocked()
	b.mu.Unlock()
	if err := b.claimReadingDurable(claimWonWait); err != nil {
		log.Printf("ready rooms: claim %s of guest %s: first reading not durable: %v; the claim is cancelled", c.attemptID, g.cfg.ID, err)
		b.mu.Lock()
		rm.state, rm.since, rm.vanished = stDeleting, time.Now(), time.Now()
		// The customer gets a 503, so the run turns not billable before it
		// ends: usage_meter_min_second rounds only a billable ended reading
		// up to 1 s, and this room was never the customer's to pay for.
		s := usageSightingOf(c.h, rm, c.doc["resources"])
		s.billable = false
		b.usageMeter.seen(s, now)
		b.usageMeter.end(c.attemptID, time.Now(), false)
		b.mu.Unlock()
		b.cancelClaim(c)
		rq.errOut(w, 503, "sold_out", "the room could not be recorded in time, so it was given back; retry", 1)
		return
	}
	rq.answer = a
	writeClaimAnswer(w, a)
}

// claimReadingDurable flushes the usage log until what is queued is durable,
// at most bound. The writer may hold the log meanwhile; a failed flush keeps
// the readings queued and is tried again.
func (b *broker) claimReadingDurable(bound time.Duration) error {
	deadline := time.Now().Add(bound)
	done := make(chan error, 1)
	go func() {
		for {
			err := b.usageMeter.flush()
			if err == nil || time.Now().After(deadline) {
				done <- err
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(bound):
		return errClaimRecordTimeout
	}
}

// revokeWonClaim is the after-win path of a delete by label that matched a
// create during its journal wait (design 2.4). The room, installed with no
// reading, goes through the one revoke of claimed rooms (revokeClaimed): the
// hotel delete first, then one revoked record that carries the request's
// new outcome, 409 deleted_during_create, awaited before the 409 leaves;
// then the cleanup until the hotel GET answers 404. Its customer run has no
// reading, so nothing bills it.
func (b *broker) revokeWonClaim(w http.ResponseWriter, g *guestState, rq *claimRequest, c *claimWin, rm *room, calls []*roomCall, out *claimOutcomeRecord) {
	if res := b.finishRevoke(rm, calls); !res.durable {
		log.Printf("ready rooms: claim %s of guest %s: revoked not acknowledged; the room is fenced and its cleanup goes on", c.attemptID, g.cfg.ID)
		rq.errOut(w, 503, "sold_out", "the room could not be recorded in time, so it was given back; retry", 1)
		return
	}
	a := &claimAnswer{status: out.Answer.Status, body: out.Answer.Body, hdr: http.Header{}, fingerprint: rq.fingerprint, at: time.UnixMilli(out.At)}
	rq.answer = a
	writeClaimAnswer(w, a)
}

// deletedDuringCreateOutcome is the new outcome of a won create that a
// delete by label caught (design 2.4): 409 deleted_during_create in the
// create's envelope (its door's), kept in the revoked record.
func deletedDuringCreateOutcome(g *guestState, rq *claimRequest) *claimOutcomeRecord {
	end := deletedDuringCreate()
	cp := &capture{hdr: http.Header{}, status: 200}
	rq.writeEnd(cp, end)
	return &claimOutcomeRecord{Guest: g.cfg.ID, RequestKey: rq.key, Fingerprint: rq.fingerprint, At: time.Now().UnixMilli(),
		Answer: claimAnswerRecord{Status: end.status, Body: cp.buf.Bytes(), Headers: map[string][]string{}}}
}

// cancelClaim is the cancel path of a won that was not acknowledged in time
// (design 2.5): a cancel keyed by the run, awaited with its own bound, and
// the claimed room deleted through the front, unbilled (it has no mapping).
// If the won lands and its cancel does not before a crash, the room is mapped
// at the restart (limit L1); the delete sent here leaves nothing to bill.
func (b *broker) cancelClaim(c *claimWin) {
	body, _ := json.Marshal(map[string]string{"run_id": c.attemptID})
	done := b.appendClaimRecord("cancel", body)
	b.claimDeletes.Add(1)
	go func() {
		defer b.claimDeletes.Done()
		b.deleteCancelledClaim(c.h, c.hid)
	}()
	if err := waitClaimRecord(done, claimCancelWait); err != nil {
		log.Printf("ready rooms: claim %s: cancel not acknowledged: %v; if its won lands, the restart maps a room this broker deleted (limit L1)", c.attemptID, err)
	}
}

// deleteCancelledClaim deletes the claimed room hid on h through the front.
// It is never billed meanwhile (it has no mapping).
//
// One try is not enough. The front refuses a delete at once, never waiting,
// with 409 room_busy while another request holds the room's token
// (room_receipts.py Ledger.enter), and a claim this broker gave up on still
// holds it at the front for up to CLAIM_WAIT_SECONDS (10 s), its lifetime
// call, plus its signing; then it ends for this attempt with the customer's
// lifetime. So a refused or failed delete hands the room to the pool manager
// as stale: poolDelete tries again 5 s later, then 10, 20 and 40 s, then
// every minute, until the hotel answers 204, 200 or 404 (404 at the latest
// once the room's own hotel lifetime is over). A room mapped before its
// cancel (answerClaimWin, first reading not durable) has left the pool's
// records and keeps the one try.
func (b *broker) deleteCancelledClaim(h *hotel, hid string) {
	if trialSkips("cancelled-claim delete") {
		return
	}
	status, _, _, err := h.do(waitForConnUntilDeadline(context.Background()), "DELETE", "/v1/sandboxes/"+url.PathEscape(hid), nil, nil, poolDeleteTimeout)
	if err != nil || (status != 204 && status != 200 && status != 404) {
		retried := false
		b.mu.Lock()
		if b.pool != nil {
			if ph := b.pool.hotels[h.cfg.ID]; ph != nil {
				// Taken rooms are proven (ready before the take); poolDelete
				// deletes only proven stale rooms.
				if pr := ph.rooms[hid]; pr != nil && pr.state == poolQuarantined && pr.proven {
					pr.state, pr.why, pr.tries = poolStale, pr.why+"; its delete is tried again", 1
					pr.retryAt = time.Now().Add(poolRetry(pr.tries))
					retried = true
				}
			}
		}
		b.mu.Unlock()
		log.Printf("ready rooms: hotel %s: delete of cancelled claim room %s: status %d err %v; tried again by the pool manager: %v", h.cfg.ID, hid, status, err, retried)
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if rm := h.rooms[hid]; rm != nil {
		b.poolRoomDeletedLocked(rm, status, time.Now())
	}
	if b.pool != nil {
		if ph := b.pool.hotels[h.cfg.ID]; ph != nil {
			delete(ph.rooms, hid)
		}
	}
}
