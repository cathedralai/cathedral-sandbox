package main

// Ready-room creates: the claim path (AB#894 phase 2 PR 6; design 1, 2.2
// steps 3 to 8, 2.4, 3, 5, 8.3). Off unless the guest has ready_rooms on.
//
// A compat create on the phase 2 path (claim_record.go) whose request is a
// ready-room create (readyKeyOf) is served by claiming a ready pool room
// through its hotel's receipts front: POST /v1/sandboxes/<room>/claim with
// the attempt id and the clamped lifetime, proven by the front's signed
// claim receipt. At most two attempts, each on another hotel; before the
// second, and before the hand-off after any attempt, the allowance of that
// moment is checked again (retryRefusalLocked). When the claim path gives
// up, the request goes on to today's createMany with the reservation it
// holds, unchanged, and nothing is written to the claim journal for it.
//
// One reservation owner (design 2.2). The one admitCreate of the request
// reserves one room in g.pending; claimReservation owns it until it is
// released exactly once or transferred to createMany, which releases it as
// today. Its state is guarded by b.mu, so a release, a locked release and a
// transfer are each one step against the others: the first wins, the later
// ones do nothing.
//
// A claimed room that does not win (superseded, refused, unproven, or
// abandoned when the client went away or a delete by label caught the create
// before its won) is never the customer's: it has no mapping, stays set
// aside in the pool (never handed out again, never deleted by the pool
// manager) and is deleted through the front in the background.
//
// Slice A of PR 6. Placement is the guest's hotel set and the hotels whose
// pool holds a ready room of the key, the most ready rooms first; the queue
// of 40 in flight per hotel, the share, the pool_bulk_delete_busy skip and
// the network-fixed rule are slice B (work order PR 6 items 6 to 9).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Bounds of the claim path (design 2.2 steps 4 and 7); vars for tests.
var (
	claimAttemptDeadline = 2 * time.Second // one claim attempt, from its send
	claimMaxAttempts     = 2
)

// Test hooks of the claim path. Production leaves them empty.
var (
	claimBeforeWon        = func(ctx context.Context) {} // a claim is proven; the cancel and tombstone check is next
	claimBeforeHandOff    = func(ctx context.Context) {} // the claim path gave up; the hand-off decision is next
	claimAfterHandOff     = func(ctx context.Context) {} // the reservation went to createMany; createMany is next
	claimReservationEvent = func(event string) {}        // "release" or "transfer", under b.mu
)

// readyCreateFields is every field a ready-room create may carry (design 1):
// any other field sends the create cold, so a field added later goes cold
// until it is listed here.
var readyCreateFields = map[string]bool{
	"template": true, "image": true, "resources": true, "shape": true, "network": true, "network_allow": true,
	"lifetime_seconds": true, "labels": true, "sealed": true, "create_timeout_seconds": true, "count": true,
}

// readyKeyOf is the pool key a create on the phase 2 path claims from, or nil
// when the create goes cold (design 1). req is the create after template
// expansion; native is the hotel body after the S2 clamps.
func (b *broker) readyKeyOf(req, native map[string]any) *poolKey {
	for f := range req {
		if !readyCreateFields[f] {
			return nil
		}
	}
	if c, ok := req["count"]; ok && c != nil && c != 1.0 {
		return nil
	}
	if s, _ := req["sealed"].(bool); !s {
		return nil
	}
	if a, ok := req["network_allow"]; ok && a != nil {
		if l, _ := a.([]any); len(l) != 0 {
			return nil
		}
	}
	nw, _ := native["network"].(map[string]any)
	if mode, _ := nw["mode"].(string); mode != "deny_all" || len(nw) != 2 {
		return nil
	}
	if l, _ := nw["allow"].([]any); len(l) != 0 {
		return nil
	}
	image, _ := native["image"].(string)
	res, _ := native["resources"].(map[string]any)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pool == nil || image == "" {
		return nil
	}
	for _, k := range b.pool.keys {
		if k.image == image && sameResources(res, k.resources) {
			return &k
		}
	}
	return nil
}

// sameResources reports whether a create's resources are exactly a key's.
func sameResources(got, want map[string]any) bool {
	if len(got) != len(want) {
		return false
	}
	for k, w := range want {
		g, ok1 := numberOf(got[k])
		v, ok2 := numberOf(w)
		if !ok1 || !ok2 || g != v {
			return false
		}
	}
	return true
}

// claimReservation is the one owner of a request's reservation (design 2.2).
type claimReservation struct {
	b     *broker
	g     *guestState
	state int // claimHeld, claimReleased or claimTransferred; guarded by b.mu
}

const (
	claimHeld = iota
	claimReleased
	claimTransferred
)

// releaseLocked is the locked release: the caller holds b.mu.
func (o *claimReservation) releaseLocked() bool {
	if o.state != claimHeld {
		return false
	}
	o.state = claimReleased
	o.g.pending--
	claimReservationEvent("release")
	return true
}

// release is the ordinary release: it takes b.mu, as unreserve does.
func (o *claimReservation) release() bool {
	o.b.mu.Lock()
	defer o.b.mu.Unlock()
	return o.releaseLocked()
}

// transferLocked hands the reservation to today's createMany, which
// releases it. Caller holds b.mu.
func (o *claimReservation) transferLocked() bool {
	if o.state != claimHeld {
		return false
	}
	o.state = claimTransferred
	claimReservationEvent("transfer")
	return true
}

// claimTake is a ready room taken for one claim attempt.
type claimTake struct {
	h          *hotel
	hid        string
	att        poolAttest
	pooledFrom string // its receipt 1's sha256
	rc1        []byte
}

// takeReadyRoom moves the oldest ready room of key k on the allowed hotel
// with the most of them, not in tried, from ready to claiming (design 2.2
// step 3). A claiming room is set aside: never handed out again, never
// deleted by the pool manager. nil: no ready room fits.
func (b *broker) takeReadyRoom(k *poolKey, pl placement, tried map[*hotel]bool) *claimTake {
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	var best *hotel
	most := 0
	for _, h := range b.hotelList() {
		ph := b.pool.hotels[h.cfg.ID]
		if tried[h] || ph == nil || !pl.allows(h) {
			continue
		}
		if _, ok := b.poolAttestLocked(h, ph, now); !ok {
			continue
		}
		if n := b.pool.readyOfLocked(ph, k.name); n > most {
			best, most = h, n
		}
	}
	if best == nil {
		return nil
	}
	ph := b.pool.hotels[best.cfg.ID]
	var pick *poolRoom
	for _, pr := range ph.rooms {
		if pr.state == poolReady && pr.key == k.name && (pick == nil || pr.since.Before(pick.since)) {
			pick = pr
		}
	}
	pick.state, pick.why = poolQuarantined, "claiming"
	ph.claims++
	return &claimTake{h: best, hid: pick.hid, att: pick.att, pooledFrom: pick.receipt1, rc1: pick.rc1}
}

// claimOutcomeOf is a claim attempt's answer.
type claimAttemptResult struct {
	doc     map[string]any // the front's claim answer
	hdr     http.Header
	receipt []byte // the verified claim receipt
	code    string // a refusal's error code
	err     error  // nil: proven
}

// claimOnce sends one claim attempt (design 2.2 steps 4 and 5): exactly
// {"cathedral_sandbox_id", "lifetime_seconds"}, a 2 s deadline from the
// send, one resend of the same body on a transport error inside it (the same
// front process replays its stored answer), and the proof of a 200.
func (b *broker) claimOnce(ctx context.Context, t *claimTake, attempt string, ttl int) claimAttemptResult {
	body, _ := json.Marshal(map[string]any{"cathedral_sandbox_id": attempt, "lifetime_seconds": ttl})
	cctx, cancel := context.WithTimeout(ctx, claimAttemptDeadline)
	defer cancel()
	path := "/v1/sandboxes/" + url.PathEscape(t.hid) + "/claim"
	status, hdr, out, err := t.h.do(cctx, "POST", path, nil, body, claimAttemptDeadline)
	if err != nil && cctx.Err() == nil {
		status, hdr, out, err = t.h.do(cctx, "POST", path, nil, body, claimAttemptDeadline)
	}
	if err != nil {
		return claimAttemptResult{err: fmt.Errorf("no answer: %w", err)}
	}
	if status != 200 {
		var e struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(out, &e)
		return claimAttemptResult{code: e.Error.Code, err: fmt.Errorf("refused: %d %s", status, e.Error.Code)}
	}
	raw, err := decodeReceiptHeader(hdr.Get("X-Room-Receipt"))
	if err == nil {
		err = verifyClaimReceipt(raw, t.att, t.hid, attempt, ttl, t.pooledFrom)
	}
	if err != nil {
		return claimAttemptResult{err: fmt.Errorf("not proven: %w", err)}
	}
	var doc map[string]any
	_ = json.Unmarshal(out, &doc)
	return claimAttemptResult{doc: doc, hdr: hdr, receipt: raw}
}

// claimStatement is the part of a claim receipt's statement the broker checks.
type claimStatement struct {
	Schema          string  `json:"schema"`
	Action          string  `json:"action"`
	SandboxID       *string `json:"sandbox_id"`
	CathedralID     *string `json:"cathedral_sandbox_id"`
	LifetimeSeconds *int    `json:"lifetime_seconds"`
	PooledFrom      *string `json:"pooled_from"`
	Status          *int    `json:"status"`
}

// verifyClaimReceipt checks a claim's receipt (design 2.2 step 5): signed
// under the hotel's attested key and binding, action claim, the room, the
// attempt id, the lifetime sent, pooled_from the room's receipt 1, a 2xx.
func verifyClaimReceipt(raw []byte, att poolAttest, hid, attempt string, ttl int, pooledFrom string) error {
	var st claimStatement
	if _, err := openReceipt(raw, att, &st); err != nil {
		return err
	}
	switch {
	case st.Schema != att.schema:
		return fmt.Errorf("schema %q, want %q", st.Schema, att.schema)
	case st.Action != "claim":
		return fmt.Errorf("action %q, not claim", st.Action)
	case st.SandboxID == nil || *st.SandboxID != hid:
		return fmt.Errorf("the receipt names another room")
	case st.CathedralID == nil || *st.CathedralID != attempt:
		return fmt.Errorf("the receipt names another attempt")
	case st.LifetimeSeconds == nil || *st.LifetimeSeconds != ttl:
		return fmt.Errorf("the receipt names another lifetime")
	case pooledFrom == "" || st.PooledFrom == nil || !strings.EqualFold(*st.PooledFrom, pooledFrom):
		return fmt.Errorf("pooled_from is not the room's receipt 1")
	case st.Status == nil || *st.Status < 200 || *st.Status > 299:
		return fmt.Errorf("not a successful claim")
	}
	return nil
}

// claimReady runs the claim path of ready-room create req (design 2.2 steps
// 3 to 8) under reservation own. true: the request is answered. false: the
// claim path gave up and the reservation went to createMany, which the
// caller runs as today.
func (b *broker) claimReady(ctx context.Context, w http.ResponseWriter, g *guestState, rq *claimRequest, req, native map[string]any, k *poolKey, pl placement, tRecv time.Time, own *claimReservation) bool {
	ttl := 0
	if v, ok := numberOf(native["ttl_seconds"]); ok {
		ttl = int(v)
	}
	labels := map[string]string{}
	if l, ok := req["labels"].(map[string]any); ok {
		for kk, v := range l {
			labels[kk] = fmt.Sprint(v)
		}
	}
	sent, _ := json.Marshal(native)
	size := createSizeOf(sent)
	tried := map[*hotel]bool{}
	var attempts []claimAttempt
	for n := 0; n < claimMaxAttempts; n++ {
		if n > 0 && b.claimRetryRefused(w, g, size, own) {
			return true
		}
		t := b.takeReadyRoom(k, pl, tried)
		if t == nil {
			break
		}
		tried[t.h] = true
		attempt := newUUID()
		res := b.claimOnce(ctx, t, attempt, ttl)
		b.poolClaimEnd(t.h)
		if res.err != nil {
			outcome := "superseded"
			if res.code == "pool_room_stale" {
				outcome = "abandoned"
			}
			attempts = append(attempts, claimAttempt{AttemptID: attempt, Hotel: t.h.cfg.ID, Room: t.hid, Outcome: outcome})
			b.loseClaim(t, attempt, res)
			if ctx.Err() != nil { // the client went away: the request ends as today's would
				own.release()
				writeCreateEnd(w, clientGone())
				return true
			}
			continue
		}
		attempts = append(attempts, claimAttempt{AttemptID: attempt, Hotel: t.h.cfg.ID, Room: t.hid, Outcome: "won"})
		c := b.claimWinOf(t, attempt, attempts, res, k, labels, ttl, pl)
		claimBeforeWon(ctx)
		// Design 2.4: a cancel or a matching delete by label before the won
		// is enqueued abandons the claim; the request ends as today's would.
		b.mu.Lock()
		end := createResult{}
		if ctx.Err() != nil {
			end = clientGone()
		} else if b.tombstoned(g.cfg.ID, labelsAny(labels), tRecv) {
			end = deletedDuringCreate()
		}
		if end.status != 0 {
			own.releaseLocked()
			b.mu.Unlock()
			b.abandonClaim(t, attempt, "the create ended before its won: "+fmt.Sprint(end.status))
			writeCreateEnd(w, end)
			return true
		}
		b.mu.Unlock()
		b.answerClaimWin(w, g, rq, c, own, tRecv)
		return true
	}
	// The hand-off (design 2.2 step 8): today's createMany with the
	// reservation this request holds. Nothing is written for it.
	claimBeforeHandOff(ctx)
	b.mu.Lock()
	if ctx.Err() != nil {
		own.releaseLocked()
		b.mu.Unlock()
		writeCreateEnd(w, clientGone())
		return true
	}
	if len(attempts) > 0 {
		if e, retry := b.retryRefusalLocked(g, size); e != nil {
			own.releaseLocked()
			b.mu.Unlock()
			compatErr(w, e.status, e.code, e.msg, retry)
			return true
		}
	}
	own.transferLocked()
	b.mu.Unlock()
	claimAfterHandOff(ctx)
	return false
}

// claimRetryRefused checks the allowance of this moment before a next claim
// attempt (design 8.3). A refusal ends the request with it and releases the
// reservation.
func (b *broker) claimRetryRefused(w http.ResponseWriter, g *guestState, size createSize, own *claimReservation) bool {
	b.mu.Lock()
	e, retry := b.retryRefusalLocked(g, size)
	if e != nil {
		own.releaseLocked()
	}
	b.mu.Unlock()
	if e != nil {
		compatErr(w, e.status, e.code, e.msg, retry)
	}
	return e != nil
}

// writeCreateEnd answers a create the way compatCreate answers createMany's
// failure.
func writeCreateEnd(w http.ResponseWriter, out createResult) {
	code, msg := compatCreateErr(out)
	compatErr(w, out.status, code, msg, 0)
}

func labelsAny(l map[string]string) map[string]any {
	out := make(map[string]any, len(l))
	for k, v := range l {
		out[k] = v
	}
	return out
}

// claimWinOf is the win of proven attempt on t: the 201's room document in
// the cold create's shape and everything the won carries.
func (b *broker) claimWinOf(t *claimTake, attempt string, attempts []claimAttempt, res claimAttemptResult, k *poolKey, labels map[string]string, ttl int, pl placement) *claimWin {
	vcpu, mem := usageSizeOf(k.resources)
	doc := map[string]any{"id": t.hid, "state": "running", "image": k.image, "resources": k.resources,
		"labels": labels, "ttl_seconds": ttl, "hotel": t.h.cfg.ID}
	if e, ok := res.doc["expires_at"].(string); ok && e != "" {
		doc["expires_at"] = e
	}
	tier := ""
	if pl.policy != nil {
		tier = pl.policy.tier(t.h)
	}
	doc["isolation"] = isolationDoc(t.h, doc)
	return &claimWin{h: t.h, hid: t.hid, attemptID: attempt, attempts: attempts, doc: doc, hdr: res.hdr, tier: tier,
		labels: labels, vcpu: vcpu, memGiB: mem, lifetime: ttl, receipt1: t.rc1, receipt2: res.receipt}
}

// loseClaim ends a claim attempt that did not win (design 2.2 step 7): the
// room stays set aside. It is deleted through the front in the background
// only when this attempt may have claimed it or the front says the room is
// done: no answer, an answer not proven, pool_room_stale (a restarted front,
// design 3) or pool_claim_failed. Any other refusal (pool_room_claimed:
// another sandbox's room) leaves it set aside, untouched. A restarted front,
// or a receipt under another binding, makes every ready room of the hotel
// stale and the hotel is attested again.
func (b *broker) loseClaim(t *claimTake, attempt string, res claimAttemptResult) {
	del := res.code == "" || res.code == "pool_room_stale" || res.code == "pool_claim_failed"
	log.Printf("ready rooms: claim attempt %s on hotel %s room %s lost: %v; deleted: %v", attempt, t.h.cfg.ID, t.hid, res.err, del)
	b.mu.Lock()
	if ph := b.pool.hotels[t.h.cfg.ID]; ph != nil {
		if pr := ph.rooms[t.hid]; pr != nil {
			pr.why = "lost claim attempt " + attempt
		}
		if res.code == "pool_room_stale" || errors.Is(res.err, errPoolReceiptBinding) {
			b.poolBindingMovedLocked(t.h, ph)
		}
	}
	b.mu.Unlock()
	if del {
		b.deleteClaimRoomLater(t.h, t.hid)
	}
}

// abandonClaim gives up a proven claim before its won (design 2.4): an
// abandoned record, not awaited, and the room deleted in the background.
func (b *broker) abandonClaim(t *claimTake, attempt, why string) {
	body, _ := json.Marshal(claimAbandonedRecord{AttemptID: attempt, Hotel: t.h.cfg.ID, Room: t.hid, Why: why})
	_ = b.appendClaimRecord("abandoned", body)
	b.mu.Lock()
	if ph := b.pool.hotels[t.h.cfg.ID]; ph != nil {
		if pr := ph.rooms[t.hid]; pr != nil {
			pr.why = "abandoned claim attempt " + attempt
		}
	}
	b.mu.Unlock()
	b.deleteClaimRoomLater(t.h, t.hid)
}

// deleteClaimRoomLater deletes a claim room through the front once, in the
// background (design 2.2 step 9).
func (b *broker) deleteClaimRoomLater(h *hotel, hid string) {
	b.claimDeletes.Add(1)
	go func() {
		defer b.claimDeletes.Done()
		b.deleteCancelledClaim(h, hid)
	}()
}
