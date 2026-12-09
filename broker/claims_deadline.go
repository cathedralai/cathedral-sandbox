package main

// The billing deadline of claimed rooms (AB#894 phase 2 PR 8; design 8.5).
//
// A claimed room is billed only up to its billing deadline: the earlier of
// the latest lifetime the broker durably granted and the room's confirmed
// hotel expiry, plus claimDeadlineSlack. The hotel sets expires_at on its own
// clock, so the grant caps what a guest clock that runs ahead could stretch.
//
//   - The initial grant (the claim's own lifetime) and the first confirmed
//     expiry (the claim answer's expires_at) ride inside the won; nothing is
//     written before the claim's hotel call. Before each later lifetime call a
//     granted record with an operation id and the deadline it allows is written
//     and awaited. That grant is provisional while the call is in flight. It
//     becomes the room's on the hotel's success, or as the later bound when
//     the outcome is unknown (answered), so a call the hotel refuses, or one
//     cut off, never lowers the deadline in force.
//   - The confirmed expiry moves at once on a successful lifetime answer that
//     carries expires_at. A list's readable expires_at raises it always and
//     lowers it only when the list was asked for after the room's last
//     successful lifetime answer. Both are capped by the grant. A list without
//     a readable expires_at changes nothing, and nothing ever bills on the
//     grant alone: with no confirmed expiry there is no permission to bill.
//   - Lifetime changes of one room take turns: a second waits until the first
//     has its answer or its claimLifetimeTimeout.
//   - Past the deadline the customer run's seconds stop growing and an alarm
//     is logged (usage_meter.go); the room is never deleted for it. Seconds
//     between an old deadline and a later confirmation are never billed.
//
// Rooms with no mapping have no deadline: they bill and extend as before.

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"math"
	"sync"
	"time"
)

// Bounds of the billing deadline ([D], design 8.5); vars for tests.
var (
	claimDeadlineSlack   = 60 * time.Second // billing goes on this long past the deadline's earlier bound
	claimLifetimeTimeout = 50 * time.Second // a claimed room's lifetime call, and so the longest a turn is held for it
	claimGrantedWait     = 5 * time.Second  // the granted record's wait, as a revoked's
)

// claimBilling is a claimed room's billing deadline state. Its fields are
// guarded by b.mu; turn orders the room's lifetime changes.
type claimBilling struct {
	grant      time.Time // the latest durable grant: the latest expiry it allows
	lifetime   int       // that grant's lifetime in seconds: what a call that names none sends
	confirmed  time.Time // the confirmed hotel expiry, never past grant; zero: none, no permission to bill
	answeredAt time.Time // when the room's last successful lifetime answer arrived
	turn       chan struct{}
}

// newClaimBilling is the deadline state m starts with: its grant and first
// confirmed expiry, from the won and any later granted record.
func newClaimBilling(m *roomMapping) *claimBilling {
	cb := &claimBilling{grant: m.grant, lifetime: m.lifetime, turn: make(chan struct{}, 1)}
	if !m.expires.IsZero() {
		cb.confirmed = cb.capped(m.expires)
	}
	return cb
}

// capped is e, never past the grant.
func (cb *claimBilling) capped(e time.Time) time.Time {
	if cb.grant.Before(e) {
		return cb.grant
	}
	return e
}

// deadline is the billing deadline; zero when no expiry is confirmed.
func (cb *claimBilling) deadline() time.Time {
	if cb.confirmed.IsZero() {
		return time.Time{}
	}
	return cb.capped(cb.confirmed).Add(claimDeadlineSlack)
}

// billingDeadlineLocked gives the usage meter claimed room rm's deadline.
// A revoked room's run is cut at its revoke instead (claims_revoke.go).
// Caller holds b.mu.
func (b *broker) billingDeadlineLocked(rm *room) {
	if rm.bill == nil || rm.mapping == nil || rm.revoke != nil {
		return
	}
	b.usageMeter.setDeadline(rm.mapping.run, rm.bill.deadline())
}

// parseHotelTime reads a hotel time (RFC 3339, fractional seconds allowed).
func parseHotelTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// noteListedExpiryLocked applies a room list's expires_at to claimed room
// rm. asked: when that list was asked for. A later value raises the
// confirmed expiry; an earlier one lowers it only when the list was asked
// for after the room's last successful lifetime answer, so a list that
// started before an extension's answer cannot undo it. Both capped by the
// grant. Unreadable: nothing changes. Caller holds b.mu.
func (b *broker) noteListedExpiryLocked(rm *room, expiresAt string, asked time.Time) {
	cb := rm.bill
	if cb == nil || rm.mapping == nil || rm.revoke != nil {
		return
	}
	e, ok := parseHotelTime(expiresAt)
	if !ok {
		return
	}
	e = cb.capped(e)
	switch {
	case e.After(cb.confirmed):
	case e.Before(cb.confirmed) && asked.After(cb.answeredAt):
	default:
		return
	}
	cb.confirmed = e
	b.billingDeadlineLocked(rm)
}

// claimGrantedRecord is the body of a granted (design 2.1): written and
// awaited before a later lifetime call of a claimed room.
type claimGrantedRecord struct {
	RunID           string `json:"run_id"`
	OpID            string `json:"op_id"`
	LifetimeSeconds int    `json:"lifetime_seconds"`
	Deadline        int64  `json:"deadline"` // ms, broker clock: the latest expiry this call allows
}

// claimLifetime is one lifetime change of a claimed room in flight. It holds
// the room's turn from before its allowance check until its answer is
// applied.
type claimLifetime struct {
	b    *broker
	rm   *room
	turn chan struct{}
	once sync.Once
	// The call's provisional grant, set by grant: durable in its granted
	// record, the room's only once the hotel answers (answered).
	run      string
	next     time.Time
	nextLife int
}

// beginLifetime takes claimed room rm's lifetime turn: it waits until the
// room's previous lifetime change has its answer or its timeout. nil, nil:
// rm has no billing deadline (no mapping), today's path. An error: ctx
// ended first (the client left, or a revoke cancelled the call).
func (b *broker) beginLifetime(ctx context.Context, rm *room) (*claimLifetime, error) {
	b.mu.Lock()
	var turn chan struct{}
	if rm.bill != nil && rm.mapping != nil {
		turn = rm.bill.turn
	}
	b.mu.Unlock()
	if turn == nil {
		return nil, nil
	}
	select {
	case turn <- struct{}{}:
		return &claimLifetime{b: b, rm: rm, turn: turn}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// end gives the turn back. Safe to call more than once.
func (l *claimLifetime) end() {
	if l != nil {
		l.once.Do(func() { <-l.turn })
	}
}

// prepare is a native lifetime call's body for the hotel: ttl_seconds whole,
// or the room's granted lifetime when the body names none (the hotel would
// reuse the room's own), so the grant and the call agree. Then the call's
// provisional grant.
// A body that is not a JSON object, or a ttl_seconds that is not a number of
// seconds 1 or more, is refused before anything is written or sent.
func (l *claimLifetime) prepare(body []byte) ([]byte, *apiErr) {
	doc := map[string]any{}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &doc); err != nil || doc == nil {
			return nil, &apiErr{400, "invalid_json", "a lifetime request body must be a JSON object"}
		}
	}
	l.b.mu.Lock()
	ttl := l.rm.bill.lifetime
	l.b.mu.Unlock()
	if v := doc["ttl_seconds"]; v != nil {
		n, ok := numberOf(v)
		if !ok || n < 1 {
			return nil, &apiErr{400, "invalid_ttl", "ttl_seconds must be a number of seconds, 1 or more"}
		}
		ttl = int(math.Min(math.Floor(n), math.MaxInt32))
	}
	doc["ttl_seconds"] = ttl
	out, _ := json.Marshal(doc)
	l.grant(ttl)
	return out, nil
}

// grant writes the granted record of a call that sends ttl seconds and
// waits for it. The grant stays provisional, and the deadline in force
// unchanged, until the hotel answers (answered). It is written before the
// call so a broker that dies after the hotel applied a longer lifetime
// still bills to it from the next list, inside this grant. The call goes
// ahead when the record was not acknowledged in time: a restart then keeps
// the older grant, and the confirmed expiry, set only by the hotel's
// answers and lists, still bounds the bill.
func (l *claimLifetime) grant(ttl int) {
	b, rm := l.b, l.rm
	g := time.UnixMilli(time.Now().Add(time.Duration(ttl) * time.Second).UnixMilli()) // as the record holds it
	b.mu.Lock()
	run := rm.mapping.run
	b.mu.Unlock()
	if err := b.writeGranted(run, ttl, g); err != nil {
		log.Printf("ready rooms: room %s: granted not acknowledged: %v; the lifetime call goes ahead, and a restart keeps the older grant", rm.id, err)
	}
	l.run, l.next, l.nextLife = run, g, ttl
}

// writeGranted writes a granted record of run's lifetime ttl allowing
// deadline g, and waits for it.
func (b *broker) writeGranted(run string, ttl int, g time.Time) error {
	body, _ := json.Marshal(claimGrantedRecord{RunID: run, OpID: newUUID(), LifetimeSeconds: ttl, Deadline: g.UnixMilli()})
	return waitClaimRecord(b.appendClaimRecord("granted", body), claimGrantedWait)
}

// answered applies the lifetime call's answer and gives the turn back. Only
// the hotel's word (this answer, or a later list) moves the deadline.
//   - A success: the hotel set the lifetime the call sent, so the call's
//     grant is the room's and the confirmed expiry never stays past it; an
//     expires_at moves the confirmed expiry at once, capped by that grant.
//     Any success is the room's last successful answer.
//   - A 4xx: the hotel applied nothing, so the grant in force stays.
//   - No answer or any other status (a timeout, the client or a revoke
//     cutting the call off, a 5xx): the outcome is unknown, so the later of
//     the two grants holds. A longer call's stays, so a list that shows it
//     applied late bills to it and never past it. A shorter call's does not,
//     so a call that never landed cuts no billing short; if it did land, the
//     next list lowers the confirmed expiry to the hotel's. Either way the
//     bill never passes what the hotel confirmed: only its answers and lists
//     set the confirmed expiry, and the grant only caps it.
//
// When the grant in force is not the call's, a granted record puts it back
// as the latest, so a restart does not take the failed call's. It is written
// before the turn is given back, so the next call's record follows it.
func (l *claimLifetime) answered(status int, out []byte, err error) {
	defer l.end()
	b, rm := l.b, l.rm
	if err == nil && status >= 200 && status <= 299 {
		now := time.Now()
		var doc struct {
			ExpiresAt string `json:"expires_at"`
		}
		_ = json.Unmarshal(out, &doc)
		e, ok := parseHotelTime(doc.ExpiresAt)
		b.mu.Lock()
		defer b.mu.Unlock()
		cb := rm.bill
		cb.grant, cb.lifetime = l.next, l.nextLife
		cb.answeredAt = now
		if ok {
			cb.confirmed = e
		}
		cb.confirmed = cb.capped(cb.confirmed)
		b.billingDeadlineLocked(rm)
		return
	}
	refused := err == nil && status >= 400 && status <= 499
	b.mu.Lock()
	cb := rm.bill
	prev, prevLife := cb.grant, cb.lifetime
	if !refused && l.next.After(prev) {
		cb.grant, cb.lifetime = l.next, l.nextLife // a cap only: the confirmed expiry is unchanged
	}
	putBack := !cb.grant.Equal(l.next)
	b.mu.Unlock()
	if !putBack {
		return
	}
	if werr := b.writeGranted(l.run, prevLife, prev); werr != nil {
		log.Printf("ready rooms: room %s: granted put back not acknowledged: %v; a restart may keep the failed lifetime call's grant", rm.id, werr)
	}
}

// lifetimeRefusal answers a lifetime call of claimed room rm that ended
// while it waited for its turn: 409 sandbox_deleting when a revoke cancelled
// it, else the client left.
func (b *broker) lifetimeRefusal(rm *room) *apiErr {
	if b.fenced(rm, time.Time{}) {
		return &apiErr{409, "sandbox_deleting", "this sandbox is being deleted"}
	}
	return &apiErr{499, "client_gone", "request cancelled"}
}
