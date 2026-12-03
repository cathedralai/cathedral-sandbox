package main

// Delete for claimed rooms: revoke, fence, then clean up (AB#894 phase 2
// PR 7; design 4). Claimed rooms only: every other room, cold fallbacks
// included, keeps today's delete and cancellation unchanged.
//
// Entry. Every room route, the terminal path from its handshake on and every
// background command worker (re-attached ones included) is registered on a
// claimed room for as long as it runs (enterRoom, registerRoomCall). A
// revoked room refuses every route with 409 sandbox_deleting except a DELETE
// of that room, which is idempotent.
//
// Revoke (revokeClaimed). In one b.mu step: the room is revoked at
// revoked_at, the usage meter cuts its customer run there (its observed time
// cannot grow), the room's later sightings go to its cleanup run (the pool
// guest, not billable), and its registered calls are taken. Outside the
// lock: every call and worker is cancelled and every terminal socket closed;
// the hotel delete is sent and retried inside 5 s on any reply that is not a
// 204; the revoked record (with whether the hotel accepted) is awaited at
// most 5 s; then the customer run's ended reading is written at revoked_at.
//
// Until removed (revokeWorker). The hotel delete is retried with backoff
// until it is accepted, then the room's GET is polled until it answers 404.
// Only that 404 releases the room (and its cap slot) and writes removed; a
// list that leaves the room out does not, because the hotel hides a
// deleting room before it is removed. An alarm is logged after 15 min.
//
// Background results. A command that finished before revoked_at keeps its
// result; one that had not becomes cancelled_by_delete with no output, and a
// later hotel answer for it is dropped, after a restart too.
//
// Withheld snapshots. A snapshot answer the fence withholds names a snapshot
// the hotel made that the client never learns of; the broker deletes it at
// the hotel in the background (deleteFencedSnapshot).

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// Bounds of the revoke (design 4, [D]); vars for tests.
var (
	revokeHotelWait    = 5 * time.Second // step 3: the hotel delete's wait for a 204
	revokeShortBackoff = []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}
	revokeRecordWait   = 5 * time.Second // step 4: the revoked record's wait, as 2.5
	revokeRetryFirst   = time.Second     // step 7: the cleanup's backoff, 1, 2, 4 up to 60 s
	revokeRetryMax     = time.Minute
	revokeAlarmAfter   = 15 * time.Minute
)

// Hooks of the revoke. Production logs the alarm and leaves the rest empty.
var (
	revokeAlarm = func(bid string, since time.Duration) {
		log.Printf("ALARM ready rooms: revoked room %s is not removed after %s", bid, since.Round(time.Second))
	}
	revokeAfterCut  = func(bid string) {} // step 1 is done; the cancels are next
	roomAnswerReady = func(bid string) {} // a room route read its hotel answer; the fence check is next
)

// revokeBounds are a cleanup worker's bounds and alarm, read when it starts
// so a running worker never reads the package vars above.
type revokeBounds struct {
	retryFirst, retryMax, alarmAfter, recordWait time.Duration
	alarm                                        func(bid string, since time.Duration)
}

func currentRevokeBounds() revokeBounds {
	return revokeBounds{revokeRetryFirst, revokeRetryMax, revokeAlarmAfter, revokeRecordWait, revokeAlarm}
}

// roomRevoke is a claimed room's revocation. Its fields are guarded by b.mu;
// mu orders the hotel deletes and record writes of one room's deletes.
type roomRevoke struct {
	mu       sync.Mutex
	at       time.Time           // revoked_at: the fence and the billing cutoff
	since    time.Time           // when this process took the obligation, for the alarm
	accepted bool                // the hotel answered a delete 204 (or 404: no such room)
	durable  bool                // the revoked record is acknowledged
	ended    bool                // the customer run's ended reading is queued
	removed  bool                // the hotel GET answered 404: the room is gone
	worker   bool                // the cleanup worker runs
	wake     chan struct{}       // wakes the cleanup worker's wait
	outcome  *claimOutcomeRecord // a won create's new outcome (the after-win path), in the record
	alarmed  bool
}

// revokedRoom is what the broker keeps of a revocation by broker room id,
// from the revoke or the journal, after the room is gone too: the exec poll
// and a repeated delete read it. Guarded by b.mu.
type revokedRoom struct {
	guest, run string
	at         time.Time
	removed    bool
}

// roomCall is one call registered on a room: a route, a terminal handshake
// or pump, a background worker. cancel ends it.
type roomCall struct{ cancel func() }

// revocationOf is bid's revocation, nil if none. Caller holds b.mu.
func (b *broker) revocationOf(bid string) *revokedRoom {
	if b.pool == nil {
		return nil
	}
	return b.pool.revocations[bid]
}

// enterRoom is the entry of a room route on rm (design 4, "Entry"). The
// caller has checked ownership as today. A revoked room answers 409
// sandbox_deleting to every route but a DELETE of itself (del). On a claimed
// room the route's call is registered with a context a revoke cancels;
// leave removes it. A room without a mapping takes today's path: ctx as it
// was, nothing registered.
func (b *broker) enterRoom(ctx context.Context, rm *room, del bool) (context.Context, func(), *apiErr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if rv := rm.revoke; rv != nil && !del {
		if rv.removed {
			return ctx, func() {}, &apiErr{410, "sandbox_gone", "sandbox " + rm.id + " is gone: deleted"}
		}
		return ctx, func() {}, &apiErr{409, "sandbox_deleting", "this sandbox is being deleted"}
	}
	if rm.mapping == nil || del || b.pool == nil {
		return ctx, func() {}, nil
	}
	cctx, cancel := context.WithCancel(ctx)
	return cctx, b.addRoomCallLocked(rm.id, cancel), nil
}

// registerRoomCall registers cancel on room bid for a call that outlives a
// route: a terminal pump, a background worker, a re-attached worker. mapped:
// only while bid is a claimed room the broker holds (a route's worker);
// false registers whatever the room is (a re-attached worker, whose room may
// be mapped only by a later sync). ok false: bid is revoked; nothing was
// registered and the caller ends the call.
func (b *broker) registerRoomCall(bid string, mapped bool, cancel func()) (leave func(), ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pool == nil {
		return func() {}, true
	}
	if b.revocationOf(bid) != nil {
		return func() {}, false
	}
	if mapped && !b.claimedRoomLocked(bid) {
		return func() {}, true
	}
	return b.addRoomCallLocked(bid, cancel), true
}

// claimedRoomLocked reports whether bid is a claimed room in a room map.
// Caller holds b.mu.
func (b *broker) claimedRoomLocked(bid string) bool {
	hotelID, hid, _ := cutRoomID(bid)
	h := b.hotelByID(hotelID)
	if h == nil {
		return false
	}
	rm := h.rooms[hid]
	return rm != nil && rm.mapping != nil
}

func (b *broker) addRoomCallLocked(bid string, cancel func()) func() {
	c := &roomCall{cancel: cancel}
	if b.pool.calls == nil {
		b.pool.calls = map[string]map[*roomCall]struct{}{}
	}
	if b.pool.calls[bid] == nil {
		b.pool.calls[bid] = map[*roomCall]struct{}{}
	}
	b.pool.calls[bid][c] = struct{}{}
	return func() {
		b.mu.Lock()
		if set := b.pool.calls[bid]; set != nil {
			delete(set, c)
			if len(set) == 0 {
				delete(b.pool.calls, bid)
			}
		}
		b.mu.Unlock()
		cancel()
	}
}

// fenced reports whether a hotel answer for claimed room rm read at readAt
// (zero: the call failed) must be withheld: the room was revoked at or
// before it (design 4, "answers already read"). An answer read before the
// revoke finished while billed and is written. Unclaimed rooms: never.
func (b *broker) fenced(rm *room, readAt time.Time) bool {
	roomAnswerReady(rm.id)
	b.mu.Lock()
	defer b.mu.Unlock()
	rv := rm.revoke
	return rv != nil && (readAt.IsZero() || !readAt.Before(rv.at))
}

// fenceAnswer serves a route of claimed room rm into a buffer and writes its
// answer only if no revoke of rm came before the answer was complete
// (design 4, "answers already read"); otherwise 409 sandbox_deleting, in the
// compat envelope for a compat route. For the routes whose handlers write
// the answer themselves (compat files, tar and stat, snapshot,
// release-proof): the handler's end stands in for the time its hotel answer
// was read, so the check errs toward the 409. Unclaimed rooms are served as
// today, unbuffered. withheld: the 409 replaced the answer.
func (b *broker) fenceAnswer(w http.ResponseWriter, rm *room, claimed, compat bool, serve func(w http.ResponseWriter)) (withheld bool) {
	if !claimed {
		serve(w)
		return false
	}
	c := &capture{hdr: http.Header{}, status: 200}
	serve(c)
	if b.fenced(rm, time.Now()) {
		if compat {
			compatErr(w, 409, "sandbox_deleting", "this sandbox is being deleted", 0)
		} else {
			writeErr(w, 409, "sandbox_deleting", "this sandbox is being deleted")
		}
		return true
	}
	for k, v := range c.hdr {
		w.Header()[k] = v
	}
	w.WriteHeader(c.status)
	_, _ = w.Write(c.buf.Bytes())
	return false
}

// deleteFencedSnapshot deletes snapshot sid at rm's hotel: the hotel made it
// for a snapshot answer of claimed room rm that the fence withheld, so the
// client never learns its id and nothing else would delete it. The call is a
// customer's snapshot delete (handleSnapshot), owner-scoped to g, in the
// background with the cleanup's backoff until the hotel answers 2xx or 404,
// or the pool stops.
func (b *broker) deleteFencedSnapshot(rm *room, g *guestState, sid string) {
	log.Printf("ready rooms: room %s: snapshot %s.%s finished after the revoke; its answer is withheld and the snapshot is deleted at the hotel", rm.id, rm.h.cfg.ID, sid)
	b.mu.Lock()
	var stop <-chan struct{}
	if b.pool != nil {
		stop = b.pool.stopCh()
	}
	b.mu.Unlock()
	go fencedSnapshotWorker(rm.h, g, sid, stop, currentRevokeBounds())
}

func fencedSnapshotWorker(h *hotel, g *guestState, sid string, stop <-chan struct{}, lim revokeBounds) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	path := "/v1/snapshots/" + url.PathEscape(sid)
	for backoff := lim.retryFirst; ; backoff = min(backoff*2, lim.retryMax) {
		status, _, _, err := h.doGuest(ctx, g, "DELETE", path, nil, nil, 2*time.Minute)
		if err == nil && (status/100 == 2 || status == 404) {
			return
		}
		t := time.NewTimer(backoff)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return
		}
	}
}

// revokeResult is how far a claimed room's delete got (design 4's table).
type revokeResult struct {
	accepted bool // the hotel accepted the delete
	durable  bool // the revoked record is acknowledged
	removed  bool // the hotel GET answered 404
}

// revokeClaimed deletes claimed room rm (design 4, steps 1 to 6). A first
// call revokes, cuts and cancels; a repeated one (a repeated DELETE, a bulk
// delete that matches again) never fences or cuts again: it sends the hotel
// delete if none was accepted, enqueues the revoked record if none is
// durable, and wakes the cleanup. outcome: a won create's new outcome, kept
// in the revoked record (the after-win path, answerClaimWin).
func (b *broker) revokeClaimed(rm *room, outcome *claimOutcomeRecord) revokeResult {
	b.mu.Lock()
	calls := b.revokeLocked(rm, outcome)
	b.mu.Unlock()
	return b.finishRevoke(rm, calls)
}

// revokeLocked is step 1, the one b.mu step: a first call revokes rm at now,
// cuts its customer run, sends its later sightings to the cleanup run and
// takes its registered calls; a repeated one wakes the cleanup. Caller holds
// b.mu.
func (b *broker) revokeLocked(rm *room, outcome *claimOutcomeRecord) (calls []*roomCall) {
	if rv := rm.revoke; rv != nil {
		select {
		case rv.wake <- struct{}{}:
		default:
		}
		return nil
	}
	now := time.Now()
	rm.revoke = &roomRevoke{at: now, since: now, wake: make(chan struct{}, 1), outcome: outcome}
	rm.deleteSent = true
	if rm.state == stRunning {
		rm.state, rm.since, rm.vanished = stDeleting, now, now
	}
	b.usageMeter.cut(rm.mapping.run) // the customer run's time stops here
	for c := range b.pool.calls[rm.id] {
		calls = append(calls, c)
	}
	delete(b.pool.calls, rm.id)
	if b.pool.revocations == nil {
		b.pool.revocations = map[string]*revokedRoom{}
	}
	b.pool.revocations[rm.id] = &revokedRoom{guest: rm.guest, run: rm.mapping.run, at: now}
	return calls
}

// finishRevoke is steps 2 to 6 after revokeLocked, outside b.mu: the
// cancels, the hotel delete, the revoked record and the ended reading; then
// the cleanup worker.
func (b *broker) finishRevoke(rm *room, calls []*roomCall) revokeResult {
	b.mu.Lock()
	rv, guest := rm.revoke, rm.guest
	at := rv.at
	b.mu.Unlock()
	revokeAfterCut(rm.id)
	// The background commands first: a re-attached worker that sees its
	// cancel then finds its command ended (resumeNativeExec).
	b.cancelRoomExecs(rm.id, guest, at)
	for _, c := range calls {
		c.cancel()
	}
	rv.mu.Lock()
	defer rv.mu.Unlock()
	b.revokeHotelDelete(rm, rv)
	b.writeRevoked(rm, rv)
	b.mu.Lock()
	res := revokeResult{accepted: rv.accepted, durable: rv.durable, removed: rv.removed}
	b.mu.Unlock()
	b.startRevokeWorker(rm, rv)
	return res
}

// revokeHotelDelete is step 3: the hotel delete, waited for up to
// revokeHotelWait; any reply that is not a 204 is retried inside it with a
// short backoff. A 404 says the hotel holds no such room, so the GET that
// releases it follows. Caller holds rv.mu.
func (b *broker) revokeHotelDelete(rm *room, rv *roomRevoke) {
	b.mu.Lock()
	done := rv.accepted
	b.mu.Unlock()
	if done {
		return
	}
	deadline := time.Now().Add(revokeHotelWait)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	for i := 0; ; i++ {
		if b.hotelDeleteOnce(ctx, rm, rv, time.Until(deadline)) {
			return
		}
		wait := revokeShortBackoff[min(i, len(revokeShortBackoff)-1)]
		if time.Until(deadline) <= wait {
			return
		}
		time.Sleep(wait)
	}
}

// hotelDeleteOnce sends one hotel delete of rm and reports whether the hotel
// accepted it. Caller holds rv.mu.
func (b *broker) hotelDeleteOnce(ctx context.Context, rm *room, rv *roomRevoke, timeout time.Duration) bool {
	if timeout <= 0 {
		return false
	}
	status, _, _, err := rm.h.do(waitForConnUntilDeadline(ctx), "DELETE", "/v1/sandboxes/"+url.PathEscape(rm.hid), nil, nil, timeout)
	if err != nil || (status != 204 && status != 404) {
		return false
	}
	b.mu.Lock()
	rv.accepted = true
	b.mu.Unlock()
	return true
}

// writeRevoked is steps 4 and 5: the revoked record, enqueued while none is
// durable and awaited at most revokeRecordWait, then the customer run's
// ended reading at revoked_at. Caller holds rv.mu.
func (b *broker) writeRevoked(rm *room, rv *roomRevoke) {
	b.mu.Lock()
	durable, accepted, at, out := rv.durable, rv.accepted, rv.at, rv.outcome
	run, guest := rm.mapping.run, rm.guest
	b.mu.Unlock()
	if !durable {
		rec := claimRevokedRecord{RunID: run, Room: rm.id, Guest: guest, RevokedAt: at.UnixMilli(), EndAt: at.UnixMilli(),
			HotelAccepted: &accepted, Outcome: out}
		body, _ := json.Marshal(rec)
		if err := waitClaimRecord(b.appendClaimRecord("revoked", body), revokeRecordWait); err != nil {
			log.Printf("ready rooms: room %s: revoked not acknowledged: %v; the fence and the cutoff hold here, and a retried delete writes it again", rm.id, err)
			return
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rv.durable = true
	if !rv.ended {
		rv.ended = true
		b.usageMeter.end(rm.mapping.run, at, true) // with the cutoff in place: nothing after revoked_at counts
	}
}

// startRevokeWorker starts rm's cleanup worker once.
func (b *broker) startRevokeWorker(rm *room, rv *roomRevoke) {
	b.mu.Lock()
	start := !rv.worker && !rv.removed && b.pool != nil
	rv.worker = true
	var stop <-chan struct{}
	if b.pool != nil {
		stop = b.pool.stopCh()
	}
	b.mu.Unlock()
	if start {
		go b.revokeWorker(rm, rv, stop, currentRevokeBounds())
	}
}

// revokeWorker is step 7: the hotel delete until accepted, then the room's
// GET until it answers 404, which alone releases the room. Backoff 1, 2, 4
// up to 60 s; a repeated delete wakes it. It ends with the pool (a stop).
func (b *broker) revokeWorker(rm *room, rv *roomRevoke, stop <-chan struct{}, lim revokeBounds) {
	if trialSkips("claim revoke worker") {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-stop:
			cancel()
		case <-ctx.Done():
		}
	}()
	backoff := lim.retryFirst
	for {
		if b.revokeStep(ctx, rm, rv, lim.recordWait) {
			return
		}
		b.mu.Lock()
		since, alarm := time.Since(rv.since), !rv.alarmed && time.Since(rv.since) >= lim.alarmAfter
		if alarm {
			rv.alarmed = true
		}
		b.mu.Unlock()
		if alarm {
			lim.alarm(rm.id, since)
		}
		t := time.NewTimer(backoff)
		select {
		case <-t.C:
			backoff = min(backoff*2, lim.retryMax)
		case <-rv.wake:
			t.Stop()
			backoff = lim.retryFirst
		case <-ctx.Done():
			t.Stop()
			return
		}
	}
}

// revokeStep is one try of the cleanup; true when the room is removed.
func (b *broker) revokeStep(ctx context.Context, rm *room, rv *roomRevoke, recordWait time.Duration) bool {
	rv.mu.Lock()
	defer rv.mu.Unlock()
	b.mu.Lock()
	accepted, removed := rv.accepted, rv.removed
	b.mu.Unlock()
	if removed {
		return true
	}
	if !accepted && !b.hotelDeleteOnce(ctx, rm, rv, 30*time.Second) {
		return false
	}
	status, _, _, err := rm.h.do(ctx, "GET", "/v1/sandboxes/"+url.PathEscape(rm.hid), nil, nil, 30*time.Second)
	if err != nil || status != 404 {
		return false
	}
	b.revokeRemoved(rm, rv, recordWait)
	return true
}

// revokeRemoved applies the hotel GET's 404: the obligation ends. The
// customer run is ended at revoked_at if it was not (its record never became
// durable), the cleanup run ends, the room leaves the room map (its cap slot
// with it), the end record is the customer's, and removed is written.
func (b *broker) revokeRemoved(rm *room, rv *roomRevoke, recordWait time.Duration) {
	now := time.Now()
	b.mu.Lock()
	run := rm.mapping.run
	rv.removed = true
	if !rv.ended {
		rv.ended = true
		b.usageMeter.end(run, rv.at, true)
	}
	b.usageMeter.end(rm.runID(), now, true) // the cleanup run
	if r := b.revocationOf(rm.id); r != nil {
		r.removed = true
	}
	if rm.h.rooms[rm.hid] == rm {
		rec := b.newEndRecord(rm.h, rm, rv.at, endDeleted, "")
		rec.UUID = rm.mapping.run
		rec.Claim = &endClaim{Labels: rm.mapping.customerLabels, VCPU: rm.mapping.vcpu, MemoryGiB: rm.mapping.memGiB}
		b.addEnded(rec)
		b.release(rm.h, rm)
	}
	b.mu.Unlock()
	body, _ := json.Marshal(map[string]string{"run_id": run, "room": rm.id})
	if err := waitClaimRecord(b.appendClaimRecord("removed", body), recordWait); err != nil {
		log.Printf("ready rooms: room %s: removed not acknowledged: %v; the next start polls its GET again", rm.id, err)
	}
}

// cancelRoomExecs ends guest's background commands on bid that had not
// finished at revoked_at as cancelled_by_delete, with no output; their
// workers are cancelled and a later hotel answer for them is dropped
// (design 4 step 9). Finished ones keep their results.
func (b *broker) cancelRoomExecs(bid, guest string, at time.Time) {
	n := b.nexec
	var saved bool
	n.mu.Lock()
	for _, ex := range n.execs {
		if ex.Room == bid && ex.Guest == guest && ex.State == "running" {
			ex.State, ex.Result, ex.DoneAt = execCancelledByDelete, cancelledByDeleteResult(), at
			ex.Headers = nil
			if ex.cancel != nil {
				ex.cancel()
			}
			saved = true
		}
	}
	n.mu.Unlock()
	if saved {
		_ = b.saveNativeExecs()
	}
	b.mu.Lock()
	uuid := ""
	if r := b.revocationOf(bid); r != nil {
		uuid = r.run
	}
	b.mu.Unlock()
	b.compat.mu.Lock()
	for _, ex := range b.compat.execs {
		if ex.room == uuid && ex.state == "running" {
			ex.state, ex.result, ex.doneAt = execCancelledByDelete, cancelledByDeleteResult(), at
			ex.cancel()
		}
	}
	b.compat.mu.Unlock()
}

const execCancelledByDelete = "cancelled_by_delete"

func cancelledByDeleteResult() map[string]any {
	return map[string]any{"message": "the sandbox was deleted before the command finished; its output is withheld"}
}

// revokedExecView is the state a background command of a revoked room
// reads as (design 4 step 9): its own when it finished before revoked_at,
// else cancelled_by_delete with no output. ok false: bid is not revoked, or
// the command is not guest's.
func (b *broker) revokedExecView(bid, guest string, state string, doneAt time.Time) (cancelled bool) {
	b.mu.Lock()
	r := b.revocationOf(bid)
	b.mu.Unlock()
	if r == nil || r.guest != guest {
		return false
	}
	return state == "running" || state == execCancelledByDelete || doneAt.IsZero() || !doneAt.Before(r.at)
}

// The answers of design 4's table for a claimed room's delete.

// writeNativeRevokeAnswer is the native single delete's answer.
func writeNativeRevokeAnswer(w http.ResponseWriter, bid string, res revokeResult) {
	switch {
	case !res.durable:
		w.Header().Set("Retry-After", "1")
		writeErr(w, 503, "delete_not_recorded", "the delete could not be recorded in time; the room is fenced and no longer billed; send the delete again")
	case res.accepted:
		w.WriteHeader(204)
	default:
		writeJSON(w, 202, map[string]any{"id": bid, "state": "deleting", "cleanup_state": "pending"})
	}
}

// bulkClaimedState is a claimed room's entry in a bulk delete's claimed map.
func bulkClaimedState(res revokeResult) string {
	switch {
	case !res.durable:
		return "not_recorded"
	case res.accepted:
		return "deleted"
	default:
		return "deleting"
	}
}

// stopCh is the pool's stop: closed by close(), it ends the cleanup workers.
func (p *readyRooms) stopCh() <-chan struct{} {
	p.retryMu.Lock()
	defer p.retryMu.Unlock()
	if p.stop == nil {
		p.stop = make(chan struct{})
		if p.closed {
			close(p.stop)
		}
	}
	return p.stop
}

// cutRoomID splits a broker room id <hotel>.<hotel room id>.
func cutRoomID(bid string) (hotelID, hid string, ok bool) {
	for i := 0; i < len(bid); i++ {
		if bid[i] == '.' {
			return bid[:i], bid[i+1:], true
		}
	}
	return "", "", false
}

// revokedAndRemoved reports whether bid was g's claimed room that a revoke
// removed: a repeated delete answers from that completion (design 4, "A
// repeated delete").
func (b *broker) revokedAndRemoved(g *guestState, bid string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := b.revocationOf(bid)
	return r != nil && r.removed && r.guest == g.cfg.ID
}

// writeCancelledExec answers a background command poll with
// cancelled_by_delete and no output.
func writeCancelledExec(w http.ResponseWriter, execID string) {
	out := map[string]any{"exec_id": execID, "state": execCancelledByDelete}
	for k, v := range cancelledByDeleteResult() {
		out[k] = v
	}
	writeJSON(w, 200, out)
}

// revokedRoomOfRun is the broker id of g's revoked claimed room whose run
// (its compat id) is run, "" if none.
func (b *broker) revokedRoomOfRun(g *guestState, run string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pool == nil {
		return ""
	}
	for bid, r := range b.pool.revocations {
		if r.run == run && r.guest == g.cfg.ID {
			return bid
		}
	}
	return ""
}

// revokedNow reports whether bid is revoked.
func (b *broker) revokedNow(bid string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.revocationOf(bid) != nil
}

// answeredAt is when a hotel answer was read: now, or zero for a call that
// failed (a revoke's cancel ends it so).
func answeredAt(err error) time.Time {
	if err != nil {
		return time.Time{}
	}
	return time.Now()
}

// compatRevoke is a compat delete of claimed room rm (design 4's table): 200
// deleted with cleanup_state, confirmed once the hotel GET answers 404, else
// pending; 503 delete_not_recorded with Retry-After: 1 when the revoked
// record was not acknowledged in time.
func (b *broker) compatRevoke(w http.ResponseWriter, r *http.Request, rm *room, id string) {
	res := b.revokeClaimed(rm, nil)
	if !res.durable {
		compatErr(w, 503, "delete_not_recorded", "the delete could not be recorded in time; the room is fenced and no longer billed; send the delete again", 1)
		return
	}
	cleanup := "pending"
	if res.removed || (res.accepted && b.cleanupState(r.Context(), rm.id) == "confirmed") {
		cleanup = "confirmed"
	}
	b.compat.mu.Lock()
	b.compat.tombs[id] = compatTomb{bid: rm.id, at: time.Now()}
	b.compat.mu.Unlock()
	b.markDirty()
	writeJSON(w, 200, map[string]any{"id": id, "state": "deleted", "cleanup_state": cleanup})
}
