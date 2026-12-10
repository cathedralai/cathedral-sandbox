// Snapshot hold: a create from a snapshot waits for a room on its hotel.
//
// A fork (a create with snapshot_id) can start only on the hotel that holds
// the snapshot (images.go snapshotPlacement, pl.only). Before 7 Dec 2026 a
// fork whose hotel was full got an instant 503 snapshot_hotel_unavailable
// with Retry-After 5. A paying customer's client retried every 2-3 s and one
// batch became hundreds of refusals: 1,060 on 7 Dec, while the hotel freed a
// room every few seconds (fork rooms lived a median 106 s, n=123).
//
// Two parts, both set by the top-level config field snapshot_hold:
//
//  1. Hold (wait_seconds, default 120; 0: off). A fork whose hotel has no
//     free room joins that hotel's line and waits, first come first served,
//     until a room is free, then starts there as before. It answers 503
//     snapshot_hotel_unavailable only when the wait is over, with
//     Retry-After holdRetryAfter, or at once when the line already holds
//     max_waiting forks (default 64). A client that goes away leaves the
//     line and starts nothing. A create_timeout_seconds deadline ends the
//     wait too (503 create_timeout, as for a slot wait). A hotel that is
//     down, draining, resting, silent, not admitted or short of disk only
//     gets no hold (or ends one): the fork is answered as before. A fresh or
//     keyed (detached) create is never held. The API's create
//     call to the broker waits 300 s and answers the customer "creating" at
//     40 s, so a held fork looks like a slow create, not a refusal.
//  2. Reserve (reserve_rooms, default 2; 0: off). A create that is not a
//     fork, and so may start on any hotel, keeps off a hotel where forks
//     wait, and leaves reserve_rooms free rooms on a hotel that took a fork
//     in the last forkRecent, while another hotel of the same placement tier
//     has a free room. When none has, it goes there as before: the reserve
//     never refuses a create and never stops a running room. reserve_rooms
//     0 turns the whole reserve off.
//
// The field is reloadable (reload.go): absent means the defaults above.
package main

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

const (
	defaultHoldWaitSeconds = 120
	defaultHoldMaxWaiting  = 64
	defaultReserveRooms    = 2
	// maxHoldWaitSeconds keeps a hold plus the hotel's fork start inside the
	// API's 300 s create call (polaris CREATE_TIMEOUT_SECONDS).
	maxHoldWaitSeconds = 240
	maxHoldMaxWaiting  = 1000
	maxReserveRooms    = 64
	// forkRecent: how long a hotel that took or queued a fork keeps its
	// reserve for later forks of the same batch.
	forkRecent = 15 * time.Minute
	// holdRetryAfter (seconds) on a fork refused after or instead of a hold.
	holdRetryAfter = 30
)

// forkHoldPoll is how often a waiting fork looks again. A var for tests.
var forkHoldPoll = 250 * time.Millisecond

// snapshotHoldConfig is the snapshot_hold config field. A nil pointer field
// takes its default; 0 turns that part off.
type snapshotHoldConfig struct {
	WaitSeconds  *int `json:"wait_seconds,omitempty"`
	MaxWaiting   *int `json:"max_waiting,omitempty"`
	ReserveRooms *int `json:"reserve_rooms,omitempty"`
}

// snapshotHold is the setting in force, defaults filled in.
type snapshotHold struct {
	wait       time.Duration
	maxWaiting int
	reserve    int
}

func intOr(p *int, def int) int {
	if p == nil {
		return def
	}
	return *p
}

func (c *snapshotHoldConfig) resolve() snapshotHold {
	if c == nil {
		c = &snapshotHoldConfig{}
	}
	return snapshotHold{
		wait:       time.Duration(intOr(c.WaitSeconds, defaultHoldWaitSeconds)) * time.Second,
		maxWaiting: intOr(c.MaxWaiting, defaultHoldMaxWaiting),
		reserve:    intOr(c.ReserveRooms, defaultReserveRooms),
	}
}

func checkSnapshotHold(c *snapshotHoldConfig) error {
	if c == nil {
		return nil
	}
	check := func(name string, p *int, max int) error {
		if p != nil && (*p < 0 || *p > max) {
			return fmt.Errorf("config: snapshot_hold.%s must be from 0 to %d", name, max)
		}
		return nil
	}
	if err := check("wait_seconds", c.WaitSeconds, maxHoldWaitSeconds); err != nil {
		return err
	}
	if err := check("max_waiting", c.MaxWaiting, maxHoldMaxWaiting); err != nil {
		return err
	}
	return check("reserve_rooms", c.ReserveRooms, maxReserveRooms)
}

// snapHoldNow is the setting in force: a reload's, else the start's.
func (b *broker) snapHoldNow() snapshotHold {
	if p := b.snapHold.Load(); p != nil {
		return *p
	}
	return b.cfg.SnapshotHold.resolve()
}

// isFork: the create starts from a snapshot on its one hotel.
func (pl placement) isFork() bool { return pl.only != nil && pl.hotelSnap != "" }

// forkTicket is one fork's place in its hotel's line, with the fork's
// placement so a fork behind it can see whether it would fit. Not zero-size:
// Go may give pointers to distinct zero-size values the same address, and
// the line tells tickets apart by pointer.
type forkTicket struct {
	since time.Time
	pl    placement
}

func dropTicket(q []*forkTicket, t *forkTicket) []*forkTicket {
	for i, x := range q {
		if x == t {
			return append(q[:i:i], q[i+1:]...)
		}
	}
	return q
}

// reservedForForks: the free rooms of h that a create which is not a fork
// leaves alone in its first pick pass: all of them while forks wait on h,
// reserve_rooms after a recent fork, none when reserve_rooms is 0.
// Caller holds b.mu.
func (b *broker) reservedForForks(h *hotel, now time.Time) int {
	reserve := b.snapHoldNow().reserve
	switch {
	case reserve <= 0:
		return 0
	case len(h.forkLine) > 0:
		return 1 << 30
	case !h.forkSeen.IsZero() && now.Sub(h.forkSeen) < forkRecent:
		return reserve
	}
	return 0
}

// forkMayWait: a room ending on h could start this fork, so a wait can
// help. h is still the hotel's live object, up, admitted with a fresh pass,
// not draining, leaving, resting, silent or waiting for its first room
// check, and not short of disk only. Otherwise the fork is answered at once
// as before (noRoom, or disk_sold_out). Caller holds b.mu.
func (b *broker) forkMayWait(h *hotel, pl placement, tried map[*hotel]bool, now time.Time) bool {
	if b.hotelByID(h.cfg.ID) != h || !h.ok || h.drain() || h.listSilent || h.leaving || now.Before(h.backoffUntil) ||
		!b.admitted(h, now) || b.awaitsRoomCheck(h) || !b.freshAttestOK(h, now) {
		return false
	}
	if b.pick(tried, pl) == nil && b.pick(tried, pl.withoutDisk()) != nil {
		return false // rooms free but disk short
	}
	return true
}

// forkMayGo: pl fits on h now and no fork ahead of t in h's line (every fork
// in it when t is nil) fits too. A fork ahead that does not fit (a bigger
// room) does not hold up a smaller one behind it. Caller holds b.mu.
func (b *broker) forkMayGo(h *hotel, t *forkTicket, pl placement, tried map[*hotel]bool) bool {
	if b.pick(tried, pl) == nil {
		return false
	}
	for _, x := range h.forkLine {
		if x == t {
			break
		}
		if b.pick(map[*hotel]bool{}, x.pl) != nil {
			return false // an earlier fork fits: it goes first
		}
	}
	return true
}

// lockForkTurn takes b.mu for one attempt of createOne and returns with it
// held when res is nil. For a fork on a full hotel it first waits in the
// hotel's line (see the file comment); then the pick that follows under the
// same b.mu hold finds the room, or, when the hotel can no longer take it by
// waiting, answers as before. A non-nil res is the create's answer, with
// b.mu not held.
//
// No hold for a fresh create (it goes to its hotel once, AB#683) or for a
// create no caller can end (a keyed native create runs detached,
// native_claim.go keyedCreateContext): a gone client must not keep a place.
// No hold for a create a guest yield rule matches (yield.go): its rule may
// keep it off the hotel however long it waits, and a waiting fork takes a
// place in the line and holds every free room of the hotel from other
// creates (reservedForForks). The hold is for customers.
func (b *broker) lockForkTurn(ctx context.Context, pl placement, tried map[*hotel]bool) (res *createResult) {
	b.mu.Lock()
	if !pl.isFork() || tried[pl.only] || pl.fresh != nil || ctx.Done() == nil || len(pl.yield) > 0 {
		return nil // as before; a yielding fork (our CI, yield.go) is never held either
	}
	h := pl.only
	now := time.Now()
	h.forkSeen = now
	cfg := b.snapHoldNow()
	if cfg.wait <= 0 || !b.forkMayWait(h, pl, tried, now) || b.forkMayGo(h, nil, pl, tried) {
		return nil // hold off, a wait would not help, or a free room and nobody ahead who fits
	}
	if len(h.forkLine) >= cfg.maxWaiting {
		b.mu.Unlock()
		r := forkHoldRefused("the hotel that holds this snapshot is full and " + strconv.Itoa(len(h.forkLine)) +
			" creates from snapshots already wait for it; retry after Retry-After seconds")
		return &r
	}
	t := &forkTicket{since: now, pl: pl}
	h.forkLine = append(h.forkLine, t)
	b.noteHoldPressureLocked()
	end := now.Add(cfg.wait)
	leave := func() {
		h.forkLine = dropTicket(h.forkLine, t)
		b.noteHoldPressureLocked()
	}
	for {
		now = time.Now()
		h.forkSeen = now
		var out createResult
		switch {
		case ctx.Err() != nil:
			out = clientGone()
		case createDeadlinePassed(pl):
			out = createTimedOut()
		case !b.forkMayWait(h, pl, tried, now):
			leave()
			return nil // the hotel can no longer take it by waiting: answered as before
		case b.forkMayGo(h, t, pl, tried):
			leave()
			return nil // our turn and a free room: b.mu stays held for the pick
		case !now.Before(end):
			out = forkHoldRefused(fmt.Sprintf("the hotel that holds this snapshot had no free room for %d s; retry after Retry-After seconds, or push the snapshot to a registry and create from the image", int(cfg.wait/time.Second)))
		default:
			b.mu.Unlock()
			tm := time.NewTimer(forkHoldPoll)
			select {
			case <-ctx.Done():
			case <-tm.C:
			}
			tm.Stop()
			b.mu.Lock()
			continue
		}
		leave()
		b.mu.Unlock()
		return &out
	}
}

func forkHoldRefused(msg string) createResult {
	return createResult{status: 503, header: http.Header{"Retry-After": {strconv.Itoa(holdRetryAfter)}},
		doc: errDoc("snapshot_hotel_unavailable", msg)}
}
