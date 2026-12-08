// Create hold: a non-fork create waits briefly when no matching hotel has a
// free room right now, instead of returning an instant 429 or 507.
//
// Configured by the top-level reloadable field create_hold (default ON):
//   - wait_seconds:          120 (0: off, instant rollback via reload; max 240)
//   - max_waiting:           64  (global cap; max 1000)
//   - max_waiting_per_guest: 16  (per-guest cap so one burst cannot starve others; max 256)
//
// Semantics:
//   - Broker-wide FIFO queue (non-HOL-blocking: a smaller create behind a big
//     create proceeds if a room fits the smaller create but not the big one).
//   - Wakes immediately on room release / hotel sync via a broadcast channel
//     plus a 250 ms fallback timer.
//   - Client disconnect (ctx.Done) drops the ticket at once and starts nothing.
//   - create_timeout_seconds ends the wait with 503 create_timeout.
//   - Snapshot forks keep strict priority via h.forkLine: a waiting general
//     create never takes a room on a hotel with a waiting fork that fits.
//   - Fixes the 7 Dec diskOnly + 507 traps: when one hotel is disk-blocked or
//     returned 507 while other untried healthy hotels are slot-full, the create
//     enters the hold queue (keeping tried so the failed hotel is never retried)
//     instead of returning 429 disk_sold_out or 507 immediately.
package main

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultCreateHoldWaitSeconds = 120
	defaultCreateHoldMaxWaiting  = 64
	defaultCreateHoldMaxPerGuest = 16
	maxCreateHoldWaitSeconds     = 240
	maxCreateHoldMaxWaiting      = 1000
	maxCreateHoldMaxPerGuest     = 256
)

// createHoldPoll is the fallback poll interval for waiting creates alongside
// the roomFreed broadcast channel. A var for tests.
var createHoldPoll = 250 * time.Millisecond

// createHoldConfig is the create_hold config field. Nil pointer fields take
// their defaults (120 s, 64 global, 16 per guest); wait_seconds 0 turns the
// hold off.
type createHoldConfig struct {
	WaitSeconds        *int `json:"wait_seconds,omitempty"`
	MaxWaiting         *int `json:"max_waiting,omitempty"`
	MaxWaitingPerGuest *int `json:"max_waiting_per_guest,omitempty"`
}

// createHold is the resolved create_hold setting in force.
type createHold struct {
	wait        time.Duration
	maxWaiting  int
	maxPerGuest int
}

func (c *createHoldConfig) resolve() createHold {
	if c == nil {
		c = &createHoldConfig{}
	}
	return createHold{
		wait:        time.Duration(intOr(c.WaitSeconds, defaultCreateHoldWaitSeconds)) * time.Second,
		maxWaiting:  intOr(c.MaxWaiting, defaultCreateHoldMaxWaiting),
		maxPerGuest: intOr(c.MaxWaitingPerGuest, defaultCreateHoldMaxPerGuest),
	}
}

func checkCreateHold(c *createHoldConfig) error {
	if c == nil {
		return nil
	}
	check := func(name string, p *int, limit int) error {
		if p != nil && (*p < 0 || *p > limit) {
			return fmt.Errorf("config: create_hold.%s must be from 0 to %d", name, limit)
		}
		return nil
	}
	if err := check("wait_seconds", c.WaitSeconds, maxCreateHoldWaitSeconds); err != nil {
		return err
	}
	if err := check("max_waiting", c.MaxWaiting, maxCreateHoldMaxWaiting); err != nil {
		return err
	}
	return check("max_waiting_per_guest", c.MaxWaitingPerGuest, maxCreateHoldMaxPerGuest)
}

// createHoldNow is the create_hold setting in force: a reload's, else the start's.
func (b *broker) createHoldNow() createHold {
	if p := b.createHold.Load(); p != nil {
		return *p
	}
	return b.cfg.CreateHold.resolve()
}

// createTicket is one waiting non-fork create's place in b.createLine.
// Guarded by b.mu.
type createTicket struct {
	since    time.Time
	guest    string
	pl       placement
	tried    map[*hotel]bool
	fellBack bool
}

func (t *createTicket) allowsHotelLocked(b *broker, h *hotel) bool {
	if t.pl.allows(h) {
		return true
	}
	if !t.fellBack {
		if fb, ok := b.fallbackFor(t.pl); ok && fb.allows(h) {
			return true
		}
	}
	return false
}

func (b *broker) addCreateTicketLocked(t *createTicket) {
	b.createLine = append(b.createLine, t)
	if b.createLineByGuest == nil {
		b.createLineByGuest = map[string]int{}
	}
	b.createLineByGuest[t.guest]++
}

func (b *broker) removeCreateTicketLocked(t *createTicket) {
	for i, x := range b.createLine {
		if x == t {
			b.createLine = append(b.createLine[:i:i], b.createLine[i+1:]...)
			if b.createLineByGuest[t.guest] <= 1 {
				delete(b.createLineByGuest, t.guest)
			} else {
				b.createLineByGuest[t.guest]--
			}
			return
		}
	}
}

// signalRoomFreedLocked wakes every waiter blocked in waitCreateTurnLocked.
// Caller holds b.mu.
func (b *broker) signalRoomFreedLocked() {
	if b.roomFreed != nil {
		close(b.roomFreed)
		b.roomFreed = nil
	}
}

// roomFreedChanLocked returns the current broadcast channel, creating it
// lazily. Caller holds b.mu.
func (b *broker) roomFreedChanLocked() <-chan struct{} {
	if b.roomFreed == nil {
		b.roomFreed = make(chan struct{})
	}
	return b.roomFreed
}

// forkWaitingForHotelLocked reports whether h has a waiting fork that can
// start on h now; a waiting general create leaves that room for the fork.
// Caller holds b.mu.
func (b *broker) forkWaitingForHotelLocked(h *hotel) bool {
	if len(h.forkLine) == 0 || b.snapHoldNow().reserve <= 0 {
		return false
	}
	for _, ft := range h.forkLine {
		if b.pick(map[*hotel]bool{}, ft.pl) != nil {
			return true
		}
	}
	return false
}

// createLineAheadLocked reports whether earlier waiting tickets ahead of t
// (or all tickets in b.createLine when t is nil) already claim every free room
// on h that fits them, so t must not jump ahead of them on h. Caller holds b.mu.
func (b *broker) createLineAheadLocked(t *createTicket, h *hotel, pl placement) bool {
	if len(b.createLine) == 0 {
		return false
	}
	now := time.Now()
	mb := b.minerBudgetNow()
	free := h.capByMemQuota(b.admissibleFreeIn(h, now, mb), pl.memGiB, now)
	if free <= 0 {
		return true
	}
	earlier := 0
	for _, x := range b.createLine {
		if x == t {
			break
		}
		if x.tried[h] || !x.allowsHotelLocked(b, h) || !b.diskFitsPlaced(h, x.pl) {
			continue
		}
		if x.pl.requireChipID && !strings.EqualFold(h.adm.chipFull, x.pl.preferChipID) {
			continue
		}
		if h.capByMemQuota(b.admissibleFreeIn(h, now, mb), x.pl.memGiB, now) > 0 {
			earlier++
			if earlier >= free {
				return true
			}
		}
	}
	return false
}

// createMayWaitLocked reports whether at least one untried admissible hotel
// matching pl (or its prefer fallback) can take this create once a room frees:
// up, admitted, fresh-attested, not draining/leaving/listSilent/resting,
// disk-eligible, with at least one room running or deleting, and large enough
// in memory for pl.memGiB. Caller holds b.mu.
func (b *broker) createMayWaitLocked(pl placement, tried map[*hotel]bool, fellBack bool, now time.Time) bool {
	var fb placement
	hasFB := false
	if !fellBack {
		fb, hasFB = b.fallbackFor(pl)
	}
	needMem := float64(roomMemGiB(pl.memGiB))
	for _, h := range b.hotelList() {
		if tried[h] {
			continue
		}
		if !pl.allows(h) && (!hasFB || !fb.allows(h)) {
			continue
		}
		if !pl.yieldAllows(h) {
			continue
		}
		if pl.requireChipID && !strings.EqualFold(h.adm.chipFull, pl.preferChipID) {
			continue
		}
		if !h.ok || h.leaving || h.drain() || h.listSilent || now.Before(h.backoffUntil) {
			continue
		}
		if !b.admitted(h, now) || b.awaitsRoomCheck(h) || !b.freshAttestOK(h, now) {
			continue
		}
		if h.slots <= 0 || (h.used() <= 0 && h.apiDeleting <= 0) {
			continue
		}
		if !b.diskFitsPlaced(h, pl) {
			continue
		}
		if h.cfg.MemQuotaAdmit && h.quotaMem.ok && h.quotaMem.limit > 0 && needMem > h.quotaMem.limit {
			continue
		}
		if h.cfg.MemLimitReserveGiB != nil {
			if h.roomsUnchecked || h.cfg.RAMGiB <= 0 || needMem > float64(h.cfg.RAMGiB)-*h.cfg.MemLimitReserveGiB {
				continue
			}
		}
		return true
	}
	return false
}

// canEnterCreateHoldLocked reports whether a create that found no immediate
// hotel should enter b.createLine. Fresh, fork, detached keyed creates
// (ctx.Done() == nil), and creates matching a guest yield rule (yield.go) are
// never held. Caller holds b.mu.
func (b *broker) canEnterCreateHoldLocked(ctx context.Context, pl placement, tried map[*hotel]bool, fellBack bool, now time.Time) bool {
	if pl.isFork() || pl.fresh != nil || ctx.Done() == nil || len(pl.yield) > 0 {
		return false
	}
	if b.createHoldNow().wait <= 0 {
		return false
	}
	return b.createMayWaitLocked(pl, tried, fellBack, now)
}

// pickForCreateTicketLocked picks a hotel for waiting ticket t while keeping
// fork priority (skipping hotels with waiting forks) and non-HOL-blocking FIFO
// (skipping hotels claimed by earlier matching tickets). Caller holds b.mu.
func (b *broker) pickForCreateTicketLocked(t *createTicket) (*hotel, placement, bool) {
	excl := make(map[*hotel]bool, len(t.tried)+4)
	for h := range t.tried {
		excl[h] = true
	}
	for _, h := range b.hotelList() {
		if excl[h] {
			continue
		}
		if b.forkWaitingForHotelLocked(h) || b.createLineAheadLocked(t, h, t.pl) {
			excl[h] = true
		}
	}
	pl, fellBack := t.pl, t.fellBack
	h := b.pick(excl, pl)
	if h == nil && !fellBack {
		if fb, ok := b.fallbackFor(pl); ok {
			if fh := b.pick(excl, fb); fh != nil {
				return fh, fb, true
			}
		}
	}
	return h, pl, fellBack
}

// waitCreateTurnLocked waits in b.createLine until a matching hotel frees a
// room, the client disconnects, the create deadline passes, the hold wait
// expires, the queue caps are hit, or no hotel can recover.
//
// Called with b.mu held. Returns with b.mu STILL HELD when res == nil (with
// h != nil ready to reserve atomically, or h == nil to fall through to normal
// refusal), and with b.mu UNLOCKED when res != nil.
func (b *broker) waitCreateTurnLocked(ctx context.Context, g *guestState, size *createSize, pl placement, tried map[*hotel]bool, fellBack bool, last createResult) (*hotel, placement, bool, *createResult) {
	now := time.Now()
	cfg := b.createHoldNow()
	if cfg.wait <= 0 {
		return nil, pl, fellBack, nil
	}
	if len(b.createLine) >= cfg.maxWaiting || b.createLineByGuest[g.cfg.ID] >= cfg.maxPerGuest {
		if last.status >= 500 {
			g.failed++
		}
		b.mu.Unlock()
		if last.status != 0 {
			r := last
			return nil, pl, fellBack, &r
		}
		r := createHoldRefused("all matching hotels are full and the create queue is full; retry after Retry-After seconds")
		return nil, pl, fellBack, &r
	}
	t := &createTicket{since: now, guest: g.cfg.ID, pl: pl, tried: tried, fellBack: fellBack}
	b.addCreateTicketLocked(t)
	end := now.Add(cfg.wait)
	for {
		now = time.Now()
		cfg = b.createHoldNow()
		var out createResult
		switch {
		case ctx.Err() != nil:
			out = clientGone()
		case createDeadlinePassed(pl):
			out = createTimedOut()
		case b.dedicatedStaleLocked(pl):
			out = dedicatedStaleResult(pl)
		case size != nil:
			if e, retry := b.retryRefusalLocked(g, *size); e != nil {
				out = refusedRetry(last, e, retry)
				break
			}
			fallthrough
		default:
			if cfg.wait <= 0 {
				b.removeCreateTicketLocked(t)
				return nil, pl, fellBack, nil
			}
			if h, nextPl, nextFB := b.pickForCreateTicketLocked(t); h != nil {
				b.removeCreateTicketLocked(t)
				return h, nextPl, nextFB, nil
			}
			if !b.createMayWaitLocked(pl, tried, fellBack, now) {
				b.removeCreateTicketLocked(t)
				return nil, pl, fellBack, nil
			}
			if !now.Before(end) {
				if last.status != 0 {
					if last.status >= 500 {
						g.failed++
					}
					out = last
				} else {
					out = createHoldRefused(fmt.Sprintf("all matching hotels had no free room for %d s; retry after Retry-After seconds", int(cfg.wait/time.Second)))
				}
				break
			}
			waitFor := createHoldPoll
			if rem := end.Sub(now); rem < waitFor {
				waitFor = rem
			}
			if !pl.deadline.IsZero() {
				if rem := pl.deadline.Sub(now); rem < waitFor {
					waitFor = rem
				}
			}
			if waitFor < time.Millisecond {
				waitFor = time.Millisecond
			}
			ch := b.roomFreedChanLocked()
			b.mu.Unlock()
			tm := time.NewTimer(waitFor)
			select {
			case <-ctx.Done():
			case <-ch:
			case <-tm.C:
			}
			tm.Stop()
			b.mu.Lock()
			continue
		}
		b.removeCreateTicketLocked(t)
		b.mu.Unlock()
		return nil, pl, fellBack, &out
	}
}

func createHoldRefused(msg string) createResult {
	return createResult{
		status: 429,
		header: http.Header{"Retry-After": {strconv.Itoa(holdRetryAfter)}},
		doc:    errDoc("no_free_rooms", msg),
	}
}
