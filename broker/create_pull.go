// Image pulls of creates, outside the create slots.
//
// A hotel runs at most cfg.Concurrency creates at once (h.sem, the create
// slots). The hotel create pulls an image it does not hold (docker pull, up
// to 10 minutes), and the create held its slot for the whole pull: on 2 and
// 3 Dec 2026, 40 cold creates on nc-sealed (52 to 139 s each) held all 40
// slots, every warm create (0.7 s) queued behind them, and const's live
// rooms stopped at about 126.
//
// On a hotel with pull_outside_slot set (hotel config, off by default), a
// create first asks the hotel it was placed on to pull its image through the
// prefetch route (POST /v1/images/prefetch), as the create's guest. The hotel
// answers only once the image is local: its handler runs the pull before it
// answers (cathedral/sandbox_server.py prefetch, DockerGuestProvider.prefetch
// in cathedral/sandbox_guest.py), and the broker marks the image warm only
// on that answer's "status": "done". The hotel grants the image to that
// guest, the owner the create gets from its broker_guest label, so the hotel
// create then finds the image local and owned and does not pull. Only then
// does the create wait for its slot.
//
//   - Pulls have their own bound per hotel, as many as its create slots: cold
//     creates pull as many images at once as they did inside the slots.
//   - One pull per hotel, guest and image at a time: a create of an image
//     that is pulling waits for that pull (a flight).
//   - A pull that succeeded marks the image warm on that hotel for the guest,
//     and the next creates send no pull. The mark is dropped when the hotel
//     goes down (a reboot wipes a sealed hotel's store, hotelWentDown) and
//     expires after createPullFresh, well inside the hotel's image cleanup
//     rule (room_image_gc.py removes only images idle for 60 minutes, or 15
//     at 80% room data use and over), so a mark never outlives the image by
//     more than an in-slot pull, as before.
//   - The pull does not belong to one create. A create whose caller leaves,
//     or whose create_timeout_seconds passes, while the pull runs ends at
//     once: nothing was sent to the hotel, so no room exists. A pull that has
//     started goes on, and the image is there for the next create; one still
//     waiting for its turn is dropped as soon as every create of it has left,
//     so abandoned creates leave no queue of pulls or goroutines behind.
//   - A pull that fails, or is not made, changes nothing: the create goes on
//     and the hotel create pulls in the slot as before, with the same answers
//     (507 image_store_full, 502 image_pull_failed) and the same rest and
//     failover rules (createOne).
//
// The pull stays inside the slot, as before, for a create with no image, one
// with its own registry login (the login travels only in the create bytes,
// AB#817), a snapshot fork, a fresh create (AB#683), an owner-signed create,
// trial mode, and a hotel claimForImport refuses (the guest lost it, pin_only,
// quarantined, held, or at its disk line). A ready-room claim never comes
// here: it takes a running room before any create (native_claim.go).
//
// After a broker restart there are no marks: the broker keeps no image
// inventory (GET /v1/images asks the hotels, guest_images.go), so the first
// create of each image on each hotel for each guest waits for one prefetch
// call. For an image the hotel holds, that call pulls nothing: the hotel
// inspects the image and answers. The 10 minute refresh costs the same call.
package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"
)

// createPullFresh is how long a warm mark spares a create the pull call. The
// hotel's image cleanup removes only images unused for 60 minutes.
var createPullFresh = 10 * time.Minute

// createPullMarksMax bounds the warm marks of one hotel; past it, expired
// marks are dropped.
const createPullMarksMax = 4096

type createPullKey struct{ guest, ref string }

// createPullFlight is one pull in progress. done is closed when it ends,
// whatever its outcome. dropped is closed when the last create waiting for
// it left before its turn came: the pull is not made.
type createPullFlight struct {
	key     createPullKey
	done    chan struct{}
	dropped chan struct{}
	waiters int  // creates waiting for it; guarded by createPulls.mu
	started bool // it took a pull slot; guarded by createPulls.mu
}

// createPulls is a hotel's pull state. mu is taken after b.mu, never before.
type createPulls struct {
	mu         sync.Mutex
	sem        chan struct{} // pulls in flight on the hotel; made at first use
	flights    map[createPullKey]*createPullFlight
	warm       map[createPullKey]time.Time
	notedEarly bool // the not-done answer below was logged for this hotel
	refills    int  // refill pulls holding a slot (refill.go); they never wait ahead of a create's pull
}

// forget drops every warm mark: the hotel went down (hotelWentDown, b.mu held).
func (p *createPulls) forget() {
	p.mu.Lock()
	p.warm = nil
	p.mu.Unlock()
}

// pullsOutsideSlot: hotel config pull_outside_slot (reload changes it).
func (h *hotel) pullsOutsideSlot() bool {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	return h.cfg.PullOutsideSlot
}

// waitPullThenSlot is waitSlot for a create whose image h may not hold yet:
// it first waits for the image's pull outside the create slots. nil: the
// caller left or the create's deadline passed, with h.queued, g.queued and
// the disk hold released as waitSlot releases them.
func (b *broker) waitPullThenSlot(ctx context.Context, g *guestState, h *hotel, pl placement, tried map[*hotel]bool) *hotel {
	if f := b.createPullFor(ctx, g, h, pl); f != nil && !b.waitCreatePull(ctx, g, h, pl, f) {
		return nil
	}
	return b.waitSlot(ctx, g, h, pl, tried)
}

// createPullFor returns the pull this create waits for on h, starting it
// when none runs, or nil when the create does not pull outside its slot.
func (b *broker) createPullFor(ctx context.Context, g *guestState, h *hotel, pl placement) *createPullFlight {
	if !h.pullsOutsideSlot() || trialMode.Load() || pl.image == "" || pl.registryAuth ||
		pl.snapshotRef != "" || pl.fresh != nil || ownerHeadersFrom(ctx) != nil {
		return nil
	}
	k := createPullKey{g.cfg.ID, pl.image}
	p := &h.createPulls
	p.mu.Lock()
	if at, ok := p.warm[k]; ok && time.Since(at) < createPullFresh {
		p.mu.Unlock()
		return nil
	}
	if f := p.flights[k]; f != nil {
		f.waiters++
		p.mu.Unlock()
		return f
	}
	if p.sem == nil {
		p.sem = make(chan struct{}, max(1, cap(h.sem)))
	}
	if p.flights == nil {
		p.flights = map[createPullKey]*createPullFlight{}
	}
	f := &createPullFlight{key: k, done: make(chan struct{}), dropped: make(chan struct{}), waiters: 1}
	p.flights[k] = f
	p.mu.Unlock()
	go b.runCreatePull(g, h, f)
	return f
}

// runCreatePull pulls f.key.ref on h as guest f.key.guest, apart from any
// create.
func (b *broker) runCreatePull(g *guestState, h *hotel, f *createPullFlight) {
	p := &h.createPulls
	k := f.key
	defer func() {
		p.mu.Lock()
		if p.flights[k] == f {
			delete(p.flights, k)
		}
		p.mu.Unlock()
		close(f.done)
	}()
	select {
	case p.sem <- struct{}{}:
	case <-f.dropped:
		return // every create of it left before its turn (waitCreatePull)
	}
	defer func() { <-p.sem }()
	p.mu.Lock()
	if f.waiters == 0 {
		p.mu.Unlock()
		return // the slot and the drop came together
	}
	f.started = true
	p.mu.Unlock()
	// The checks of a guest prefetch, right before the call and in the hold
	// that takes the claim: a switch to pin_only or a new owner waits for it.
	gen, ok := b.claimForImport(g, h)
	if !ok {
		return
	}
	defer b.releaseClaim(h)
	body, _ := json.Marshal(map[string]any{"images": []string{k.ref}})
	status, _, out, err := h.doHeaders(context.Background(), h.cfg.API, "POST", "/v1/images/prefetch", nil, body,
		hotelCreateTimeout, http.Header{guestHeader: {g.cfg.ID}})
	if err != nil || (status != 200 && status != 202) {
		why := errCodeOf(out)
		if err != nil {
			why = hotelAPIErr(h, err).code
		}
		if err == nil && status == 507 && why == "image_store_full" {
			b.mu.Lock()
			b.noteImageStoreFullLocked(h, time.Now())
			b.mu.Unlock()
		}
		// The guest's own image errors (no such image, denied) reach it in
		// the create's answer; only a hotel-side failure is logged.
		if err != nil || (status >= 500 && why != "image_pull_failed") {
			log.Printf("hotel %s: pull outside the create slot for guest %s failed (%d %s); its creates pull in the slot", h.cfg.ID, g.cfg.ID, status, why)
		}
		return
	}
	var doc struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(out, &doc) != nil || doc.Status != "done" {
		// A kit whose prefetch answered before the pull ended: no mark, so the
		// next create asks again and the hotel create still pulls if it must.
		p.mu.Lock()
		first := !p.notedEarly
		p.notedEarly = true
		p.mu.Unlock()
		if first {
			log.Printf("hotel %s: prefetch answered %d with status %q, not done; no warm marks on this hotel", h.cfg.ID, status, doc.Status)
		}
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if h.warmGen != gen {
		return // the hotel went down while it pulled: its store may be wiped
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if len(p.warm) >= createPullMarksMax {
		for key, at := range p.warm {
			if now.Sub(at) >= createPullFresh {
				delete(p.warm, key)
			}
		}
	}
	if p.warm == nil {
		p.warm = map[createPullKey]time.Time{}
	}
	p.warm[k] = now
}

// waitCreatePull waits for pull f. false: the caller left or the create's
// deadline passed first; the create's counts and disk hold are released.
func (b *broker) waitCreatePull(ctx context.Context, g *guestState, h *hotel, pl placement, f *createPullFlight) bool {
	var deadline <-chan time.Time
	if !pl.deadline.IsZero() {
		t := time.NewTimer(time.Until(pl.deadline))
		defer t.Stop()
		deadline = t.C
	}
	select {
	case <-f.done:
		return true
	case <-ctx.Done():
	case <-deadline:
	}
	select {
	case <-f.done:
		return true // a pull that has ended wins, as a free slot wins in waitSlot
	default:
	}
	p := &h.createPulls
	p.mu.Lock()
	f.waiters--
	if f.waiters == 0 && !f.started {
		// No create waits for it and it has no pull slot yet: drop it now,
		// so abandoned creates leave no goroutine queued for a slot. Same
		// hold: a create from now on starts a new pull.
		if p.flights[f.key] == f {
			delete(p.flights, f.key)
		}
		close(f.dropped)
	}
	p.mu.Unlock()
	b.mu.Lock()
	h.queued--
	g.queued--
	h.holdCreate(pl, -1)
	b.mu.Unlock()
	return false
}
