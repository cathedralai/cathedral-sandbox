// Refill after a reboot (const's Fix 2).
//
// A sealed hotel's image store is empty after every boot: the disk key is new
// each time (room-kit/sealed/guest-boot.sh). The broker already pulled back,
// on come-up, what guests had prefetched there, but that list lived only in
// broker memory, so it was lost whenever the broker died with the hotel (an
// out-of-memory kill takes both), and it never held the images creates used.
//
// With refill_images set on a hotel (hotel config; 0, the default, is off and
// leaves the replay in prewarm.go as it was):
//
//   - The list also holds the image of every room a create started there,
//     per guest, with its last use (noteCreateImage). An image that needs a
//     login is never kept, as before: the login is never stored.
//   - The list is saved in state_dir (refill-lists.json) by the state save
//     loop, and read at start, so a broker that died with the hotel still has
//     it.
//   - When the hotel comes up (after being down, or first seen after a broker
//     start), refillHotel takes the newest refill_images refs. For each it
//     asks the hotel, as the ref's guest, whether it still holds the image
//     (GET /v1/images/<ref>), and pulls it again, as that guest, only when not.
//     A hotel that kept its store costs one GET per ref, no pull. Every call
//     carries the guest, never the operator, so the hotel's per-guest image
//     ownership applies: a guest gets back only an image it could pull itself.
//   - It is the lowest priority work on the hotel: it takes the create pull
//     slots (create_pull.go), never a create slot, at most refillPullsMax at
//     once and never more than half of them, and only while no create's pull
//     waits for a slot.
//   - It stops at refill_stop_used_pct of the scratch (70 when unset) or at
//     the prefetch line, whichever is lower. The image cleanup starts at 85
//     and ends at 70 on a dedicated hotel (75 on a shared one), so a refill
//     never starts a cleanup that would remove what it pulled. It also stops
//     when the hotel answers image_store_full, goes down again, or turns
//     pin_only, quarantined or held.
//   - A sealed hotel must pass attestation again after it comes up: the
//     refill waits for that (up to refillAdmitWait), so a guest's list goes
//     only to an admitted launch.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	refillFile = "refill-lists.json"
	// refillPullsMax: the most refill pulls at once on one hotel.
	refillPullsMax = 2
	// refillRetry: how often a refill waiting for a slot or for admission
	// looks again.
	refillRetry = 250 * time.Millisecond
	// refillAdmitWait: how long a refill waits for a sealed hotel that came
	// up to be admitted again.
	refillAdmitWait = 10 * time.Minute
	// refillStopPct: refill_stop_used_pct when unset. The dedicated hotels'
	// image cleanup ends at 70 (room-kit/sealed/build-guest.sh), the shared
	// ones' at 75: a refill that stops here never starts one.
	refillStopPct = 70.0
	// refillTouchEvery: a ref used again marks the lists for saving only when
	// the last save is this old, so a busy hotel does not rewrite the file
	// every second. A new ref marks them at once.
	refillTouchEvery = 10 * time.Minute
	refillImagesMax  = 4096
)

// refillState is the broker's saved refill lists bookkeeping.
type refillState struct {
	dirty   atomic.Bool  // the lists changed since the last save
	savedAt atomic.Int64 // unix ns of the last save
	saveMu  sync.Mutex   // one save at a time
	lastErr string       // the last save error logged; guarded by saveMu
}

// refillRef is one saved ref: its guest's last use, and whether the hotel
// pinned it (the refill pins it again).
type refillRef struct {
	At     time.Time `json:"at"`
	Pinned bool      `json:"pinned,omitempty"`
}

// refillDoc is refill-lists.json: hotel id -> guest id -> ref.
type refillDoc struct {
	Hotels map[string]map[string]map[string]refillRef `json:"hotels"`
}

// checkRefillConfig validates refill_images and refill_stop_used_pct of a
// config file hotel.
func checkRefillConfig(hc hotelConfig) error {
	if hc.RefillImages < 0 || hc.RefillImages > refillImagesMax {
		return fmt.Errorf("refill_images must be 0 (off) to %d", refillImagesMax)
	}
	if p := hc.RefillStopUsedPct; p != nil && (math.IsNaN(*p) || *p < 1 || *p > 99) {
		return fmt.Errorf("refill_stop_used_pct must be absent (%v) or 1 to 99", refillStopPct)
	}
	// A refill never takes the last pull slot (refillPullsFor), so a hotel
	// with one slot would never refill, and a create arriving after a refill
	// pull started would wait behind it. Concurrency 0 means the default (16).
	if hc.RefillImages > 0 && hc.Concurrency == 1 {
		return fmt.Errorf("refill_images needs concurrency 2 or more, so a create always keeps a pull slot")
	}
	return nil
}

// refillImages is hotel config refill_images: 0 when the refill is off.
// Written by a reload under b.mu and h.cfgMu, so either one is enough to read.
func (h *hotel) refillImages() int {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	return h.cfg.RefillImages
}

// refillDiskFull reports whether h's scratch is at its refill stop line: the
// lower of refill_stop_used_pct (refillStopPct when unset) and the prefetch
// line (prefetchDiskFull). Unknown use stops nothing, as for a prefetch.
// Caller holds b.mu.
func (b *broker) refillDiskFull(h *hotel) bool {
	if h.roomDataPct == nil {
		return false
	}
	line := refillStopPct
	if p := h.cfg.RefillStopUsedPct; p != nil {
		line = *p
	}
	return *h.roomDataPct >= line || b.prefetchDiskFull(h)
}

// putWantLocked keeps ref in guest's list on h, used at at. Past guestWantMax
// refs the oldest goes. It reports whether ref is new there. Caller holds
// b.mu.
func putWantLocked(h *hotel, guest, ref string, at time.Time) bool {
	if h.guestWant == nil {
		h.guestWant = map[string]map[string]time.Time{}
	}
	want := h.guestWant[guest]
	if want == nil {
		want = map[string]time.Time{}
		h.guestWant[guest] = want
	}
	_, had := want[ref]
	want[ref] = at
	for len(want) > guestWantMax { // drop the oldest
		oldest, t0 := "", time.Time{}
		for r, t := range want {
			if oldest == "" || t.Before(t0) {
				oldest, t0 = r, t
			}
		}
		delete(want, oldest)
	}
	return !had
}

// keepWantLocked is putWantLocked for a use now. On a refill hotel it marks
// the saved lists for the save loop: at once for a new ref, else once the
// last save is refillTouchEvery old. Caller holds b.mu.
func (b *broker) keepWantLocked(h *hotel, guest, ref string, now time.Time) {
	added := putWantLocked(h, guest, ref, now)
	if h.refillImages() > 0 && (added || now.Sub(time.Unix(0, b.refill.savedAt.Load())) >= refillTouchEvery) {
		b.refill.dirty.Store(true)
	}
}

// noteCreateImage keeps the image of a room a create started on h in its
// guest's list, on a refill hotel. Not kept, as the pull outside the slot
// skips them (create_pull.go): an image with its own registry login (never
// stored), a snapshot fork, a fresh create, an owner-signed create, trial
// mode. An image built on the hotel (cathedral-build-*) is not kept either:
// it is in no registry, so no pull brings it back. Caller holds b.mu.
func (b *broker) noteCreateImage(ctx context.Context, h *hotel, g *guestState, pl placement) {
	if h.refillImages() == 0 || trialMode.Load() || pl.image == "" || pl.registryAuth ||
		pl.snapshotRef != "" || pl.fresh != nil || ownerHeadersFrom(ctx) != nil ||
		strings.HasPrefix(imageRepoName(strings.ToLower(pl.image)), "cathedral-build-") {
		return
	}
	b.keepWantLocked(h, g.cfg.ID, pl.image, time.Now())
}

// refillJob is one ref to pull back: its guest, last use and the guest's pin
// cap when the hotel had pinned it (0: no pin).
type refillJob struct {
	guest, ref string
	at         time.Time
	pin        int64
}

// refillJobsLocked returns the newest n refs of h's lists, dropping refs
// older than guestWantKeep. Caller holds b.mu.
func (b *broker) refillJobsLocked(h *hotel, n int) []refillJob {
	var jobs []refillJob
	for guest, want := range h.guestWant {
		for ref, at := range want {
			if time.Since(at) > guestWantKeep {
				delete(want, ref)
				delete(h.guestPinned[guest], ref)
				continue
			}
			var pin int64
			if g := b.guestByID(guest); g != nil && h.guestPinned[guest][ref] {
				pin = g.limits.pinMaxBytes() // the cap now: Fred may have changed it
			}
			jobs = append(jobs, refillJob{guest: guest, ref: ref, at: at, pin: pin})
		}
		if len(want) == 0 {
			delete(h.guestWant, guest)
		}
	}
	sort.Slice(jobs, func(i, j int) bool {
		if !jobs[i].at.Equal(jobs[j].at) {
			return jobs[i].at.After(jobs[j].at)
		}
		if jobs[i].guest != jobs[j].guest {
			return jobs[i].guest < jobs[j].guest
		}
		return jobs[i].ref < jobs[j].ref
	})
	if len(jobs) > n {
		jobs = jobs[:n]
	}
	return jobs
}

// refillHotel pulls back, as each guest, the newest refill_images refs of h's
// lists that h no longer holds, after h came up. See the file comment for its
// order, priority and stop rules. Each pull holds a claim on h (pin_only.go
// B5), taken in the same b.mu hold as its checks.
func (b *broker) refillHotel(h *hotel) {
	b.mu.Lock()
	gen := h.warmGen
	pin, resGen := h.pinState()
	if pin || h.quarantined() || h.held() {
		b.mu.Unlock()
		return // a pin_only or held hotel takes no unmarked pull (pin_only.go, B6; custom_guest_hold.go)
	}
	jobs := b.refillJobsLocked(h, h.refillImages())
	b.mu.Unlock()
	if len(jobs) == 0 {
		return
	}
	var full atomic.Bool // the hotel answered image_store_full
	// stopLocked is why the refill stops now, or "". Caller holds b.mu.
	stopLocked := func() string {
		pinNow, genNow := h.pinState()
		switch {
		case h.warmGen != gen || !h.ok:
			return "the hotel went down again"
		case full.Load():
			return "the hotel answered image_store_full"
		case b.refillDiskFull(h):
			return fmt.Sprintf("the scratch reached its refill stop line (%.1f%% used)", *h.roomDataPct)
		case pinNow || h.quarantined() || h.held() || genNow != resGen:
			return "the hotel turned pin_only, quarantined or held"
		}
		return ""
	}
	why := "" // the stop reason, for the log line
	stopped := func() bool {
		b.mu.Lock()
		why = stopLocked()
		b.mu.Unlock()
		return why != ""
	}
	if !b.waitRefillAdmitted(h, stopped) {
		if why == "" {
			why = fmt.Sprintf("not admitted again within %v", refillAdmitWait)
		}
		log.Printf("hotel %s: refill of %d images not started: %s", h.cfg.ID, len(jobs), why)
		return
	}
	var held, pulled, failed atomic.Int32
	var wg sync.WaitGroup
	for _, j := range jobs {
		if !b.takeRefillSlot(h, stopped) {
			break
		}
		b.mu.Lock()
		why = stopLocked()
		g := b.guestByID(j.guest)
		mayUse := g != nil && g.allowsHotel(h)
		if why == "" && mayUse {
			h.claim()
		}
		b.mu.Unlock()
		if why != "" {
			b.releaseRefillSlot(h)
			break
		}
		if !mayUse {
			b.releaseRefillSlot(h)
			continue // the guest lost the hotel (or left): its refs stay for a later come-up
		}
		wg.Add(1)
		go func(j refillJob, g *guestState) {
			defer wg.Done()
			defer b.releaseRefillSlot(h)
			defer b.releaseClaim(h)
			if b.hotelHolds(h, g, j.ref) { // as the guest (doGuest)
				b.markGuestWarm(h, j.guest, j.ref, gen, false)
				held.Add(1)
				return
			}
			e := b.prefetchRefPin(h, g, j.ref, nil, gen, false, j.pin) // as the guest (X-Cathedral-Guest)
			if e["state"] == "done" {
				pulled.Add(1)
				return
			}
			failed.Add(1)
			if er, _ := e["error"].(map[string]any); er != nil && er["code"] == "image_store_full" {
				full.Store(true)
			}
		}(j, g)
	}
	wg.Wait()
	stop := ""
	if why != "" {
		stop = "; stopped: " + why
	}
	log.Printf("hotel %s: refill: %d held, %d pulled, %d failed of %d listed%s", h.cfg.ID, held.Load(), pulled.Load(), failed.Load(), len(jobs), stop)
}

// waitRefillAdmitted waits until h is admitted again (a sealed hotel that
// came up attests again: it may run another launch), up to refillAdmitWait.
// False: stopped, or not admitted in time.
func (b *broker) waitRefillAdmitted(h *hotel, stopped func() bool) bool {
	deadline := time.Now().Add(refillAdmitWait)
	for {
		b.mu.Lock()
		ok := b.admitted(h, time.Now())
		b.mu.Unlock()
		if ok {
			return true
		}
		if stopped() || time.Now().After(deadline) {
			return false
		}
		time.Sleep(refillRetry)
	}
}

// refillPullsFor is how many of capacity pull slots a refill may hold:
// refillPullsMax, and never more than half, so at least one slot always stays
// for creates. A one-slot hotel gets 0 (checkRefillConfig refuses refill
// there): a refill holding the only slot would make a cold create that
// arrives after it wait for the whole background pull.
func refillPullsFor(capacity int) int {
	return min(refillPullsMax, capacity/2)
}

// createWaitingLocked reports whether a create's pull waits for a pull slot.
// Caller holds p.mu.
func (p *createPulls) createWaitingLocked() bool {
	for _, f := range p.flights {
		if !f.started && f.waiters > 0 {
			return true
		}
	}
	return false
}

// slotUse is the pull slots held now (creates' pulls and the refill's) and,
// of those, the refill's, for GET /v1/broker/stats. Caller may hold b.mu.
func (p *createPulls) slotUse() (used, refills int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.sem), p.refills
}

// takeRefillSlot takes one of h's pull slots for a refill pull: only while
// no create's pull waits for one and the refill holds fewer than
// refillPullsFor. It looks again every refillRetry. False: stopped first.
func (b *broker) takeRefillSlot(h *hotel, stopped func() bool) bool {
	p := &h.createPulls
	if refillPullsFor(max(1, cap(h.sem))) == 0 {
		return false // no slot can be spared for a refill on this hotel
	}
	for {
		if stopped() { // takes b.mu: never while p.mu is held
			return false
		}
		p.mu.Lock()
		if p.sem == nil {
			p.sem = make(chan struct{}, max(1, cap(h.sem)))
		}
		took := false
		if p.refills < refillPullsFor(cap(p.sem)) && !p.createWaitingLocked() {
			select {
			case p.sem <- struct{}{}:
				p.refills++
				took = true
			default:
			}
		}
		p.mu.Unlock()
		if took {
			return true
		}
		time.Sleep(refillRetry)
	}
}

func (b *broker) releaseRefillSlot(h *hotel) {
	p := &h.createPulls
	p.mu.Lock()
	p.refills--
	p.mu.Unlock()
	<-p.sem
}

// saveRefillListsIfChanged saves the lists when they changed. The state save
// loop calls it every second (state.go).
func (b *broker) saveRefillListsIfChanged() {
	if !b.refill.dirty.Swap(false) {
		return
	}
	err := b.saveRefillLists()
	b.refill.saveMu.Lock()
	defer b.refill.saveMu.Unlock()
	if err != nil {
		b.refill.dirty.Store(true) // the next tick tries again
		if msg := err.Error(); msg != b.refill.lastErr {
			b.refill.lastErr = msg
			log.Printf("refill lists not saved: %v", err)
		}
		return
	}
	b.refill.lastErr = ""
}

// saveRefillLists writes state_dir/refill-lists.json: the lists of the
// hotels with refill_images set, without refs older than guestWantKeep.
func (b *broker) saveRefillLists() error {
	if b.cfg.StateDir == "" {
		return nil
	}
	b.refill.saveMu.Lock()
	defer b.refill.saveMu.Unlock()
	now := time.Now()
	doc := refillDoc{Hotels: map[string]map[string]map[string]refillRef{}}
	b.mu.Lock()
	for _, h := range b.hotelList() {
		if h.runtime || h.refillImages() == 0 {
			continue
		}
		guests := map[string]map[string]refillRef{}
		for guest, want := range h.guestWant {
			refs := map[string]refillRef{}
			for ref, at := range want {
				if now.Sub(at) <= guestWantKeep {
					refs[ref] = refillRef{At: at.UTC(), Pinned: h.guestPinned[guest][ref]}
				}
			}
			if len(refs) > 0 {
				guests[guest] = refs
			}
		}
		if len(guests) > 0 {
			doc.Hotels[h.cfg.ID] = guests
		}
	}
	b.mu.Unlock()
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(b.cfg.StateDir, 0o700); err != nil {
		return err
	}
	if err := writeFileDurable(filepath.Join(b.cfg.StateDir, refillFile), raw); err != nil {
		return err
	}
	b.refill.savedAt.Store(now.UnixNano())
	return nil
}

// loadRefillLists reads state_dir/refill-lists.json at start into the lists
// of the config file hotels with refill_images set. Refs older than
// guestWantKeep, or that are not a registry image reference, are dropped. A
// file that does not read is kept aside and logged: the refill then starts
// with empty lists, never a reason not to start.
func (b *broker) loadRefillLists() {
	if b.cfg.StateDir == "" {
		for _, h := range b.hotelList() {
			if h.refillImages() > 0 {
				log.Printf("hotel %s: refill_images is set but the broker has no state_dir: its refill list is not saved and a broker restart forgets it", h.cfg.ID)
			}
		}
		return
	}
	path := filepath.Join(b.cfg.StateDir, refillFile)
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	var doc refillDoc
	if err == nil {
		err = json.Unmarshal(raw, &doc)
	}
	if err != nil {
		aside := path + ".corrupt-" + time.Now().UTC().Format("20060102T150405Z")
		kept := "the old file was not kept aside"
		if rerr := os.Rename(path, aside); rerr == nil {
			kept = "the old file is kept at " + aside
		}
		log.Printf("refill lists not loaded: %v; %s; the refill lists start empty", err, kept)
		return
	}
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for id, guests := range doc.Hotels {
		h := b.hotelByID(id)
		if h == nil || h.runtime || h.refillImages() == 0 {
			continue // left the file, or the refill was turned off
		}
		for guest, refs := range guests {
			for ref, e := range refs {
				if now.Sub(e.At) > guestWantKeep || !imageRefRE.MatchString(ref) || localImageRefusal(ref) != nil {
					continue
				}
				putWantLocked(h, guest, ref, e.At)
				if e.Pinned {
					if h.guestPinned == nil {
						h.guestPinned = map[string]map[string]bool{}
					}
					if h.guestPinned[guest] == nil {
						h.guestPinned[guest] = map[string]bool{}
					}
					h.guestPinned[guest][ref] = true
				}
				n++
			}
		}
	}
	if n > 0 {
		log.Printf("refill lists: %d images loaded", n)
	}
}
