package main

import (
	"log"
	"time"
)

// A hotel whose room lists stop answering (AB#894, phase 2 design 8.6).
//
// A hotel that answers health or room calls but not its room list stays up
// (h.ok), and its rooms keep working, but the usage meter no longer sees
// them: their seconds stop growing. Two rules close that:
//
//   - After listSilentFails failed lists in a row and listSilentAfter
//     without an answered list, the hotel takes no new room
//     (admissibleFreeIn), so the usage meter leaves it out of observed_at
//     and counts it in unobserved_hotels: the other hotels keep the meter
//     fresh. Its next answered list brings it back.
//   - A metered room whose run the meter has not sighted for more than
//     unobservedAfter, or whose run has ended, is not extended
//     (unobservedRefusal). Nothing is deleted: the room runs to its current
//     limit.
//
// Both bounds are 120 s, not 30 s: one sync pass runs health, quota and the
// list in turn, each with a 10 s timeout, then admission and attestation, so
// a slow pass (or a GC pause) can space two answered lists more than 30 s
// apart while every list answers.
//
// Unobserved, unbilled use is then bounded by 120 s plus the lifetime of
// the last extension granted plus the hotel's grace (up to 300 s) plus the
// time the call takes, on the guest's clock.

const (
	// listSilentAfter and listSilentFails: a hotel takes no new room once
	// its room list has not answered for listSilentAfter and its last
	// listSilentFails lists all failed. An answered list resets both.
	listSilentAfter = 120 * time.Second
	listSilentFails = 3
	// unobservedAfter: a metered room whose run was not sighted for longer
	// is not extended. Not usageMaxGap, the meter's billing gap (30 s).
	unobservedAfter = 120 * time.Second
)

// noteList records the outcome of one room list of h, asked at asked and
// completed at at, under b.mu. listAnswered is the last answered list, or,
// before any since this broker started, the first list asked; listFails
// counts the failed lists since.
func (h *hotel) noteList(answered bool, asked, at time.Time) {
	if answered {
		if h.listSilent {
			log.Printf("hotel %s: room list answers again; it takes new rooms", h.cfg.ID)
		}
		h.listAnswered, h.listFails, h.listSilent = at, 0, false
		return
	}
	if h.listAnswered.IsZero() {
		h.listAnswered = asked
	}
	h.listFails++
	if !h.listSilent && h.listFails >= listSilentFails && at.Sub(h.listAnswered) >= listSilentAfter {
		h.listSilent = true
		log.Printf("hotel %s: room list unanswered for %s (%d failed lists); no new room goes there and its rooms are not extended until it answers", h.cfg.ID, at.Sub(h.listAnswered).Round(time.Second), h.listFails)
	}
}

// unobservedRefusal refuses a lifetime call on a metered room whose usage
// meter run has ended, or was not sighted for more than unobservedAfter
// before now: the room's use is not billed, so its lifetime is not
// extended. run is the room's run, the one its sightings use
// (usageSightingOf). nil: the meter is off or the run was sighted lately.
// Callers may hold b.mu.
func (b *broker) unobservedRefusal(run string, now time.Time) *apiErr {
	seen, ended, on := b.usageMeter.lastSeenOf(run)
	switch {
	case !on:
		return nil
	case ended:
		// A room re-adopted after its run's ended reading (syncHotel) is not
		// metered again while the meter remembers that end (usageEndedKeep).
		return &apiErr{409, "usage_unobserved", "this room's metering has ended, so its lifetime cannot be extended; it keeps running until its current limit"}
	case now.Sub(seen) > unobservedAfter:
		return &apiErr{409, "usage_unobserved", "this room's use cannot be observed right now, so its lifetime cannot be extended; it keeps running until its current limit"}
	}
	return nil
}
