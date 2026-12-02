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
//   - After listSilentAfter without an answered list, the hotel takes no new
//     room (admissibleFreeIn), so the usage meter leaves it out of
//     observed_at and counts it in unobserved_hotels: the other hotels keep
//     the meter fresh. Its next answered list brings it back.
//   - A metered room whose run the meter has not sighted for more than
//     usageMaxGap is not extended (unobservedRefusal). Nothing is deleted:
//     the room runs to its current limit.
//
// Unobserved, unbilled use is then bounded by 30 s plus the lifetime of the
// last extension granted plus the hotel's grace (up to 300 s) plus the time
// the call takes, on the guest's clock.

// listSilentAfter is how long a hotel's room list may go unanswered before
// the hotel takes no new room.
const listSilentAfter = 30 * time.Second

// noteList records the outcome of one room list of h, asked at asked and
// completed at at, under b.mu. listAnswered is the last answered list, or,
// before any since this broker started, the first list asked.
func (h *hotel) noteList(answered bool, asked, at time.Time) {
	if answered {
		if h.listSilent {
			log.Printf("hotel %s: room list answers again; it takes new rooms", h.cfg.ID)
		}
		h.listAnswered, h.listSilent = at, false
		return
	}
	if h.listAnswered.IsZero() {
		h.listAnswered = asked
	}
	if !h.listSilent && at.Sub(h.listAnswered) >= listSilentAfter {
		h.listSilent = true
		log.Printf("hotel %s: room list unanswered for %s; no new room goes there and its rooms are not extended until it answers", h.cfg.ID, at.Sub(h.listAnswered).Round(time.Second))
	}
}

// unobservedRefusal refuses a lifetime call on a metered room whose usage
// meter run was not sighted for more than usageMaxGap before now: the room's
// use cannot be billed, so its lifetime is not extended. run is the room's
// run, the one its sightings use (usageSightingOf). nil: the meter is off or
// the run was sighted lately. Callers may hold b.mu.
func (b *broker) unobservedRefusal(run string, now time.Time) *apiErr {
	seen, on := b.usageMeter.lastSeenOf(run)
	if !on || now.Sub(seen) <= usageMaxGap {
		return nil
	}
	return &apiErr{409, "usage_unobserved", "this room's use cannot be observed right now, so its lifetime cannot be extended; it keeps running until its current limit"}
}
