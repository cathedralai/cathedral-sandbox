// Honest refusals (AB#1184).
//
// A create refused by one hotel (429, a 5xx, no answer, no free connection)
// already moved on to another hotel, but only for 3 attempts in all: with
// more eligible hotels than that, the rest were never asked. And the final
// answer was the last hotel's own refusal, so a create that one hotel failed
// with a 502 and two others refused full read as "sold out", the same as a
// pool where every hotel is truly full.
//
// With the guest's honest_refusals on (guests.go, off by default; a config
// reload or a PATCH turns it on or off live):
//
//   - createOne tries every hotel the create may use before it refuses
//     (at least 3 attempts, as before, else one per hotel of the broker;
//     each hotel is tried once, as before).
//
//   - Every refused create (429 or 5xx) carries a "refusal" object next to
//     "error": the one reason code that explains it, whether the pool is
//     truly sold out, and the count of the create's hotels in each reason.
//
//   - The create has one time budget across all hotels (create_budget_seconds,
//     default 120 s): its deadline is the earlier of its own
//     create_timeout_seconds and the budget's end. Every wait ends at it,
//     and each hotel call is cut at it, and at a quarter of the budget while
//     another hotel could still take the create, so hotels that hang leave
//     time for a healthy one. Hotels the broker marks resting, list-silent,
//     draining or down are never called (pick skips them, as before). When
//     the budget runs out the answer is 503 create_timeout with the counts
//     until then.
//
// Nothing else of the answer changes: the status, error.code, error.message,
// Retry-After and the other fields are as before, so a client that reads only
// error.code works as it did. With honest_refusals off no answer changes.
//
// sold_out is true only when every hotel the create may use is full for it
// (no slots, no memory or no disk). Any hotel that failed, did not answer,
// was down, resting after a failure or updating makes it false, and the
// reason is that fault, not capacity.
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Refusal reason codes. The first three are capacity: the hotel is full for
// this create. Every other code is a fault or a state that ends.
const (
	refusalNoSlots          = "no_slots"           // every slot of the hotel is taken
	refusalMemory           = "memory"             // the hotel's memory rule has no room of this size
	refusalDiskFull         = "disk_full"          // the hotel is at its disk line, or has no disk for this size
	refusalHotelUnreachable = "hotel_unreachable"  // the hotel did not answer, or is down
	refusalHotelError       = "hotel_error"        // the hotel answered a 5xx (for example docker_timeout)
	refusalHotelBusy        = "hotel_busy"         // no free connection to the hotel; nothing was sent
	refusalImagePullFailed  = "image_pull_failed"  // the hotel could not pull the image (its registry, DNS or disk)
	refusalHotelsUpdating   = "hotels_unavailable" // down for an update, draining, resting, not admitted or not listing
	refusalCreateTimeout    = "create_timeout"     // the create's own deadline passed
	refusalKitMismatch      = "tunables_unavailable"
	refusalNotTried         = "not_tried" // a hotel with room that this create did not reach (a race)
)

// refusalCapacity: the reasons that are "full", the only ones that make a
// pool sold out.
var refusalCapacity = map[string]bool{refusalNoSlots: true, refusalMemory: true, refusalDiskFull: true}

// refusalOrder is which reason names a mixed refusal: the first in this list
// that any hotel gave. Faults come before capacity, so a create that one
// hotel failed is never called sold out; among faults, the one an operator
// must act on first.
// create_timeout comes first: when the create ran out of time, that is the
// answer, and the counts say what the hotels did until then.
var refusalOrder = []string{
	refusalCreateTimeout, refusalHotelUnreachable, refusalHotelError, refusalImagePullFailed, refusalHotelBusy,
	refusalKitMismatch, refusalHotelsUpdating, refusalNotTried,
	refusalDiskFull, refusalMemory, refusalNoSlots,
}

// createMaxAttempts is how many hotels createOne may try for one room: 3, as
// before, or with honest_refusals every hotel of the broker (at least 3).
// Caller holds b.mu.
func (b *broker) createMaxAttempts(g *guestState) int {
	if !g.limits.HonestRefusals {
		return 3
	}
	return max(3, len(b.hotelList()))
}

// defaultCreateBudget is create_budget_seconds when it is absent or 0.
const defaultCreateBudget = 120 * time.Second

// createBudget is the most time one create of an honest_refusals guest may
// take across all the hotels it tries.
func (b *broker) createBudget() time.Duration {
	if s := b.cfg.CreateBudgetSeconds; s > 0 {
		return time.Duration(s * float64(time.Second))
	}
	return defaultCreateBudget
}

// budgetCallTimeoutLocked bounds one hotel call of a budgeted create: the
// time left to the create's deadline, and at most a quarter of the budget
// while another hotel could still take the create, so a hotel that hangs
// leaves time for the next. The last candidate gets all the time left.
// Never more than hotelCreateTimeout, never under 1 s. A call cut this way
// is a hotel that did not answer: rested, its rooms of this request reaped,
// as for any other lost answer. pl.deadline is set (createOne). Caller holds
// b.mu; tried already holds the hotel being called.
func (b *broker) budgetCallTimeoutLocked(tried map[*hotel]bool, pl placement, budget time.Duration) time.Duration {
	d := time.Until(pl.deadline)
	if b.pick(tried, pl) != nil {
		d = min(d, budget/4)
	}
	return min(max(d, time.Second), hotelCreateTimeout)
}

// budgetTimedOut is the answer when the create budget ran out before any
// hotel started the room (refusal carries the counts until then).
func budgetTimedOut(budget time.Duration) createResult {
	return createResult{status: 503, header: http.Header{"Retry-After": {strconv.Itoa(createTimeoutRetryAfter)}},
		doc: errDoc("create_timeout", fmt.Sprintf("no hotel started the room within the create budget (%d s); no room was kept. Retry after Retry-After seconds", int(budget.Seconds())))}
}

// hotelRefusalReason is the reason code of one hotel's answer to a create
// that started no room: status and body as the hotel sent them, or err when
// it did not answer.
func hotelRefusalReason(status int, body []byte, err error) string {
	if err != nil {
		return refusalHotelUnreachable
	}
	code := errCodeOf(body)
	switch {
	case status == 507 || strings.Contains(code, "disk") || strings.Contains(code, "store_full"):
		return refusalDiskFull
	case strings.Contains(code, "mem"):
		return refusalMemory
	case status == 429:
		return refusalNoSlots // quota_exhausted, key_subquota_exhausted: the hotel's slots
	case code == "image_pull_failed":
		return refusalImagePullFailed
	}
	return refusalHotelError // any other 5xx, for example 504 docker_timeout
}

// untriedReason is why hotel h, which pl may use and this create did not
// try, would not take it now. "" when h is not one of the create's hotels.
// Caller holds b.mu.
func (b *broker) untriedReason(h *hotel, pl placement, now time.Time, mb *minerBudget) string {
	if !pl.allows(h) || (pl.requireChipID && !strings.EqualFold(h.adm.chipFull, pl.preferChipID)) {
		return ""
	}
	switch {
	case !h.ok:
		return refusalHotelUnreachable
	case now.Before(h.backoffUntil):
		if h.restReason != "" {
			return h.restReason // resting after its own refusal: that refusal is the reason
		}
		return refusalHotelsUpdating
	case h.leaving || h.drain() || h.listSilent || !b.admitted(h, now) || b.awaitsRoomCheck(h) || !b.freshAttestOK(h, now):
		return refusalHotelsUpdating
	case !b.diskFitsPlaced(h, pl):
		return refusalDiskFull
	case b.memFull(h):
		return refusalMemory
	}
	f := b.admissibleFreeIn(h, now, mb)
	if f <= 0 {
		return refusalNoSlots // its slots, the host guard or a miner cap
	}
	if h.capByMemQuota(f, pl.memGiB, now) <= 0 {
		return refusalMemory
	}
	return refusalNotTried
}

// refusalDoc is the "refusal" object: reason, sold_out and the count of the
// create's hotels in each reason. tried holds the reason of each hotel this
// create tried; every other hotel the create may use is read now. Caller
// holds b.mu. also, when set, is one more reason that is no hotel's: the
// create's own deadline passed while it waited (create_timeout).
func (b *broker) refusalDoc(pl placement, tried map[*hotel]string, also string) map[string]any {
	now := time.Now()
	mb := b.minerBudgetNow()
	counts := map[string]int{}
	if also != "" {
		counts[also]++
	}
	seen := map[*hotel]bool{}
	for h, why := range tried {
		if why != "" {
			counts[why]++
			seen[h] = true
		}
	}
	for _, h := range b.hotelList() {
		if seen[h] {
			continue
		}
		if why := b.untriedReason(h, pl, now, mb); why != "" {
			counts[why]++
		}
	}
	return refusalFromCounts(counts)
}

// refusalFromCounts names the reason of a refusal from the reason counts.
// No hotel at all is not sold out: nothing matched the create.
func refusalFromCounts(counts map[string]int) map[string]any {
	reason, soldOut := "no_matching_hotel", false
	if len(counts) > 0 {
		soldOut = true
		for why := range counts {
			if !refusalCapacity[why] {
				soldOut = false
			}
		}
		for _, why := range refusalOrder {
			if counts[why] > 0 {
				reason = why
				break
			}
		}
		if reason == "no_matching_hotel" {
			reason = refusalHotelError // a reason not in the list: a fault, never capacity
			soldOut = false
		}
	}
	hotels := map[string]int{}
	for k, v := range counts {
		hotels[k] = v
	}
	return map[string]any{"reason": reason, "sold_out": soldOut, "hotels": hotels}
}

// withRefusal puts the refusal object on a refused create answer (429 or a
// 5xx). The answer's own document is copied, never changed in place; a body
// a hotel sent is kept field for field, with "refusal" added, when it is a
// JSON object. Any other answer is returned as it was.
func withRefusal(res createResult, refusal map[string]any) createResult {
	if refusal == nil || (res.status != 429 && res.status < 500) {
		return res
	}
	if res.doc != nil {
		doc := make(map[string]any, len(res.doc)+1)
		for k, v := range res.doc {
			doc[k] = v
		}
		doc["refusal"] = refusal
		res.doc = doc
		return res
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(res.body, &obj) != nil || obj == nil {
		return res
	}
	raw, err := json.Marshal(refusal)
	if err != nil {
		return res
	}
	obj["refusal"] = raw
	if out, err := json.Marshal(obj); err == nil {
		res.body = out
	}
	return res
}
