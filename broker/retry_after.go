// Retry-After on hotel failures, and the hotel state a guest can read.
//
// A create that a hotel fails (502 hotel_unreachable, or the hotel's own
// 5xx passed through, such as 504 docker_timeout) rests that hotel for
// hotelFailBackoff, and a create sent during the rest gets 503 with
// Retry-After. Before 3 Dec 2026 the 502 or 504 itself carried no
// Retry-After, so a client saw a bare 5xx and then a 503 for one event
// (const). Every 5xx create answer now carries Retry-After: the hotel's own
// value when it sent one (retry_after in its JSON body, else its Retry-After
// header), else the rest left on the hotel that answered, at least 1 s, or
// failRetryAfter when no rest is in force. The native JSON body carries the
// same value as retry_after. A 2xx, and a 4xx that had no Retry-After before,
// get neither.
//
// GET /v1/broker/capacity and GET /v1/broker/hotels show each hotel's state
// (up, resting or down) and, while it rests, resting_until.
package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

// failRetryAfter is the Retry-After (seconds) of a 5xx create answer when no
// rest is in force on the hotel that answered: a guest image fault (the hotel
// is not rested for it) or a rest that ended before the answer was written.
// 5 s is the value every broker-made 503 of a create already carries
// (hotels_unavailable, create_timeout, sold_out), so the whole 5xx family
// asks for one retry cadence.
const failRetryAfter = 5

// maxHotelRetryAfter bounds the Retry-After a hotel may set (seconds). A
// miner runs its own hotel: a larger or malformed value is replaced by the
// broker's own, in the header and the body alike.
const maxHotelRetryAfter = 300

// Hotel states in the capacity and hotel lists.
const (
	hotelStateUp      = "up"
	hotelStateResting = "resting"
	hotelStateDown    = "down"
)

// hotelState is "down" while the hotel has no good health answer and no room
// answer inside okWindow (h.ok false), "resting" while it is up and inside a
// rest after a failed create (no create or claim goes to it), else "up". An
// up hotel can still take no room for other reasons (draining, admission,
// full); the other fields of the row say which. Caller holds b.mu.
func hotelState(h *hotel, now time.Time) string {
	switch {
	case !h.ok:
		return hotelStateDown
	case now.Before(h.backoffUntil):
		return hotelStateResting
	}
	return hotelStateUp
}

// restingUntil is the end of the hotel's rest in RFC 3339 UTC, rounded up
// to the second so a client that waits until then finds the rest over; nil
// unless the state is "resting". Caller holds b.mu.
func restingUntil(h *hotel, now time.Time) any {
	if hotelState(h, now) != hotelStateResting {
		return nil
	}
	return ceilSecond(h.backoffUntil).UTC().Format(time.RFC3339)
}

// addHotelState puts state and resting_until on a hotel row. Caller holds b.mu.
func addHotelState(d map[string]any, h *hotel, now time.Time) {
	d["state"] = hotelState(h, now)
	d["resting_until"] = restingUntil(h, now)
}

func ceilSecond(t time.Time) time.Time {
	if r := t.Truncate(time.Second); r.Before(t) {
		return r.Add(time.Second)
	}
	return t
}

// restRetryAfter is the Retry-After (seconds) of a failure from h: the rest
// left on h, at least 1 s, or failRetryAfter when h is not resting. Caller
// holds b.mu.
func restRetryAfter(h *hotel, now time.Time) int {
	if h == nil || !now.Before(h.backoffUntil) {
		return failRetryAfter
	}
	s := int(h.backoffUntil.Sub(now) / time.Second)
	if h.backoffUntil.Sub(now)%time.Second != 0 {
		s++
	}
	return max(s, 1)
}

// hotelRetryAfter reads a hotel's own Retry-After: whole seconds, 1 to
// maxHotelRetryAfter. Anything else is not a usable value.
func hotelRetryAfter(raw json.RawMessage) (int, bool) {
	var n int
	if json.Unmarshal(raw, &n) != nil || n < 1 || n > maxHotelRetryAfter {
		return 0, false
	}
	return n, true
}

// bodyRetryAfter is the usable retry_after of a JSON object body.
func bodyRetryAfter(body []byte) (int, bool) {
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) != nil {
		return 0, false
	}
	raw, ok := obj["retry_after"]
	if !ok {
		return 0, false
	}
	return hotelRetryAfter(raw)
}

// passedHeader is the header of a hotel answer the broker passes on (not a
// started room): the hotel id and, on a 5xx only, the hotel's own usable
// Retry-After (sandbox_server.py sends one, for example 30 with
// runtime_unavailable). A 4xx keeps none, as before.
func passedHeader(h *hotel, status int, hdr http.Header) http.Header {
	out := http.Header{"X-Broker-Hotel": {h.cfg.ID}}
	if status >= 500 {
		if ra, ok := hotelRetryAfter(json.RawMessage(hdr.Get("Retry-After"))); ok {
			out.Set("Retry-After", strconv.Itoa(ra))
		}
	}
	return out
}

// fillRetryAfter gives every 5xx a hotel answered (createResult.from set:
// 502 hotel_unreachable or the hotel's own 5xx) its Retry-After: the
// retry_after in the hotel's body when usable (the header then agrees with
// it), else the hotel's own header (passedHeader), else the hotel's rest.
// Broker-made answers keep their own. Run once, as createMany returns, so the
// value is the rest left when the guest reads it.
func (b *broker) fillRetryAfter(results []createResult) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	for i := range results {
		r := &results[i]
		if r.from == nil || r.status < 500 {
			continue
		}
		ra, ok := bodyRetryAfter(r.body)
		if !ok && r.header.Get("Retry-After") != "" {
			continue
		}
		if !ok {
			ra = restRetryAfter(r.from, now)
		}
		if r.header == nil {
			r.header = http.Header{}
		}
		r.header.Set("Retry-After", strconv.Itoa(ra))
	}
}

// withRetryAfterField copies a failed native create's Retry-After into its
// JSON body as retry_after (seconds), next to error and reason. Only an
// answer that already has Retry-After gets the field: never a 2xx, never a
// 4xx without one. A body the hotel sent is changed only when it is a JSON
// object without a usable retry_after of its own (fillRetryAfter made the
// header agree with that one); its other values are kept byte for byte. The
// document is copied, not changed in place: an Escape fresh replay record
// holds the same map (escape_fresh_create.go).
func withRetryAfterField(res createResult) createResult {
	if res.status < 400 {
		return res
	}
	ra, err := strconv.Atoi(res.header.Get("Retry-After"))
	if err != nil || ra <= 0 {
		return res
	}
	if _, ok := bodyRetryAfter(res.body); ok && res.doc == nil {
		return res // the hotel's own value, kept
	}
	if res.doc != nil {
		doc := make(map[string]any, len(res.doc)+1)
		for k, v := range res.doc {
			doc[k] = v
		}
		doc["retry_after"] = ra
		res.doc = doc
		return res
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(res.body, &obj) != nil || obj == nil {
		return res
	}
	obj["retry_after"] = json.RawMessage(strconv.Itoa(ra))
	if out, err := json.Marshal(obj); err == nil {
		res.body = out
	}
	return res
}
