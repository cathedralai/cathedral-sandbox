package main

// Idempotency-Key on every native create (spec 2c Q2b; a customer asked for
// it after a client timeout left a room it never got the id of).
//
// Every native POST /v1/sandboxes with an Idempotency-Key runs compat's
// idempotency runner on the native door (compat.go idemRun), whatever the
// guest's flags and whether a pool is configured. The replay key is guest id
// + path + key, so one guest never reads another's answer. What the runner
// already does for the native door is unchanged: the same key and body get
// the first answer (status, body, X-Room-* and placement headers) for
// stateKeep, live and after a restart; another body, or the key first used
// by the compat door, gets 422 idempotency_key_reused; a request with the key
// of a create in flight waits for it.
//
// Three rules are this file's:
//   - Caller gone. Only a guest with ready_rooms runs its keyed create past
//     its caller (keyedCreateContext, #947). Every other guest keeps today's
//     path: a caller that leaves gets its room reaped, never billed, and the
//     499 is not kept, so the next request with the key runs a new create.
//     The API's own callers rely on that reap (a rebook that times out moves
//     on to a new key with the same tunnel; sweeps by label).
//   - The native door keeps an answer only when the create ran: a room
//     (2xx), or 409 deleted_during_create (the guest's own delete by label
//     removed it, #947). Any other answer is a refusal that left no room
//     (never sent, or reaped), so freeing its key can never make a second
//     room, and a refusal of the moment (402 allowance_exhausted has no
//     Retry-After) does not stick for 48 h.
//   - A keyed count is at most nativeKeyedCountMax: its 202 lists every room
//     and is kept whole in client-state.json.
//
// Not covered: a create in flight is never saved (state.go), so a broker
// restart in the middle of one forgets the key, and a retry after it makes
// a second room while the first is listed as the guest's. Labels and the
// delete by label stay the way to find and remove it.

import (
	"encoding/json"
	"net/http"
	"strconv"
)

// nativeKeyedCountMax bounds count on a keyed native create, as
// compatMaxCount bounds every compat create. A create without a key keeps
// the native bound of 10000.
const nativeKeyedCountMax = compatMaxCount

// nativeReplays reports whether native create r runs the idempotency runner:
// it carries an Idempotency-Key and is not an Escape fresh create (those
// keep their own replay, escape_fresh_create.go).
func nativeReplays(r *http.Request) bool {
	return r.Header.Get("Idempotency-Key") != "" && !hasFreshHeader(r)
}

// nativeOutlivesCaller reports whether a keyed native create of g runs past
// its caller (keyedCreateContext): only when the guest has ready_rooms on and
// the broker has ready rooms, as #947 shipped it. Every other guest keeps
// today's reap.
func (b *broker) nativeOutlivesCaller(g *guestState) bool {
	return b.pool != nil && b.readyRoomsOn(g)
}

// nativeKept reports whether a native create answer (status, body) is kept
// for replay: the create ran (see the file comment).
func nativeKept(status int, body []byte) bool {
	if status >= 200 && status < 300 {
		return true
	}
	return status == 409 && errCodeOf(body) == "deleted_during_create"
}

// nativeKeyedCountRefusal is the 400 of a keyed native create whose count is
// above nativeKeyedCountMax, or nil. A body that does not parse, or a count
// that is not a number, is createNative's to answer.
func nativeKeyedCountRefusal(raw []byte) *apiErr {
	var req struct {
		Count any `json:"count"`
	}
	if json.Unmarshal(raw, &req) != nil {
		return nil
	}
	if c, ok := req.Count.(float64); !ok || c <= nativeKeyedCountMax {
		return nil
	}
	return &apiErr{400, "invalid_count", "a create with an Idempotency-Key may ask for at most " +
		strconv.Itoa(nativeKeyedCountMax) + " rooms; send a larger batch in parts, each with its own key"}
}
