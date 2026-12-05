package main

// The console room token on the room routes (spec 2d G7, task 4 console 3x).
//
// With room_token_enabled on, a request whose Bearer is no guest key may carry a room
// token (room_token.go) instead, on the command routes of the one room the token names:
//
//	POST   /v1/sandboxes/<room>/sealed-exec   a sealed command (the console terminal's)
//	POST   /v1/sandboxes/<room>/exec          a sync command
//	POST   /v1/sandboxes/<room>/execs         a background command
//	GET    /v1/sandboxes/<room>/execs/<id>    its state and result
//	DELETE /v1/sandboxes/<room>/execs/<id>    stop it
//
// The request then runs exactly as the room's own guest would send it (handleRoom): the
// same path, ownership, revoke, metering and exec checks. Every other route, a token for
// another room, an expired or unsigned token, a compat client, or the switch off answers
// the same 401 as an unknown key, so a token never tells a caller more than a bad key does.
// Off by default; it also needs room_token_key_id and room_token_secret_file.

import (
	"net/http"
	"strings"
	"time"
)

// roomTokenRoute reports whether method and tail (the path after /v1/sandboxes/<room>/)
// is a command route a room token may use.
func roomTokenRoute(method, tail string) bool {
	switch {
	case tail == "sealed-exec" || tail == "exec" || tail == "execs":
		return method == "POST"
	case strings.HasPrefix(tail, "execs/"):
		id := strings.TrimPrefix(tail, "execs/")
		return id != "" && !strings.Contains(id, "/") && (method == "GET" || method == "DELETE")
	}
	return false
}

// roomTokenGuest answers the guest whose room a valid room token opens on this request, and
// the room path for handleRoom, or nil when the request is not one a room token may make.
func (b *broker) roomTokenGuest(r *http.Request) (*guestState, string) {
	if !b.cfg.RoomTokenEnabled || len(b.roomTokens) == 0 || isCompat(r) {
		return nil, ""
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/v1/sandboxes/")
	if !ok {
		return nil, ""
	}
	bid, tail, _ := strings.Cut(rest, "/")
	if !roomTokenRoute(r.Method, tail) {
		return nil, ""
	}
	a := r.Header.Get("Authorization")
	if len(a) < 8 || !strings.EqualFold(a[:7], "bearer ") {
		return nil, ""
	}
	if !verifyRoomToken(bid, strings.TrimSpace(a[7:]), time.Now(), b.roomTokens) {
		return nil, ""
	}
	hotelID, hid, ok := strings.Cut(bid, ".")
	h := b.hotelByID(hotelID)
	if !ok || h == nil {
		return nil, ""
	}
	b.mu.Lock()
	guest := ""
	if rm := h.rooms[hid]; rm != nil {
		guest = rm.guest
	}
	b.mu.Unlock()
	if guest == "" { // an unlabeled room belongs to no guest, as in handleRoom
		return nil, ""
	}
	g := b.guestByID(guest)
	if g == nil {
		return nil, ""
	}
	return g, rest
}
