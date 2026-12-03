package main

// Guest port WebSocket pass-through: GET /v1/sandboxes/<id>/ports/<port>/ws
// dials 127.0.0.1:<port> inside the room after the same ownership gates as
// POST .../ports/<port>/http (AB#605). X-Guest-Target names the path inside the room.

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// guestPortWSTail reports whether a room tail is ports/<port>/ws.
func guestPortWSTail(tail string) bool {
	parts := strings.Split(tail, "/")
	return len(parts) == 3 && parts[0] == "ports" && parts[1] != "" && parts[2] == "ws"
}

const (
	// guestPortWSVersion is the newest guest_port_ws version the broker speaks.
	// The hotel advertises its own in /room/health; 0 or absent is unsupported.
	guestPortWSVersion1 = 1
	// guestPortWSMaxSession ends a port socket this long after it opened, busy
	// or idle, so no socket outlives a grant forever. The hotel enforces the
	// same bound; this is the broker's own backstop.
	guestPortWSMaxSession = 2 * time.Hour
	// guestPortWSRecheck is how often a live socket re-checks that its room
	// still exists and runs.
	guestPortWSRecheck = 5 * time.Second
)

// guestPortWSVersion turns a health field into a version: absent or below 1 is 0.
func guestPortWSVersion(v *int) int32 {
	if v == nil || *v < guestPortWSVersion1 || *v > 1<<20 {
		return 0
	}
	return int32(*v)
}

// portSocketRoomLive reports whether the broker still holds the room, running,
// on a hotel it still has.
func (b *broker) portSocketRoomLive(h *hotel, hid string) bool {
	if b.hotelByID(h.cfg.ID) != h {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rm := h.rooms[hid]
	return rm != nil && rm.state == stRunning
}

// proxyGuestPortWS passes a room port WebSocket to the hotel. hid is the
// hotel's room id, bid the guest-facing id, tail ports/<port>/ws.
func (b *broker) proxyGuestPortWS(w http.ResponseWriter, r *http.Request, h *hotel, hid, bid, tail string) {
	// Fail closed: only a hotel that advertised the capability in its last good
	// /room/health is dialed. Unknown, absent or not yet heard from is unsupported.
	if h.guestPortWS.Load() < guestPortWSVersion1 {
		writeErr(w, 501, "guest_port_ws_unsupported", "this room's hotel does not forward private-port WebSockets")
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" || r.Header.Get("Sec-WebSocket-Version") != "13" {
		writeErr(w, 400, "invalid_websocket", "a WebSocket handshake needs Sec-WebSocket-Key and Sec-WebSocket-Version: 13")
		return
	}
	if !canHijack(w) {
		writeErr(w, 501, "websocket_unsupported", "the port WebSocket is served on the native API only")
		return
	}
	// A guest TLS hotel (miner, or "guest_tls": true) gets the hotel key only over
	// its verified TLS pin; keyedCallErr is the rule every keyed call uses.
	if h.keyedCallErr(h.cfg.API) != nil {
		writeErr(w, 502, "hotel_unreachable", "hotel "+h.cfg.ID+" did not answer")
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// On a claimed room the handshake is a call a revoke cancels, and the
	// pump after the 101 one whose sockets it closes, as for a terminal
	// (claims_revoke.go). Any other room: nothing is registered.
	leaveHandshake, ok := b.registerRoomCall(bid, true, cancel)
	defer leaveHandshake()
	if !ok {
		writeErr(w, 409, "sandbox_deleting", "this sandbox is being deleted")
		return
	}
	// A room socket carries writes both ways after its GET: refused in a trial (trial.go).
	if err := trialHotelCall(h.cfg.ID, "WEBSOCKET", "/v1/sandboxes/"+hid+"/"+tail); err != nil {
		writeErr(w, 503, "trial_mode", "a trial broker opens no room socket")
		return
	}
	tr := h.wsTransport()
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", h.cfg.API+"/v1/sandboxes/"+url.PathEscape(hid)+"/"+tail, nil)
	if err != nil {
		writeErr(w, 502, "hotel_unreachable", "hotel "+h.cfg.ID+" did not answer")
		return
	}
	req.Header.Set("Authorization", "Bearer "+h.key)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	for _, k := range []string{
		"Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Protocol",
		"Sec-WebSocket-Extensions", "Origin", "X-Guest-Target",
	} {
		if v := r.Header.Values(k); len(v) > 0 {
			req.Header[k] = v
		}
	}
	timer := time.AfterFunc(terminalWSHandshakeTimeout, cancel)
	resp, err := client.Do(req)
	timer.Stop()
	if err != nil {
		if b.revokedNow(bid) { // a revoke cancelled the handshake
			writeErr(w, 409, "sandbox_deleting", "this sandbox is being deleted")
			return
		}
		writeErr(w, 502, "hotel_unreachable", "hotel "+h.cfg.ID+" did not answer")
		return
	}
	if resp.StatusCode < 500 {
		h.lastAnswer.Store(time.Now().UnixNano())
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		relayHotelRefusal(w, resp, hid, bid)
		return
	}
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok || resp.Header.Get("Sec-WebSocket-Accept") != wsAccept(key) {
		resp.Body.Close()
		writeErr(w, 502, "hotel_bad_handshake", "hotel "+h.cfg.ID+" answered the WebSocket handshake wrongly")
		return
	}
	defer upstream.Close()

	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Time{})
	if err := writeSwitching(brw.Writer, resp.Header); err != nil {
		return
	}
	idle := b.terminalWSIdle
	if idle <= 0 {
		idle = defaultTerminalWSIdle
	}
	leavePump, ok := b.registerRoomCall(bid, true, func() {
		_ = conn.Close()
		_ = upstream.Close()
	})
	defer leavePump()
	if !ok {
		return // revoked during the handshake: both sockets close here
	}
	maxSession := b.portWSMaxSession
	if maxSession <= 0 {
		maxSession = guestPortWSMaxSession
	}
	recheck := b.portWSRecheck
	if recheck <= 0 {
		recheck = guestPortWSRecheck
	}
	pumpWebSocketWatched(conn, brw.Reader, upstream, idle, &socketWatch{
		Every:      recheck,
		Alive:      func() bool { return b.portSocketRoomLive(h, hid) },
		MaxSession: maxSession,
	})
}
