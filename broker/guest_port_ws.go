package main

// Guest port WebSocket pass-through: GET /v1/sandboxes/<id>/ports/<port>/ws
// dials 127.0.0.1:<port> inside the room after the same ownership gates as
// POST .../ports/<port>/http (AB#605). X-Guest-Target names the path inside the room.

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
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
	// guestPortSocketsPerHotel caps one guest's live port sockets on one hotel,
	// every kind together (native raw, compat raw, and the viewer in P2), so no
	// guest fills a hotel's 256 (spec 2b r3, 3.1). No per-guest override: the
	// only user, the API's guest, peaked at 4 open (30 Nov to 2 Dec); every 429
	// is logged so the need for one shows.
	guestPortSocketsPerHotel = 32
)

// portSocketKey is one guest on one hotel.
type portSocketKey struct{ guest, hotel string }

// takePortSocket takes one of the guest's port socket slots on the hotel, or
// reports false at the cap. release gives it back once; it is safe to call
// more than once. The count lives in memory only: live sockets end with the
// process.
func (b *broker) takePortSocket(guest, hotel string) (release func(), limit int, ok bool) {
	limit = b.portSocketCap
	if limit <= 0 {
		limit = guestPortSocketsPerHotel
	}
	k := portSocketKey{guest, hotel}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.portSockets[k] >= limit {
		return nil, limit, false
	}
	if b.portSockets == nil {
		b.portSockets = map[portSocketKey]int{}
	}
	b.portSockets[k]++
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.portSockets[k]--; b.portSockets[k] <= 0 {
				delete(b.portSockets, k)
			}
		})
	}, limit, true
}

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

// proxyGuestPortWS passes a room port WebSocket to the hotel. guest is the
// caller's guest id, hid the hotel's room id, bid the guest-facing id, tail
// ports/<port>/ws. Native, compat and (in P2) viewer sockets all come here.
func (b *broker) proxyGuestPortWS(w http.ResponseWriter, r *http.Request, h *hotel, guest, hid, bid, tail string) {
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
	// The cap per guest per hotel, before any hotel byte. The slot is held
	// until this function returns: after the pump ends, or on any refusal
	// below. The handshake runs on its own context, so a client that leaves
	// mid-handshake holds it at most the handshake timeout.
	release, limit, ok := b.takePortSocket(guest, h.cfg.ID)
	if !ok {
		log.Printf("port socket: guest %s at its cap of %d on hotel %s: 429 port_sockets_guest_limit", guest, limit, h.cfg.ID)
		w.Header().Set("Retry-After", "5")
		writeErr(w, 429, "port_sockets_guest_limit",
			"this account has "+strconv.Itoa(limit)+" port sockets open on this sandbox's hotel; close one and retry")
		return
	}
	defer release()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Optional viewer grant verification and tracking (viewer_grants.go):
	// strictly default-off unless viewer_grants_enabled is true.
	// - When X-Cathedral-Viewer-Grant-Token is present, Verify() enforces the
	//   Ed25519 signature, aud, mode, max TTL, placement/sandbox/origin fence,
	//   single-use jti replay cache, and revocation tombstones before dialing.
	// - Bare X-Cathedral-Viewer-Grant-ID is accepted only from authenticated
	//   API proxy guests (isViewerGrantProxyGuest).
	// One handle spans both the hotel handshake and the live pump so
	// POST /v1/broker/viewer-grants/revoke terminates the socket immediately
	// with exact socket accounting.
	var (
		grantID       string
		grantCancelMu sync.Mutex
		grantClosed   bool
		grantCloseFn  func() = cancel
	)
	if b.viewerGrantsEnabled() {
		resolvedID, refusal := b.resolveGuestPortWSGrant(r, guest, h.cfg.ID, hid, bid, tail)
		if refusal != nil {
			writeErr(w, refusal.status, refusal.code, refusal.msg)
			return
		}
		grantID = resolvedID
		if grantID != "" {
			leaveGrant, ok := b.viewerGrants.Register(grantID, func() {
				grantCancelMu.Lock()
				grantClosed = true
				fn := grantCloseFn
				grantCancelMu.Unlock()
				if fn != nil {
					fn()
				}
			})
			if !ok {
				writeErr(w, 403, "viewer_grant_revoked", "this viewer grant has been revoked")
				return
			}
			defer leaveGrant()
		}
	}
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
	handshakeTimeout := b.portWSHandshake
	if handshakeTimeout <= 0 {
		handshakeTimeout = terminalWSHandshakeTimeout
	}
	timer := time.AfterFunc(handshakeTimeout, cancel)
	resp, err := client.Do(req)
	timer.Stop()
	if err != nil {
		if grantID != "" && b.viewerGrants.IsRevoked(grantID) {
			writeErr(w, 403, "viewer_grant_revoked", "this viewer grant has been revoked")
			return
		}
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
	if grantID != "" {
		grantCancelMu.Lock()
		alreadyClosed := grantClosed
		grantCloseFn = func() {
			cancel()
			_ = conn.Close()
			_ = upstream.Close()
		}
		grantCancelMu.Unlock()
		if alreadyClosed {
			return // viewer grant revoked during handshake: both sockets close here
		}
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
