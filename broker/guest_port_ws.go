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

// proxyGuestPortWS passes a room port WebSocket to the hotel. hid is the
// hotel's room id, bid the guest-facing id, tail ports/<port>/ws.
func (b *broker) proxyGuestPortWS(w http.ResponseWriter, r *http.Request, h *hotel, hid, bid, tail string) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" || r.Header.Get("Sec-WebSocket-Version") != "13" {
		writeErr(w, 400, "invalid_websocket", "a WebSocket handshake needs Sec-WebSocket-Key and Sec-WebSocket-Version: 13")
		return
	}
	if !canHijack(w) {
		writeErr(w, 501, "websocket_unsupported", "the port WebSocket is served on the native API only")
		return
	}
	if h.cfg.MinerHotkey != "" && (h.tlsPinErr != nil || !strings.HasPrefix(h.cfg.API, "https://")) {
		writeErr(w, 502, "hotel_unreachable", "hotel "+h.cfg.ID+" did not answer")
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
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
	pumpWebSocket(conn, brw.Reader, upstream, idle)
}
