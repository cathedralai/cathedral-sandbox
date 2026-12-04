package main

import (
	"bufio"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Spec 2b r3, 3.1: one count of port sockets per guest per hotel, every kind
// (native raw, compat raw, and the viewer in P2), taken in proxyGuestPortWS
// before any hotel byte and given back when the socket ends.

// portSocketsOf is the live count for one guest on one hotel.
func portSocketsOf(b *broker, guest, hotel string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.portSockets[portSocketKey{guest, hotel}]
}

// waitPortSockets waits up to 5 s for the count to reach want.
func waitPortSockets(t *testing.T, b *broker, guest, hotel string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for portSocketsOf(b, guest, hotel) != want {
		if time.Now().After(deadline) {
			t.Fatalf("port sockets of %s on %s: %d, want %d", guest, hotel, portSocketsOf(b, guest, hotel), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// hotelUpgrades is how many port socket handshakes the fake hotel saw.
func hotelUpgrades(h *portWSHotel) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.got)
}

func wantGuestLimit(t *testing.T, door string, resp *http.Response) {
	t.Helper()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("%s: status %d %v, want 429", door, resp.StatusCode, termErrBody(t, resp))
	}
	if got := resp.Header.Get("Retry-After"); got != "5" {
		t.Errorf("%s: Retry-After %q, want 5", door, got)
	}
	if code := nativeRefusal(t, resp); code != "port_sockets_guest_limit" {
		t.Errorf("%s: code %q, want port_sockets_guest_limit in the native format", door, code)
	}
}

func TestPortSocketCapCountsEveryKindPerGuestPerHotel(t *testing.T) {
	hotel := &portWSHotel{}
	tc, room, srv := portWSChain(t, hotel)
	uuid := uuidOfRoom(t, tc, room)
	native := "/v1/sandboxes/" + room + "/ports/8080/ws"
	compat := "/v1/sandboxes/" + uuid + "/ports/6080/ws"

	var held []net.Conn
	for i := 0; i < guestPortSocketsPerHotel; i++ {
		conn, _, resp := portWSDial(t, srv, native, nil, "")
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("raw socket %d: status %d %v", i+1, resp.StatusCode, termErrBody(t, resp))
		}
		held = append(held, conn)
	}
	if n := portSocketsOf(tc.b, "g1", "b"); n != guestPortSocketsPerHotel {
		t.Fatalf("count %d after %d raw sockets", n, guestPortSocketsPerHotel)
	}
	// The 33rd, compat or native, is refused before the hotel: one count.
	_, _, resp := portWSDial(t, srv, compat, compatHdr, "")
	wantGuestLimit(t, "compat door", resp)
	_, _, resp = portWSDial(t, srv, native, nil, "")
	wantGuestLimit(t, "native door", resp)
	if n := hotelUpgrades(hotel); n != guestPortSocketsPerHotel {
		t.Fatalf("the hotel saw %d handshakes, want %d: a refused socket reached it", n, guestPortSocketsPerHotel)
	}

	// Another guest on the same hotel still opens.
	other := tc.room(t, "key2", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	if _, _, resp := portWSDial(t, srv, "/v1/sandboxes/"+other+"/ports/8080/ws",
		map[string]string{"Authorization": "Bearer key2"}, ""); resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("another guest: status %d %v", resp.StatusCode, termErrBody(t, resp))
	}
	// The same guest still opens on a second hotel.
	advertiseGuestPortWS(tc, "c", 1)
	tc.hotels["c"].upgrade = hotel.handle
	onC := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	if _, _, resp := portWSDial(t, srv, "/v1/sandboxes/"+onC+"/ports/8080/ws", nil, ""); resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("same guest, second hotel: status %d %v", resp.StatusCode, termErrBody(t, resp))
	}

	// A closed socket gives its slot back, and the next compat socket opens.
	_ = held[0].Close()
	waitPortSockets(t, tc.b, "g1", "b", guestPortSocketsPerHotel-1)
	if _, _, resp := portWSDial(t, srv, compat, compatHdr, ""); resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("compat after a close: status %d %v", resp.StatusCode, termErrBody(t, resp))
	}
}

func TestPortSocketCapFreesTheSlotOnEveryEnd(t *testing.T) {
	hotel := &portWSHotel{}
	tc, room, srv := portWSChain(t, hotel)
	tc.b.portSocketCap = 1
	path := "/v1/sandboxes/" + room + "/ports/8080/ws"
	h := tc.hotels["b"]
	opens := func(t *testing.T) {
		t.Helper()
		waitPortSockets(t, tc.b, "g1", "b", 0)
		conn, _, resp := portWSDial(t, srv, path, nil, "")
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("the next socket: status %d %v", resp.StatusCode, termErrBody(t, resp))
		}
		_ = conn.Close()
		waitPortSockets(t, tc.b, "g1", "b", 0)
	}

	t.Run("a hotel refusal", func(t *testing.T) {
		h.upgrade = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(502)
			_, _ = w.Write([]byte(`{"error":{"code":"port_unreachable","message":"nothing on 8080"}}`))
		}
		if _, _, resp := portWSDial(t, srv, path, nil, ""); resp.StatusCode != 502 {
			t.Fatalf("status %d, want the hotel's 502", resp.StatusCode)
		}
		h.upgrade = hotel.handle
		opens(t)
	})

	t.Run("the hotel ends the pump", func(t *testing.T) {
		ending := &portWSHotel{serve: func(conn net.Conn, rd *bufio.Reader) {}}
		h.upgrade = ending.handle
		conn, _, resp := portWSDial(t, srv, path, nil, "")
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status %d", resp.StatusCode)
		}
		defer conn.Close()
		h.upgrade = hotel.handle
		opens(t)
	})

	t.Run("the client closes", func(t *testing.T) {
		conn, _, resp := portWSDial(t, srv, path, nil, "")
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status %d", resp.StatusCode)
		}
		if n := portSocketsOf(tc.b, "g1", "b"); n != 1 {
			t.Fatalf("count %d while open, want 1", n)
		}
		_ = conn.Close()
		opens(t)
	})

	// The handshake runs on its own context, not the request's: a client that
	// leaves before the hotel answers holds its slot until the handshake bound
	// (terminalWSHandshakeTimeout, 30 s; shortened here), then gets it back.
	t.Run("the client leaves mid-handshake", func(t *testing.T) {
		if terminalWSHandshakeTimeout > 30*time.Second {
			t.Fatalf("the handshake bound is %v, over 30 s", terminalWSHandshakeTimeout)
		}
		bound := 400 * time.Millisecond
		tc.b.portWSHandshake = bound
		defer func() { tc.b.portWSHandshake = 0 }()
		entered := make(chan struct{}, 1)
		h.upgrade = func(w http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-r.Context().Done() // never answers; the broker gives up at the bound
		}
		conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = conn.Write([]byte("GET " + path + " HTTP/1.1\r\nHost: broker\r\nAuthorization: Bearer key1\r\n" +
			"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + testWSKey + "\r\n" +
			"Sec-WebSocket-Version: 13\r\n\r\n"))
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("the handshake never reached the hotel")
		}
		left := time.Now()
		_ = conn.Close()
		time.Sleep(bound / 4)
		if n := portSocketsOf(tc.b, "g1", "b"); n != 1 {
			t.Fatalf("count %d just after the client left, want 1 (held until the bound)", n)
		}
		waitPortSockets(t, tc.b, "g1", "b", 0)
		if held := time.Since(left); held > bound+2*time.Second {
			t.Fatalf("slot held %v, bound %v", held, bound)
		}
		h.upgrade = hotel.handle
		opens(t)
	})
}
