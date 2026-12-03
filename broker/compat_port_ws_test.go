package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// AB#1116: `ctcli desktop` opens the guest port socket as a compat caller.
// The compat answer goes through a capture writer that cannot hijack, so the
// socket takes handleRoom's native path with the real writer, and its
// refusals come in the native error format (spec 2b r2, P1).

const ctcliAgent = "ctcli/0.7.0"

// compatHdr is a compat caller's handshake headers.
var compatHdr = map[string]string{"User-Agent": ctcliAgent}

// uuidOfRoom is the client UUID the broker gave room bid.
func uuidOfRoom(t *testing.T, tc *testChain, bid string) string {
	t.Helper()
	tc.b.mu.Lock()
	defer tc.b.mu.Unlock()
	rm := tc.b.byBID(bid)
	if rm == nil || rm.uuid == "" {
		t.Fatalf("room %s has no client UUID", bid)
	}
	return rm.uuid
}

// nativeRefusal is the code of a native error answer ({"error": {"code"}}),
// or "" when the body is not one.
func nativeRefusal(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("refusal body: %v", err)
	}
	return errCode(doc)
}

// compatRefusal is the code of a compat (client envelope) error answer.
func compatRefusal(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("refusal body: %v", err)
	}
	d, _ := doc["detail"].(map[string]any)
	code, _ := d["error"].(string)
	return code
}

func TestCompatPortSocketOpensLikeNative(t *testing.T) {
	hotel := &portWSHotel{}
	tc, room, srv := portWSChain(t, hotel)
	uuid := uuidOfRoom(t, tc, room)
	conn, rd, resp := portWSDial(t, srv, "/v1/sandboxes/"+uuid+"/ports/6080/ws",
		map[string]string{"User-Agent": ctcliAgent, "X-Guest-Target": "/", "Sec-WebSocket-Protocol": "binary"}, "early")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d %v, want 101", resp.StatusCode, termErrBody(t, resp))
	}
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != wsAccept(testWSKey) {
		t.Errorf("accept %q", got)
	}
	_, hid, _ := cutRoomID(room)
	hotel.mu.Lock()
	path, got := hotel.path, hotel.got[0]
	hotel.mu.Unlock()
	if path != "/v1/sandboxes/"+hid+"/ports/6080/ws" {
		t.Errorf("hotel path %q, want the hotel's own room id", path)
	}
	if got.Get("X-Guest-Target") != "/" || got.Get("Sec-WebSocket-Protocol") != "binary" {
		t.Errorf("hotel headers %v", got)
	}
	if got.Get("Authorization") == "Bearer key1" {
		t.Error("the guest key reached the hotel")
	}
	if s := termReadN(t, rd, 5); s != "early" {
		t.Errorf("pipelined bytes %q", s)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if s := termReadN(t, rd, 4); s != "ping" {
		t.Errorf("echo %q", s)
	}
}

// A plain GET on the same path, and every other compat room route, still
// goes through the capture: no hijack, no hotel upgrade.
func TestCompatPortPathWithoutUpgradeKeepsTheCapture(t *testing.T) {
	hotel := &portWSHotel{}
	tc, room, srv := portWSChain(t, hotel)
	uuid := uuidOfRoom(t, tc, room)
	req, _ := http.NewRequest("GET", srv.URL+"/v1/sandboxes/"+uuid+"/ports/6080/ws", nil)
	req.Header.Set("Authorization", "Bearer key1")
	req.Header.Set("User-Agent", ctcliAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusSwitchingProtocols {
		t.Fatal("a plain GET was upgraded")
	}
	if resp.StatusCode >= 400 {
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		if _, ok := doc["detail"].(map[string]any); !ok {
			t.Fatalf("a captured refusal left the client envelope: %d %s", resp.StatusCode, raw)
		}
	}
	hotel.mu.Lock()
	n := len(hotel.got)
	hotel.mu.Unlock()
	if n != 0 {
		t.Fatalf("the hotel saw %d upgrades for a plain GET", n)
	}
}

func TestCompatPortSocketRefusalsUseTheNativeFormat(t *testing.T) {
	t.Run("hotel without the capability", func(t *testing.T) {
		hotel := &portWSHotel{}
		tc, room, srv := portWSChain(t, hotel)
		advertiseGuestPortWS(tc, "b", -1)
		_, _, resp := portWSDial(t, srv, "/v1/sandboxes/"+uuidOfRoom(t, tc, room)+"/ports/6080/ws", compatHdr, "")
		if resp.StatusCode != 501 {
			t.Fatalf("status %d, want 501", resp.StatusCode)
		}
		if code := nativeRefusal(t, resp); code != "guest_port_ws_unsupported" {
			t.Fatalf("code %q", code)
		}
		hotel.mu.Lock()
		n := len(hotel.got)
		hotel.mu.Unlock()
		if n != 0 {
			t.Fatalf("the hotel was dialed %d times before the refusal", n)
		}
	})
	t.Run("bad handshake", func(t *testing.T) {
		hotel := &portWSHotel{}
		tc, room, srv := portWSChain(t, hotel)
		_, _, resp := portWSDial(t, srv, "/v1/sandboxes/"+uuidOfRoom(t, tc, room)+"/ports/6080/ws",
			map[string]string{"User-Agent": ctcliAgent, "Sec-WebSocket-Version": "8"}, "")
		if resp.StatusCode != 400 {
			t.Fatalf("status %d, want 400", resp.StatusCode)
		}
		if code := nativeRefusal(t, resp); code != "invalid_websocket" {
			t.Fatalf("code %q", code)
		}
	})
	t.Run("hotel refusal keeps Retry-After", func(t *testing.T) {
		tc, room, srv := portWSChain(t, &portWSHotel{})
		tc.hotels["b"].upgrade = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "7")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(429)
			_, _ = w.Write([]byte(`{"error":{"code":"port_sockets_hotel_limit","message":"full"}}`))
		}
		_, _, resp := portWSDial(t, srv, "/v1/sandboxes/"+uuidOfRoom(t, tc, room)+"/ports/6080/ws", compatHdr, "")
		if resp.StatusCode != 429 || resp.Header.Get("Retry-After") != "7" {
			t.Fatalf("status %d Retry-After %q, want 429 and 7", resp.StatusCode, resp.Header.Get("Retry-After"))
		}
		if code := nativeRefusal(t, resp); code != "port_sockets_hotel_limit" {
			t.Fatalf("code %q", code)
		}
	})
	// The UUID lookup is compatRoom's own: an unknown or another guest's UUID
	// keeps the client envelope's 404, before any native gate.
	t.Run("another guest's room", func(t *testing.T) {
		tc, room, srv := portWSChain(t, &portWSHotel{})
		_, _, resp := portWSDial(t, srv, "/v1/sandboxes/"+uuidOfRoom(t, tc, room)+"/ports/6080/ws",
			map[string]string{"User-Agent": ctcliAgent, "Authorization": "Bearer key2"}, "")
		if resp.StatusCode != 404 {
			t.Fatalf("status %d, want 404", resp.StatusCode)
		}
		if code := compatRefusal(t, resp); code != "sandbox_not_found" {
			t.Fatalf("code %q", code)
		}
	})
}

// An ended room answers the native 410, as on the native route, so ctcli
// says the sandbox ended instead of "not found".
func TestCompatPortSocketOnAnEndedRoomIs410(t *testing.T) {
	tc, room, srv := portWSChain(t, &portWSHotel{})
	uuid := uuidOfRoom(t, tc, room)
	syncNow(tc, "b")
	vanish(t, tc, room)
	_, _, resp := portWSDial(t, srv, "/v1/sandboxes/"+uuid+"/ports/6080/ws", compatHdr, "")
	if resp.StatusCode != 410 {
		t.Fatalf("status %d, want 410", resp.StatusCode)
	}
	if code := nativeRefusal(t, resp); code != "sandbox_gone" {
		t.Fatalf("code %q", code)
	}
	// Another compat route on the same ended room keeps today's 404.
	status, doc := tc.clientCall(t, "GET", "/v1/sandboxes/"+uuid+"/processes", nil, nil)
	if status != 404 {
		t.Fatalf("other route on an ended room: %d %v, want 404", status, doc)
	}
}

func TestCompatPortSocketCutWhenRoomIsGone(t *testing.T) {
	hotel := &portWSHotel{serve: holdOpen}
	tc, room, srv := portWSChain(t, hotel)
	tc.b.portWSRecheck = 50 * time.Millisecond
	conn, rd, resp := portWSDial(t, srv, "/v1/sandboxes/"+uuidOfRoom(t, tc, room)+"/ports/6080/ws", compatHdr, "")
	if resp.StatusCode != 101 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	tc.b.mu.Lock()
	for _, rm := range tc.b.hotelByID("b").rooms {
		rm.state = stDeleting
	}
	tc.b.mu.Unlock()
	expectPortWSClosed(t, conn, rd, 3*time.Second)
}

// A claimed room's revoke closes a compat port socket at once, as it does a
// native one (TestRevokeClosesAnOpenPortSocket).
func TestRevokeClosesACompatPortSocket(t *testing.T) {
	fastRevoke(t)
	pc, mh, _ := newRevokeChain(t, 1, nil)
	mapClaimed(pc, "sbx-1", jobA)
	pc.b.hotelByID("a").guestPortWS.Store(guestPortWSVersion1)
	upstreamDone := make(chan struct{})
	ws := &portWSHotel{serve: func(conn net.Conn, rd *bufio.Reader) {
		_, _ = io.Copy(conn, rd)
		close(upstreamDone)
	}}
	mh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if !isWebSocketUpgrade(r) {
			return false
		}
		ws.handle(w, r)
		return true
	})
	pc.b.mu.Lock()
	uuid := pc.b.hotelByID("a").rooms["sbx-1"].uuid
	pc.b.mu.Unlock()
	conn, rd, resp := portWSDial(t, pc.srv, "/v1/sandboxes/"+uuid+"/ports/6080/ws", map[string]string{"User-Agent": "ctcli/test"}, "")
	if resp.StatusCode != 101 {
		t.Fatalf("handshake: %d %v", resp.StatusCode, termErrBody(t, resp))
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if got := termReadN(t, rd, 5); got != "hello" {
		t.Fatalf("echo %q", got)
	}
	if del := revCall(pc, "DELETE", "/v1/sandboxes/"+uuid, true, nil); del.status != 200 {
		t.Fatalf("compat delete: %d %s", del.status, del.body)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("after"))
	buf := make([]byte, 64)
	if n, err := rd.Read(buf); n != 0 || err == nil || isTimeout(err) {
		t.Fatalf("the guest socket after the revoke: %d bytes %q, err %v; want it closed with no byte", n, buf[:n], err)
	}
	select {
	case <-upstreamDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the hotel socket stayed open after the revoke")
	}
	// The revoke gave the socket's slot in the cap back (spec 2b r3, 3.1).
	deadline := time.Now().Add(5 * time.Second)
	for {
		pc.b.mu.Lock()
		live := len(pc.b.portSockets)
		pc.b.mu.Unlock()
		if live == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d guest and hotel pairs still hold port socket slots after the revoke", live)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// A new socket on the revoked room is refused before the hotel.
	_, _, resp = portWSDial(t, pc.srv, "/v1/sandboxes/"+uuid+"/ports/6080/ws", map[string]string{"User-Agent": "ctcli/test"}, "")
	if resp.StatusCode != 409 && resp.StatusCode != 410 {
		t.Fatalf("socket after the revoke: %d, want 409 or 410", resp.StatusCode)
	}
}
