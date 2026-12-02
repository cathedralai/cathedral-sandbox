package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// portWSHotel is the hotel end of a guest port socket.
type portWSHotel struct {
	mu    sync.Mutex
	got   []http.Header
	path  string
	serve func(conn net.Conn, rd *bufio.Reader)
}

func (h *portWSHotel) handle(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.got = append(h.got, r.Header.Clone())
	h.path = r.URL.RequestURI()
	h.mu.Unlock()
	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	accept := wsAccept(r.Header.Get("Sec-WebSocket-Key"))
	_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\nX-Room-Port: ok\r\n\r\n")
	_ = brw.Flush()
	if h.serve != nil {
		h.serve(conn, brw.Reader)
	} else {
		echoBytes(conn, brw.Reader)
	}
}

// advertiseGuestPortWS makes hotel id answer /room/health with guest_port_ws
// version v (v < 0: field omitted) and syncs the broker once.
func advertiseGuestPortWS(tc *testChain, id string, v int) {
	f := tc.hotels[id]
	f.mu.Lock()
	if v < 0 {
		f.guestPortWS = nil
	} else {
		f.guestPortWS = &v
	}
	f.mu.Unlock()
	tc.syncAll(id)
}

func portWSChain(t *testing.T, hotel *portWSHotel) (tc *testChain, room string, srv *httptest.Server) {
	t.Helper()
	tc = newChain(t)
	advertiseGuestPortWS(tc, "b", 1)
	room = tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	h := tc.hotels["b"]
	h.upgrade = hotel.handle
	srv = httptest.NewServer(tc.b.handler())
	t.Cleanup(srv.Close)
	return tc, room, srv
}

func portWSDial(t *testing.T, srv *httptest.Server, path string, extra map[string]string, after string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	hdr := map[string]string{
		"Authorization":         "Bearer key1",
		"Upgrade":               "websocket",
		"Connection":            "keep-alive, Upgrade",
		"Sec-WebSocket-Key":     testWSKey,
		"Sec-WebSocket-Version": "13",
		"X-Guest-Target":        "/app",
	}
	for k, v := range extra {
		hdr[k] = v
	}
	var sb strings.Builder
	sb.WriteString("GET " + path + " HTTP/1.1\r\nHost: broker\r\n")
	for k, v := range hdr {
		if v != "" {
			sb.WriteString(k + ": " + v + "\r\n")
		}
	}
	sb.WriteString("\r\n" + after)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(sb.String())); err != nil {
		t.Fatal(err)
	}
	rd := bufio.NewReader(conn)
	resp, err := http.ReadResponse(rd, nil)
	if err != nil {
		t.Fatal(err)
	}
	return conn, rd, resp
}

func TestGuestPortWSPassesThroughToTheHotel(t *testing.T) {
	hotel := &portWSHotel{}
	_, room, srv := portWSChain(t, hotel)
	conn, rd, resp := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/8080/ws", nil, "early")
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d %v, want 101", resp.StatusCode, termErrBody(t, resp))
	}
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Errorf("accept %q", got)
	}
	hotel.mu.Lock()
	target := hotel.got[0].Get("X-Guest-Target")
	hotel.mu.Unlock()
	if target != "/app" {
		t.Errorf("hotel X-Guest-Target %q", target)
	}
	if got := termReadN(t, rd, 5); got != "early" {
		t.Errorf("pipelined bytes: %q", got)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got := termReadN(t, rd, 4); got != "ping" {
		t.Errorf("echo %q", got)
	}
}

func TestGuestPortWSRefusesBadHandshake(t *testing.T) {
	tc := newChain(t)
	advertiseGuestPortWS(tc, "b", 1)
	room := tc.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}})
	h := tc.hotels["b"]
	h.upgrade = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(502)
		_, _ = w.Write([]byte(`{"error":{"code":"port_unreachable"}}`))
	}
	srv := httptest.NewServer(tc.b.handler())
	t.Cleanup(srv.Close)
	_, _, resp := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/9/ws", nil, "")
	if resp.StatusCode != 502 {
		t.Fatalf("status %d, want 502", resp.StatusCode)
	}
	doc := termErrBody(t, resp)
	if doc["error"].(map[string]any)["code"] != "port_unreachable" {
		t.Fatalf("body %v", doc)
	}
}

func TestGuestPortWSTail(t *testing.T) {
	if !guestPortWSTail("ports/8080/ws") {
		t.Fatal("expected true")
	}
	if guestPortWSTail("ports/8080/http") {
		t.Fatal("expected false")
	}
}

// A hotel that does not advertise guest_port_ws is refused before any dial:
// absent, version 0, and a hotel the broker never heard health from.
func TestGuestPortWSRefusedWhenHotelDoesNotAdvertise(t *testing.T) {
	for name, v := range map[string]int{"absent": -1, "zero": 0} {
		t.Run(name, func(t *testing.T) {
			hotel := &portWSHotel{}
			tc, room, srv := portWSChain(t, hotel)
			advertiseGuestPortWS(tc, "b", v)
			_, _, resp := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/8080/ws", nil, "")
			if resp.StatusCode != 501 {
				t.Fatalf("status %d, want 501", resp.StatusCode)
			}
			if code := termErrBody(t, resp)["error"].(map[string]any)["code"]; code != "guest_port_ws_unsupported" {
				t.Fatalf("code %v", code)
			}
			hotel.mu.Lock()
			n := len(hotel.got)
			hotel.mu.Unlock()
			if n != 0 {
				t.Fatalf("the hotel was dialed %d times before the refusal", n)
			}
		})
	}
}

func TestGuestPortWSUnknownHotelIsUnsupported(t *testing.T) {
	hotel := &portWSHotel{}
	tc, room, srv := portWSChain(t, hotel)
	tc.b.hotelByID("b").guestPortWS.Store(0) // never advertised
	_, _, resp := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/8080/ws", nil, "")
	if resp.StatusCode != 501 {
		t.Fatalf("status %d, want 501", resp.StatusCode)
	}
}

func TestGuestPortWSCapabilityIsInTheCapacityAnswer(t *testing.T) {
	tc := newChain(t)
	advertiseGuestPortWS(tc, "b", 1)
	_, cat := tc.call(t, "operator-key", "GET", "/v1/broker/capacity", nil)
	e, ok := catalogEntry(cat, "b")
	if !ok || e["guest_port_ws"] != float64(1) {
		t.Fatalf("capacity entry %v", e)
	}
	advertiseGuestPortWS(tc, "b", -1)
	_, cat = tc.call(t, "operator-key", "GET", "/v1/broker/capacity", nil)
	if e, _ := catalogEntry(cat, "b"); e["guest_port_ws"] != float64(0) {
		t.Fatalf("capacity entry after the field went away %v", e)
	}
}

// expectEOF waits for the broker to close conn.
func expectPortWSClosed(t *testing.T, conn net.Conn, rd *bufio.Reader, within time.Duration) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(within))
	buf := make([]byte, 16)
	for {
		if _, err := rd.Read(buf); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatalf("the socket stayed open for %s", within)
			}
			return
		}
	}
}

func holdOpen(conn net.Conn, rd *bufio.Reader) { _, _ = io.Copy(io.Discard, rd) }

func TestGuestPortWSCutWhenRoomIsGone(t *testing.T) {
	hotel := &portWSHotel{serve: holdOpen}
	tc, room, srv := portWSChain(t, hotel)
	tc.b.portWSRecheck = 50 * time.Millisecond
	conn, rd, resp := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/8080/ws", nil, "")
	if resp.StatusCode != 101 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	// The room is deleted at the hotel: the sync loop marks it deleting.
	tc.b.mu.Lock()
	for _, rm := range tc.b.hotelByID("b").rooms {
		rm.state = stDeleting
	}
	tc.b.mu.Unlock()
	expectPortWSClosed(t, conn, rd, 3*time.Second)
}

func TestGuestPortWSCutAtTheSessionBound(t *testing.T) {
	hotel := &portWSHotel{serve: holdOpen}
	tc, room, srv := portWSChain(t, hotel)
	tc.b.portWSMaxSession = 300 * time.Millisecond
	conn, rd, resp := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/8080/ws", nil, "")
	if resp.StatusCode != 101 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	expectPortWSClosed(t, conn, rd, 3*time.Second)
}

func TestGuestPortWSStaysOpenWhileRoomRuns(t *testing.T) {
	hotel := &portWSHotel{}
	tc, room, srv := portWSChain(t, hotel)
	tc.b.portWSRecheck = 30 * time.Millisecond
	conn, rd, resp := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/8080/ws", nil, "")
	if resp.StatusCode != 101 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	time.Sleep(300 * time.Millisecond)
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got := termReadN(t, io.MultiReader(rd), 4); got != "ping" {
		t.Fatalf("echo %q", got)
	}
}

// A guest_tls config hotel (not only a miner hotel) is never sent the hotel key
// over a base that is not attested HTTPS.
func TestGuestPortWSGuestTLSHotelNeedsAttestedHTTPS(t *testing.T) {
	hotel := &portWSHotel{}
	tc, room, srv := portWSChain(t, hotel)
	tc.b.mu.Lock()
	tc.b.hotelByID("b").cfg.GuestTLS = true // the test hotel's API is plain http
	tc.b.mu.Unlock()
	_, _, resp := portWSDial(t, srv, "/v1/sandboxes/"+room+"/ports/8080/ws", nil, "")
	if resp.StatusCode != 502 {
		t.Fatalf("status %d, want 502", resp.StatusCode)
	}
	hotel.mu.Lock()
	n := len(hotel.got)
	hotel.mu.Unlock()
	if n != 0 {
		t.Fatalf("the hotel was dialed %d times", n)
	}
}
