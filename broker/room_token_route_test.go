package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The console room token on the room routes (room_token_route.go): it opens the command
// routes of the one room it names, as that room's own guest, and nothing else.

func enableRoomTokens(tc *testChain) {
	tc.b.cfg.RoomTokenEnabled = true
	tc.b.roomTokens = testSecrets()
}

func liveRoomToken(t *testing.T, room string) string {
	t.Helper()
	now := time.Now().Unix()
	return mintToken(t, "kid-1", testRoomTokenSecret, room, now, now+300)
}

func TestRoomTokenRunsASyncExecOnItsRoom(t *testing.T) {
	tc := newChain(t)
	enableRoomTokens(tc)
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})

	status, hdr, doc := tc.rawCall(t, liveRoomToken(t, bid), "POST", "/v1/sandboxes/"+bid+"/exec", map[string]any{"cmd": []string{"true"}})

	if status != 200 {
		t.Fatalf("exec with a room token: %d %v", status, doc)
	}
	if hdr.Get("X-Room-Receipt") != "signed-exec" {
		t.Fatalf("the hotel's receipt header was lost: %q", hdr.Get("X-Room-Receipt"))
	}
	brokerSplit(t, hdr)
}

func TestRoomTokenRunsASealedExecByteForByte(t *testing.T) {
	tc := newChain(t)
	enableRoomTokens(tc)
	bid, _ := sealedExecRoom(t, tc)
	_, hid, _ := strings.Cut(bid, ".")
	body := bytes.Replace(sealedExecRequest, []byte(`"ROOM"`), []byte(`"`+hid+`"`), 1)

	resp, out := postSealedExec(t, tc, liveRoomToken(t, bid), bid, body)

	if resp.StatusCode != 200 || !bytes.Equal(out, sealedExecAnswer) {
		t.Fatalf("sealed exec with a room token: %d %s", resp.StatusCode, out)
	}
	// A token for another room never reaches this one.
	other := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	if resp, _ := postSealedExec(t, tc, liveRoomToken(t, other), bid, body); resp.StatusCode != 401 {
		t.Fatalf("another room's token: %d, want 401", resp.StatusCode)
	}
}

func TestRoomTokenRunsAndPollsABackgroundExec(t *testing.T) {
	tc, release := execChain(t, t.TempDir())
	enableRoomTokens(tc)
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	tok := liveRoomToken(t, bid)

	eid := startBG(t, tc, tok, bid, "job")
	release()
	status, _, doc := tc.rawCall(t, tok, "GET", "/v1/sandboxes/"+bid+"/execs/"+eid+"?wait=10", nil)
	if status != 200 || doc["state"] != "exited" || doc["stdout"] != "out-job" {
		t.Fatalf("poll with a room token: %d %v", status, doc)
	}
	// The guest key reads the same command: the token ran it as the room's guest.
	if status, _, _ := tc.rawCall(t, "key1", "GET", "/v1/sandboxes/"+bid+"/execs/"+eid, nil); status != 200 {
		t.Fatalf("the room's guest cannot read a command the token started: %d", status)
	}
}

func TestRoomTokenOpensNothingElse(t *testing.T) {
	tc := newChain(t)
	enableRoomTokens(tc)
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	other := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	otherGuests := tc.room(t, "key2", map[string]any{"image": "alpine:3.20"})
	tok := liveRoomToken(t, bid)
	exec := map[string]any{"cmd": []string{"true"}}

	for name, call := range map[string]struct {
		method, path string
		body         any
	}{
		"another room of the same guest": {"POST", "/v1/sandboxes/" + other + "/exec", exec},
		"another guest's room":           {"POST", "/v1/sandboxes/" + otherGuests + "/exec", exec},
		"the room itself":                {"GET", "/v1/sandboxes/" + bid, nil},
		"the room's delete":              {"DELETE", "/v1/sandboxes/" + bid, nil},
		"a lifetime change":              {"POST", "/v1/sandboxes/" + bid + "/timeout", map[string]any{"timeout_seconds": 60}},
		"files":                          {"GET", "/v1/sandboxes/" + bid + "/files?path=/etc/hostname", nil},
		"a terminal":                     {"POST", "/v1/sandboxes/" + bid + "/terminals", map[string]any{}},
		"network":                        {"PUT", "/v1/sandboxes/" + bid + "/network", map[string]any{}},
		"exec with GET":                  {"GET", "/v1/sandboxes/" + bid + "/exec", nil},
		"the list":                       {"GET", "/v1/sandboxes", nil},
		"a create":                       {"POST", "/v1/sandboxes", map[string]any{"image": "alpine:3.20"}},
		"the quota":                      {"GET", "/v1/quota", nil},
	} {
		status, _, doc := tc.rawCall(t, tok, call.method, call.path, call.body)
		if status != 401 || errCode(doc) != "unauthorized" {
			t.Errorf("%s: %d %v, want the unknown key's 401", name, status, doc)
		}
	}
}

func TestRoomTokenRefusedWhenOffExpiredOrForged(t *testing.T) {
	tc := newChain(t)
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	exec := map[string]any{"cmd": []string{"true"}}
	path := "/v1/sandboxes/" + bid + "/exec"

	// Secrets loaded, switch off.
	tc.b.roomTokens = testSecrets()
	if status, _, _ := tc.rawCall(t, liveRoomToken(t, bid), "POST", path, exec); status != 401 {
		t.Fatalf("switch off: %d, want 401", status)
	}
	// Switch on, no secrets.
	tc.b.cfg.RoomTokenEnabled = true
	tc.b.roomTokens = nil
	if status, _, _ := tc.rawCall(t, liveRoomToken(t, bid), "POST", path, exec); status != 401 {
		t.Fatalf("no secrets: %d, want 401", status)
	}
	enableRoomTokens(tc)
	now := time.Now().Unix()
	for name, tok := range map[string]string{
		"expired":      mintToken(t, "kid-1", testRoomTokenSecret, bid, now-600, now-1),
		"wrong secret": mintToken(t, "kid-1", "a-different-secret-value-entirely-32-bytes", bid, now, now+300),
		"unknown kid":  mintToken(t, "kid-2", testRoomTokenSecret, bid, now, now+300),
	} {
		if status, _, _ := tc.rawCall(t, tok, "POST", path, exec); status != 401 {
			t.Errorf("%s: %d, want 401", name, status)
		}
	}
	// A compat client never takes the token path.
	req := map[string]string{"User-Agent": compatAgents[0] + "1.0"}
	if status := rawCallHeaders(t, tc, liveRoomToken(t, bid), "POST", path, exec, req); status != 401 {
		t.Errorf("compat client: %d, want 401", status)
	}
	// The guest key still works with the switch on.
	if status, _, doc := tc.rawCall(t, "key1", "POST", path, exec); status != 200 {
		t.Fatalf("guest key with room tokens on: %d %v", status, doc)
	}
}

func TestRoomTokenOnAGoneRoomIsRefused(t *testing.T) {
	tc := newChain(t)
	enableRoomTokens(tc)
	bid := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"})
	tok := liveRoomToken(t, bid)
	// The room leaves the broker's room list (the hotel sync after a stop or delete).
	hotelID, hid, _ := strings.Cut(bid, ".")
	tc.b.mu.Lock()
	delete(tc.b.hotelByID(hotelID).rooms, hid)
	tc.b.mu.Unlock()
	if status, _, _ := tc.rawCall(t, tok, "POST", "/v1/sandboxes/"+bid+"/exec", map[string]any{"cmd": []string{"true"}}); status != 401 {
		t.Fatalf("token on a gone room: %d, want 401", status)
	}
}

func TestRoomTokenRoute(t *testing.T) {
	for _, c := range []struct {
		method, tail string
		want         bool
	}{
		{"POST", "exec", true},
		{"POST", "execs", true},
		{"GET", "execs/abc", true},
		{"DELETE", "execs/abc", true},
		{"GET", "exec", false},
		{"POST", "execs/abc", false},
		{"GET", "execs/", false},
		{"GET", "execs/a/b", false},
		{"POST", "exec/cancel", false},
		{"POST", "sealed-exec", true},
		{"GET", "sealed-exec", false},
		{"POST", "sealed-secrets", false},
		{"POST", "sealed-env", false},
		{"GET", "files", false},
		{"DELETE", "", false},
		{"GET", "", false},
	} {
		if got := roomTokenRoute(c.method, c.tail); got != c.want {
			t.Errorf("%s %q: %v, want %v", c.method, c.tail, got, c.want)
		}
	}
}

func TestRoomTokenEnabledNeedsTheKey(t *testing.T) {
	if _, err := loadRoomTokenSecrets(config{RoomTokenEnabled: true}); err == nil {
		t.Fatal("room_token_enabled without the key id and secret file must refuse the start")
	}
}

func rawCallHeaders(t *testing.T, tc *testChain, key, method, path string, body any, headers map[string]string) int {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, tc.srv.URL+path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+key)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}
