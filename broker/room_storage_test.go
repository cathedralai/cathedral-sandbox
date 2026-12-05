package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// Sandbox storage on Hippius (room_storage.go): a fake Hippius behind the VM
// storage state, fake hotels a, b and c with no disk extra (a 50 GiB room is
// disk-short everywhere, a 10 GiB room fits).

type roomStorageTest struct {
	*testChain
	api    *fakeHippiusAPI
	s      *vmStore
	rclone *fakeRcloneRelease
	s3     *fakeHippiusS3
}

// egressHotel sets hotel id's egress_ip label ("" removes it), keeping its other labels.
func egressHotel(tc *testChain, id, ip string) {
	setHotel(tc, id, func(h *hotel) {
		h.cfgMu.Lock()
		l := map[string]string{}
		for k, v := range h.cfg.Labels {
			l[k] = v
		}
		if ip == "" {
			delete(l, "egress_ip")
		} else {
			l["egress_ip"] = ip
		}
		h.cfg.Labels = l
		h.cfgMu.Unlock()
	})
}

func newRoomStorageTest(t *testing.T, guests ...string) *roomStorageTest {
	t.Helper()
	tc := newChain(t)
	for i, id := range []string{"a", "b", "c"} {
		setDiskBudget(tc, id, intp(0))
		egressHotel(tc, id, fmt.Sprintf("203.0.113.%d", 10+i))
	}
	s := &vmStore{dir: t.TempDir(), recs: map[string]*vmRecord{}, busy: map[string]bool{}, now: time.Now}
	s.loadStorageAtStart(&hippiusConfig{HotkeySS58: hippiusTestHotkey, SignerSocket: "/run/hippius-signer/sign.sock"}, nil)
	rel := newFakeRcloneRelease(t)
	api := &fakeHippiusAPI{t: t, balance: "5.000000000"}
	apiSrv := httptest.NewServer(api)
	t.Cleanup(apiSrv.Close)
	s3, s3Srv := newFakeHippiusS3(t)
	c := newHippiusClientWith(apiSrv.URL, s3Srv.URL, hippiusRegion, hippiusTestHotkey, &fakeHippiusSigner{}, hippiusTestCred())
	c.backoffBase, c.backoffCap = time.Millisecond, 2*time.Millisecond
	s.mu.Lock()
	st := s.st
	st.client, st.masterErr = c, nil
	// The VM switch stays off: the sandbox switch is its own.
	st.buckets.FallbackOn = false
	st.roomOn = true
	st.buckets.Buckets = []hippiusBucket{{Name: hippiusTestBucket, Open: true, Created: time.Now().Unix()}}
	st.signer = hippiusSignerStatus{Hotkey: hippiusTestHotkey, Receiver: hippiusReceiver, Day: "2026-12-03", Cap: 500}
	st.signerOK, st.signerAt = true, time.Now().Unix()
	st.balanceOK, st.balanceUSD, st.balanceAt = true, 5, time.Now().Unix()
	st.roomGuests = guests
	s.mu.Unlock()
	tc.b.vms = s
	rt := &roomStorageTest{testChain: tc, api: api, s: s, rclone: rel, s3: s3}
	// Before the state dir goes: no rclone write still running into it.
	t.Cleanup(func() { rt.settled(t) })
	return rt
}

// fakeRcloneRelease stands in for downloads.rclone.org: a zip with a small
// "binary" at the pinned entry, and roomStorageRclone pinned to its sums.
type fakeRcloneRelease struct {
	mu   sync.Mutex
	zip  []byte
	bin  []byte
	gets int
}

func newFakeRcloneRelease(t *testing.T) *fakeRcloneRelease {
	t.Helper()
	rel := &fakeRcloneRelease{bin: []byte("#!/bin/sh\necho fake rclone\n")}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(roomStorageRclone.entry)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(rel.bin)
	zw.Close()
	rel.zip = buf.Bytes()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rel.mu.Lock()
		defer rel.mu.Unlock()
		rel.gets++
		w.Write(rel.zip)
	}))
	t.Cleanup(srv.Close)
	old := roomStorageRclone
	t.Cleanup(func() { roomStorageRclone = old })
	roomStorageRclone.url = srv.URL + "/rclone.zip"
	roomStorageRclone.zipSHA256 = sha256Hex(rel.zip)
	roomStorageRclone.sha256 = sha256Hex(rel.bin)
	return rel
}

func (rel *fakeRcloneRelease) count() int {
	rel.mu.Lock()
	defer rel.mu.Unlock()
	return rel.gets
}

// settled: no storage work running, and every attached live room has its rclone.
func (rt *roomStorageTest) settled(t *testing.T) {
	t.Helper()
	waitFor(t, "storage settled", func() bool {
		rt.s.mu.Lock()
		var ids []string
		busy := len(rt.s.st.busy) > 0
		for id, e := range rt.s.st.entries {
			if e.Room && e.State == vmStorageAttached && !e.ClientSent {
				ids = append(ids, id)
			}
		}
		rt.s.mu.Unlock()
		if busy {
			return false
		}
		for _, id := range ids {
			if _, _, _, live := rt.b.roomStorageTarget(id); live {
				return false
			}
		}
		return true
	})
}

func (rt *roomStorageTest) entry(id string) *vmStorage {
	rt.s.mu.Lock()
	defer rt.s.mu.Unlock()
	if e := rt.s.st.entries[id]; e != nil {
		c := *e
		return &c
	}
	return nil
}

func (rt *roomStorageTest) idle(t *testing.T) {
	t.Helper()
	waitFor(t, "storage idle", func() bool {
		rt.s.mu.Lock()
		defer rt.s.mu.Unlock()
		return len(rt.s.st.busy) == 0
	})
}

func roomStorageBody(disk int, network any) map[string]any {
	return diskBody(disk, map[string]any{"network": network})
}

// sentDisk is resources.disk_gib of the last create hotel id received.
func sentDisk(t *testing.T, f *fakeHotel) float64 {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.creates) == 0 {
		t.Fatal("no create reached the hotel")
	}
	res, _ := f.creates[len(f.creates)-1]["resources"].(map[string]any)
	d, _ := res["disk_gib"].(float64)
	return d
}

func roomHotel(tc *testChain, id string) *fakeHotel {
	h, _, _ := strings.Cut(id, ".")
	return tc.hotels[h]
}

func TestRoomStorageGateShutAnswersDiskSoldOutAsBefore(t *testing.T) {
	cases := map[string]func(*roomStorageTest){
		"guest not listed": func(*roomStorageTest) {},
		"sandbox switch off": func(rt *roomStorageTest) {
			rt.s.mu.Lock()
			rt.s.st.roomGuests = []string{"g1"}
			rt.s.st.roomOn = false
			rt.s.st.buckets.FallbackOn = true // the VM switch does not open it
			rt.s.mu.Unlock()
		},
		"no open space": func(rt *roomStorageTest) {
			rt.s.mu.Lock()
			rt.s.st.roomGuests = []string{"g1"}
			rt.s.st.buckets.Buckets[0].Open = false
			rt.s.mu.Unlock()
		},
		"room file fenced": func(rt *roomStorageTest) {
			rt.s.mu.Lock()
			rt.s.st.roomGuests = []string{"g1"}
			rt.s.st.roomErr = errors.New("unreadable")
			rt.s.mu.Unlock()
		},
	}
	// The answer without any storage state at all, as before this change.
	plain := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		setDiskBudget(plain, id, intp(0))
	}
	wantStatus, wantHdr, wantDoc := diskCall(t, plain, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"), "")
	wantDiskSoldOut(t, wantStatus, wantHdr, wantDoc)
	wantRaw, _ := json.Marshal(wantDoc)
	for name, shut := range cases {
		t.Run(name, func(t *testing.T) {
			rt := newRoomStorageTest(t)
			shut(rt)
			status, hdr, doc := diskCall(t, rt.testChain, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"), "")
			wantDiskSoldOut(t, status, hdr, doc)
			if raw, _ := json.Marshal(doc); string(raw) != string(wantRaw) {
				t.Fatalf("answer changed:\n got %s\nwant %s", raw, wantRaw)
			}
			if on := createsOn(rt.testChain); on["a"]+on["b"]+on["c"] != 0 {
				t.Fatalf("a refused create reached a hotel: %v", on)
			}
			if rt.api.minted() != 0 {
				t.Fatal("a refused create called Hippius")
			}
		})
	}
}

func TestRoomStorageNetworkMustReachHippius(t *testing.T) {
	for name, network := range map[string]any{
		"deny_all":            "deny_all",
		"default":             nil,
		"allowlist elsewhere": map[string]any{"mode": "allowlist", "allow": []any{"example.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			rt := newRoomStorageTest(t, "g1")
			wantDiskRefused(t, rt.testChain, roomStorageBody(50, network))
			// The 429 says why and how, and no key was minted.
			_, _, doc := diskCall(t, rt.testChain, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, network), "")
			if e, _ := doc["error"].(map[string]any); !strings.Contains(fmt.Sprint(e["message"]), "storage_network") {
				t.Fatalf("the 429 does not name storage_network: %v", doc)
			}
			if rt.api.minted() != 0 {
				t.Fatal("a refused create called Hippius")
			}
		})
	}
	for _, allow := range []string{"s3.hippius.com", "*.hippius.com"} {
		rt := newRoomStorageTest(t, "g1")
		status, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, map[string]any{"mode": "allowlist", "allow": []any{allow}}))
		if status != 202 {
			t.Fatalf("allowlist %s: want 202, got %d %v", allow, status, doc)
		}
		id, _ := doc["id"].(string)
		waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
		rt.idle(t)
	}
}

func TestRoomStorageFallbackPlacesLocalDiskAndWritesTheKey(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	status, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
	if status != 202 {
		t.Fatalf("want 202, got %d %v", status, doc)
	}
	id, _ := doc["id"].(string)
	f := roomHotel(rt.testChain, id)
	if d := sentDisk(t, f); d != 10 {
		t.Fatalf("the hotel got disk_gib %v, want the local 10", d)
	}
	sv, _ := doc["storage"].(map[string]any)
	if sv["kind"] != "hippius" || sv["local_gib"] != 10.0 || sv["config_path"] != roomStoragePath {
		t.Fatalf("create answer storage %v", doc["storage"])
	}
	e := rt.entry(id)
	if e == nil || !e.Room || e.Prefix != "sbx/"+id+"/" || e.OrderedDiskGiB != 50 || e.LocalDiskGiB != 10 || e.Guest != "g1" {
		t.Fatalf("entry %+v", e)
	}
	// The first key: minted for the folder only, written into the room.
	waitFor(t, "key written", func() bool {
		e := rt.entry(id)
		return e != nil && e.State == vmStorageAttached
	})
	rt.idle(t)
	if act := rt.api.active("csb-" + id + "-"); len(act) != 1 {
		t.Fatalf("want one live key named csb-%s-, got %v", id, act)
	}
	tok := rt.api.token(rt.api.active("csb-" + id + "-")[0])
	if tok.Prefix != "sbx/"+id+"/" || tok.Bucket != hippiusTestBucket {
		t.Fatalf("key scope %s %s", tok.Bucket, tok.Prefix)
	}
	rt.settled(t)
	f.mu.Lock()
	puts := append([]fakeFilePut(nil), f.filePuts...)
	f.mu.Unlock()
	hid := strings.SplitN(id, ".", 2)[1]
	// The helper, the CA bundle and the config with the key, then the client.
	caPEM, err := os.ReadFile("room_storage_cacert.crt")
	if err != nil {
		t.Fatalf("the pinned CA bundle is missing: %v", err)
	}
	if len(puts) != 4 || puts[0].room != hid || puts[1].room != hid || puts[2].room != hid || puts[3].room != hid ||
		puts[0].path != roomStorageHelper || puts[0].mode != "755" || string(puts[0].body) != roomStorageHelperScript ||
		puts[1].path != "/work/.cathedral/storage/ca-certificates.crt" || puts[1].mode != "644" || !bytes.Equal(puts[1].body, caPEM) ||
		puts[2].path != roomStoragePath || puts[2].mode != "600" ||
		puts[3].path != roomStorageClient || puts[3].mode != "755" || !bytes.Equal(puts[3].body, rt.rclone.bin) {
		t.Fatalf("file writes %+v", puts)
	}
	if e := rt.entry(id); !e.ClientSent {
		t.Fatalf("rclone not marked sent: %+v", e)
	}
	if kept, err := os.ReadFile(filepath.Join(rt.s.dir, roomStorageRclone.file)); err != nil || !bytes.Equal(kept, rt.rclone.bin) {
		t.Fatalf("checked rclone not kept in the state dir: %v", err)
	}
	conf := string(puts[2].body)
	for _, want := range []string{"[hippius]\ntype = s3\n", "endpoint = https://s3.hippius.com\n", "[storage]\ntype = crypt\n",
		"remote = hippius:" + hippiusTestBucket + "/sbx/" + id + "/\n", "This sandbox has 50 GiB of disk: 10 GiB local",
		"Storage is not a mounted folder", roomStorageHelper + " copy /work/data storage:data"} {
		if !strings.Contains(conf, want) {
			t.Fatalf("config lacks %q:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "password =") || strings.Contains(conf, "password2 =") {
		t.Fatal("the config carries a crypt password: it must be made in the room")
	}
	// State: its own file; vm-storage.json names no sandbox.
	raw, err := os.ReadFile(filepath.Join(rt.s.dir, roomStorageFile))
	if err != nil || !strings.Contains(string(raw), `"room": "`+id+`"`) || strings.Contains(string(raw), "secret") {
		t.Fatalf("sandbox-storage.json: %v %s", err, raw)
	}
	if vm, _ := os.ReadFile(filepath.Join(rt.s.dir, vmStorageFile)); strings.Contains(string(vm), id) {
		t.Fatalf("vm-storage.json names the sandbox: %s", vm)
	}
	// Every answer keeps the ordered size.
	f.mu.Lock()
	f.roomResources = true
	f.mu.Unlock()
	status, got := rt.call(t, "key1", "GET", "/v1/sandboxes/"+id, nil)
	res, _ := got["resources"].(map[string]any)
	if status != 200 || res["disk_gib"] != 50.0 || got["storage"] == nil {
		t.Fatalf("GET: %d %v", status, got)
	}
	status, list := rt.call(t, "key1", "GET", "/v1/sandboxes", nil)
	rooms, _ := list["sandboxes"].([]any)
	if status != 200 || len(rooms) != 1 {
		t.Fatalf("list: %d %v", status, list)
	}
	one, _ := rooms[0].(map[string]any)
	res, _ = one["resources"].(map[string]any)
	if res["disk_gib"] != 50.0 || one["storage"] == nil {
		t.Fatalf("list entry %v", one)
	}
	// The broker's own records count the local part only (disk.go, #949).
	setHotel(rt.testChain, strings.SplitN(id, ".", 2)[0], func(h *hotel) {
		if rm := h.rooms[hid]; rm == nil || rm.diskGiB != 10 || h.diskExtraUsed() != 0 || h.diskPending != 0 {
			t.Fatalf("room record disk %v, hotel extra %d pending %d", rm, h.diskExtraUsed(), h.diskPending)
		}
	})
}

func TestRoomStorageOwnerReadsStorage(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	_, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
	id, _ := doc["id"].(string)
	waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
	rt.idle(t)
	// The block only: never the scoped key, the bucket or the prefix.
	before := len(roomHotel(rt.testChain, id).calls)
	status, got := rt.call(t, "key1", "GET", "/v1/sandboxes/"+id+"/storage", nil)
	sv, _ := got["storage"].(map[string]any)
	if status != 200 || got["id"] != id || sv["kind"] != "hippius" || sv["ordered_disk_gib"] != 50.0 || sv["local_gib"] != 10.0 ||
		sv["remote"] != "storage" || sv["egress_host"] != "s3.hippius.com" || sv["key_expires_at"] == nil || len(got) != 2 {
		t.Fatalf("owner GET: %d %v", status, got)
	}
	if text := storageJSONText(got); strings.Contains(text, hippiusTestBucket) || strings.Contains(text, "sbx/") || strings.Contains(text, "secret") {
		t.Fatalf("the block names the folder or a secret: %v", got)
	}
	if after := len(roomHotel(rt.testChain, id).calls); after != before {
		t.Fatalf("the storage read called the hotel %d times", after-before)
	}
	// Another guest: 404, as for any room it does not own.
	if status, _ := rt.call(t, "key2", "GET", "/v1/sandboxes/"+id+"/storage", nil); status != 404 {
		t.Fatalf("another guest read the storage: %d", status)
	}
	// A room without storage: 404 storage_not_found.
	status, plain := rt.call(t, "key1", "POST", "/v1/sandboxes", diskBody(10, nil))
	pid, _ := plain["id"].(string)
	if status != 202 {
		t.Fatalf("small create: %d", status)
	}
	if status, got := rt.call(t, "key1", "GET", "/v1/sandboxes/"+pid+"/storage", nil); status != 404 || errCode(got) != "storage_not_found" {
		t.Fatalf("room without storage: %d %v", status, got)
	}
}

func storageJSONText(v any) string { raw, _ := json.Marshal(v); return string(raw) }

func TestRoomStorageDeleteEndsTheFolder(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	status, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
	if status != 202 {
		t.Fatalf("create: %d %v", status, doc)
	}
	id, _ := doc["id"].(string)
	waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
	rt.idle(t)
	if status, _ := rt.call(t, "key1", "DELETE", "/v1/sandboxes/"+id, nil); status != 204 {
		t.Fatalf("delete: %d", status)
	}
	waitFor(t, "keys revoked", func() bool {
		e := rt.entry(id)
		return e != nil && e.State == vmStorageDeleting && len(rt.api.active("csb-"+id+"-")) == 0
	})
	rt.idle(t)
	if err := rt.s.storageTeardown(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if rt.entry(id) != nil {
		t.Fatal("the teardown kept the entry")
	}
	if raw, _ := os.ReadFile(filepath.Join(rt.s.dir, roomStorageFile)); strings.Contains(string(raw), id) {
		t.Fatalf("sandbox-storage.json still names the room: %s", raw)
	}
}

func TestRoomStorageGoneRoomEndsAtTheTick(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	_, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
	id, _ := doc["id"].(string)
	waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
	rt.idle(t)
	// The room leaves the hotel (TTL) and the broker forgets it, as after a
	// restart: no end record, so two ticks see it missing first.
	hid := strings.SplitN(id, ".", 2)[1]
	setHotel(rt.testChain, strings.SplitN(id, ".", 2)[0], func(h *hotel) {
		if rm := h.rooms[hid]; rm != nil {
			rt.b.release(h, rm)
			delete(h.rooms, hid)
		}
	})
	missing := rt.b.roomStorageTick(context.Background(), map[string]bool{})
	if e := rt.entry(id); e.State != vmStorageAttached || !missing[id] {
		t.Fatalf("one tick ended the folder: %+v %v", e, missing)
	}
	rt.b.roomStorageTick(context.Background(), missing)
	if e := rt.entry(id); e.State != vmStorageDeleting {
		t.Fatalf("two ticks kept the folder: %+v", e)
	}
}

func TestRoomStorageUnsavedFolderReapsTheRoom(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	rt.s.mu.Lock()
	rt.s.st.saveHook = func(file string) error {
		if file == vmStorageFile {
			return errors.New("disk full")
		}
		return nil
	}
	rt.s.mu.Unlock()
	wantDiskRefused(t, rt.testChain, roomStorageBody(50, "internet"))
	deleted := 0
	for _, f := range rt.hotels {
		f.mu.Lock()
		deleted += len(f.roomDeletes)
		f.mu.Unlock()
	}
	if deleted != 1 {
		t.Fatalf("want the started room reaped, got %d deletes", deleted)
	}
	rt.s.mu.Lock()
	n := len(rt.s.st.entries)
	rt.s.mu.Unlock()
	if n != 0 || rt.api.minted() != 0 {
		t.Fatalf("entries %d, minted %d", n, rt.api.minted())
	}
}

func TestRoomStorageFailedWriteRevokesAndRetriesLater(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	for _, f := range rt.hotels {
		f.filePutFail = 409
	}
	_, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
	id, _ := doc["id"].(string)
	waitFor(t, "retry set", func() bool { e := rt.entry(id); return e != nil && e.RetryAt > 0 })
	rt.idle(t)
	e := rt.entry(id)
	if e.State != vmStorageAttaching || e.TokenID != "" || e.PendingTokenID != "" || len(rt.api.active("csb-"+id+"-")) != 0 {
		t.Fatalf("after a failed write: %+v, live keys %v", e, rt.api.active("csb-"+id+"-"))
	}
}

func TestRoomStorageUnreadableFileFencesSandboxesOnly(t *testing.T) {
	dir := t.TempDir()
	bad := []byte(`{"version":1,"rooms":[{"room":"nope"}]}`)
	if err := os.WriteFile(filepath.Join(dir, roomStorageFile), bad, 0o600); err != nil {
		t.Fatal(err)
	}
	s := &vmStore{dir: dir, recs: map[string]*vmRecord{}, busy: map[string]bool{}, now: time.Now}
	s.loadStorageAtStart(&hippiusConfig{HotkeySS58: hippiusTestHotkey, SignerSocket: "/run/hippius-signer/sign.sock"}, nil)
	if s.st.err != nil || s.st.roomErr == nil {
		t.Fatalf("want only the sandbox state fenced: err %v roomErr %v", s.st.err, s.st.roomErr)
	}
	s.mu.Lock()
	err := s.saveStorageLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatalf("a VM save failed because of the sandbox file: %v", err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, roomStorageFile)); string(raw) != string(bad) {
		t.Fatal("the unreadable sandbox file was overwritten")
	}
}

func TestRoomStorageFileRoundTrip(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	_, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
	id, _ := doc["id"].(string)
	waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
	rt.settled(t)
	want := rt.entry(id)
	if !want.ClientSent {
		t.Fatalf("rclone not sent before the reload: %+v", want)
	}
	s := &vmStore{dir: rt.s.dir, recs: map[string]*vmRecord{}, busy: map[string]bool{}, now: time.Now}
	s.loadStorageAtStart(&hippiusConfig{HotkeySS58: hippiusTestHotkey, SignerSocket: "/run/hippius-signer/sign.sock"}, nil)
	got := s.st.entries[id]
	if s.st.roomErr != nil || got == nil || *got != *want || len(s.st.roomGuests) != 1 {
		t.Fatalf("reload: %v\n got %+v\nwant %+v", s.st.roomErr, got, want)
	}
	// A sandbox entry with no VM record is not an orphan VM: it stays attached.
	if got.State != vmStorageAttached {
		t.Fatalf("state %s after reload", got.State)
	}
}

func TestStorageTokenPrefixKeepsVMNames(t *testing.T) {
	if got := storageTokenPrefix("vm-0123456789ab"); got != "cvm-vm-0123456789ab-" {
		t.Fatalf("VM prefix %q", got)
	}
	if got := storageTokenPrefix("nc-sealed-2.sbx_0123456789ab"); got != "csb-nc-sealed-2.sbx_0123456789ab-" {
		t.Fatalf("room prefix %q", got)
	}
}

// The helper never runs an rclone older than 1.61: those always send x-amz-acl, and Hippius
// refuses every write that carries it (AccessControlListNotSupported). It runs the rclone the
// broker wrote only if its sha256 matches. Fake rclones only; nothing is fetched or installed.
func TestRoomStorageHelperRunsAnRcloneThatSendsNoACL(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if os.Geteuid() == 0 {
		t.Skip("as root the helper links /root/.config/rclone/rclone.conf")
	}
	if _, err := exec.Command(shell, "-c", "PATH=/usr/bin:/bin:/usr/sbin:/sbin command -v sha256sum").Output(); err != nil {
		t.Skip("no sha256sum")
	}
	fake := func(version, tag string) []byte {
		return []byte(`#!/bin/sh
case "$1" in
version) echo "rclone v` + version + `"; echo "- os/version: fake";;
obscure) echo obscured;;
*) echo "` + tag + ` $* $RCLONE_CONFIG";;
esac
`)
	}
	pinned := fake("1.66.0", "PINNED")
	// The helper as the broker writes it, pinned to the fake's sha256.
	script := strings.Replace(roomStorageHelperScript, roomStorageRcloneSHA256, sha256Hex(pinned), 1)
	if script == roomStorageHelperScript {
		t.Fatal("the helper does not carry roomStorageRcloneSHA256")
	}
	type result struct {
		out, errOut string
		code        int
		dir         string
	}
	run := func(t *testing.T, onPath, inDir []byte) result {
		t.Helper()
		root := t.TempDir()
		bin, dir := filepath.Join(root, "bin"), filepath.Join(root, "storage")
		for _, d := range []string{bin, dir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		helper := filepath.Join(dir, "cathedral-storage")
		if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		if onPath != nil {
			if err := os.WriteFile(filepath.Join(bin, "rclone"), onPath, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if inDir != nil {
			if err := os.WriteFile(filepath.Join(dir, "rclone"), inDir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(shell, helper, "copy", "/work/data", "storage:data")
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin:/usr/sbin:/sbin", "CATHEDRAL_STORAGE_DIR=" + dir}
		var out, errOut strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		code := 0
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return result{out.String(), errOut.String(), code, dir}
	}
	for _, tc := range []struct {
		name          string
		onPath, inDir []byte
		want          string // the tag that ran; "" = refused
	}{
		{"the checked rclone the broker wrote runs", fake("1.60.1-DEV", "OLD"), pinned, "PINNED"},
		{"the checked rclone wins over a new enough one on PATH", fake("1.73.3", "PATH"), pinned, "PINNED"},
		{"not yet written: a new enough rclone on PATH runs", fake("1.66.0", "PATH"), nil, "PATH"},
		{"a file that fails the sha256 check never runs", fake("1.66.0", "PATH"), fake("1.66.0", "TAMPERED"), "PATH"},
		{"1.60.1 only: refused", fake("1.60.1-DEV", "OLD"), nil, ""},
		{"1.60.1 and a bad file: refused", fake("1.60.1-DEV", "OLD"), fake("1.66.0", "TAMPERED"), ""},
		{"no rclone at all: refused", nil, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, tc.onPath, tc.inDir)
			if tc.want == "" {
				if r.code == 0 || r.out != "" || !strings.Contains(r.errOut, "rclone 1.61 or newer") {
					t.Fatalf("code %d out %q err %q", r.code, r.out, r.errOut)
				}
				if _, err := os.Stat(filepath.Join(r.dir, "key")); !os.IsNotExist(err) {
					t.Fatalf("key made by a refused run: %v", err)
				}
				return
			}
			if r.code != 0 || !strings.HasPrefix(r.out, tc.want+" copy /work/data storage:data "+r.dir+"/rclone.conf") {
				t.Fatalf("code %d out %q err %q", r.code, r.out, r.errOut)
			}
			if b, _ := os.ReadFile(filepath.Join(r.dir, "key")); string(b) != "obscured\n" {
				t.Fatalf("key %q", b)
			}
		})
	}
}

// The broker writes the checked rclone into each attached room once, through
// the files API, so a room that reaches only the S3 endpoint has a client. A
// release that fails its sha256 check, or a failed write, costs no key and is
// tried again; a written one is not written again.
func TestRoomStorageClientWrittenOnceAndOnlyChecked(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	good := roomStorageRclone.zipSHA256
	roomStorageRclone.zipSHA256 = strings.Repeat("0", 64)
	_, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
	id, _ := doc["id"].(string)
	waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
	waitFor(t, "download tried", func() bool { return rt.rclone.count() >= 1 })
	rt.idle(t)
	clientPuts := func() (n int) {
		for _, f := range rt.hotels {
			f.mu.Lock()
			for _, p := range f.filePuts {
				if p.path == roomStorageClient {
					n++
				}
			}
			f.mu.Unlock()
		}
		return n
	}
	if e := rt.entry(id); e.ClientSent || clientPuts() != 0 || e.State != vmStorageAttached || len(rt.api.active("csb-"+id+"-")) != 1 {
		t.Fatalf("a zip that fails its check: sent %v, puts %d, %+v", e.ClientSent, clientPuts(), e)
	}
	if _, err := os.Stat(filepath.Join(rt.s.dir, roomStorageRclone.file)); !os.IsNotExist(err) {
		t.Fatalf("an unchecked binary was kept: %v", err)
	}
	if err := rt.b.roomStorageSendClient(context.Background(), id); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("want a sha256 refusal, got %v", err)
	}

	// The release is right now, but the hotel refuses the write: still no key lost.
	roomStorageRclone.zipSHA256 = good
	for _, f := range rt.hotels {
		f.mu.Lock()
		f.filePutFail, f.filePutFailPath = 507, roomStorageClient
		f.mu.Unlock()
	}
	if err := rt.b.roomStorageSendClient(context.Background(), id); err == nil {
		t.Fatal("a refused write reported no error")
	}
	if e := rt.entry(id); e.ClientSent || e.State != vmStorageAttached || len(rt.api.active("csb-"+id+"-")) != 1 {
		t.Fatalf("after a refused write: %+v", e)
	}
	for _, f := range rt.hotels {
		f.mu.Lock()
		f.filePutFail, f.filePutFailPath = 0, ""
		f.mu.Unlock()
	}

	// The tick writes it, from the kept copy after the first fetch; then never again.
	rt.b.roomStorageTick(context.Background(), map[string]bool{})
	rt.settled(t)
	gets := rt.rclone.count()
	if e := rt.entry(id); !e.ClientSent || clientPuts() != 2 {
		t.Fatalf("after the tick: sent %v, client puts %d (one refused, one written)", e.ClientSent, clientPuts())
	}
	rt.b.roomStorageTick(context.Background(), map[string]bool{})
	rt.idle(t)
	if clientPuts() != 2 || rt.rclone.count() != gets {
		t.Fatalf("written again: puts %d, downloads %d then %d", clientPuts(), gets, rt.rclone.count())
	}
}

// A sandbox key names its hotel's public egress_ip and nothing wider. A
// hotel without one never gets a sandbox room from the fallback (429 as
// before) and never gets a key minted (fail closed, logged).
func TestRoomStorageKeyNeverOpenToEveryAddress(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	// Only b has a public egress_ip: a has none, c a private one.
	egressHotel(rt.testChain, "a", "")
	egressHotel(rt.testChain, "c", "10.0.0.7")
	_, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
	id, _ := doc["id"].(string)
	if !strings.HasPrefix(id, "b.") {
		t.Fatalf("the fallback placed %q, want hotel b (the one with a public egress_ip): %v", id, doc)
	}
	waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
	rt.settled(t)
	act := rt.api.active("csb-" + id + "-")
	if len(act) != 1 {
		t.Fatalf("keys %v", act)
	}
	if ips := rt.api.token(act[0]).IPs; len(ips) != 1 || ips[0] != "203.0.113.11" {
		t.Fatalf("key ip_allowlist %v, want [203.0.113.11]", ips)
	}

	// b loses its label: the renewal mints nothing and says why.
	egressHotel(rt.testChain, "b", "")
	minted := rt.api.minted()
	rt.s.mu.Lock()
	rt.s.st.entries[id].ExpiresAt = time.Now().Unix() + 60 // due for renewal
	rt.s.mu.Unlock()
	if err := rt.b.roomStorageEnsure(context.Background(), id); !errors.Is(err, errRoomStorageNoEgress) {
		t.Fatalf("ensure on a hotel with no egress_ip: %v", err)
	}
	if rt.api.minted() != minted {
		t.Fatalf("a key was minted for a hotel with no egress_ip")
	}

	// No hotel with a public egress_ip: no fallback, 429 disk_sold_out as before.
	status, doc2 := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
	if status != 429 || !strings.Contains(fmt.Sprint(doc2), "disk_sold_out") {
		t.Fatalf("no egress hotel: %d %v", status, doc2)
	}
	if rt.api.minted() != minted {
		t.Fatalf("a key was minted with no egress hotel")
	}
	for _, tok := range rt.api.active("") {
		for _, ip := range rt.api.token(tok).IPs {
			if ip == "0.0.0.0/0" || ip == "::/0" {
				t.Fatalf("key %s is open to every address", tok)
			}
		}
	}

	// And the client itself refuses an open entry, for any caller.
	for _, open := range []string{"0.0.0.0/0", "::/0"} {
		_, _, _, err := rt.s.st.client.createSubToken(context.Background(), "csb-x-1", hippiusTestBucket, "sbx/a.sbx_1/", []string{open}, time.Now().Add(time.Hour))
		if err == nil || !strings.Contains(err.Error(), "open to every address") {
			t.Fatalf("createSubToken(%s): %v", open, err)
		}
	}
	if rt.api.minted() != minted {
		t.Fatalf("an open key reached the API")
	}
}

// The daily size pass measures sandbox folders too, so a sandbox over 110%
// of its ordered disk raises the same OPS-ALERT as a VM.
func TestRoomStorageFolderSizeIsMeasured(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	_, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
	id, _ := doc["id"].(string)
	waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
	rt.settled(t)
	const gib = int64(1) << 30
	rt.s3.put(hippiusTestBucket, "sbx/"+id+"/a", 30*gib)
	rt.s3.put(hippiusTestBucket, "sbx/"+id+"/deep/b", 26*gib)
	rt.s3.put(hippiusTestBucket, "vm/vm-0123456789ab/c", 5)
	rt.s3.put(hippiusTestBucket, "sbx/not a room/d", 7)
	rt.s3.put(hippiusTestBucket, "loose", 3)
	sizes, err := rt.s.st.client.bucketFolderBytes(context.Background(), hippiusTestBucket)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{"sbx/" + id + "/": 56 * gib, "vm/vm-0123456789ab/": 5, "": 10}
	if len(sizes) != len(want) {
		t.Fatalf("sizes %v, want %v", sizes, want)
	}
	for k, v := range want {
		if sizes[k] != v {
			t.Fatalf("sizes %v, want %v", sizes, want)
		}
	}
	var alerts []string
	rt.s.mu.Lock()
	rt.s.alert = func(msg string) { alerts = append(alerts, msg) } // called under s.mu
	rt.s.mu.Unlock()
	rt.s.storageSizes(context.Background(), true)
	rt.s.mu.Lock()
	got := append([]string(nil), alerts...)
	rt.s.mu.Unlock()
	if len(got) != 1 || !strings.Contains(got[0], id) || !strings.Contains(got[0], "56.0 GiB, over 110% of its 50 GiB") {
		t.Fatalf("alerts %q", got)
	}
}

// The sandbox switch is its own: on with the VM switch off, sandboxes take
// the fallback and VMs do not; off, sandboxes do not. The guest list stays
// the per-guest gate. Both survive a restart.
func TestRoomStorageOwnSwitchApartFromVMs(t *testing.T) {
	rt := newRoomStorageTest(t) // sandbox switch on, VM switch off, no guest listed
	rt.s.mu.Lock()
	if ok, why := rt.s.storageGateLocked(); ok || why != "switch off" {
		t.Fatalf("VM gate: %v %q, want shut by its switch", ok, why)
	}
	rt.s.mu.Unlock()
	op := func(body map[string]any) (int, map[string]any) {
		return rt.call(t, "operator-key", "POST", "/v1/broker/storage/sandbox-fallback", body)
	}
	if code, doc := op(map[string]any{}); code != 400 {
		t.Fatalf("empty switch body: %d %v", code, doc)
	}
	if code, doc := op(map[string]any{"guests": []string{"g1"}}); code != 200 || doc["on"] != true || doc["vm_fallback_on"] != false {
		t.Fatalf("list g1: %d %v", code, doc)
	}
	_, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
	id, _ := doc["id"].(string)
	waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
	rt.settled(t)

	// Off: the list stays, no new sandbox takes it.
	if code, doc := op(map[string]any{"on": false}); code != 200 || doc["on"] != false || fmt.Sprint(doc["fallback_guests"]) != "[g1]" {
		t.Fatalf("switch off: %d %v", code, doc)
	}
	minted := rt.api.minted()
	status, hdr, doc2 := diskCall(t, rt.testChain, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"), "")
	wantDiskSoldOut(t, status, hdr, doc2)
	if rt.api.minted() != minted {
		t.Fatal("a key was minted with the sandbox switch off")
	}
	if code, sp := rt.call(t, "operator-key", "GET", "/v1/broker/storage/spaces", nil); code != 200 || sp["sandbox_fallback_on"] != false {
		t.Fatalf("spaces: %d %v", code, sp)
	}
	raw, _ := os.ReadFile(filepath.Join(rt.s.dir, roomStorageFile))
	if strings.Contains(string(raw), `"on"`) {
		t.Fatalf("an off switch is written; an older broker would fence the file:\n%s", raw)
	}

	// On again, and a restart keeps it.
	if code, doc := op(map[string]any{"on": true}); code != 200 || doc["on"] != true {
		t.Fatalf("switch on: %d %v", code, doc)
	}
	s := &vmStore{dir: rt.s.dir, recs: map[string]*vmRecord{}, busy: map[string]bool{}, now: time.Now}
	s.loadStorageAtStart(&hippiusConfig{HotkeySS58: hippiusTestHotkey, SignerSocket: "/run/hippius-signer/sign.sock"}, nil)
	if s.st.roomErr != nil || !s.st.roomOn || fmt.Sprint(s.st.roomGuests) != "[g1]" || s.st.buckets.FallbackOn {
		t.Fatalf("after a restart: err %v on %v guests %v vm %v", s.st.roomErr, s.st.roomOn, s.st.roomGuests, s.st.buckets.FallbackOn)
	}
}

// A hotel that admits by use refuses a normal room at disk_admit_used_pct;
// a Hippius room (local 10 GiB) is still admitted up to its
// hippius_admit_used_pct, and not past it. Without that line, nothing changes.
func TestRoomStorageHippiusAdmitLine(t *testing.T) {
	setLines := func(rt *roomStorageTest, hip *float64, used float64) {
		for _, id := range []string{"a", "b", "c"} {
			setAdmitByUse(rt.testChain, id, 86, pctp(used))
			setHotel(rt.testChain, id, func(h *hotel) { h.cfg.HippiusAdmitUsedPct = hip })
		}
	}
	t.Run("normal rooms refused at 86, Hippius room admitted under 92", func(t *testing.T) {
		rt := newRoomStorageTest(t, "g1")
		setLines(rt, pctp(92), 88)
		// A normal room, any size, is still refused at 86%: g2 is not on the
		// sandbox switch, and a 10 GiB room never takes the fallback.
		for _, req := range []struct {
			key  string
			body map[string]any
		}{{"key2", roomStorageBody(50, "internet")}, {"key1", roomStorageBody(10, "internet")}, {"key2", roomStorageBody(10, "internet")}} {
			status, hdr, doc := diskCall(t, rt.testChain, req.key, "POST", "/v1/sandboxes", req.body, "")
			wantDiskSoldOut(t, status, hdr, doc)
		}
		if on := createsOn(rt.testChain); on["a"]+on["b"]+on["c"] != 0 {
			t.Fatalf("a normal room reached a hotel at 88%%: %v", on)
		}
		status, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
		id, _ := doc["id"].(string)
		if status != 202 || id == "" {
			t.Fatalf("Hippius room at 88%% under a 92%% line: %d %v", status, doc)
		}
		if sent := sentDisk(t, roomHotel(rt.testChain, id)); sent != float64(roomStorageLocalGiB) {
			t.Fatalf("the hotel was asked for %v GiB, want %d", sent, roomStorageLocalGiB)
		}
		waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
	})
	t.Run("not past the Hippius line", func(t *testing.T) {
		rt := newRoomStorageTest(t, "g1")
		setLines(rt, pctp(92), 92)
		status, hdr, doc := diskCall(t, rt.testChain, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"), "")
		wantDiskSoldOut(t, status, hdr, doc)
		if rt.api.minted() != 0 {
			t.Fatal("a key was minted for a refused room")
		}
	})
	t.Run("no Hippius line: refused as before", func(t *testing.T) {
		rt := newRoomStorageTest(t, "g1")
		setLines(rt, nil, 88)
		status, hdr, doc := diskCall(t, rt.testChain, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"), "")
		wantDiskSoldOut(t, status, hdr, doc)
	})
	t.Run("only the base disk of a Hippius pick uses the line", func(t *testing.T) {
		tc := newChain(t)
		setAdmitByUse(tc, "a", 86, pctp(88))
		setHotel(tc, "a", func(h *hotel) { h.cfg.HippiusAdmitUsedPct = pctp(92) })
		tc.b.mu.Lock()
		defer tc.b.mu.Unlock()
		h := tc.b.hotelByID("a")
		for _, c := range []struct {
			pl   placement
			want bool
		}{
			{placement{diskGiB: baseRoomDiskGiB}, false},               // a normal base room
			{placement{diskGiB: 50, hippius: true}, false},             // never more than the base disk
			{placement{diskGiB: baseRoomDiskGiB, hippius: true}, true}, // a Hippius room
			{placement{diskGiB: 0, hippius: true}, true},               // the hotel default disk
		} {
			if got := tc.b.diskFitsPlaced(h, c.pl); got != c.want {
				t.Fatalf("diskFitsPlaced(%+v) = %v, want %v", c.pl, got, c.want)
			}
		}
	})
}

func TestHippiusAdmitLineConfigChecks(t *testing.T) {
	for _, c := range []struct {
		disk, hip *float64
		ok        bool
	}{
		{nil, nil, true},
		{pctp(86), nil, true},
		{pctp(86), pctp(86), true},
		{pctp(86), pctp(92), true},
		{nil, pctp(92), false},       // a disk_extra_gib hotel always takes a base room
		{pctp(86), pctp(80), false},  // under the normal line
		{pctp(86), pctp(100), false}, // out of range
	} {
		err := checkDiskConfig(hotelConfig{DiskAdmitUsedPct: c.disk, HippiusAdmitUsedPct: c.hip})
		if (err == nil) != c.ok {
			t.Fatalf("disk %v hip %v: %v", c.disk, c.hip, err)
		}
	}
}

// hippius_admit_used_pct is set, changed and removed by a config reload, like
// disk_admit_used_pct; a line under disk_admit_used_pct refuses the reload.
func TestReloadSetsTheHippiusAdmitLine(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	c.Hotels[0].DiskAdmitUsedPct = pctp(86)
	rg := newReloadRig(t, c)
	line := func() *float64 {
		rg.b.mu.Lock()
		defer rg.b.mu.Unlock()
		return rg.b.hotelByID("h1").cfg.HippiusAdmitUsedPct
	}
	c.Hotels[0].HippiusAdmitUsedPct = pctp(92)
	if code, doc := rg.reload(c, "operator-key"); code != 200 || fmt.Sprint(doc["hotels_disk_admit_changed"]) != "[h1]" {
		t.Fatalf("reload to 92: %d %v", code, doc)
	}
	if l := line(); l == nil || *l != 92 {
		t.Fatalf("live line %v, want 92", l)
	}
	c.Hotels[0].HippiusAdmitUsedPct = pctp(80)
	if code, _ := rg.reload(c, "operator-key"); code == 200 {
		t.Fatal("a Hippius line under disk_admit_used_pct was accepted")
	}
	if l := line(); l == nil || *l != 92 {
		t.Fatalf("a refused reload changed the line: %v", l)
	}
	c.Hotels[0].HippiusAdmitUsedPct = nil
	if code, doc := rg.reload(c, "operator-key"); code != 200 {
		t.Fatalf("reload removing the line: %d %v", code, doc)
	}
	if l := line(); l != nil {
		t.Fatalf("live line %v after removal, want none", *l)
	}
}

// Turning the VM switch ON must not turn the sandbox fallback on: with the
// sandbox switch at its default (off) and the guest listed, the VM switch
// POST opens the VM gate and leaves the sandbox gate shut; a sandbox create
// that needs the fallback still gets today's disk sold-out answer and no key
// is minted.
func TestRoomStorageVMSwitchOnLeavesSandboxOff(t *testing.T) {
	rt := newRoomStorageTest(t)
	rt.s.mu.Lock()
	rt.s.st.roomOn = false // the default
	rt.s.st.roomGuests = []string{"g1"}
	rt.s.mu.Unlock()
	if code, doc := rt.call(t, "operator-key", "POST", "/v1/broker/storage/fallback", map[string]any{"on": true}); code != 200 {
		t.Fatalf("VM switch on: %d %v", code, doc)
	}
	rt.s.mu.Lock()
	vmOK, why := rt.s.storageGateLocked()
	sbxOK := rt.s.roomStorageGateLocked("g1", 50)
	on := rt.s.st.roomOn
	rt.s.mu.Unlock()
	if !vmOK {
		t.Fatalf("VM gate shut after its switch went on: %q", why)
	}
	if sbxOK || on {
		t.Fatalf("sandbox gate open %v, switch on %v after the VM switch went on; want both off", sbxOK, on)
	}
	minted := rt.api.minted()
	status, hdr, doc := diskCall(t, rt.testChain, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"), "")
	wantDiskSoldOut(t, status, hdr, doc)
	if rt.api.minted() != minted {
		t.Fatal("a key was minted for a sandbox with its switch off")
	}
}

// The sandbox switch alone (VM switch off) makes the loop read the gate's
// inputs: signer status and balance start unknown, one tick opens the gate,
// and turning the switch on kicks that tick.
func TestRoomStorageSandboxSwitchAloneRefreshesHealth(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	rt.s.mu.Lock()
	rt.s.st.signerOK, rt.s.st.signerAt = false, 0
	rt.s.st.balanceOK, rt.s.st.balanceAt = false, 0
	rt.s.st.roomOn = false
	if ok, _ := rt.s.storageHealthLocked(); ok {
		rt.s.mu.Unlock()
		t.Fatal("health open with signer and balance unknown")
	}
	rt.s.mu.Unlock()
	if code, doc := rt.call(t, "operator-key", "POST", "/v1/broker/storage/sandbox-fallback", map[string]any{"on": true}); code != 200 {
		t.Fatalf("switch on: %d %v", code, doc)
	}
	select {
	case <-rt.s.st.kick:
	default:
		t.Fatal("turning the sandbox switch on did not kick the loop")
	}
	rt.s.storageTick(context.Background())
	rt.s.mu.Lock()
	ok, why := rt.s.storageHealthLocked()
	rt.s.mu.Unlock()
	if !ok {
		t.Fatalf("health after a tick with only the sandbox switch on: %q", why)
	}
}

// AB#1156 with the sandbox fallback: a big room whose whole disk does not fit
// in a hotel's scratch is refused there for its disk only, so a guest on the
// sandbox switch gets the fallback (base local disk, data on Hippius) while
// the hotel is well under its admit line, not only once it is nearly full.
func TestRoomStorageBigRoomThatDoesNotFitLocallyTakesTheFallback(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	for _, id := range []string{"a", "b", "c"} {
		setAdmitByUse(rt.testChain, id, 86, pctp(10))
		setScratch(rt.testChain, id, 100) // 76 GiB left under the line
		setHotel(rt.testChain, id, func(h *hotel) { h.cfg.HippiusAdmitUsedPct = pctp(92) })
	}
	// g2 is not on the sandbox switch: refused as before.
	status, hdr, doc := diskCall(t, rt.testChain, "key2", "POST", "/v1/sandboxes", roomStorageBody(150, "internet"), "")
	wantDiskSoldOut(t, status, hdr, doc)
	status, doc = rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(150, "internet"))
	id, _ := doc["id"].(string)
	if status != 202 || id == "" {
		t.Fatalf("150 GiB room on a 100 GiB scratch at 10%%: %d %v", status, doc)
	}
	if sent := sentDisk(t, roomHotel(rt.testChain, id)); sent != float64(roomStorageLocalGiB) {
		t.Fatalf("the hotel was asked for %v GiB, want %d", sent, roomStorageLocalGiB)
	}
	waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
}

// networkSentToHotel is the network of the last create the hotel received.
func networkSentToHotel(t *testing.T, tc *testChain) map[string]any {
	t.Helper()
	c := tc.lastCreate(t)
	if _, has := c["storage_network"]; has {
		t.Fatalf("storage_network reached the hotel: %v", c)
	}
	n, _ := c["network"].(map[string]any)
	if n == nil {
		n = map[string]any{"mode": c["network"]}
	}
	return n
}

func TestRoomStorageNetworkFlagWidensOnlyOnOverflow(t *testing.T) {
	for name, tc := range map[string]struct {
		network any
		want    []any // allow list the hotel got
	}{
		"deny_all":  {"deny_all", []any{"s3.hippius.com:443"}},
		"default":   {nil, []any{"s3.hippius.com:443"}},
		"allowlist": {map[string]any{"mode": "allowlist", "allow": []any{"example.com"}}, []any{"example.com", "s3.hippius.com:443"}},
	} {
		t.Run(name, func(t *testing.T) {
			rt := newRoomStorageTest(t, "g1")
			body := roomStorageBody(50, tc.network)
			body["storage_network"] = true
			status, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", body)
			if status != 202 {
				t.Fatalf("want 202, got %d %v", status, doc)
			}
			id, _ := doc["id"].(string)
			net := networkSentToHotel(t, rt.testChain)
			if net["mode"] != "allowlist" || !reflect.DeepEqual(net["allow"], tc.want) {
				t.Fatalf("the hotel got network %v, want an allowlist of %v", net, tc.want)
			}
			sv, _ := doc["storage"].(map[string]any)
			if sv["network_added"] != true || !strings.Contains(fmt.Sprint(sv["network_note"]), "443 only") {
				t.Fatalf("the answer does not say the network was widened: %v", doc["storage"])
			}
			if e := rt.entry(id); e == nil || !e.NetAdded {
				t.Fatalf("entry %+v", e)
			}
			waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
			rt.idle(t)
		})
	}
}

func TestRoomStorageNetworkFlagLeavesOtherCreatesAlone(t *testing.T) {
	// Internet already reaches the endpoint: nothing is added.
	rt := newRoomStorageTest(t, "g1")
	body := roomStorageBody(50, "internet")
	body["storage_network"] = true
	status, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", body)
	if status != 202 {
		t.Fatalf("want 202, got %d %v", status, doc)
	}
	if sv, _ := doc["storage"].(map[string]any); sv["network_added"] != nil {
		t.Fatalf("internet room was marked widened: %v", sv)
	}
	if n := networkSentToHotel(t, rt.testChain); n["mode"] != "internet" {
		t.Fatalf("network changed: %v", n)
	}
	waitFor(t, "key written", func() bool { e := rt.entry(doc["id"].(string)); return e != nil && e.State == vmStorageAttached })
	rt.idle(t)

	// A create that fits on the local disk keeps deny_all, flag or not.
	rt2 := newRoomStorageTest(t, "g1")
	small := roomStorageBody(5, "deny_all")
	small["storage_network"] = true
	if status, doc := rt2.call(t, "key1", "POST", "/v1/sandboxes", small); status != 202 {
		t.Fatalf("want 202, got %d %v", status, doc)
	}
	if n := networkSentToHotel(t, rt2.testChain); n["mode"] != "deny_all" {
		t.Fatalf("a create with no overflow had its network changed: %v", n)
	}

	// Not a boolean: refused before any hotel is asked.
	rt3 := newRoomStorageTest(t, "g1")
	bad := roomStorageBody(50, "deny_all")
	bad["storage_network"] = "yes"
	if status, doc := rt3.call(t, "key1", "POST", "/v1/sandboxes", bad); status != 400 || errCode(doc) != "invalid_storage_network" {
		t.Fatalf("want 400 invalid_storage_network, got %d %v", status, doc)
	}
}

func TestRoomStorageNetworkChangeGuard(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	body := roomStorageBody(50, "deny_all")
	body["storage_network"] = true
	status, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", body)
	if status != 202 {
		t.Fatalf("want 202, got %d %v", status, doc)
	}
	id, _ := doc["id"].(string)
	waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
	rt.idle(t)
	put := func(req map[string]any) (int, map[string]any) {
		return rt.call(t, "key1", "PUT", "/v1/sandboxes/"+id+"/network", req)
	}
	// Cutting the storage host is refused, and the hotel is not asked.
	if status, doc := put(map[string]any{"mode": "deny_all"}); status != 409 || errCode(doc) != "storage_network_needed" {
		t.Fatalf("want 409 storage_network_needed, got %d %v", status, doc)
	}
	if n := len(roomHotel(rt.testChain, id).networks); n != 0 {
		t.Fatalf("a refused change reached the hotel (%d)", n)
	}
	if status, doc := put(map[string]any{"mode": "allowlist", "allow": []string{"example.com"}}); status != 409 {
		t.Fatalf("want 409, got %d %v", status, doc)
	}
	// Keeping the host, or saying the storage may stop, goes through; the flag stays off the hotel.
	if status, doc := put(map[string]any{"mode": "allowlist", "allow": []string{"s3.hippius.com:443", "pypi.org"}}); status != 200 {
		t.Fatalf("want 200, got %d %v", status, doc)
	}
	if status, doc := put(map[string]any{"mode": "deny_all", "storage_network": false}); status != 200 {
		t.Fatalf("want 200, got %d %v", status, doc)
	}
	for _, sent := range roomHotel(rt.testChain, id).networks {
		if _, has := sent["storage_network"]; has {
			t.Fatalf("storage_network reached the hotel: %v", sent)
		}
	}
	if n := len(roomHotel(rt.testChain, id).networks); n != 2 {
		t.Fatalf("hotel got %d network changes, want 2", n)
	}
}

func TestRoomStorageNetworkFlagFoldsStringFormsAndPublic(t *testing.T) {
	// network "allowlist" with network_allow beside it keeps the customer's list.
	rt := newRoomStorageTest(t, "g1")
	body := roomStorageBody(50, "allowlist")
	body["network_allow"] = []any{"pypi.org"}
	body["storage_network"] = true
	if status, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", body); status != 202 {
		t.Fatalf("want 202, got %d %v", status, doc)
	}
	c := rt.lastCreate(t)
	net, _ := c["network"].(map[string]any)
	if net["mode"] != "allowlist" || !reflect.DeepEqual(net["allow"], []any{"pypi.org", "s3.hippius.com:443"}) {
		t.Fatalf("the hotel got network %v", c["network"])
	}
	if _, has := c["network_allow"]; has {
		t.Fatalf("network_allow was left beside the object form: %v", c)
	}
	// "public" is internet: it already reaches the endpoint and is never narrowed.
	rt2 := newRoomStorageTest(t, "g1")
	pub := roomStorageBody(50, "public")
	pub["storage_network"] = true
	status, doc := rt2.call(t, "key1", "POST", "/v1/sandboxes", pub)
	if status != 202 {
		t.Fatalf("want 202, got %d %v", status, doc)
	}
	if n, _ := rt2.lastCreate(t)["network"].(map[string]any); n["mode"] != "internet" || len(n["allow"].([]any)) != 0 {
		t.Fatalf("a public room was narrowed: %v", rt2.lastCreate(t)["network"])
	}
	if sv, _ := doc["storage"].(map[string]any); sv["network_added"] != nil {
		t.Fatalf("a public room was marked widened: %v", sv)
	}
	id, _ := doc["id"].(string)
	waitFor(t, "key written", func() bool { e := rt2.entry(id); return e != nil && e.State == vmStorageAttached })
	rt2.idle(t)
	// The guard lets "public" through and sees the route without ;params.
	if status, doc := rt2.call(t, "key1", "PUT", "/v1/sandboxes/"+id+"/network", map[string]any{"mode": "public"}); status != 200 {
		t.Fatalf("public change: %d %v", status, doc)
	}
	if status, doc := rt2.call(t, "key1", "PUT", "/v1/sandboxes/"+id+"/network;x", map[string]any{"mode": "deny_all"}); status != 409 || errCode(doc) != "storage_network_needed" {
		t.Fatalf("a ;params spelling skipped the guard: %d %v", status, doc)
	}
}

func TestRoomStorageNetworkFlagOnACompatCreate(t *testing.T) {
	for name, flag := range map[string]bool{"without the flag": false, "with the flag": true} {
		t.Run(name, func(t *testing.T) {
			rt := newRoomStorageTest(t, "g1")
			req := map[string]any{"template": "room-1x4", "network": "deny_all", "shape": map[string]any{"disk_gib": 50}}
			if flag {
				req["storage_network"] = true
			}
			status, doc := rt.clientCall(t, "POST", "/v1/sandboxes", mustMarshal(req), nil)
			if !flag {
				if status != 429 {
					t.Fatalf("want 429, got %d %v", status, doc)
				}
				return
			}
			if status != 201 {
				t.Fatalf("want 201, got %d %v", status, doc)
			}
			net, _ := rt.lastCreate(t)["network"].(map[string]any)
			if net["mode"] != "allowlist" || !reflect.DeepEqual(net["allow"], []any{"s3.hippius.com:443"}) {
				t.Fatalf("the hotel got network %v", net)
			}
			if _, has := rt.lastCreate(t)["storage_network"]; has {
				t.Fatal("storage_network reached the hotel")
			}
		})
	}
}

func TestRoomStorageNetworkGuardReadsAllowlistsLikeTheHotel(t *testing.T) {
	for entry, reaches := range map[string]bool{
		"s3.hippius.com": true, "S3.Hippius.com.": true, "s3.hippius.com:443": true, "s3.hippius.com:0443": true,
		"*.hippius.com:443": true, "s3.hippius.com:80": false, "s3.hippius.com:8443": false, "example.com": false,
	} {
		if got := roomNetworkReaches(map[string]any{"mode": "allowlist", "allow": []any{entry}}, "s3.hippius.com"); got != reaches {
			t.Errorf("%q: reaches %v, want %v", entry, got, reaches)
		}
	}
}

func TestRoomStorageFallbackNeedsEndpointOn443(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	rt.s.mu.Lock()
	rt.s.st.cfg.S3Endpoint = "https://s3.hippius.com:8443"
	rt.s.mu.Unlock()
	body := roomStorageBody(50, "deny_all")
	body["storage_network"] = true
	wantDiskRefused(t, rt.testChain, body)
}
