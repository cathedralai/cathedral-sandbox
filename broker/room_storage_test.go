package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Sandbox storage on Hippius (room_storage.go): a fake Hippius behind the VM
// storage state, fake hotels a, b and c with no disk extra (a 50 GiB room is
// disk-short everywhere, a 10 GiB room fits).

type roomStorageTest struct {
	*testChain
	api *fakeHippiusAPI
	s   *vmStore
}

func newRoomStorageTest(t *testing.T, guests ...string) *roomStorageTest {
	t.Helper()
	tc := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		setDiskBudget(tc, id, intp(0))
	}
	s := &vmStore{dir: t.TempDir(), recs: map[string]*vmRecord{}, busy: map[string]bool{}, now: time.Now}
	s.loadStorageAtStart(&hippiusConfig{HotkeySS58: hippiusTestHotkey, SignerSocket: "/run/hippius-signer/sign.sock"}, nil)
	api := &fakeHippiusAPI{t: t, balance: "5.000000000"}
	apiSrv := httptest.NewServer(api)
	t.Cleanup(apiSrv.Close)
	_, s3Srv := newFakeHippiusS3(t)
	c := newHippiusClientWith(apiSrv.URL, s3Srv.URL, hippiusRegion, hippiusTestHotkey, &fakeHippiusSigner{}, hippiusTestCred())
	c.backoffBase, c.backoffCap = time.Millisecond, 2*time.Millisecond
	s.mu.Lock()
	st := s.st
	st.client, st.masterErr = c, nil
	st.buckets.FallbackOn = true
	st.buckets.Buckets = []hippiusBucket{{Name: hippiusTestBucket, Open: true, Created: time.Now().Unix()}}
	st.signer = hippiusSignerStatus{Hotkey: hippiusTestHotkey, Receiver: hippiusReceiver, Day: "2026-12-03", Cap: 500}
	st.signerOK, st.signerAt = true, time.Now().Unix()
	st.balanceOK, st.balanceUSD, st.balanceAt = true, 5, time.Now().Unix()
	st.roomGuests = guests
	s.mu.Unlock()
	tc.b.vms = s
	return &roomStorageTest{testChain: tc, api: api, s: s}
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
		"vm switch off": func(rt *roomStorageTest) {
			rt.s.mu.Lock()
			rt.s.st.roomGuests = []string{"g1"}
			rt.s.st.buckets.FallbackOn = false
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
	f.mu.Lock()
	puts := append([]fakeFilePut(nil), f.filePuts...)
	f.mu.Unlock()
	hid := strings.SplitN(id, ".", 2)[1]
	if len(puts) != 2 || puts[0].room != hid || puts[1].room != hid ||
		puts[0].path != roomStorageHelper || puts[0].mode != "755" || string(puts[0].body) != roomStorageHelperScript ||
		puts[1].path != roomStoragePath || puts[1].mode != "600" {
		t.Fatalf("file writes %+v", puts)
	}
	conf := string(puts[1].body)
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
	rt.idle(t)
	want := rt.entry(id)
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
// refuses every write that carries it (AccessControlListNotSupported). Fake rclones and stubs
// only; nothing is fetched.
func TestRoomStorageHelperRunsAnRcloneThatSendsNoACL(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if os.Geteuid() == 0 {
		t.Skip("as root the helper links /root/.config/rclone/rclone.conf")
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fakeRclone := func(path, version, tag string) {
		write(path, `case "$1" in
version) echo "rclone v`+version+`"; echo "- os/version: fake";;
obscure) echo obscured;;
*) echo "`+tag+` $* $RCLONE_CONFIG";;
esac
`)
	}
	type result struct {
		out, errOut string
		code        int
		dir         string
	}
	run := func(t *testing.T, setup func(bin, dir string)) result {
		t.Helper()
		root := t.TempDir()
		bin, dir := filepath.Join(root, "bin"), filepath.Join(root, "storage")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		helper := filepath.Join(dir, "cathedral-storage")
		if err := os.WriteFile(helper, []byte(roomStorageHelperScript), 0o755); err != nil {
			t.Fatal(err)
		}
		// Shadow anything on the host that would install or fetch for real.
		for _, stub := range []string{"apt-get", "apk", "dpkg-deb"} {
			write(filepath.Join(bin, stub), "echo \"stub $0 $*\" >&2\nexit 0\n")
		}
		setup(bin, dir)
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

	t.Run("a new enough rclone on PATH runs as is", func(t *testing.T) {
		r := run(t, func(bin, _ string) { fakeRclone(filepath.Join(bin, "rclone"), "1.66.0", "PATH") })
		if r.code != 0 || !strings.HasPrefix(r.out, "PATH copy /work/data storage:data "+r.dir+"/rclone.conf") {
			t.Fatalf("code %d out %q err %q", r.code, r.out, r.errOut)
		}
		if b, _ := os.ReadFile(filepath.Join(r.dir, "key")); string(b) != "obscured\n" {
			t.Fatalf("key %q", b)
		}
	})
	t.Run("1.60.1 on PATH: the pinned copy runs instead", func(t *testing.T) {
		r := run(t, func(bin, dir string) {
			fakeRclone(filepath.Join(bin, "rclone"), "1.60.1-DEV", "OLD")
			fakeRclone(filepath.Join(dir, "rclone-"+roomStorageRcloneVersion, "usr", "bin", "rclone"), roomStorageRcloneVersion, "PINNED")
		})
		if r.code != 0 || !strings.HasPrefix(r.out, "PINNED copy /work/data storage:data ") {
			t.Fatalf("code %d out %q err %q", r.code, r.out, r.errOut)
		}
	})
	t.Run("a fetch that fails the sha256 check runs nothing", func(t *testing.T) {
		r := run(t, func(bin, _ string) {
			fakeRclone(filepath.Join(bin, "rclone"), "1.60.1-DEV", "OLD")
			write(filepath.Join(bin, "uname"), "echo x86_64\n")
			write(filepath.Join(bin, "curl"), `while [ $# -gt 0 ]; do if [ "$1" = -o ]; then echo "not rclone" > "$2"; fi; shift; done
`)
		})
		if r.code == 0 || strings.Contains(r.out, "OLD copy") || !strings.Contains(r.errOut, "failed its sha256 check") {
			t.Fatalf("code %d out %q err %q", r.code, r.out, r.errOut)
		}
		for _, p := range []string{"rclone.deb.part", "rclone-" + roomStorageRcloneVersion, "key"} {
			if _, err := os.Stat(filepath.Join(r.dir, p)); !os.IsNotExist(err) {
				t.Fatalf("%s left behind: %v", p, err)
			}
		}
	})
	t.Run("1.60.1 where no pinned copy fits: refused, never run", func(t *testing.T) {
		r := run(t, func(bin, _ string) {
			fakeRclone(filepath.Join(bin, "rclone"), "1.60.1-DEV", "OLD")
			write(filepath.Join(bin, "uname"), "echo aarch64\n")
		})
		if r.code == 0 || strings.Contains(r.out, "OLD copy") || !strings.Contains(r.errOut, "needs rclone 1.61 or newer") {
			t.Fatalf("code %d out %q err %q", r.code, r.out, r.errOut)
		}
	})
}
