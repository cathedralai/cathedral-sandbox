package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Review fixes for step 2 (#929): the claim's entry is saved before its claim
// line, nothing mints before a claim's 201, failed paid work backs off, the
// switch off makes no Hippius call and no post, a claim fallback posts, and
// a create waiting on its pool hold never falls back.

// storageClaimTest is a claim test with a hippius block and every host's disk at disk GiB.
func storageClaimTest(t *testing.T, dir string, count, disk int) (*claimTest, *storageTest) {
	t.Helper()
	c := poolConfig(t, dir, count)
	c.VMPoolClaims = true
	for i := range c.VMHosts {
		c.VMHosts[i].MaxDiskGiB = disk
	}
	c.Hippius = &hippiusConfig{HotkeySS58: hippiusTestHotkey, SignerSocket: "/run/hippius-signer/sign.sock"}
	ct := loadClaimTest(t, writeConfig(t, c), dir)
	return ct, attachStorage(t, ct.vmTestBroker)
}

// paidSigned counts the signer's paid calls: every signed call but the balance read.
func (st *storageTest) paidSigned() int {
	n := 0
	for _, c := range st.signer.signed() {
		if !strings.Contains(c.target, "/balance") {
			n++
		}
	}
	return n
}

// subTokenLists counts the signed sub-token list calls.
func (st *storageTest) subTokenLists() int {
	n := 0
	for _, c := range st.signer.signed() {
		if c.method == http.MethodGet && strings.Contains(c.target, "/sub-tokens/") {
			n++
		}
	}
	return n
}

// The claim's entry save fails: the pick is refused with nothing changed. The
// VM stays ready and unowned, so the next claim gets it (#929 review 1).
func TestVMStorageClaimEntryNotSavedLeavesThePoolVMReady(t *testing.T) {
	ct, st := storageClaimTest(t, t.TempDir(), 1, 50)
	id := ct.fill(t, 1)[0]
	st.open(t)
	s := st.b.vms
	s.mu.Lock()
	s.st.saveHook = func(file string) error {
		if file == vmStorageFile {
			return errors.New("disk full")
		}
		return nil
	}
	s.mu.Unlock()
	if code, doc := ct.claim(t, map[string]any{"disk_gib": 100}); code != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("claim with the entry not saved: %d %v", code, doc)
	}
	s.mu.Lock()
	active, state := s.poolActive[id], s.poolRecs[id].State
	s.st.saveHook = nil
	s.mu.Unlock()
	if active || state != vmPoolReady || st.entry(id) != nil {
		t.Fatalf("after the failed save: active %v, state %s, entry %+v", active, state, st.entry(id))
	}
	if code, doc := ct.claim(t, map[string]any{"disk_gib": 100}); code != 201 || doc["id"] != id || doc["disk_gib"] != float64(100) {
		t.Fatalf("the next claim: %d %v", code, doc)
	}
}

// A crash at the claim line: its entry is on disk already, with the ordered
// size, so a claim on record is never handed over at the boot disk. The VM
// is still ready after the crash, and the start drops its entry, so a 20 GiB
// claim gets it as a local 20 GiB VM (#929 review 2).
func TestVMStorageCrashBetweenTheEntryAndTheClaimLine(t *testing.T) {
	dir := t.TempDir()
	ct, st := storageClaimTest(t, dir, 1, 50)
	id := ct.fill(t, 1)[0]
	st.open(t)
	crashDir := t.TempDir()
	s := st.b.vms
	var hookErr error
	crashed := false
	s.mu.Lock()
	s.poolSaveHook = func() error { // under s.mu, as savePoolStateLocked runs
		if pr := s.poolRecs[id]; crashed || pr == nil || pr.State != vmPoolClaiming {
			return nil
		}
		crashed = true
		entries, err := readVMStorageDoc(filepath.Join(dir, vmStorageFile))
		if e := entries[id]; err != nil || e == nil || e.OrderedDiskGiB != 100 || e.State != vmStorageAttaching {
			hookErr = fmt.Errorf("at the claim line the entry on disk is %+v (%v)", e, err)
		}
		if err := copyStateDir(dir, crashDir); err != nil {
			hookErr = err
		}
		return errors.New("crash")
	}
	s.mu.Unlock()
	if code, doc := ct.claim(t, map[string]any{"disk_gib": 100}); code != 409 {
		t.Fatalf("claim: %d %v", code, doc)
	}
	if !crashed || hookErr != nil {
		t.Fatalf("crashed %v: %v", crashed, hookErr)
	}
	s.mu.Lock()
	active := s.poolActive[id]
	s.mu.Unlock()
	if active || ct.rec(id).State != vmPoolReady || st.entry(id) != nil {
		t.Fatalf("live: active %v, state %s, entry %+v", active, ct.rec(id).State, st.entry(id))
	}
	if entries, err := readVMStorageDoc(filepath.Join(dir, vmStorageFile)); err != nil || entries[id] != nil {
		t.Fatalf("live, on disk: %v %v", entries, err)
	}

	re, st2 := storageClaimTest(t, crashDir, 1, 50)
	re.now = ct.now
	if re.rec(id).State != vmPoolReady || st2.entry(id) != nil {
		t.Fatalf("after the restart: state %s, entry %+v", re.rec(id).State, st2.entry(id))
	}
	if entries, err := readVMStorageDoc(filepath.Join(crashDir, vmStorageFile)); err != nil || entries[id] != nil {
		t.Fatalf("after the restart, on disk: %v %v", entries, err)
	}
	if code, doc := re.claim(t, map[string]any{"request_id": "req-2"}); code != 201 || doc["id"] != id || doc["disk_gib"] != float64(20) {
		t.Fatalf("20 GiB claim: %d %v", code, doc)
	}
	if rec := re.vm(id); rec.DiskGiB != 20 || rec.Storage != nil {
		t.Fatalf("record disk %d storage %+v", rec.DiskGiB, rec.Storage)
	}
}

// Spec 4.1: no Hippius call before the claim's 201. Mid-claim, with the VM
// paid and running, neither the loop, a revoke nor an authorize mints; the
// claim's own ensure after the 201 does (#929 review 4).
func TestVMStorageNoMintBeforeTheClaimsCommit(t *testing.T) {
	ct, st := storageClaimTest(t, t.TempDir(), 1, 50)
	id := ct.fill(t, 1)[0]
	st.open(t)
	s := st.b.vms
	mints := -1
	var hookErr error
	ct.assign = func(vm string, n int) ([]byte, int, bool) {
		if vm != id || n != 1 {
			return nil, 0, false
		}
		s.mu.Lock()
		rec := s.recs[id]
		rec.PaidThrough, rec.DesiredState = st.now.Unix()+3600, vmStateRunning
		pool := strings.HasPrefix(rec.Account, "pool:")
		s.mu.Unlock()
		if e := st.entry(id); !pool || e == nil || e.State != vmStorageAttaching {
			hookErr = fmt.Errorf("not mid-claim: pool account %v, entry %+v", pool, e)
		}
		s.storageTick(context.Background())
		for _, by := range []string{vmStorageByLoop, vmStorageByRevoke, vmStorageByAuthorize} {
			_ = s.storageEnsure(context.Background(), id, by)
		}
		mints = st.api.minted()
		return nil, 0, false
	}
	if code, doc := ct.claim(t, map[string]any{"disk_gib": 100}); code != 201 {
		t.Fatalf("claim: %d %v", code, doc)
	}
	if hookErr != nil || mints != 0 {
		t.Fatalf("%d mints before the 201 (%v)", mints, hookErr)
	}
	waitFor(t, "the claim's delivery", func() bool { e := st.entry(id); return e != nil && e.State == vmStorageAttached })
	st.storageIdle(t)
	if st.api.minted() != 1 {
		t.Fatalf("%d mints after the 201, want 1", st.api.minted())
	}
}

// A failed delivery waits 10 min, then twice as long after each failure in
// a row, up to 6 h, and the loop makes no paid call while it waits. A
// delivery that lands starts the count again (#929 review 3).
func TestVMStorageFailedDeliveriesBackOff(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+3*86400, vmStateRunning)
	st.api.mu.Lock()
	st.api.down = true
	st.api.mu.Unlock()
	s := st.b.vms
	tick := func() int {
		n := st.paidSigned()
		s.storageTick(context.Background())
		st.storageIdle(t)
		return st.paidSigned() - n
	}
	for i, wait := range []int64{600, 1200, 2400, 4800, 9600, 19200, 21600, 21600} {
		start := st.now.Unix()
		if tick() == 0 {
			t.Fatalf("try %d made no paid call", i+1)
		}
		if got := st.entry(id).RetryAt - start; got != wait {
			t.Fatalf("try %d: next try in %d s, want %d", i+1, got, wait)
		}
		st.now = st.now.Add(time.Duration(wait-1) * time.Second)
		if n := tick(); n != 0 {
			t.Fatalf("after try %d: %d paid calls inside the wait", i+1, n)
		}
		st.now = st.now.Add(time.Second)
	}
	st.api.mu.Lock()
	st.api.down = false
	st.api.mu.Unlock()
	tick()
	if e := st.entry(id); e.State != vmStorageAttached || e.RetryAt != 0 {
		t.Fatalf("after Hippius is back: %+v", e)
	}
	s.mu.Lock()
	_, counted := s.st.retry["deliver/"+id]
	s.mu.Unlock()
	if counted {
		t.Fatal("the failure count outlived a delivery")
	}
}

// A teardown lists the VM's tokens until one sweep passes, never after; a
// failed folder delete waits 10 min, then 20 (#929 review 3).
func TestVMStorageTeardownListsOnceAndBacksOff(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+3600, "")
	if err := st.b.vms.storageEnsure(context.Background(), id, vmStorageByAuthorize); err != nil {
		t.Fatal(err)
	}
	st.s3.put(hippiusTestBucket, "vm/"+id+"/x", 3)
	s3down, folderCalls := true, 0
	st.s3.mu.Lock()
	st.s3.inject = func(w http.ResponseWriter, r *http.Request, n int) bool { // under st.s3.mu
		if r.URL.Query().Get("prefix") == "vm/"+id+"/" || r.URL.Query().Has("delete") {
			folderCalls++
		}
		if s3down {
			fakeS3Error(w, http.StatusServiceUnavailable, "SlowDown")
			return true
		}
		return false
	}
	st.s3.mu.Unlock()
	folder := func() int {
		st.s3.mu.Lock()
		defer st.s3.mu.Unlock()
		return folderCalls
	}
	if code, doc := st.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id}); code != 200 {
		t.Fatalf("delete: %d %v", code, doc)
	}
	s := st.b.vms
	lists := st.subTokenLists() // the delete's inline sweep
	s.storageTick(context.Background())
	if st.subTokenLists() != lists+1 || folder() == 0 || st.entry(id) == nil {
		t.Fatalf("first teardown: %d lists (want %d), %d folder calls, entry %+v", st.subTokenLists(), lists+1, folder(), st.entry(id))
	}
	f := folder()
	st.now = st.now.Add(10*time.Minute - time.Second)
	s.storageTick(context.Background())
	if folder() != f {
		t.Fatal("a teardown inside the wait")
	}
	st.now = st.now.Add(time.Second)
	s.storageTick(context.Background())
	if folder() == f || st.subTokenLists() != lists+1 {
		t.Fatalf("second teardown: %d folder calls (was %d), %d lists", folder(), f, st.subTokenLists())
	}
	st.s3.mu.Lock()
	s3down = false
	st.s3.mu.Unlock()
	st.now = st.now.Add(20*time.Minute - time.Second)
	s.storageTick(context.Background())
	if st.entry(id) == nil {
		t.Fatal("a teardown inside the 20 min wait")
	}
	st.now = st.now.Add(time.Second)
	s.storageTick(context.Background())
	if st.entry(id) != nil || st.subTokenLists() != lists+1 {
		t.Fatalf("third teardown: entry %+v, %d lists", st.entry(id), st.subTokenLists())
	}
}

// Spec 7: the switch off with no Hippius VM makes no call at all: no signer
// status, no master mint, no balance read, no S3 read and no post. With a
// Hippius VM it serves that VM's renewal, still without a balance read or a
// post (#929 review b).
func TestVMStorageSwitchOffMakesNoHippiusCallAndNoPost(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	alerts := st.alerts()
	s := st.b.vms
	s3calls := func() int {
		st.s3.mu.Lock()
		defer st.s3.mu.Unlock()
		return st.s3.calls
	}
	// What a tick acts on: a balance under the floor (a Core post) and a
	// master key under 2 days (a paid mint).
	st.api.mu.Lock()
	st.api.balance = "0.500000000"
	st.api.mu.Unlock()
	s.mu.Lock()
	s.st.buckets.FallbackOn, s.st.balanceOK = false, false
	mk := hippiusTestCred()
	mk.ExpiresAt = st.now.Unix() + 3600
	s.st.client.setMaster(mk)
	s.mu.Unlock()
	s3n := s3calls()
	s.storageTick(context.Background())
	st.signer.mu.Lock()
	statusReads := st.signer.statusCalls
	st.signer.mu.Unlock()
	if st.api.calls != 0 || len(st.signer.signed()) != 0 || statusReads != 0 || s3calls() != s3n || len(st.postsNow()) != 0 || len(alerts()) != 0 {
		t.Fatalf("switch off: %d API calls, %d signed, %d status reads, %d S3 calls, posts %q, alerts %q",
			st.api.calls, len(st.signer.signed()), statusReads, s3calls()-s3n, st.postsNow(), alerts())
	}
	// The same tick with the switch on reads, mints and posts: the setup bites.
	s.mu.Lock()
	s.st.buckets.FallbackOn = true
	s.mu.Unlock()
	s.storageTick(context.Background())
	if st.api.balanceGets == 0 || len(st.api.masters) != 1 || len(st.postsNow()) != 1 {
		t.Fatalf("switch on: %d balance reads, %d mints, posts %q", st.api.balanceGets, len(st.api.masters), st.postsNow())
	}

	// A Hippius VM, then the switch off: its renewal goes on, nothing else.
	st.api.mu.Lock()
	st.api.balance = "5.000000000"
	st.api.mu.Unlock()
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+3600, vmStateRunning)
	if err := s.storageEnsure(context.Background(), id, vmStorageByAuthorize); err != nil {
		t.Fatal(err)
	}
	st.api.mu.Lock()
	st.api.balance = "0.500000000"
	st.api.mu.Unlock()
	s.mu.Lock()
	s.st.buckets.FallbackOn, s.st.balanceOK = false, false
	s.mu.Unlock()
	st.runnable(id, st.now.Unix()+5*86400, "") // paid on: the token is under its renewal mark
	s.mu.Lock()
	s.st.sizesAt = map[string]int64{} // a size read is due
	s.mu.Unlock()
	minted, reads, posts, s3n := st.api.minted(), st.api.balanceGets, len(st.postsNow()), s3calls()
	s.storageTick(context.Background())
	st.storageIdle(t)
	if st.api.minted() != minted+1 || st.api.balanceGets != reads || len(st.postsNow()) != posts || s3calls() != s3n {
		t.Fatalf("switch off with a Hippius VM: %d mints (want %d), %d balance reads (want %d), posts %q, %d S3 calls",
			st.api.minted(), minted+1, st.api.balanceGets, reads, st.postsNow(), s3calls()-s3n)
	}
}

// Spec 7: the day's first fallback is posted for a claim as for a create,
// once a day (#929 review c).
func TestVMStorageClaimFallbackPostsTheDaysFirst(t *testing.T) {
	ct, st := storageClaimTest(t, t.TempDir(), 2, 50)
	ids := ct.fill(t, 2)
	st.open(t)
	code, doc := ct.claim(t, map[string]any{"disk_gib": 100})
	if code != 201 {
		t.Fatalf("claim: %d %v", code, doc)
	}
	id := doc["id"].(string)
	want := fmt.Sprintf("core-chat: First Hippius fallback today: VM %s, 100 GiB, local disk full on %s.", id, strings.Join(st.b.vms.fullHostsLocked(vmCreateReq{}), ", "))
	if p := st.postsNow(); len(p) != 1 || p[0] != want {
		t.Fatalf("posts %q, want %q", p, want)
	}
	if code, doc := ct.claim(t, map[string]any{"disk_gib": 100, "request_id": "req-2"}); code != 201 || doc["id"] == id {
		t.Fatalf("second claim: %d %v (pool %v)", code, doc, ids)
	}
	if p := st.postsNow(); len(p) != 1 {
		t.Fatalf("a second post the same day: %q", p)
	}
}

// A create whose pool VMs are still being evicted when the wait runs out
// answers 409 as before; it never falls back to Hippius at the boot disk
// elsewhere (#929 review a). vmh-b: 105 GiB disk and 4 pool VMs of 20 GiB,
// so 100 GiB fits there once they go; vmh-a: 50 GiB, room for the boot disk
// only.
func TestVMStorageNoFallbackWhileAPoolHoldWaits(t *testing.T) {
	et := loadEvictTestWith(t, t.TempDir(), 4, true, false, func(c *config) {
		for i := range c.VMHosts {
			c.VMHosts[i].MaxDiskGiB = map[string]int{"vmh-a": 50, "vmh-b": 105}[c.VMHosts[i].ID]
		}
		c.Hippius = &hippiusConfig{HotkeySS58: hippiusTestHotkey, SignerSocket: "/run/hippius-signer/sign.sock"}
	})
	et.fill(t, 4)
	st := attachStorage(t, et.vmTestBroker)
	st.open(t)
	et.refuse("cancel") // the victims do not go
	body := vmCreateBody(map[string]any{"vcpus": 2, "mem_gib": 4, "disk_gib": 100, "request_id": "req-1"})
	code, doc := et.call(t, "operator-key", "POST", "/v1/broker/vms", body)
	if code != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("create: %d %v (creates %v)", code, doc, st.exec.createCalls())
	}
	if h, ok := et.holds()["req-1"]; !ok || h.Host != "vmh-b" {
		t.Fatalf("hold %+v: the eviction never started, so the test proves nothing", h)
	}
	s := et.b.vms
	s.mu.Lock()
	entries := len(s.st.entries)
	s.mu.Unlock()
	if c := st.exec.createCalls(); len(c) != 0 || entries != 0 {
		t.Fatalf("a Hippius create under the hold: creates %v, %d entries", c, entries)
	}
}

// A record the reservation journal drops takes its Hippius folder with it,
// now rather than at the next start (#929 review nit).
func TestVMStorageJournalReleaseTearsDownTheFolder(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.b.vms.resvRemoveRecord(id, nil)
	if e := st.entry(id); e == nil || e.State != vmStorageDeleting {
		t.Fatalf("entry after the release %+v", e)
	}
	st.b.vms.storageTick(context.Background())
	if st.entry(id) != nil {
		t.Fatalf("not torn down: %+v", st.entry(id))
	}
}

// With vm-storage.json unreadable, a boot-disk pool claim answers 500 (its
// ordered size is unknown) and an operator hears it, once a day (#929
// review nit).
func TestVMStorageFencedStateAlertsOnBootDiskClaims(t *testing.T) {
	dir := t.TempDir()
	ct, _ := storageClaimTest(t, dir, 1, 50)
	ct.fill(t, 1)
	if err := os.WriteFile(filepath.Join(dir, vmStorageFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	re, st := storageClaimTest(t, dir, 1, 50)
	re.now = ct.now
	alerts := st.alerts()
	for i := 0; i < 2; i++ {
		if code, doc := re.claim(t, nil); code == 201 {
			t.Fatalf("claim %d while fenced: %v", i+1, doc)
		}
	}
	got := alerts()
	if len(got) != 1 || !strings.Contains(got[0], "until the storage state reads") {
		t.Fatalf("alerts %q", got)
	}
}

// A pending token whose revoke failed stays on record; the next try revokes
// it before it mints (#929 review nit).
func TestVMStorageUnrevokedPendingTokenStaysOnRecord(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+3600, vmStateRunning)
	st.exec.mu.Lock()
	st.exec.failStorage = true
	st.exec.mu.Unlock()
	st.api.mu.Lock()
	st.api.failRevokes = 100
	st.api.mu.Unlock()
	if err := st.b.vms.storageEnsure(context.Background(), id, vmStorageByAuthorize); err == nil {
		t.Fatal("the host write failed, the ensure did not")
	}
	tok := st.entry(id).PendingTokenID
	if tok == "" || st.api.token(tok).Status != "active" {
		t.Fatalf("pending %q after a failed revoke", tok)
	}
	if entries, err := readVMStorageDoc(filepath.Join(st.b.vms.dir, vmStorageFile)); err != nil || entries[id].PendingTokenID != tok {
		t.Fatalf("on disk: %v", err)
	}
	st.exec.mu.Lock()
	st.exec.failStorage = false
	st.exec.mu.Unlock()
	st.api.mu.Lock()
	st.api.failRevokes = 0
	st.api.mu.Unlock()
	st.now = st.now.Add(10 * time.Minute)
	if err := st.b.vms.storageEnsure(context.Background(), id, vmStorageByLoop); err != nil {
		t.Fatal(err)
	}
	if e := st.entry(id); st.api.token(tok).Status != "revoked" || e.PendingTokenID != "" || e.TokenID == "" || e.TokenID == tok {
		t.Fatalf("after the next try: %+v, %s is %s", e, tok, st.api.token(tok).Status)
	}
}

// Off, the loop reads nothing, so turning the switch on reads the gate's
// inputs at once (a tick), not up to 10 min later.
func TestVMStorageSwitchOnTicksAtOnce(t *testing.T) {
	st := newStorageTest(t, 50)
	s := st.b.vms
	s.mu.Lock()
	s.st.loopEvery = time.Hour
	s.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.storageLoop(ctx)
	statusReads := func() int {
		st.signer.mu.Lock()
		defer st.signer.mu.Unlock()
		return st.signer.statusCalls
	}
	time.Sleep(50 * time.Millisecond) // the start's tick: off, no Hippius VM, nothing read
	if n := statusReads(); n != 0 {
		t.Fatalf("%d signer status reads with the switch off", n)
	}
	if code, doc := st.call(t, "operator-key", "POST", "/v1/broker/storage/fallback", map[string]any{"on": true}); code != 200 {
		t.Fatalf("switch on: %d %v", code, doc)
	}
	waitFor(t, "a tick after the switch", func() bool { return statusReads() > 0 })
	cancel()
}

// A top-up request names amounts: they go to Fred's chat (topup_chat_id)
// and nowhere else. topup_chat_id has no default; unset, Fred is not sent
// it and an operator hears that, without the amounts. Core only hears that
// a request waits (#929 review, Reviewbot's note).
func TestVMStorageTopupAmountsStayOutOfCore(t *testing.T) {
	c := storageConfig(t, t.TempDir(), 50)
	c.Hippius.CoreChatID = "core-x"
	tb := loadVMTestBroker(t, writeConfig(t, c))
	if got := tb.b.vms.st.cfg.TopupChatID; got != "" {
		t.Fatalf("topup_chat_id defaulted to %q", got)
	}
	st := attachStorage(t, tb)
	st.open(t)
	alerts := st.alerts()
	s := st.b.vms
	s.mu.Lock()
	s.st.cfg.TopupChatID = ""
	s.mu.Unlock()
	if code, doc := st.call(t, "operator-key", "POST", "/v1/broker/storage/topup", map[string]any{"usd": 10, "by": "toby"}); code != 201 {
		t.Fatalf("top-up: %d %v", code, doc)
	}
	if p := st.postsNow(); len(p) != 1 || p[0] != "core-chat: A Hippius top-up request is waiting for Fred." {
		t.Fatalf("posts %q", p)
	}
	if a := alerts(); len(a) != 1 || !strings.Contains(a[0], "topup_chat_id is not set") || strings.Contains(a[0], "$") {
		t.Fatalf("alerts %q", a)
	}
}
