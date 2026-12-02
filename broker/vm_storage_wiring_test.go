package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// runnable sets what an authorize would: paid through pt, and the desired state.
func (st *storageTest) runnable(id string, pt int64, state string) {
	s := st.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs[id].PaidThrough = pt
	if state != "" {
		s.recs[id].DesiredState = state
	}
}

// alerts captures OPS-ALERTs.
func (st *storageTest) alerts() func() []string {
	var mu sync.Mutex
	var got []string
	st.b.vms.alert = func(m string) {
		mu.Lock()
		got = append(got, m)
		mu.Unlock()
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

func (st *storageTest) wantBody(t *testing.T, id string, seq int64, n int, exp int64) {
	t.Helper()
	e := st.entry(id)
	want, err := vmStorageRecordBody(id, seq, hippiusS3Base, hippiusRegion, e.Bucket, e.Prefix,
		fmt.Sprintf("hip_sub%06d", n), hippiusSecret(fmt.Sprintf("sub-secret-%024d", n)), exp)
	if err != nil {
		t.Fatal(err)
	}
	got := st.exec.delivered(id)
	if len(got) == 0 || !bytes.Equal(got[len(got)-1], want) {
		t.Fatalf("last body delivered to %s is not seq %d of token %d", id, seq, n)
	}
}

// Spec 4.4: expiry is min(paid_through + 1 d, now + 7 d); renew under
// min(paid_through + 12 h, now + 2 d); nothing for an unpaid, retrying or
// deleting entry; a pending token always needs a new delivery.
func TestVMStorageTokenExpiryAndRenewal(t *testing.T) {
	const now = int64(1_800_000_000)
	if got := storageTokenExpiry(now+3600, now); got != now+3600+86400 {
		t.Fatalf("short paid: %d", got-now)
	}
	if got := storageTokenExpiry(now+30*86400, now); got != now+7*86400 {
		t.Fatalf("long paid: %d", got-now)
	}
	short, long := now+3600, now+30*86400
	for _, tc := range []struct {
		name string
		e    vmStorage
		pt   int64
		want bool
	}{
		{"no token", vmStorage{}, short, true},
		{"unpaid", vmStorage{}, now, false},
		{"retry wait", vmStorage{RetryAt: now + 1}, short, false},
		{"retry due", vmStorage{RetryAt: now}, short, true},
		{"deleting", vmStorage{State: vmStorageDeleting}, short, false},
		{"pending", vmStorage{TokenID: "t", ExpiresAt: now + 7*86400, PendingTokenID: "p"}, long, true},
		{"long: fresh", vmStorage{TokenID: "t", ExpiresAt: now + 2*86400}, long, false},
		{"long: renew", vmStorage{TokenID: "t", ExpiresAt: now + 2*86400 - 1}, long, true},
		{"short: fresh", vmStorage{TokenID: "t", ExpiresAt: short + 43200}, short, false},
		{"short: renew", vmStorage{TokenID: "t", ExpiresAt: short + 43199}, short, true},
	} {
		if got := storageNeedsTokenLocked(&tc.e, &vmRecord{PaidThrough: tc.pt}, now); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// Spec 4.3: the first token goes out after the authorize's 200, minted for
// this VM's folder only, and lands in slot 6 as the shared body shape.
func TestVMStorageAuthorizeDeliversTheFirstToken(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	pt := st.now.Unix() + 3600
	if code, doc := st.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/authorize", map[string]any{"paid_through": pt, "generation": 1}); code != 200 {
		t.Fatalf("authorize: %d %v", code, doc)
	}
	waitFor(t, "the first delivery", func() bool { e := st.entry(id); return e != nil && e.State == vmStorageAttached })
	st.storageIdle(t)
	e := st.entry(id)
	exp := pt + 86400
	if e.Seq != 1 || e.ExpiresAt != exp || e.PendingTokenID != "" || e.PrevTokenID != "" || e.RetryAt != 0 {
		t.Fatalf("entry %+v", e)
	}
	tok := st.api.token(e.TokenID)
	if tok == nil || tok.Name != "cvm-"+id+"-1800000000" || tok.Bucket != hippiusTestBucket || tok.Prefix != "vm/"+id+"/" ||
		len(tok.IPs) != 1 || tok.IPs[0] != "203.0.113.9" {
		t.Fatalf("token %+v", tok)
	}
	if ts, err := time.Parse(time.RFC3339, tok.ExpiresAt); err != nil || ts.Unix() != exp {
		t.Fatalf("token expires_at %q", tok.ExpiresAt)
	}
	st.wantBody(t, id, 1, 1, exp)
	// The view shows kind and state, nothing else of the folder.
	_, doc := st.call(t, "operator-key", "GET", "/v1/broker/vms/"+id, nil)
	if lbl, _ := doc["storage"].(map[string]any); len(lbl) != 2 || lbl["state"] != "attached" {
		t.Fatalf("view label %v", doc["storage"])
	}
	// A second authorize with the token still fresh mints nothing.
	st.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/authorize", map[string]any{"paid_through": pt + 60, "generation": 1})
	st.storageIdle(t)
	if n := st.api.minted(); n != 1 {
		t.Fatalf("%d mints", n)
	}
}

// Spec 4.1 step 4: a host write that fails revokes the new token, keeps the
// old fields, and retries after 10 min with a new seq.
func TestVMStorageHostWriteFailureRevokesTheNewToken(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+3600, "")
	st.exec.mu.Lock()
	st.exec.failStorage = true
	st.exec.mu.Unlock()
	s := st.b.vms
	if err := s.storageEnsure(context.Background(), id, vmStorageByAuthorize); err == nil {
		t.Fatal("a refused host write passed")
	}
	if st.api.minted() != 1 || len(st.api.active("cvm-"+id+"-")) != 0 {
		t.Fatalf("minted %d, active %v", st.api.minted(), st.api.active("cvm-"+id+"-"))
	}
	e := st.entry(id)
	if e.TokenID != "" || e.PendingTokenID != "" || e.Seq != 1 || e.State != vmStorageAttaching || e.RetryAt != st.now.Unix()+600 {
		t.Fatalf("entry after the failure %+v", e)
	}
	if err := s.storageEnsure(context.Background(), id, vmStorageByAuthorize); err != nil || st.api.minted() != 1 {
		t.Fatalf("minted again before RetryAt: %v, %d", err, st.api.minted())
	}
	st.exec.mu.Lock()
	st.exec.failStorage = false
	st.exec.mu.Unlock()
	st.now = st.now.Add(601 * time.Second)
	if err := s.storageEnsure(context.Background(), id, vmStorageByAuthorize); err != nil {
		t.Fatal(err)
	}
	e = st.entry(id)
	if e.Seq != 2 || e.State != vmStorageAttached || e.TokenID != st.api.active("cvm-" + id + "-")[0] {
		t.Fatalf("entry after the retry %+v", e)
	}
	st.wantBody(t, id, 2, 2, st.now.Unix()-601+3600+86400)
}

// Spec 4.1: a restart that finds a pending token revokes it before any new
// mint, and the seq is never reused.
func TestVMStorageRestartRevokesThePendingTokenFirst(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, storageConfig(t, dir, 50))
	st := loadStorageTest(t, cfg)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	const pending = "00000000-0000-4000-8000-999999999999"
	s := st.b.vms
	s.mu.Lock()
	e := s.st.entries[id]
	e.PendingTokenID, e.PendingExpiresAt, e.Seq = pending, st.now.Unix()+86400, 1
	if err := s.saveStorageLocked(); err != nil {
		t.Fatal(err)
	}
	s.mu.Unlock()

	st2 := loadStorageTest(t, cfg)
	st2.open(t)
	if e := st2.entry(id); e == nil || e.PendingTokenID != pending || e.Seq != 1 {
		t.Fatalf("reloaded entry %+v", e)
	}
	st2.api.mu.Lock()
	st2.api.tokens = append(st2.api.tokens, &fakeHippiusToken{ID: pending, Name: "cvm-" + id + "-1", Status: "active"})
	st2.api.mu.Unlock()
	st2.runnable(id, st2.now.Unix()+3600, vmStateRunning)
	if err := st2.b.vms.storageEnsure(context.Background(), id, vmStorageByLoop); err != nil {
		t.Fatal(err)
	}
	if tok := st2.api.token(pending); tok.Status != "revoked" {
		t.Fatal("the pending token is still active")
	}
	e2 := st2.entry(id)
	if e2.Seq != 2 || e2.PendingTokenID != "" || e2.State != vmStorageAttached {
		t.Fatalf("entry %+v", e2)
	}
	if act := st2.api.active("cvm-" + id + "-"); len(act) != 1 || act[0] != e2.TokenID {
		t.Fatalf("active %v", act)
	}
}

// Spec 4.4: each delivery revokes the token two deliveries back.
func TestVMStorageThirdDeliveryRevokesTheFirst(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+30*86400, vmStateRunning)
	s := st.b.vms
	var toks []string
	for i := 0; i < 3; i++ {
		if i > 0 {
			st.now = st.now.Add(5*86400*time.Second + time.Second)
		}
		s.storageTick(context.Background())
		e := st.entry(id)
		if e.Seq != int64(i+1) {
			t.Fatalf("delivery %d: seq %d", i+1, e.Seq)
		}
		toks = append(toks, e.TokenID)
	}
	e := st.entry(id)
	if e.TokenID != toks[2] || e.PrevTokenID != toks[1] {
		t.Fatalf("entry %+v", e)
	}
	if st.api.token(toks[0]).Status != "revoked" || st.api.token(toks[1]).Status != "active" || st.api.token(toks[2]).Status != "active" {
		t.Fatal("want the first revoked, the last two live")
	}
	if n := len(st.exec.delivered(id)); n != 3 {
		t.Fatalf("%d deliveries", n)
	}
}

// Spec 4.1: the loop (or a revoke) never mints for a VM that is not starting
// or running; it alerts instead. An authorize does, for the start to come.
func TestVMStorageLoopRefusesAStoppedVM(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	alerts := st.alerts()
	st.runnable(id, st.now.Unix()+3600, vmStateStopped)
	s := st.b.vms
	if err := s.storageEnsure(context.Background(), id, vmStorageByLoop); !errors.Is(err, errStorageRefused) {
		t.Fatalf("loop mint for a stopped VM: %v", err)
	}
	if got := alerts(); len(got) != 1 || !strings.Contains(got[0], "refused") {
		t.Fatalf("alerts %q", got)
	}
	s.storageTick(context.Background())
	if n := st.api.minted(); n != 0 {
		t.Fatalf("%d mints for a stopped VM", n)
	}
	if err := s.storageEnsure(context.Background(), id, vmStorageByAuthorize); err != nil || st.api.minted() != 1 {
		t.Fatalf("authorize: %v, %d mints", err, st.api.minted())
	}
}

// Spec 4.5: delete step 4b marks the entry deleting and revokes every token
// inline; the loop empties the folder and drops the entry.
func TestVMStorageDeleteRevokesInlineAndTheLoopEmptiesTheFolder(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+3600, "")
	s := st.b.vms
	if err := s.storageEnsure(context.Background(), id, vmStorageByAuthorize); err != nil {
		t.Fatal(err)
	}
	st.s3.put(hippiusTestBucket, "vm/"+id+"/home/a", 10)
	st.s3.put(hippiusTestBucket, "vm/vm-aaaaaaaaaaaa/home/b", 5)
	if code, doc := st.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id}); code != 200 {
		t.Fatalf("delete: %d %v", code, doc)
	}
	e := st.entry(id)
	if e == nil || e.State != vmStorageDeleting || e.DeletingSince != st.now.Unix() {
		t.Fatalf("entry after the delete %+v", e)
	}
	if act := st.api.active("cvm-" + id + "-"); len(act) != 0 {
		t.Fatalf("tokens live after the delete: %v", act)
	}
	if got := st.s3.keys(hippiusTestBucket); len(got) != 2 {
		t.Fatalf("the delete emptied the folder inline: %v", got)
	}
	s.storageTick(context.Background())
	if st.entry(id) != nil {
		t.Fatal("entry kept after the teardown")
	}
	if got := st.s3.keys(hippiusTestBucket); len(got) != 1 || got[0] != "vm/vm-aaaaaaaaaaaa/home/b" {
		t.Fatalf("objects after the teardown %v", got)
	}
	if doc, err := readVMStorageDoc(filepath.Join(s.dir, vmStorageFile)); err != nil || len(doc) != 0 {
		t.Fatalf("vm-storage.json after the teardown: %v %v", doc, err)
	}
}

// Spec 4.1, a delete racing a delivery: the token minted for a VM deleted
// meanwhile is revoked and never written to the host.
func TestVMStorageDeleteDuringAMint(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+3600, "")
	st.api.mu.Lock()
	st.api.delay = 300 * time.Millisecond
	st.api.mu.Unlock()
	s := st.b.vms
	done := make(chan error, 1)
	go func() { done <- s.storageEnsure(context.Background(), id, vmStorageByAuthorize) }()
	waitFor(t, "the mint in flight", func() bool { return st.api.minted() == 1 })
	s.storageOnDelete(id)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := len(st.exec.delivered(id)); n != 0 {
		t.Fatalf("%d deliveries to a deleted VM", n)
	}
	if act := st.api.active("cvm-" + id + "-"); len(act) != 0 {
		t.Fatalf("live tokens %v", act)
	}
	if e := st.entry(id); e.State != vmStorageDeleting || e.Seq != 0 {
		t.Fatalf("entry %+v", e)
	}
}

// The same race with the token minted after the delete's sweep: only the
// check after the mint can revoke it.
func TestVMStorageDeleteBeforeTheMintLands(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+3600, "")
	st.api.mu.Lock()
	st.api.held, st.api.hold = make(chan struct{}), make(chan struct{})
	st.api.mu.Unlock()
	s := st.b.vms
	done := make(chan error, 1)
	go func() { done <- s.storageEnsure(context.Background(), id, vmStorageByAuthorize) }()
	<-st.api.held
	s.storageOnDelete(id) // its sweep lists nothing yet
	close(st.api.hold)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if st.api.minted() != 1 || len(st.api.active("cvm-"+id+"-")) != 0 || len(st.exec.delivered(id)) != 0 {
		t.Fatalf("minted %d, active %v, delivered %d", st.api.minted(), st.api.active("cvm-"+id+"-"), len(st.exec.delivered(id)))
	}
}

// A create whose answer was lost may still have minted: the sweep revokes
// what no entry field names.
func TestVMStorageLostMintIsSwept(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+3600, "")
	st.api.mu.Lock()
	st.api.lostCreates = 1
	st.api.mu.Unlock()
	if err := st.b.vms.storageEnsure(context.Background(), id, vmStorageByAuthorize); err == nil {
		t.Fatal("a lost mint passed")
	}
	if st.api.minted() != 1 || len(st.api.active("cvm-"+id+"-")) != 0 {
		t.Fatalf("minted %d, active %v", st.api.minted(), st.api.active("cvm-"+id+"-"))
	}
}

// Spec 4.2: a claim with no pool VM of the ordered disk takes a boot-disk
// pool VM; the record and answer carry the ordered size; the token goes
// out after the 201.
func TestVMStorageClaimFallsBackToABootDiskPoolVM(t *testing.T) {
	dir := t.TempDir()
	c := poolConfig(t, dir, 1)
	c.VMPoolClaims = true
	for i := range c.VMHosts {
		c.VMHosts[i].MaxDiskGiB = 50
	}
	c.Hippius = &hippiusConfig{HotkeySS58: hippiusTestHotkey, SignerSocket: "/run/hippius-signer/sign.sock"}
	ct := loadClaimTest(t, writeConfig(t, c), dir)
	st := attachStorage(t, ct.vmTestBroker)
	id := ct.fill(t, 1)[0]

	if code, doc := ct.claim(t, map[string]any{"disk_gib": 100}); code != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("switch off: %d %v", code, doc)
	}
	st.open(t)
	code, doc := ct.claim(t, map[string]any{"disk_gib": 100, "request_id": "req-2"})
	if code != 201 || doc["id"] != id || doc["disk_gib"] != float64(100) {
		t.Fatalf("claim: %d %v", code, doc)
	}
	if rec := ct.vm(id); rec.DiskGiB != 100 || rec.Account != "acct-1" {
		t.Fatalf("record disk %d account %s", rec.DiskGiB, rec.Account)
	}
	waitFor(t, "the claim's delivery", func() bool { e := st.entry(id); return e != nil && e.State == vmStorageAttached })
	st.storageIdle(t)
	if e := st.entry(id); e.OrderedDiskGiB != 100 || e.Seq != 1 || st.api.minted() != 1 {
		t.Fatalf("entry %+v, %d mints", e, st.api.minted())
	}
	s := st.b.vms
	s.mu.Lock()
	_, _, disk, _ := s.hostUseLocked("vmh-b", "")
	s.mu.Unlock()
	if disk != 20 {
		t.Fatalf("vmh-b disk counted %d, want the boot disk", disk)
	}
}

// Spec 3.3: rotate under 2 days left, check the new key reaches a space,
// save, switch, and revoke the old key 60 s later.
func TestVMStorageMasterRotation(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	s := st.b.vms
	old := hippiusTestCred()
	old.ExpiresAt = st.now.Unix() + 86400
	s.st.client.setMaster(old)
	s.storageMaster(context.Background())
	mk := s.st.client.masterKey()
	if mk.TokenID == old.TokenID || mk.RetireTokenID != old.TokenID || mk.RetireAfter != st.now.Unix()+60 || mk.ExpiresAt != st.now.Unix()+7*86400 {
		t.Fatalf("after the mint %+v", mk)
	}
	if saved, err := loadHippiusCredential(s.st.masterPath); err != nil || saved != *mk {
		t.Fatalf("saved %v", err)
	}
	st.now = st.now.Add(59 * time.Second)
	s.storageMaster(context.Background())
	if len(st.api.masterGone) != 0 {
		t.Fatal("the old key was revoked under 60 s")
	}
	st.now = st.now.Add(time.Second)
	s.storageMaster(context.Background())
	if len(st.api.masterGone) != 1 || st.api.masterGone[0] != old.TokenID {
		t.Fatalf("revoked %v", st.api.masterGone)
	}
	if saved, _ := loadHippiusCredential(s.st.masterPath); saved.RetireTokenID != "" || s.st.client.masterKey().RetireTokenID != "" {
		t.Fatal("retire fields kept")
	}
	if len(st.api.masters) != 1 {
		t.Fatalf("%d mints", len(st.api.masters))
	}
}

func TestVMStorageMasterRotationKeepsTheOldKeyOnAFailedCheck(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	alerts := st.alerts()
	s := st.b.vms
	old := hippiusTestCred()
	old.ExpiresAt = st.now.Unix() + 3600
	s.st.client.setMaster(old)
	s.st.buckets.Buckets[0].Name = "cathedral-vm-gone1" // HEAD answers 404
	s.storageMaster(context.Background())
	if mk := s.st.client.masterKey(); mk.TokenID != old.TokenID {
		t.Fatal("switched to a key that never reached the space")
	}
	if len(st.api.masters) != 1 || len(st.api.masterGone) != 1 || st.api.masterGone[0] != st.api.masters[0] {
		t.Fatalf("the unchecked key was not revoked: minted %v revoked %v", st.api.masters, st.api.masterGone)
	}
	// The failed try backs off (paid calls, spec 3.1): none for 10 min.
	s.storageMaster(context.Background())
	st.now = st.now.Add(10*time.Minute - time.Second)
	s.storageMaster(context.Background())
	if len(st.api.masters) != 1 {
		t.Fatalf("a mint inside the backoff: %v", st.api.masters)
	}
	st.now = st.now.Add(time.Second)
	st.api.failMints = 1
	s.storageMaster(context.Background())
	if got := alerts(); len(got) != 1 || !strings.Contains(got[0], "under a day") {
		t.Fatalf("alerts %q", got)
	}
}

// Spec 5: the signer's count alerts at 80% and at the cap; the cap and an
// unreachable signer shut the gate.
func TestVMStorageSignerStatusAlertsAndGate(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	alerts := st.alerts()
	s := st.b.vms
	set := func(n int) {
		st.signer.mu.Lock()
		st.signer.stat = hippiusSignerStatus{Hotkey: hippiusTestHotkey, Receiver: hippiusReceiver, Day: "2027-01-15", PaidCallsToday: n, Cap: 500}
		st.signer.mu.Unlock()
		s.storageSignerStatus(context.Background())
	}
	gate := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		ok, _ := s.storageGateLocked()
		return ok
	}
	set(399)
	if len(alerts()) != 0 || !gate() {
		t.Fatal("under 80%")
	}
	set(400)
	if got := alerts(); len(got) != 1 || !strings.Contains(got[0], "400 of its 500") || !gate() {
		t.Fatalf("80%%: %q", got)
	}
	set(500)
	if got := alerts(); len(got) != 2 || !strings.Contains(got[1], "daily cap") || gate() {
		t.Fatalf("cap: %q", got)
	}
	st.signer.mu.Lock()
	st.signer.statusErr = errHippiusSignerDown
	st.signer.mu.Unlock()
	s.storageSignerStatus(context.Background())
	if gate() {
		t.Fatal("gate open with the signer down")
	}
}

// Spec 6: under the floor the gate shuts, Core and ops hear once a day.
func TestVMStorageBalanceFloor(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	alerts := st.alerts()
	st.api.balance = "0.50"
	s := st.b.vms
	s.storageBalance(context.Background(), true)
	s.storageBalance(context.Background(), true)
	want := "The Hippius balance is under its floor: new disk-short VMs are sold out until a top-up." // no figures in a group chat
	if p := st.postsNow(); len(p) != 1 || p[0] != "core-chat: "+want {
		t.Fatalf("posts %q", p)
	}
	if a := alerts(); len(a) != 1 || a[0] != want {
		t.Fatalf("alerts %q", a)
	}
	s.mu.Lock()
	ok, _ := s.storageGateLocked()
	s.mu.Unlock()
	if ok {
		t.Fatal("gate open under the floor")
	}
}

// Spec 8: Hippius down at authorize: the 200 stands, RetryAt is set, and a
// start right after never answers vm_busy, even with a mint in flight.
func TestVMStorageHippiusDownAtAuthorize(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.api.mu.Lock()
	st.api.down = true
	st.api.mu.Unlock()
	pt := st.now.Unix() + 3600
	if code, doc := st.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/authorize", map[string]any{"paid_through": pt, "generation": 1}); code != 200 {
		t.Fatalf("authorize: %d %v", code, doc)
	}
	waitFor(t, "the retry mark", func() bool { e := st.entry(id); return e.RetryAt == st.now.Unix()+600 })
	st.storageIdle(t)
	if e := st.entry(id); e.TokenID != "" || e.State != vmStorageAttaching {
		t.Fatalf("entry %+v", e)
	}

	// Up again, with the next mint held: a start in the meantime goes through.
	st.api.mu.Lock()
	st.api.down = false
	st.api.held, st.api.hold = make(chan struct{}), make(chan struct{})
	st.api.mu.Unlock()
	st.now = st.now.Add(601 * time.Second)
	done := make(chan error, 1)
	go func() { done <- st.b.vms.storageEnsure(context.Background(), id, vmStorageByAuthorize) }()
	<-st.api.held
	if code, doc := st.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/start", map[string]any{"generation": 1}); code == 409 && vmErrCode(doc) == "vm_busy" {
		t.Fatalf("start during a mint: %d %v", code, doc)
	}
	close(st.api.hold)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if e := st.entry(id); e.State != vmStorageAttached {
		t.Fatalf("entry %+v", e)
	}
}

// Spec 4.5 and 8: Hippius down at delete: the delete answers 200 and the
// entry is deleting; after a restart the loop revokes and empties.
func TestVMStorageDeleteWhileHippiusDownThenRestart(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, storageConfig(t, dir, 50))
	st := loadStorageTest(t, cfg)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+3600, "")
	if err := st.b.vms.storageEnsure(context.Background(), id, vmStorageByAuthorize); err != nil {
		t.Fatal(err)
	}
	tok := st.entry(id).TokenID
	st.api.mu.Lock()
	st.api.down = true
	st.api.mu.Unlock()
	if code, doc := st.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id}); code != 200 {
		t.Fatalf("delete: %d %v", code, doc)
	}
	if e := st.entry(id); e.State != vmStorageDeleting || st.api.token(tok).Status != "active" {
		t.Fatalf("entry %+v", e)
	}

	st2 := loadStorageTest(t, cfg)
	st2.open(t)
	if e := st2.entry(id); e == nil || e.State != vmStorageDeleting {
		t.Fatalf("reloaded %+v", e)
	}
	st2.api.mu.Lock()
	st2.api.tokens = append(st2.api.tokens, &fakeHippiusToken{ID: tok, Name: "cvm-" + id + "-1800000000", Status: "active"})
	st2.api.mu.Unlock()
	st2.s3.put(hippiusTestBucket, "vm/"+id+"/x", 3)
	st2.b.vms.storageTick(context.Background())
	if st2.entry(id) != nil || st2.api.token(tok).Status != "revoked" || len(st2.s3.keys(hippiusTestBucket)) != 0 {
		t.Fatalf("after the restart's tick: entry %+v, keys %v", st2.entry(id), st2.s3.keys(hippiusTestBucket))
	}
}

// Spec 4.2: the claim takes the storage pick only when a local VM would not
// place at full size; a claim that moves on leaves no entry behind.
func TestVMStorageClaimFallbackOnlyWhenLocalFails(t *testing.T) {
	newCT := func(disk int) (*claimTest, *storageTest, string) {
		dir := t.TempDir()
		c := poolConfig(t, dir, 1)
		c.VMPoolClaims = true
		for i := range c.VMHosts {
			c.VMHosts[i].MaxDiskGiB = disk
		}
		c.Hippius = &hippiusConfig{HotkeySS58: hippiusTestHotkey, SignerSocket: "/run/hippius-signer/sign.sock"}
		ct := loadClaimTest(t, writeConfig(t, c), dir)
		st := attachStorage(t, ct.vmTestBroker)
		id := ct.fill(t, 1)[0]
		st.open(t)
		return ct, st, id
	}
	// A local 100 GiB VM would place: the claim answers as today.
	ct, st, _ := newCT(200)
	if code, doc := ct.claim(t, map[string]any{"disk_gib": 100}); code != 409 || vmErrCode(doc) != "pool_empty" || len(st.b.vms.st.entries) != 0 {
		t.Fatalf("local fits: %d %v", code, doc)
	}
	// The pick's hand-over fails: the claim moves on and the entry goes.
	ct, st, id := newCT(50)
	ct.assign = func(string, int) ([]byte, int, bool) { return []byte(`{"error":"no_mailbox"}` + "\n"), 3, true }
	if code, doc := ct.claim(t, map[string]any{"disk_gib": 100}); code == 201 {
		t.Fatalf("claim passed: %v", doc)
	}
	if len(hostCalls(ct.host, "assign", id)) == 0 {
		t.Fatal("the storage pick never reached the hand-over; the test proves nothing")
	}
	if e := st.entry(id); e != nil && e.State != vmStorageDeleting {
		t.Fatalf("entry left %+v", e)
	}
	st.b.vms.storageTick(context.Background())
	if st.entry(id) != nil || st.api.minted() != 0 {
		t.Fatalf("after the tick: %+v, %d mints", st.entry(id), st.api.minted())
	}
}

// The signer's cap news lands in the broker's log (spec 3.1): warn and
// reached once a UTC day each, a refusal at most hourly; at the cap the gate
// shuts at once. The loaded client wires it.
func TestVMStorageSignerCapNoteAlertsInTheBrokerLog(t *testing.T) {
	tb := loadVMTestBroker(t, writeConfig(t, storageConfig(t, t.TempDir(), 50)))
	u, ok := tb.b.vms.st.client.signer.(unixHippiusSigner)
	if !ok || u.onCap == nil {
		t.Fatalf("the loaded signer client has no cap hook: %T", tb.b.vms.st.client.signer)
	}
	st := attachStorage(t, tb)
	st.open(t)
	alerts := st.alerts()
	u.onCap("warn", 400, 500) // as the socket client calls it: in a goroutine
	waitFor(t, "the 80% alert", func() bool { return len(alerts()) == 1 })
	s := st.b.vms
	gate := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		ok, _ := s.storageGateLocked()
		return ok
	}
	s.storageSignerCapNote("warn", 401, 500)
	if a := alerts(); len(a) != 1 || !strings.Contains(a[0], "400 of its 500") || !gate() {
		t.Fatalf("warn: %q", a)
	}
	s.storageSignerCapNote("reached", 500, 500)
	if a := alerts(); len(a) != 2 || !strings.Contains(a[1], "daily cap (500 of 500") || gate() {
		t.Fatalf("reached: %q", a)
	}
	s.storageSignerCapNote("refused", 0, 0)
	st.now = st.now.Add(59 * time.Minute)
	s.storageSignerCapNote("refused", 0, 0)
	if a := alerts(); len(a) != 3 || !strings.Contains(a[2], "refused a paid call") {
		t.Fatalf("refused twice within the hour: %q", a)
	}
	st.now = st.now.Add(time.Minute)
	s.storageSignerCapNote("refused", 0, 0)
	if a := alerts(); len(a) != 4 {
		t.Fatalf("refused an hour later: %q", a)
	}
}

// A refusal on a broker that never read the signer's status (a restart on a
// day already at the cap) still alerts and shuts the gate.
func TestVMStorageSignerCapRefusalAfterARestart(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	s := st.b.vms
	s.mu.Lock()
	s.st.signer = hippiusSignerStatus{}
	s.mu.Unlock()
	alerts := st.alerts()
	s.storageSignerCapNote("refused", 0, 0)
	s.mu.Lock()
	ok, _ := s.storageGateLocked()
	s.mu.Unlock()
	if a := alerts(); len(a) != 1 || ok {
		t.Fatalf("alerts %q, gate open %v", a, ok)
	}
}
