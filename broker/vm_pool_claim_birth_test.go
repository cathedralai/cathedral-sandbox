package main

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"time"
)

func birthPool(t *testing.T, dir string, count int, now time.Time) *claimTest {
	c := poolConfig(t, dir, count)
	c.VMReservationJournal, c.VMPoolClaims, c.VMPoolClaimBirth = true, true, true
	ct := loadClaimTest(t, writeConfig(t, c), dir)
	if !now.IsZero() {
		ct.now = now
	}
	return ct
}

func births(t *testing.T, dir, id string) []map[string]any {
	var out []map[string]any
	for _, m := range journalOf(t, dir, id) {
		if m["event"] == "reserved" {
			out = append(out, m)
		}
	}
	return out
}

func issues(t *testing.T, dir, id string) []map[string]any {
	var out []map[string]any
	for _, m := range journalOf(t, dir, id) {
		if m["event"] == "unresolved" {
			out = append(out, m)
		}
	}
	return out
}

func failClaimBirthOnce(ct *claimTest) {
	failed := false
	ct.b.vms.resv.write = func(f *os.File, b []byte) (int, error) {
		if !failed && bytes.Contains(b, []byte(`"source":"claim"`)) {
			failed = true
			return 0, errors.New("disk full")
		}
		return f.Write(b)
	}
}

func TestVMPoolClaimBirthConfig(t *testing.T) {
	base := func() config {
		c := poolConfig(t, t.TempDir(), 1)
		c.VMReservationJournal, c.VMPoolClaims, c.VMPoolClaimBirth = true, true, true
		return c
	}
	if _, err := loadBroker(writeConfig(t, base())); err != nil {
		t.Fatal(err)
	}
	c := base()
	c.VMPoolClaimBirth = false
	mustNotLoad(t, c, "needs vm_pool_claim_birth")
	c = base()
	c.VMPoolClaims = false
	mustNotLoad(t, c, "vm_pool_claim_birth needs vm_pool_claims")
	c = base()
	c.VMReservationJournal = false
	mustNotLoad(t, c, "vm_pool_claim_birth needs vm_reservation_journal")
	c = base()
	c.VMReservationJournal, c.VMPoolClaimBirth = false, false
	if _, err := loadBroker(writeConfig(t, c)); err != nil {
		t.Fatal(err)
	}
}

func TestVMPoolClaimBirthWrittenOnce(t *testing.T) {
	dir := t.TempDir()
	ct := birthPool(t, dir, 2, time.Time{})
	ids := ct.fill(t, 2)
	st, doc := ct.claim(t, nil)
	if st != 201 {
		t.Fatalf("claim status = %d, want 201", st)
	}
	id := ids[0]
	if doc["id"] != id {
		t.Fatalf("claim id = %v, want %s", doc["id"], id)
	}
	b := births(t, dir, id)
	if len(b) != 1 {
		t.Fatalf("births = %d, want 1", len(b))
	}
	if b[0]["source"] != "claim" {
		t.Errorf("source = %v, want claim", b[0]["source"])
	}
	if b[0]["account"] != "acct-1" {
		t.Errorf("account = %v, want acct-1", b[0]["account"])
	}
	if b[0]["host"] != "vmh-b" {
		t.Errorf("host = %v, want vmh-b", b[0]["host"])
	}
	if b[0]["request_id_sha256"] != resvSHA("req-1") {
		t.Errorf("request_id_sha256 = %v, want %s", b[0]["request_id_sha256"], resvSHA("req-1"))
	}
	if b[0]["created_at"] != float64(ct.vm(id).CreatedAt) {
		t.Errorf("created_at = %v, want %d", b[0]["created_at"], ct.vm(id).CreatedAt)
	}
	var claimAt float64
	for _, l := range poolLines(t, dir, id) {
		if l["event"] == "claim" {
			claimAt = l["at"].(float64)
		}
	}
	if b[0]["effective_at"] != claimAt {
		t.Errorf("effective_at = %v, want %v", b[0]["effective_at"], claimAt)
	}
	if len(journalOf(t, dir, "")) != 1 {
		t.Fatalf("journal lines = %d, want 1", len(journalOf(t, dir, "")))
	}
	ct.now = ct.now.Add(time.Minute)
	st, _ = ct.claim(t, nil)
	if st != 200 {
		t.Fatalf("replay status = %d, want 200", st)
	}
	if len(births(t, dir, id)) != 1 {
		t.Fatalf("births after replay = %d, want 1", len(births(t, dir, id)))
	}
	if len(journalOf(t, dir, "")) != 1 {
		t.Fatalf("journal lines after replay = %d, want 1", len(journalOf(t, dir, "")))
	}
	re := birthPool(t, dir, 2, ct.now.Add(time.Hour))
	re = birthPool(t, dir, 2, ct.now.Add(time.Hour))
	if len(journalOf(t, dir, "")) != 1 {
		t.Fatalf("journal lines after reload = %d, want 1", len(journalOf(t, dir, "")))
	}
	if !re.b.vms.resvRecovered() {
		t.Error("resvRecovered = false, want true")
	}
	if err := vmsFileOldShape(dir); err != nil {
		t.Fatal(err)
	}
	if re.vm(id).Account != "acct-1" {
		t.Errorf("account = %q, want acct-1", re.vm(id).Account)
	}
	st, _ = re.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id})
	if st != 200 {
		t.Fatalf("delete status = %d, want 200", st)
	}
	var events []string
	for _, m := range journalOf(t, dir, id) {
		events = append(events, m["event"].(string))
	}
	if len(events) != 3 || events[0] != "reserved" || events[1] != "delete_observed" || events[2] != "released" {
		t.Fatalf("events = %v, want [reserved delete_observed released]", events)
	}
}

func TestVMPoolClaimBirthSettingOffWritesNothing(t *testing.T) {
	dir := t.TempDir()
	ct := birthPool(t, dir, 1, time.Time{})
	id := ct.fill(t, 1)[0]
	ct.b.vms.mu.Lock()
	ct.b.vms.poolClaimBirth = false
	ct.b.vms.mu.Unlock()
	st, _ := ct.claim(t, nil)
	if st != 201 {
		t.Fatalf("claim status = %d, want 201", st)
	}
	if len(journalOf(t, dir, "")) != 0 {
		t.Fatalf("journal lines = %d, want 0", len(journalOf(t, dir, "")))
	}
	if ct.vm(id).Account != "acct-1" {
		t.Errorf("account = %q, want acct-1", ct.vm(id).Account)
	}
}

func TestVMPoolClaimBirthCrashBeforeBirth(t *testing.T) {
	setup := func(t *testing.T) (string, *claimTest, []string, string) {
		dir := t.TempDir()
		ct := birthPool(t, dir, 2, time.Time{})
		ids := ct.fill(t, 2)
		id := ids[0]
		failClaimBirthOnce(ct)
		st, doc := ct.claim(t, nil)
		if st != 500 {
			t.Fatalf("claim status = %d, want 500", st)
		}
		if vmErrCode(doc) != "state_not_saved" {
			t.Fatalf("error code = %q, want state_not_saved", vmErrCode(doc))
		}
		if claimLines(t, dir, id) != 1 {
			t.Fatalf("claim lines = %d, want 1", claimLines(t, dir, id))
		}
		if len(births(t, dir, id)) != 0 {
			t.Fatalf("births = %d, want 0", len(births(t, dir, id)))
		}
		if ct.rec(id).State != vmPoolSigned {
			t.Fatalf("state = %s, want %s", ct.rec(id).State, vmPoolSigned)
		}
		if diskVMs(t, dir)[id].Account != "pool:vmh-b" {
			t.Fatalf("disk account = %q, want pool:vmh-b", diskVMs(t, dir)[id].Account)
		}
		crash := t.TempDir()
		if err := copyStateDir(dir, crash); err != nil {
			t.Fatal(err)
		}
		re := birthPool(t, crash, 2, ct.now.Add(time.Minute))
		if len(issues(t, crash, id)) != 0 {
			t.Fatalf("issues = %d, want 0", len(issues(t, crash, id)))
		}
		if len(births(t, crash, id)) != 0 {
			t.Fatalf("births = %d, want 0", len(births(t, crash, id)))
		}
		return crash, re, ids, id
	}
	check := func(t *testing.T, crash string, re *claimTest, ids []string, id string) {
		if len(births(t, crash, id)) != 1 {
			t.Fatalf("births = %d, want 1", len(births(t, crash, id)))
		}
		if births(t, crash, id)[0]["account"] != "acct-1" {
			t.Errorf("account = %v, want acct-1", births(t, crash, id)[0]["account"])
		}
		if len(issues(t, crash, id)) != 0 {
			t.Fatalf("issues = %d, want 0", len(issues(t, crash, id)))
		}
		if re.rec(id).State != vmPoolClaimed {
			t.Fatalf("state = %s, want %s", re.rec(id).State, vmPoolClaimed)
		}
		if diskVMs(t, crash)[id].Account != "acct-1" {
			t.Fatalf("disk account = %q, want acct-1", diskVMs(t, crash)[id].Account)
		}
		if re.rec(ids[1]).State != vmPoolReady {
			t.Fatalf("other state = %s, want %s", re.rec(ids[1]).State, vmPoolReady)
		}
		birthPool(t, crash, 2, re.now.Add(time.Hour))
		if len(journalOf(t, crash, "")) != 1 {
			t.Fatalf("journal lines = %d, want 1", len(journalOf(t, crash, "")))
		}
	}
	t.Run("repeat", func(t *testing.T) {
		crash, re, ids, id := setup(t)
		st, doc := re.claim(t, nil)
		if st != 201 {
			t.Fatalf("claim status = %d, want 201", st)
		}
		if doc["id"] != id {
			t.Fatalf("claim id = %v, want %s", doc["id"], id)
		}
		check(t, crash, re, ids, id)
	})
	t.Run("keeper", func(t *testing.T) {
		crash, re, ids, id := setup(t)
		re.pass(t)
		check(t, crash, re, ids, id)
	})
}

func TestVMPoolClaimBirthCrashAfterBirth(t *testing.T) {
	setup := func(t *testing.T) (string, *claimTest, []string, string) {
		dir := t.TempDir()
		ct := birthPool(t, dir, 2, time.Time{})
		ids := ct.fill(t, 2)
		id := ids[0]
		ct.failVMSSaveAfterClaimLine()
		st, doc := ct.claim(t, nil)
		if st != 500 {
			t.Fatalf("claim status = %d, want 500", st)
		}
		if vmErrCode(doc) != "state_not_saved" {
			t.Fatalf("error code = %q, want state_not_saved", vmErrCode(doc))
		}
		if len(births(t, dir, id)) != 1 {
			t.Fatalf("births = %d, want 1", len(births(t, dir, id)))
		}
		if diskVMs(t, dir)[id].Account != "pool:vmh-b" {
			t.Fatalf("disk account = %q, want pool:vmh-b", diskVMs(t, dir)[id].Account)
		}
		if ct.rec(id).State != vmPoolSigned {
			t.Fatalf("state = %s, want %s", ct.rec(id).State, vmPoolSigned)
		}
		ct.b.vms.resvReconcile()
		if len(journalOf(t, dir, "")) != 1 {
			t.Fatalf("journal lines after reconcile = %d, want 1", len(journalOf(t, dir, "")))
		}
		crash := t.TempDir()
		if err := copyStateDir(dir, crash); err != nil {
			t.Fatal(err)
		}
		re := birthPool(t, crash, 2, ct.now.Add(time.Minute))
		if len(journalOf(t, crash, "")) != 1 {
			t.Fatalf("journal lines = %d, want 1", len(journalOf(t, crash, "")))
		}
		if !re.b.vms.resvRecovered() {
			t.Error("resvRecovered = false, want true")
		}
		return crash, re, ids, id
	}
	check := func(t *testing.T, crash string, re *claimTest, ids []string, id string) {
		if len(births(t, crash, id)) != 1 {
			t.Fatalf("births = %d, want 1", len(births(t, crash, id)))
		}
		if len(journalOf(t, crash, "")) != 1 {
			t.Fatalf("journal lines = %d, want 1", len(journalOf(t, crash, "")))
		}
		if re.rec(id).State != vmPoolClaimed {
			t.Fatalf("state = %s, want %s", re.rec(id).State, vmPoolClaimed)
		}
		if diskVMs(t, crash)[id].Account != "acct-1" {
			t.Fatalf("disk account = %q, want acct-1", diskVMs(t, crash)[id].Account)
		}
		if diskVMs(t, crash)[id].RequestID != "req-1" {
			t.Fatalf("disk request id = %q, want req-1", diskVMs(t, crash)[id].RequestID)
		}
		birthPool(t, crash, 2, re.now.Add(time.Hour))
		if len(journalOf(t, crash, "")) != 1 {
			t.Fatalf("journal lines = %d, want 1", len(journalOf(t, crash, "")))
		}
	}
	t.Run("repeat", func(t *testing.T) {
		crash, re, ids, id := setup(t)
		st, doc := re.claim(t, nil)
		if st != 201 {
			t.Fatalf("claim status = %d, want 201", st)
		}
		if doc["id"] != id {
			t.Fatalf("claim id = %v, want %s", doc["id"], id)
		}
		check(t, crash, re, ids, id)
	})
	t.Run("keeper", func(t *testing.T) {
		crash, re, ids, id := setup(t)
		re.pass(t)
		check(t, crash, re, ids, id)
	})
}

func TestVMPoolClaimBirthPendingKeyOneFieldOff(t *testing.T) {
	dir := t.TempDir()
	ct := birthPool(t, dir, 1, time.Time{})
	id := ct.fill(t, 1)[0]
	ct.failVMSSaveAfterClaimLine()
	st, _ := ct.claim(t, nil)
	if st != 500 {
		t.Fatalf("claim status = %d, want 500", st)
	}
	s := ct.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	recOrig := *s.recs[id]
	prOrig := *s.poolRecs[id]
	claimOrig := *s.poolRecs[id].Claim
	poolOrig := s.pool[id]
	reset := func() {
		r := recOrig
		p := prOrig
		c := claimOrig
		p.Claim = &c
		s.recs[id] = &r
		s.poolRecs[id] = &p
		s.pool[id] = poolOrig
		s.poolClaimBirth = true
		delete(s.tombs, id)
	}
	pending := func() bool {
		ok, _ := s.poolHandOverPendingLocked(id)
		return ok
	}
	reset()
	if !pending() {
		t.Fatal("pending = false, want true")
	}
	cases := []struct {
		name  string
		apply func()
	}{
		{"setting off", func() { s.poolClaimBirth = false }},
		{"no pool record", func() { delete(s.poolRecs, id) }},
		{"pool record ready", func() { s.poolRecs[id].State = vmPoolReady }},
		{"pool record claimed", func() { s.poolRecs[id].State = vmPoolClaimed }},
		{"no saved claim", func() { s.poolRecs[id].Claim = nil }},
		{"customer account", func() { s.recs[id].Account = "acct-1" }},
		{"record on another host", func() { s.recs[id].Host = "vmh-a" }},
		{"pool record on another host", func() {
			s.poolRecs[id].Host = "vmh-a"
			s.recs[id].Account = "pool:vmh-a"
		}},
		{"pool_create on another host", func() {
			p := s.pool[id]
			l := *p.create
			l.Host = "vmh-a"
			p.create = &l
			s.pool[id] = p
		}},
		{"no pool_create line", func() {
			p := s.pool[id]
			p.create = nil
			s.pool[id] = p
		}},
		{"no claim line", func() {
			p := s.pool[id]
			p.claim = nil
			s.pool[id] = p
		}},
		{"claim line of another account", func() {
			p := s.pool[id]
			l := *p.claim
			l.Account = "acct-2"
			p.claim = &l
			s.pool[id] = p
		}},
		{"claim line of another assignment", func() {
			p := s.pool[id]
			l := *p.claim
			l.AssignmentSHA256 = resvSHA("other")
			p.claim = &l
			s.pool[id] = p
		}},
		{"tombstone", func() {
			s.tombs[id] = vmRunLine{VM: id, Account: "pool:vmh-b", Host: "vmh-b", DeletedAt: 1}
		}},
		{"no vms.json record", func() { delete(s.recs, id) }},
	}
	for _, tc := range cases {
		reset()
		tc.apply()
		if pending() {
			t.Errorf("%s: pending = true, want false", tc.name)
		}
	}
	reset()
}

func TestVMPoolClaimBirthForeignBirthIsNotSkipped(t *testing.T) {
	dir := t.TempDir()
	ct := birthPool(t, dir, 1, time.Time{})
	id := ct.fill(t, 1)[0]
	rec := ct.vm(id)
	_, _, err := ct.b.vms.resv.Append(resvReserved{
		resvEnvelope: resvEnvelope{
			VM:            id,
			Account:       "acct-2",
			AccountSource: "reserved",
			EffectiveAt:   rec.CreatedAt,
		},
		Host:            "vmh-b",
		VCPUs:           2,
		MemGiB:          4,
		DiskGiB:         20,
		CreatedAt:       rec.CreatedAt,
		RequestIDSHA256: resvSHA("other"),
		Source:          "create",
	})
	if err != nil {
		t.Fatal(err)
	}
	ct.failVMSSaveAfterClaimLine()
	st, _ := ct.claim(t, nil)
	if st != 500 {
		t.Fatalf("claim status = %d, want 500", st)
	}
	birthPool(t, dir, 1, ct.now.Add(time.Minute))
	found := false
	for _, m := range issues(t, dir, id) {
		if m["why"] == "identity_conflict" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no identity_conflict issue; journal = %v", journalOf(t, dir, id))
	}
}

// TestVMPoolClaimBirthNeedsTheJournal: with the journal not ready the claim is refused before any VM is spent.
func TestVMPoolClaimBirthNeedsTheJournal(t *testing.T) {
	dir := t.TempDir()
	ct := birthPool(t, dir, 1, time.Time{})
	id := ct.fill(t, 1)[0]
	ct.b.vms.mu.Lock()
	ct.b.vms.rl.recovered = false // startup recovery has not finished: creates are refused too
	ct.b.vms.mu.Unlock()
	st, doc := ct.claim(t, nil)
	if st != 503 || vmErrCode(doc) != "reservation_journal_unavailable" {
		t.Fatalf("claim = %d %s, want 503 reservation_journal_unavailable", st, vmErrCode(doc))
	}
	if ct.rec(id).State != vmPoolReady || len(ct.front.signed()) != 0 || claimLines(t, dir, id) != 0 {
		t.Fatalf("a refused claim spent the VM: state %s, %d signature(s), %d claim line(s)", ct.rec(id).State, len(ct.front.signed()), claimLines(t, dir, id))
	}
}

// TestVMPoolClaimBirthLockReleasedAndRechecked: the journal append runs with s.mu free, and what changed meanwhile is seen.
func TestVMPoolClaimBirthLockReleasedAndRechecked(t *testing.T) {
	// during runs inside the journal's write of the claim birth, i.e. inside the window.
	run := func(t *testing.T, during func(s *vmStore, id string)) (*claimTest, string, int, map[string]any, bool) {
		dir := t.TempDir()
		ct := birthPool(t, dir, 1, time.Time{})
		id := ct.fill(t, 1)[0]
		s := ct.b.vms
		free := false
		s.resv.write = func(f *os.File, b []byte) (int, error) {
			if bytes.Contains(b, []byte(`"source":"claim"`)) {
				if free = s.mu.TryLock(); free {
					during(s, id)
					s.mu.Unlock()
				}
			}
			return f.Write(b)
		}
		st, doc := ct.claim(t, nil)
		return ct, id, st, doc, free
	}
	t.Run("request id taken", func(t *testing.T) {
		ct, id, st, doc, free := run(t, func(s *vmStore, id string) {
			s.recs["vm-0000000000aa"] = &vmRecord{ID: "vm-0000000000aa", Account: "acct-1", Host: "vmh-a", SSHPort: 22000, VCPUs: 2, MemGiB: 4, DiskGiB: 20,
				DesiredState: vmStateStopped, CreatedAt: 1, RequestID: "req-1", RequestHash: "x"}
		})
		if !free {
			t.Fatal("s.mu was held during the journal append")
		}
		if st != 409 || vmErrCode(doc) != "request_id_in_use" {
			t.Fatalf("claim = %d %s, want 409 request_id_in_use", st, vmErrCode(doc))
		}
		if got := ct.recsWithRequest("req-1"); got != 1 {
			t.Fatalf("%d records hold req-1, want 1", got)
		}
		if ct.vm(id).Account != "pool:vmh-b" || ct.rec(id).State != vmPoolSigned {
			t.Fatalf("the pool VM moved on: account %s state %s", ct.vm(id).Account, ct.rec(id).State)
		}
	})
	t.Run("pool record changed", func(t *testing.T) {
		ct, id, st, doc, free := run(t, func(s *vmStore, id string) { s.poolRecs[id].State = vmPoolRetiring })
		if !free {
			t.Fatal("s.mu was held during the journal append")
		}
		if st != 500 || vmErrCode(doc) != "state_not_saved" {
			t.Fatalf("claim = %d %s, want 500 state_not_saved", st, vmErrCode(doc))
		}
		if ct.vm(id).Account != "pool:vmh-b" {
			t.Fatalf("account = %s, want pool:vmh-b", ct.vm(id).Account)
		}
	})
}

// PR 885 L1 (gate C8): the claim's birth is written, the vms.json save fails, and the same
// request id then comes as a create. The record still names the pool, so a scan of VM records
// alone sees no owner and the create would write a second birth.
func TestVMPoolClaimBirthThenCreateSameRequestWritesNoSecondBirth(t *testing.T) {
	dir := t.TempDir()
	ct := birthPool(t, dir, 2, time.Time{})
	id := ct.fill(t, 2)[0]
	ct.failVMSSaveAfterClaimLine()
	if st, _ := ct.claim(t, nil); st != 500 {
		t.Fatalf("claim status = %d, want 500", st)
	}
	if len(births(t, dir, id)) != 1 {
		t.Fatalf("births = %d, want 1", len(births(t, dir, id)))
	}
	st, doc := ct.createSameRequest(t)
	if st != 409 {
		t.Fatalf("create status = %d %v, want 409: a claim holds the request id", st, doc)
	}
	if n := len(journalOf(t, dir, "")); n != 1 {
		t.Fatalf("journal lines = %d, want 1 (no second birth)", n)
	}
	if got := ct.recsWithRequest("req-1"); got != 0 {
		t.Fatalf("%d records hold req-1, want 0", got)
	}
	// The claim's repeat still finishes the hand-over with the one birth.
	st, doc = ct.claim(t, nil)
	if st != 201 || doc["id"] != id {
		t.Fatalf("claim repeat = %d %v, want 201 %s", st, doc, id)
	}
	if len(births(t, dir, id)) != 1 || len(journalOf(t, dir, "")) != 1 {
		t.Fatalf("births = %d, journal lines = %d, want 1 and 1", len(births(t, dir, id)), len(journalOf(t, dir, "")))
	}
}
