package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// journalPool loads (or reloads, on the same dir) a pool of count VMs on vmh-b with vm_reservation_journal and vm_pool_claims as given.
// A zero now keeps the loader's clock.
func journalPool(t *testing.T, dir string, count int, journal, claims bool, now time.Time) *claimTest {
	c := poolConfig(t, dir, count)
	c.VMReservationJournal = journal
	c.VMPoolClaims = claims
	ct := loadClaimTest(t, writeConfig(t, c), dir)
	if !now.IsZero() {
		ct.now = now
	}
	return ct
}

// journalOf are the decoded journal lines of dir whose "vm" is id; id "" gives every line that names a vm.
func journalOf(t *testing.T, dir, id string) []map[string]any {
	var out []map[string]any
	for _, line := range resvLines(resvRead(t, dir)) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		vm, _ := m["vm"].(string)
		if vm != "" && (id == "" || vm == id) {
			out = append(out, m)
		}
	}
	return out
}

func TestVMPoolJournalConfig(t *testing.T) {
	c := poolConfig(t, t.TempDir(), 1)
	c.VMReservationJournal = true
	if _, err := loadBroker(writeConfig(t, c)); err != nil {
		t.Fatalf("loadBroker with vm_reservation_journal on: %v", err)
	}
	c.VMPoolClaims = true
	mustNotLoad(t, c, "vm_pool_claims is refused while vm_reservation_journal is on")
}

func TestVMPoolJournalLeavesPoolVMsAlone(t *testing.T) {
	dir := t.TempDir()
	ct := journalPool(t, dir, 2, true, false, time.Time{})
	ids := ct.fill(t, 2)

	before, err := os.ReadFile(filepath.Join(dir, "vms.json"))
	if err != nil {
		t.Fatal(err)
	}
	re := journalPool(t, dir, 2, true, false, ct.now)
	re = journalPool(t, dir, 2, true, false, ct.now)

	if lines := journalOf(t, dir, ""); len(lines) != 0 {
		t.Fatalf("journal has %d lines, want 0: %v", len(lines), lines)
	}
	if !re.b.vms.resvRecovered() {
		t.Fatal("resvRecovered() is false")
	}
	after, err := os.ReadFile(filepath.Join(dir, "vms.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("vms.json changed across reloads:\nbefore: %s\nafter:  %s", before, after)
	}
	for _, id := range ids {
		rec := re.rec(id)
		if rec == nil {
			t.Fatalf("pool VM %s missing after reload", id)
		}
		if rec.State != vmPoolReady {
			t.Fatalf("pool VM %s state = %q, want %q", id, rec.State, vmPoolReady)
		}
	}
	if err := vmsFileOldShape(dir); err != nil {
		t.Fatalf("vms.json has new keys: %v", err)
	}

	id := re.create(t, nil)["id"].(string)
	lines := journalOf(t, dir, id)
	if len(lines) != 1 {
		t.Fatalf("customer VM journal has %d lines, want 1: %v", len(lines), lines)
	}
	if lines[0]["event"] != "reserved" || lines[0]["source"] != "create" {
		t.Fatalf("customer VM journal line = %v, want event reserved source create", lines[0])
	}
	if got := len(journalOf(t, dir, "")); got != 1 {
		t.Fatalf("journal has %d lines, want 1", got)
	}
}

func TestVMPoolJournalRetireWritesNoLine(t *testing.T) {
	dir := t.TempDir()
	ct := journalPool(t, dir, 1, true, false, time.Time{})
	id := ct.fill(t, 1)[0]

	re := journalPool(t, dir, 0, true, false, ct.now)
	for i := 0; i < 3 && re.vm(id) != nil; i++ {
		re.pass(t)
	}
	if re.vm(id) != nil {
		t.Fatalf("pool VM %s still present after retires", id)
	}
	if re.rec(id) != nil {
		t.Fatalf("pool record %s still present", id)
	}
	re.b.vms.mu.Lock()
	_, ok := re.b.vms.tombs[id]
	if !ok {
		re.b.vms.mu.Unlock()
		t.Fatalf("tombstone for %s missing", id)
	}
	exempt := re.b.vms.resvPoolExemptLocked(id)
	re.b.vms.mu.Unlock()
	if !exempt {
		t.Fatal("resvPoolExemptLocked is false for retired pool VM")
	}
	if lines := journalOf(t, dir, id); len(lines) != 0 {
		t.Fatalf("journal has %d lines for %s, want 0: %v", len(lines), id, lines)
	}

	re2 := journalPool(t, dir, 0, true, false, ct.now)
	if lines := journalOf(t, dir, ""); len(lines) != 0 {
		t.Fatalf("journal has %d lines, want 0: %v", len(lines), lines)
	}
	if !re2.b.vms.resvRecovered() {
		t.Fatal("resvRecovered() is false after reload")
	}
}

func TestVMPoolJournalRecordKeyOneFieldOff(t *testing.T) {
	ct := journalPool(t, t.TempDir(), 1, true, false, time.Time{})
	id := ct.fill(t, 1)[0]
	s := ct.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()

	recOrig := *s.recs[id]
	prOrig := *s.poolRecs[id]
	poolOrig := s.pool[id]

	reset := func() {
		r := recOrig
		p := prOrig
		s.recs[id] = &r
		s.poolRecs[id] = &p
		s.pool[id] = poolOrig
	}

	reset()
	if !s.poolRecExemptLocked(id) || !s.resvPoolExemptLocked(id) {
		t.Fatal("baseline exemption is false")
	}

	cases := []struct {
		name  string
		apply func()
	}{
		{"no pool record", func() { delete(s.poolRecs, id) }},
		{"pool record claimed", func() { s.poolRecs[id].State = vmPoolClaimed }},
		{"pool record on another host", func() { s.poolRecs[id].Host = "vmh-a"; s.recs[id].Account = "pool:vmh-a" }},
		{"customer account", func() { s.recs[id].Account = "acct-1" }},
		{"pool account of another host", func() { s.recs[id].Account = "pool:vmh-a" }},
		{"no pool_create line", func() { delete(s.pool, id) }},
		{"pool_create on another host", func() {
			p := s.pool[id]
			l := *p.create
			l.Host = "vmh-a"
			p.create = &l
			s.pool[id] = p
		}},
		{"claim line", func() {
			p := s.pool[id]
			p.claim = &vmPoolLine{Event: "claim", VM: id, Host: "vmh-b", Account: "acct-1"}
			s.pool[id] = p
		}},
		{"record on another host", func() { s.recs[id].Host = "vmh-a" }},
	}
	for _, tc := range cases {
		reset()
		tc.apply()
		if s.poolRecExemptLocked(id) || s.resvPoolExemptLocked(id) {
			t.Errorf("%s: exemption still true", tc.name)
		}
	}
	reset()
}

func TestVMPoolJournalTombstoneKeyOneFieldOff(t *testing.T) {
	ct := journalPool(t, t.TempDir(), 1, true, false, time.Time{})
	id := ct.fill(t, 1)[0]
	s := ct.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()

	create := s.pool[id].create
	if create == nil {
		t.Fatal("pool_create line missing")
	}
	delete(s.recs, id)
	delete(s.poolRecs, id)

	reset := func() {
		s.tombs[id] = vmRunLine{VM: id, Account: "pool:vmh-b", Host: "vmh-b", DeletedAt: 1}
		s.pool[id] = vmPoolVM{create: create, retire: &vmPoolLine{Event: "pool_retire", VM: id, Host: "vmh-b", Reason: "over_target"}}
	}

	reset()
	if !s.poolTombExemptLocked(id) || !s.resvPoolExemptLocked(id) {
		t.Fatal("baseline exemption is false")
	}

	cases := []struct {
		name  string
		apply func()
	}{
		{"customer tombstone account", func() {
			t := s.tombs[id]
			t.Account = "acct-1"
			s.tombs[id] = t
		}},
		{"tombstone on another host", func() {
			t := s.tombs[id]
			t.Host = "vmh-a"
			t.Account = "pool:vmh-a"
			s.tombs[id] = t
		}},
		{"pool account of another host", func() {
			t := s.tombs[id]
			t.Account = "pool:vmh-a"
			s.tombs[id] = t
		}},
		{"no pool_create line", func() { delete(s.pool, id) }},
		{"no pool_retire line", func() {
			p := s.pool[id]
			p.retire = nil
			s.pool[id] = p
		}},
		{"claim line", func() {
			p := s.pool[id]
			p.claim = &vmPoolLine{Event: "claim", VM: id, Host: "vmh-b", Account: "acct-1"}
			s.pool[id] = p
		}},
	}
	for _, tc := range cases {
		reset()
		tc.apply()
		if s.poolTombExemptLocked(id) || s.resvPoolExemptLocked(id) {
			t.Errorf("%s: exemption still true", tc.name)
		}
	}

	reset()
	delete(s.tombs, id)
	if s.resvPoolExemptLocked(id) {
		t.Error("resvPoolExemptLocked true with no record and no tombstone")
	}

	reset()
	s.recs[id] = &vmRecord{ID: id, Account: "acct-1", Host: "vmh-b"}
	if s.resvPoolExemptLocked(id) {
		t.Error("resvPoolExemptLocked true with customer record beside pool tombstone")
	}
	delete(s.recs, id)

	delete(s.tombs, id)
}

func TestVMPoolJournalCustomerLookalikeIsHeld(t *testing.T) {
	dir := t.TempDir()
	ct := journalPool(t, dir, 1, true, false, time.Time{})
	id := ct.fill(t, 1)[0]

	ct.b.vms.mu.Lock()
	ct.b.vms.recs[id].Account = "acct-1"
	if err := ct.b.vms.saveLocked(); err != nil {
		ct.b.vms.mu.Unlock()
		t.Fatal(err)
	}
	ct.b.vms.mu.Unlock()

	journalPool(t, dir, 1, true, false, ct.now)

	lines := journalOf(t, dir, id)
	if len(lines) != 1 {
		t.Fatalf("journal has %d lines for %s, want 1: %v", len(lines), id, lines)
	}
	if lines[0]["event"] != "unresolved" || lines[0]["why"] != "birth_missing" {
		t.Fatalf("journal line = %v, want event unresolved why birth_missing", lines[0])
	}
}

func TestVMPoolJournalClaimedGetsNoMigrationBirth(t *testing.T) {
	dir := t.TempDir()
	ct := journalPool(t, dir, 2, false, true, time.Time{})
	ct.fill(t, 2)
	st, doc := ct.claim(t, nil)
	if st != 201 {
		t.Fatalf("claim status = %d, want 201", st)
	}
	claimed := doc["id"].(string)

	journalPool(t, dir, 2, true, false, ct.now)

	lines := journalOf(t, dir, "")
	if len(lines) == 0 {
		t.Fatal("journal is empty")
	}
	var unresolved int
	for _, line := range lines {
		vm, _ := line["vm"].(string)
		if vm != claimed {
			t.Fatalf("journal line for %s, want %s: %v", vm, claimed, line)
		}
		if line["event"] == "reserved" {
			t.Fatalf("journal has reserved event: %v", line)
		}
		if line["event"] == "unresolved" {
			if why, _ := line["why"].(string); why != "birth_missing" {
				t.Fatalf("unresolved why = %q, want birth_missing: %v", why, line)
			}
			unresolved++
		}
	}
	if unresolved != 1 {
		t.Fatalf("unresolved count = %d, want 1: %v", unresolved, lines)
	}
}

func TestVMPoolJournalNoPoolIsUnchanged(t *testing.T) {
	w := newWireBroker(t, true)
	st, doc := w.postCreate(t, "r1")
	if st != 201 {
		t.Fatalf("create status = %d, want 201", st)
	}
	id := doc["id"].(string)

	w.b.vms.mu.Lock()
	exempt := w.b.vms.resvPoolExemptLocked(id)
	w.b.vms.mu.Unlock()
	if exempt {
		t.Fatal("resvPoolExemptLocked true for customer VM with no pool")
	}

	st, _ = w.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id})
	if st != 200 {
		t.Fatalf("delete status = %d, want 200", st)
	}

	var events []string
	for _, line := range w.journal(t) {
		events = append(events, line["event"].(string))
	}
	want := []string{"reserved", "delete_observed", "released"}
	if len(events) != len(want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("events = %v, want %v", events, want)
		}
	}

	w.b.vms.mu.Lock()
	exempt = w.b.vms.resvPoolExemptLocked(id)
	w.b.vms.mu.Unlock()
	if exempt {
		t.Fatal("resvPoolExemptLocked true for customer tombstone")
	}

	for _, name := range []string{"vm-pool-state.json", "vm-pool.jsonl"} {
		if _, err := os.Stat(filepath.Join(w.dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s exists or stat failed: %v", name, err)
		}
	}
}
