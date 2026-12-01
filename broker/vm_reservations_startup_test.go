package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------- helpers

// recoverTwice loads the broker again with the journal on, twice, and fails if
// the second load changed the journal or vms.json: every row is written once.
func (w *wireBroker) recoverTwice(t *testing.T) *wireBroker {
	t.Helper()
	w = w.reload(t, true)
	journal, vms := w.read(t, vmResvFile), w.read(t, vmsFile)
	w = w.reload(t, true)
	if got := w.read(t, vmResvFile); got != journal {
		t.Fatalf("the second load wrote lines:\n%s", strings.TrimPrefix(got, journal))
	}
	if got := w.read(t, vmsFile); got != vms {
		t.Fatalf("the second load changed %s:\n%s\nwas\n%s", vmsFile, got, vms)
	}
	if w.host.count() != 0 {
		t.Fatal("a load called the host")
	}
	return w
}

func (w *wireBroker) markers(t *testing.T) int {
	n := 0
	for _, l := range resvLines(resvRead(t, w.dir)) {
		if strings.Contains(l, `"kind":"migration_done"`) {
			n++
		}
	}
	return n
}

// blockSaves makes every vms.json save fail (its temp file path is a directory)
// until the returned func runs; it works across a reload, unlike saveHook.
func (w *wireBroker) blockSaves(t *testing.T) func() {
	tmp := filepath.Join(w.dir, vmsFile+".tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	return func() { os.Remove(tmp) }
}

func (w *wireBroker) issue(t *testing.T, why string) map[string]any {
	t.Helper()
	for _, m := range w.journal(t) {
		if m["why"] == why {
			return m
		}
	}
	t.Fatalf("no %s issue in %v", why, w.kinds(t))
	return nil
}

func refuseAll(w *wireBroker) { refuseCreates(w, nil) }
func unknownAll(w *wireBroker) {
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "create" {
			return nil, 0, errors.New("ssh timeout")
		}
		return okAnswer(args)
	})
}

func failTombstones(w *wireBroker) {
	w.b.vms.appendHook = func(name string, line []byte) error {
		if name == vmRunsFile && strings.Contains(string(line), "deleted_at") {
			return errors.New("disk full")
		}
		return nil
	}
}

const vm1 = "vm-000000000001"

// ---------------------------------------------------------------- crash points (plan section 3)

func TestVMResvStartupCrashPoints(t *testing.T) {
	cases := []struct {
		name  string
		crash func(t *testing.T, w *wireBroker)
		want  []string
		rec   bool // the record is still in vms.json after recovery
		after func(t *testing.T, w *wireBroker)
	}{
		{"c2 saved, no reserved: D2", func(t *testing.T, w *wireBroker) {
			w.failLines(func(string) bool { return true }, 0)
			w.failNthSave(2)
			w.postCreate(t, "r1")
		}, []string{"unresolved:birth_missing"}, true, func(t *testing.T, w *wireBroker) {
			if st, doc := w.postCreate(t, "r1"); st != 409 || vmErrCode(doc) != "vm_create_unresolved" {
				t.Fatalf("replay: %d %v", st, doc)
			}
		}},
		{"c3 reserved, no answer recorded: C", func(t *testing.T, w *wireBroker) {
			unknownAll(w)
			w.failLines(lineHas(`"event":"unresolved"`), 0)
			w.postCreate(t, "r1")
		}, []string{"reserved", "unresolved:create_outcome_unknown"}, true, func(t *testing.T, w *wireBroker) {
			if st, doc := w.postCreate(t, "r1"); st != 409 || vmErrCode(doc) != "vm_create_unresolved" {
				t.Fatalf("replay: %d %v", st, doc)
			}
		}},
		{"c4 host created, final save lost: C", func(t *testing.T, w *wireBroker) {
			w.failNthSave(2)
			w.postCreate(t, "r1")
		}, []string{"reserved", "unresolved:create_outcome_unknown"}, true, nil},
		{"c5 stopped saved: B", func(t *testing.T, w *wireBroker) {
			w.postCreate(t, "r1")
		}, []string{"reserved"}, true, nil},
		{"c6 refused, no released: C", func(t *testing.T, w *wireBroker) {
			refuseAll(w)
			w.failLines(lineHas(`"event":"released"`), 0)
			w.postCreate(t, "r1")
		}, []string{"reserved", "unresolved:create_outcome_unknown"}, true, nil},
		{"c7 create_refused durable, record saved: E", func(t *testing.T, w *wireBroker) {
			refuseAll(w)
			w.failNthSave(2)
			w.postCreate(t, "r1")
		}, []string{"reserved", "released:create_refused/live"}, false, nil},
		{"c8 abort, birth landed, removal not saved: C", func(t *testing.T, w *wireBroker) {
			w.b.vms.resv.closeFile = func(f *os.File) error { f.Close(); return errors.New("injected close failure") }
			w.failNthSave(2)
			w.postCreate(t, "r1")
		}, []string{"reserved", "unresolved:create_outcome_unknown"}, true, nil},
		{"c9 abort, removal saved, birth landed: H", func(t *testing.T, w *wireBroker) {
			w.b.vms.resv.closeFile = func(f *os.File) error { f.Close(); return errors.New("injected close failure") }
			w.postCreate(t, "r1")
		}, []string{"reserved", "unresolved:no_terminal_evidence"}, false, nil},
		{"d3 observed, no tombstone: B2", func(t *testing.T, w *wireBroker) {
			w.create(t, nil)
			failTombstones(w)
			w.del(t, vm1)
		}, []string{"reserved", "delete_observed", "unresolved:delete_incomplete"}, true, nil},
		{"d4 tombstone, no released: F", func(t *testing.T, w *wireBroker) {
			w.create(t, nil)
			w.failLines(lineHas(`"event":"released"`), 1)
			w.del(t, vm1)
		}, []string{"reserved", "delete_observed", "released:deleted/repair"}, false, nil},
		{"d5 released, record present: E", func(t *testing.T, w *wireBroker) {
			w.create(t, nil)
			w.failNthSave(1)
			w.del(t, vm1)
		}, []string{"reserved", "delete_observed", "released:deleted/live"}, false, nil},
		{"release durable, its resolution lost: the issue pass closes it", func(t *testing.T, w *wireBroker) {
			unknownAll(w)
			w.postCreate(t, "r1")
			w.answer(okAnswer)
			w.failLines(lineHas(`"event":"resolved"`), 1)
			w.del(t, vm1)
		}, []string{"reserved", "unresolved:create_outcome_unknown", "delete_observed", "released:deleted/live", "resolved:deleted"}, false, nil},
		{"d6 record removed: terminal", func(t *testing.T, w *wireBroker) {
			w.create(t, nil)
			w.del(t, vm1)
		}, []string{"reserved", "delete_observed", "released:deleted/live"}, false, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWireBroker(t, true)
			c.crash(t, w)
			w = w.recoverTwice(t)
			sameKinds(t, w.kinds(t), c.want...)
			if got := strings.Contains(w.read(t, vmsFile), vm1); got != c.rec || w.hasRecord(vm1) != c.rec {
				t.Fatalf("record in vms.json %v, in memory %v, want %v", got, w.hasRecord(vm1), c.rec)
			}
			if c.after != nil {
				c.after(t, w)
			}
		})
	}
}

// ---------------------------------------------------------------- rows

func TestVMResvStartupRowAIdentityConflict(t *testing.T) {
	t.Run("record differs from its birth", func(t *testing.T) {
		w := newWireBroker(t, true)
		w.create(t, nil)
		s := w.b.vms
		s.mu.Lock()
		s.recs[vm1].CreatedAt++
		_ = s.saveLocked()
		s.mu.Unlock()
		w = w.recoverTwice(t)
		sameKinds(t, w.kinds(t), "reserved", "unresolved:identity_conflict")
		if d, _ := w.issue(t, "identity_conflict")["detail"].(map[string]any); strings.Join(anyStrings(d["fields"]), ",") != "created_at" {
			t.Fatalf("detail: %v", d)
		}
		if !w.hasRecord(vm1) {
			t.Fatal("row A removed the record")
		}
	})
	t.Run("birthless release names another account (853)", func(t *testing.T) {
		w, id := heldAVM(t)
		w = w.recoverTwice(t)
		if d, _ := w.issue(t, "identity_conflict")["detail"].(map[string]any); strings.Join(anyStrings(d["fields"]), ",") != "released_account" {
			t.Fatalf("detail: %v", d)
		}
		if !w.hasRecord(id) {
			t.Fatal("row A removed the record")
		}
	})
}

// heldAVM: a birthless record, its tombstone, and a release naming another
// account; the sweep and startup both classify it as row A.
func heldAVM(t *testing.T) (*wireBroker, string) {
	t.Helper()
	w, id := birthlessVM(t)
	w.failLines(func(string) bool { return true }, 0)
	w.failNthSave(1)
	if st, _ := w.del(t, id); st == 200 {
		t.Fatal("the delete should have stopped at the save")
	}
	w.b.vms.saveHook = nil
	w.heal()
	w.settle(t)
	mustAppend(t, w.b.vms.resv, resvReleased{resvEnvelope: resvEnvelope{VM: id, Account: "acct-other", AccountSource: "tombstone", EffectiveAt: 1_800_000_100}, Reason: "deleted", Source: "live"})
	return w, id
}

func anyStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func TestVMResvLiveRowAIsLoggedOnce(t *testing.T) {
	w, id := heldAVM(t)
	buf := captureLog(t)
	w.reconcile()
	w.reconcile()
	if n := strings.Count(buf.String(), "held for review: identity conflict (released_account)"); n != 1 {
		t.Fatalf("%d log lines:\n%s", n, buf.String())
	}
	if !w.hasRecord(id) || len(w.journal(t)) != 2 {
		t.Fatalf("the sweep acted on row A: %v", w.kinds(t))
	}
}

func TestVMResvStartupMigration(t *testing.T) {
	t.Run("pre-journal records get one birth each and one marker", func(t *testing.T) {
		w := newWireBroker(t, false)
		w.create(t, map[string]any{"request_id": "r1"})
		w.create(t, nil)
		buf := captureLog(t)
		w = w.recoverTwice(t)
		sameKinds(t, w.kinds(t), "reserved", "reserved")
		for _, m := range w.journal(t) {
			want := resvSHA("")
			if m["vm"] == vm1 {
				want = resvSHA("r1")
			}
			if m["source"] != "migration" || m["account_source"] != "reserved" || m["effective_at"] != m["created_at"] || m["request_id_sha256"] != want {
				t.Fatalf("migration birth: %v", m)
			}
		}
		if w.markers(t) != 1 {
			t.Fatalf("%d markers", w.markers(t))
		}
		if !strings.Contains(buf.String(), "2 migration birth(s), 0 release(s) repaired, 0 issue(s) raised, 0 issue(s) closed, 0 record(s) removed, migration_done written") {
			t.Fatalf("startup log:\n%s", buf.String())
		}
	})
	t.Run("a crash after the first birth: the next load finishes, then nothing", func(t *testing.T) {
		w := newWireBroker(t, false)
		w.create(t, nil)
		w.create(t, nil)
		w = w.reload(t, true)
		ls := resvLines(resvRead(t, w.dir)) // birth, birth, marker
		resvWrite(t, w.dir, []byte(ls[0]+"\n"))
		w = w.recoverTwice(t)
		sameKinds(t, w.kinds(t), "reserved", "reserved")
		if w.markers(t) != 1 {
			t.Fatalf("%d markers", w.markers(t))
		}
	})
	t.Run("a birth the journal refuses keeps migration open", func(t *testing.T) {
		w := newWireBroker(t, false)
		w.create(t, nil)
		w.create(t, nil)
		s := w.b.vms
		s.mu.Lock()
		s.recs[vm1].CreatedAt = 0 // effective_at must be positive: the line is refused, the journal stays clean
		_ = s.saveLocked()
		s.mu.Unlock()
		w = w.recoverTwice(t)
		// The refused vm is held for an operator: its birth_missing says why.
		sameKinds(t, w.kinds(t), "unresolved:birth_missing", "reserved")
		if m := w.issue(t, "birth_missing"); m["vm"] != vm1 || !strings.Contains(stringOf(m["detail"].(map[string]any)["migration_refused"]), "effective_at must be positive") {
			t.Fatalf("issue: %v", m)
		}
		if w.markers(t) != 0 {
			t.Fatal("marker written although a record has no birth")
		}
		w.create(t, nil) // a refused line is not a journal failure: creates stay open
	})
	t.Run("after the marker a birthless record is held, never born", func(t *testing.T) {
		w, _ := birthlessVM(t)
		w = w.recoverTwice(t)
		sameKinds(t, w.kinds(t), "unresolved:birth_missing")
	})
}

func TestVMResvStartupRowGWithG2(t *testing.T) {
	t.Run("release first, then the issue", func(t *testing.T) {
		w := newWireBroker(t, true).reload(t, false)
		w.del(t, w.create(t, nil)["id"].(string))
		w = w.recoverTwice(t)
		sameKinds(t, w.kinds(t), "released:deleted/repair", "unresolved:endpoint_uncertain", "unresolved:birth_missing")
		if m := w.journal(t)[0]; m["endpoint_uncertain"] != true || m["account_source"] != "tombstone" {
			t.Fatalf("release: %v", m)
		}
	})
	t.Run("matching record: removed in the same pass; a failed save is finished without a line", func(t *testing.T) {
		w := newWireBroker(t, true).reload(t, false)
		id := w.create(t, nil)["id"].(string)
		w.failNthSave(1)
		w.del(t, id) // tombstone written, record kept
		unblock := w.blockSaves(t)
		w = w.reload(t, true)
		unblock()
		sameKinds(t, w.kinds(t), "released:deleted/repair", "unresolved:endpoint_uncertain", "unresolved:birth_missing")
		if !strings.Contains(w.read(t, vmsFile), id) {
			t.Fatal("the save was meant to fail")
		}
		before := w.read(t, vmResvFile)
		w = w.recoverTwice(t)
		if w.read(t, vmResvFile) != before || w.hasRecord(id) || strings.Contains(w.read(t, vmsFile), id) {
			t.Fatalf("the next pass wrote a line or left the record: %v", w.kinds(t))
		}
	})
	t.Run("matching record, save works: removed in the same pass", func(t *testing.T) {
		w := newWireBroker(t, true).reload(t, false)
		id := w.create(t, nil)["id"].(string)
		w.failNthSave(1)
		w.del(t, id)
		w = w.recoverTwice(t)
		sameKinds(t, w.kinds(t), "released:deleted/repair", "unresolved:endpoint_uncertain", "unresolved:birth_missing")
		if w.hasRecord(id) || strings.Contains(w.read(t, vmsFile), id) {
			t.Fatal("record kept")
		}
	})
	t.Run("a crash between the release and its issue", func(t *testing.T) {
		w := newWireBroker(t, true).reload(t, false)
		w.del(t, w.create(t, nil)["id"].(string))
		w = w.reload(t, true)
		ls := resvLines(resvRead(t, w.dir)) // marker, released, endpoint_uncertain, birth_missing
		resvWrite(t, w.dir, []byte(strings.Join(ls[:len(ls)-1], "\n")+"\n"))
		w = w.recoverTwice(t)
		sameKinds(t, w.kinds(t), "released:deleted/repair", "unresolved:endpoint_uncertain", "unresolved:birth_missing")
	})
}

func TestVMResvStartupRowsIAndI2WriteNothing(t *testing.T) {
	t.Run("I", func(t *testing.T) {
		w, id := birthlessVM(t)
		w.del(t, id)
		w = w.recoverTwice(t)
		sameKinds(t, w.kinds(t), "unresolved:birth_missing", "delete_observed", "released:deleted/live")
	})
	t.Run("I2", func(t *testing.T) {
		w, id := birthlessVM(t)
		w.failNthSave(1)
		w.del(t, id)
		w = w.recoverTwice(t)
		sameKinds(t, w.kinds(t), "unresolved:birth_missing", "delete_observed", "released:deleted/live")
		if w.hasRecord(id) {
			t.Fatal("row I2 kept the record")
		}
	})
}

// ---------------------------------------------------------------- spec amendment: pre-journal tombstones

func TestVMResvStartupPreJournalTombstones(t *testing.T) {
	t.Run("first switch-on: history writes nothing", func(t *testing.T) {
		w := newWireBroker(t, false)
		w.now = time.Unix(1_700_000_000, 0) // history: before the switch-on below
		for i := 0; i < 4; i++ {
			w.create(t, nil)
		}
		for _, id := range []string{"vm-000000000001", "vm-000000000002", "vm-000000000003"} {
			if st, _ := w.del(t, id); st != 200 {
				t.Fatal("delete")
			}
		}
		w = w.recoverTwice(t)
		sameKinds(t, w.kinds(t), "reserved")
		if m := w.journal(t)[0]; m["vm"] != "vm-000000000004" || m["source"] != "migration" || w.markers(t) != 1 {
			t.Fatalf("journal: %v, %d markers", w.journal(t), w.markers(t))
		}
		// After the marker a birthless tombstone is row G with G2; the old ones stay history.
		w = w.reload(t, false)
		w.create(t, nil) // vm-000000000065 (reload ids start at 101)
		w.del(t, "vm-000000000065")
		w = w.recoverTwice(t)
		sameKinds(t, w.kinds(t), "reserved", "released:deleted/repair", "unresolved:endpoint_uncertain", "unresolved:birth_missing")
	})
	t.Run("a leftover record of a pre-journal delete is removed, nothing written", func(t *testing.T) {
		w := newWireBroker(t, false)
		w.now = time.Unix(1_700_000_000, 0)
		w.create(t, nil)
		w.failNthSave(1)
		w.del(t, vm1)
		w = w.recoverTwice(t)
		if len(w.journal(t)) != 0 || w.markers(t) != 1 || w.hasRecord(vm1) {
			t.Fatalf("journal %v, record %v", w.kinds(t), w.hasRecord(vm1))
		}
	})
	t.Run("a vm the journal has seen is not history, marker or not", func(t *testing.T) {
		w := newWireBroker(t, false)
		w.create(t, nil)
		w.del(t, vm1)
		j, err := openVMResvJournal(w.dir, resvOptions{})
		if err != nil {
			t.Fatal(err)
		}
		mustAppend(t, j, resvDeleteObserved{resvEnvelope: resvEnvelope{VM: vm1, Account: "acct-1", AccountSource: "record", EffectiveAt: 1_800_000_000}, Certain: true})
		w = w.recoverTwice(t)
		sameKinds(t, w.kinds(t), "delete_observed", "released:deleted/repair", "unresolved:birth_missing")
	})
}

// ---------------------------------------------------------------- journal unreadable at load

func TestVMResvStartupRunsOnceAfterAnUnreadableLoad(t *testing.T) {
	w := newWireBroker(t, false)
	w.create(t, nil) // needs its migration birth
	resvWrite(t, w.dir, []byte("{broken}\n"))
	w = w.reload(t, true)
	if st, doc := w.call(t, "operator-key", "POST", "/v1/broker/vms", wireCreateBody("")); st != 503 {
		t.Fatalf("create before recovery: %d %v", st, doc)
	}
	resvWrite(t, w.dir, nil) // the operator fixes the file
	buf := captureLog(t)
	w.reconcile()
	w.reconcile()
	if n := strings.Count(buf.String(), "reservation startup recovery:"); n != 1 {
		t.Fatalf("recovery ran %d times:\n%s", n, buf.String())
	}
	sameKinds(t, w.kinds(t), "reserved")
	if w.markers(t) != 1 || w.host.count() != 0 {
		t.Fatalf("%d markers, %d host calls", w.markers(t), w.host.count())
	}
	if doc := w.create(t, nil); doc["id"] == nil {
		t.Fatal("creates did not open after recovery")
	}
	w = w.recoverTwice(t)
	sameKinds(t, w.kinds(t), "reserved", "reserved")
}

// ---------------------------------------------------------------- setting off

func TestVMResvStartupOffReloadWritesNothing(t *testing.T) {
	w := newWireBroker(t, false)
	w.create(t, nil)
	w = w.reload(t, false).reload(t, false)
	if _, err := os.Stat(filepath.Join(w.dir, vmResvFile)); !os.IsNotExist(err) {
		t.Fatalf("a journal file exists with the setting off: %v", err)
	}
}

func TestVMResvStartupInTheLoopSkipsBusyAndRetries(t *testing.T) {
	w := newWireBroker(t, false)
	id := w.create(t, nil)["id"].(string)
	resvWrite(t, w.dir, []byte("{broken}\n"))
	w = w.reload(t, true)
	resvWrite(t, w.dir, nil)
	s := w.b.vms
	closed := func(why string) {
		t.Helper()
		if st, doc := w.call(t, "operator-key", "POST", "/v1/broker/vms", wireCreateBody("")); st != 503 {
			t.Fatalf("%s: create %d %v", why, st, doc)
		}
	}
	s.mu.Lock()
	s.busy[id] = true
	s.mu.Unlock()
	buf := captureLog(t)
	w.reconcile()
	closed("a busy VM was skipped")
	if !strings.Contains(buf.String(), "1 busy vm(s) skipped ["+id+"], complete false") {
		t.Fatalf("the log does not name what holds the gate:\n%s", buf.String())
	}
	if w.markers(t) != 0 || len(w.journal(t)) != 0 {
		t.Fatalf("a pass that skipped a VM wrote %v and %d markers", w.kinds(t), w.markers(t))
	}
	s.mu.Lock()
	delete(s.busy, id)
	s.mu.Unlock()
	w.failLines(lineHas(`"source":"migration"`), 1)
	w.reconcile()
	closed("the migration birth failed")
	if w.markers(t) != 0 {
		t.Fatal("marker written although a migration birth failed")
	}
	w.heal()
	w.reconcile()
	sameKinds(t, w.kinds(t), "reserved")
	if w.markers(t) != 1 {
		t.Fatalf("%d markers", w.markers(t))
	}
	w.create(t, nil)
	w = w.recoverTwice(t)
	sameKinds(t, w.kinds(t), "reserved", "reserved")
}

// TestVMResvStartupPoolPendingIsExemptFromBirthMissing: piece 13 (AB#1033).
// A pool VM is created by the keeper with a vm-pool.jsonl pool_create line and
// no journal birth yet, because its hand-over (claim) is what writes the birth.
// Startup recovery must not classify it as D/D2 (birth_missing) while it waits.
func TestVMResvStartupPoolPendingIsExemptFromBirthMissing(t *testing.T) {
	// A pool VM is created by the keeper with a vm-pool.jsonl pool_create line
	// and no journal birth yet, because its hand-over (claim) is what writes the
	// birth. Build that exact state before the journal-on recovery runs: create
	// with the journal off, append the pool line, then turn the journal on.
	w := newWireBroker(t, false) // journal off for the keeper's create
	id := w.create(t, nil)["id"].(string)
	s := w.b.vms
	s.mu.Lock()
	host := s.recs[id].Host
	if _, err := s.appendPoolLineLocked(vmPoolLine{Event: "pool_create", VM: id, Host: host, Account: vmPoolAccount(host)}); err != nil {
		s.mu.Unlock()
		t.Fatalf("append pool_create: %v", err)
	}
	s.mu.Unlock()
	w = w.reload(t, true) // journal on: startup recovery must not raise birth_missing
	if w.hasRecord(id) == false {
		t.Fatal("a pending pool VM's record was removed by startup recovery")
	}
	kinds := w.kinds(t)
	for _, k := range kinds {
		if k == "unresolved:birth_missing" {
			t.Fatalf("birth_missing written for a pending pool VM: %v", kinds)
		}
	}
}
