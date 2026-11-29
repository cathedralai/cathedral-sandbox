package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------- helpers

func (w *wireBroker) heal() {
	j := w.b.vms.resv
	j.write, j.closeFile = (*os.File).Write, (*os.File).Close
}

// failLines makes the journal refuse any line for which pred is true (times
// <= 0: always), leaving the journal dirty like a real write failure.
func (w *wireBroker) failLines(pred func(line string) bool, times int) {
	n := 0
	w.b.vms.resv.write = func(f *os.File, b []byte) (int, error) {
		if pred(string(b)) && (times <= 0 || n < times) {
			n++
			return 0, errors.New("injected write failure")
		}
		return f.Write(b)
	}
}

func lineHas(parts ...string) func(string) bool {
	return func(l string) bool {
		for _, p := range parts {
			if !strings.Contains(l, p) {
				return false
			}
		}
		return true
	}
}

func (w *wireBroker) reconcile() { w.b.vms.resvReconcile() }

func (w *wireBroker) kinds(t *testing.T) []string {
	var out []string
	for _, m := range w.journal(t) {
		k := m["event"].(string)
		if k == "unresolved" || k == "resolved" {
			k += ":" + stringOf(m["why"]) + stringOf(m["outcome"])
		}
		if k == "released" {
			k += ":" + stringOf(m["reason"]) + "/" + stringOf(m["source"])
		}
		out = append(out, k)
	}
	return out
}

func stringOf(v any) string { s, _ := v.(string); return s }

func (w *wireBroker) hasRecord(id string) bool {
	w.b.vms.mu.Lock()
	defer w.b.vms.mu.Unlock()
	return w.b.vms.recs[id] != nil
}

func (w *wireBroker) failNthSave(n int) {
	saves := 0
	w.b.vms.saveHook = func() error {
		saves++
		if saves == n {
			return errors.New("disk full")
		}
		return nil
	}
}

func (w *wireBroker) postCreate(t *testing.T, reqID string) (int, map[string]any) {
	t.Helper()
	return w.call(t, "operator-key", "POST", "/v1/broker/vms", wireCreateBody(reqID))
}

func (w *wireBroker) get(t *testing.T, id string) (int, map[string]any) {
	t.Helper()
	return w.call(t, "operator-key", "GET", "/v1/broker/vms/"+id, nil)
}

func (w *wireBroker) tickClock() {
	var n atomic.Int64
	w.b.vms.now = func() time.Time { return time.Unix(1_800_000_000+n.Add(1), 0) }
}

func sameKinds(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("journal lines\n got %v\nwant %v", got, want)
	}
}

// ---------------------------------------------------------------- the table

func TestVMResvRecoveryClassifyEveryRow(t *testing.T) {
	rec := resvRecFacts{Account: "a", Host: "h", VCPUs: 2, MemGiB: 4, DiskGiB: 20, CreatedAt: 100, RequestID: "r"}
	birth := &resvReserved{resvEnvelope: resvEnvelope{Account: "a"}, Host: "h", VCPUs: 2, MemGiB: 4, DiskGiB: 20, CreatedAt: 100, RequestIDSHA256: resvSHA("r")}
	view := func(mut func(*resvVMView)) resvVMView {
		v := resvVMView{Reserved: birth, ReservedCount: 1}
		if mut != nil {
			mut(&v)
		}
		return v
	}
	noBirth := resvVMView{}
	released := &resvReleased{}
	cases := []struct {
		name string
		f    resvFacts
		want string
	}{
		{"B live", resvFacts{HasRec: true, Rec: rec, Seen: true, View: view(nil)}, "B"},
		{"B2 observed, no tombstone", resvFacts{HasRec: true, Rec: rec, Seen: true, View: view(func(v *resvVMView) { v.DeleteObservedSeq = 3 })}, "B2"},
		{"B2 beats C for a creating record", resvFacts{HasRec: true, RecCreating: true, Rec: rec, Seen: true, View: view(func(v *resvVMView) { v.DeleteObservedSeq = 3 })}, "B2"},
		{"C creating with a birth", resvFacts{HasRec: true, RecCreating: true, Rec: rec, Seen: true, View: view(nil)}, "C"},
		{"D migration", resvFacts{HasRec: true, Rec: rec, Seen: true, View: noBirth}, "D"},
		{"D no journal entry at all", resvFacts{HasRec: true, Rec: rec}, "D"},
		{"D2 creating without a birth", resvFacts{HasRec: true, RecCreating: true, Rec: rec, Seen: true, View: noBirth}, "D2"},
		{"E released, record present", resvFacts{HasRec: true, Rec: rec, Seen: true, View: view(func(v *resvVMView) { v.Released = released })}, "E"},
		{"E with a tombstone", resvFacts{HasRec: true, Rec: rec, HasTomb: true, TombAccount: "a", TombHost: "h", Seen: true, View: view(func(v *resvVMView) { v.Released = released })}, "E"},
		{"F tombstone, no release, no record", resvFacts{HasTomb: true, TombAccount: "a", TombHost: "h", Seen: true, View: view(nil)}, "F"},
		{"F with the record still there", resvFacts{HasRec: true, Rec: rec, HasTomb: true, TombAccount: "a", TombHost: "h", Seen: true, View: view(nil)}, "F"},
		{"G birthless tombstone", resvFacts{HasTomb: true, TombAccount: "a", TombHost: "h", Seen: true, View: noBirth}, "G"},
		{"I birthless deleted", resvFacts{HasTomb: true, TombAccount: "a", TombHost: "h", Seen: true, View: resvVMView{Released: released}}, "I"},
		{"I2 birthless deleted, record present", resvFacts{HasRec: true, Rec: rec, HasTomb: true, TombAccount: "a", TombHost: "h", Seen: true, View: resvVMView{Released: &resvReleased{resvEnvelope: resvEnvelope{Account: "a"}}}}, "I2"},
		{"A birthless release names another account", resvFacts{HasRec: true, Rec: rec, HasTomb: true, TombAccount: "a", TombHost: "h", Seen: true, View: resvVMView{Released: &resvReleased{resvEnvelope: resvEnvelope{Account: "b"}}}}, "A"},
		{"H birth only", resvFacts{Seen: true, View: view(nil)}, "H"},
		{"terminal: birth and release, nothing else", resvFacts{Seen: true, View: view(func(v *resvVMView) { v.Released = released })}, ""},
		{"nothing at all", resvFacts{}, ""},
		{"A created_at differs", resvFacts{HasRec: true, Rec: resvRecFacts{Account: "a", Host: "h", VCPUs: 2, MemGiB: 4, DiskGiB: 20, CreatedAt: 101, RequestID: "r"}, Seen: true, View: view(nil)}, "A"},
		{"A host differs", resvFacts{HasRec: true, Rec: resvRecFacts{Account: "a", Host: "x", VCPUs: 2, MemGiB: 4, DiskGiB: 20, CreatedAt: 100, RequestID: "r"}, Seen: true, View: view(nil)}, "A"},
		{"A size differs", resvFacts{HasRec: true, Rec: resvRecFacts{Account: "a", Host: "h", VCPUs: 3, MemGiB: 4, DiskGiB: 20, CreatedAt: 100, RequestID: "r"}, Seen: true, View: view(nil)}, "A"},
		{"A request id differs", resvFacts{HasRec: true, Rec: resvRecFacts{Account: "a", Host: "h", VCPUs: 2, MemGiB: 4, DiskGiB: 20, CreatedAt: 100, RequestID: "other"}, Seen: true, View: view(nil)}, "A"},
		{"A account differs", resvFacts{HasRec: true, Rec: resvRecFacts{Account: "b", Host: "h", VCPUs: 2, MemGiB: 4, DiskGiB: 20, CreatedAt: 100, RequestID: "r"}, Seen: true, View: view(nil)}, "A"},
		{"A tombstone host differs", resvFacts{HasTomb: true, TombAccount: "a", TombHost: "x", Seen: true, View: view(nil)}, "A"},
		{"A two births", resvFacts{HasRec: true, Rec: rec, Seen: true, View: view(func(v *resvVMView) { v.ReservedConflict = true })}, "A"},
		{"A beats E: a mismatched record is never cleaned up", resvFacts{HasRec: true, Rec: resvRecFacts{Account: "a", Host: "x", VCPUs: 2, MemGiB: 4, DiskGiB: 20, CreatedAt: 100, RequestID: "r"}, Seen: true, View: view(func(v *resvVMView) { v.Released = released })}, "A"},
		{"A birthless record and tombstone disagree", resvFacts{HasRec: true, Rec: rec, HasTomb: true, TombAccount: "a", TombHost: "x", Seen: true, View: noBirth}, "A"},
	}
	for _, c := range cases {
		if got := classifyResv(c.f); got != c.want {
			t.Errorf("%s: row %q, want %q", c.name, got, c.want)
		}
	}
}

// ---------------------------------------------------------------- live rows

func TestVMResvLiveB2ThenRetriedDeleteResolves(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	w.b.vms.appendHook = func(name string, line []byte) error {
		if name == vmRunsFile && strings.Contains(string(line), "deleted_at") {
			return errors.New("disk full")
		}
		return nil
	}
	if st, _ := w.del(t, id); st == 200 {
		t.Fatal("the delete should have stopped at the tombstone")
	}
	w.reconcile()
	w.reconcile() // an unchanged condition is raised once
	sameKinds(t, w.kinds(t), "reserved", "delete_observed", "unresolved:delete_incomplete")
	w.b.vms.appendHook = nil
	if st, doc := w.del(t, id); st != 200 {
		t.Fatalf("retried delete: %d %v", st, doc)
	}
	w.reconcile()
	w.reconcile()
	sameKinds(t, w.kinds(t), "reserved", "delete_observed", "unresolved:delete_incomplete", "released:deleted/live", "resolved:deleted")
}

func TestVMResvLiveRowEAfterFailedRemoval(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	w.b.vms.saveHook = func() error { return errors.New("crash") } // the record cannot leave vms.json
	if st, _ := w.del(t, id); st == 200 {
		t.Fatal("the delete should have stopped at the save")
	}
	w.b.vms.saveHook = nil
	calls := w.host.count()
	w.reconcile()
	if w.hasRecord(id) || strings.Contains(w.read(t, vmsFile), id) {
		t.Fatal("row E did not remove the record")
	}
	sameKinds(t, w.kinds(t), "reserved", "delete_observed", "released:deleted/live")
	w.reconcile()
	sameKinds(t, w.kinds(t), "reserved", "delete_observed", "released:deleted/live")
	if w.host.count() != calls {
		t.Fatal("recovery called the host")
	}
}

func TestVMResvLiveRowFRepairsAMissingRelease(t *testing.T) {
	t.Run("observation on record", func(t *testing.T) {
		w := newWireBroker(t, true)
		id := w.create(t, nil)["id"].(string)
		w.tickClock()
		w.failLines(lineHas(`"event":"released"`), 1)
		if st, _ := w.del(t, id); st != 200 {
			t.Fatalf("delete: %d", st)
		}
		sameKinds(t, w.kinds(t), "reserved", "delete_observed")
		w.reconcile()
		ev := w.journal(t)
		if len(ev) != 3 || ev[2]["source"] != "repair" || ev[2]["effective_at"] != ev[1]["effective_at"] || ev[2]["endpoint_uncertain"] != nil {
			t.Fatalf("journal: %v", ev)
		}
		w.reconcile()
		if len(w.journal(t)) != 3 {
			t.Fatal("a second pass wrote more")
		}
	})
	t.Run("no observation: the tombstone time and an uncertain endpoint", func(t *testing.T) {
		w := newWireBroker(t, true)
		id := w.create(t, nil)["id"].(string)
		w.tickClock()
		w.failLines(func(string) bool { return true }, 0)
		if st, _ := w.del(t, id); st != 200 {
			t.Fatalf("delete: %d", st)
		}
		sameKinds(t, w.kinds(t), "reserved")
		w.heal()
		w.reconcile()
		w.reconcile()
		ev := w.journal(t)
		if len(ev) != 3 || ev[1]["event"] != "released" || ev[1]["source"] != "repair" || ev[1]["endpoint_uncertain"] != true || ev[2]["why"] != "endpoint_uncertain" {
			t.Fatalf("journal: %v", ev)
		}
		w.b.vms.mu.Lock()
		deletedAt := float64(w.b.vms.tombs[id].DeletedAt)
		w.b.vms.mu.Unlock()
		if ev[1]["effective_at"] != deletedAt {
			t.Fatalf("end %v, tombstone %v", ev[1]["effective_at"], deletedAt)
		}
	})
}

func TestVMResvLiveRowI2RemovesTheRecordWithoutABirth(t *testing.T) {
	w := newWireBroker(t, false)
	id := w.create(t, nil)["id"].(string) // created before the journal was on
	w = w.reload(t, true)
	w.failNthSave(1)
	if st, _ := w.del(t, id); st == 200 {
		t.Fatal("the delete should have stopped at the save")
	}
	w.b.vms.saveHook = nil
	w.reconcile()
	if w.hasRecord(id) {
		t.Fatal("row I2 did not remove the record")
	}
	sameKinds(t, w.kinds(t), "delete_observed", "released:deleted/live") // never a birth
}

func TestVMResvLiveNeverCleansUpAnIdentityConflictOrABusyVM(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	s := w.b.vms
	appendReleased := func() {
		if _, _, err := s.resv.Append(resvReleased{resvEnvelope: resvEnvelope{VM: id, Account: "acct-1", AccountSource: "reserved", EffectiveAt: 1_800_000_050}, Reason: "deleted", Source: "live"}); err != nil {
			t.Fatal(err)
		}
	}
	appendReleased() // row E for this record
	s.mu.Lock()
	s.busy[id] = true
	s.mu.Unlock()
	w.reconcile()
	if !w.hasRecord(id) {
		t.Fatal("a busy VM was reconciled")
	}
	s.mu.Lock()
	delete(s.busy, id)
	s.recs[id].CreatedAt++ // the record no longer matches its birth: row A
	s.mu.Unlock()
	w.reconcile()
	if !w.hasRecord(id) || len(w.journal(t)) != 2 {
		t.Fatalf("row A must keep the record and write nothing: %v", w.kinds(t))
	}
}

func TestVMResvLiveIssuePassClosesOnlyDeleteEvidence(t *testing.T) {
	w := newWireBroker(t, true)
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "create" {
			return nil, 0, errors.New("ssh timeout") // unknown outcome
		}
		return okAnswer(args)
	})
	st, _ := w.postCreate(t, "r1")
	if st != 502 {
		t.Fatalf("create: %d", st)
	}
	id := "vm-000000000001"
	sameKinds(t, w.kinds(t), "reserved", "unresolved:create_outcome_unknown")
	// A crash between the release and its resolution: the resolved line cannot be written.
	w.failLines(lineHas(`"event":"resolved"`), 1)
	if st, doc := w.del(t, id); st != 200 {
		t.Fatalf("delete: %d %v", st, doc)
	}
	sameKinds(t, w.kinds(t), "reserved", "unresolved:create_outcome_unknown", "delete_observed", "released:deleted/live")
	w.reconcile()
	w.reconcile()
	sameKinds(t, w.kinds(t), "reserved", "unresolved:create_outcome_unknown", "delete_observed", "released:deleted/live", "resolved:deleted")
	// Another kind of issue stays open whatever else happens.
	if _, _, err := w.b.vms.resv.Append(resvUnresolved{resvEnvelope: resvEnvelope{VM: id, Account: "acct-1", AccountSource: "reserved", EffectiveAt: 1_800_000_060}, IssueID: "other-issue", Why: "identity_conflict", Detail: []byte("null")}); err != nil {
		t.Fatal(err)
	}
	w.reconcile()
	if s, ok, _ := w.b.vms.resv.Issue("other-issue"); !ok || s.ClosedSeq != 0 {
		t.Fatalf("an unrelated issue was closed: %+v", s)
	}
}

// ---------------------------------------------------------------- create failures

func TestVMResvAbortPending(t *testing.T) {
	t.Run("birth landed: released as create_aborted at the time of the failure", func(t *testing.T) {
		w := newWireBroker(t, true)
		w.tickClock()
		w.b.vms.resv.closeFile = func(f *os.File) error { f.Close(); return errors.New("injected close failure") } // written and synced, not acknowledged
		if st, doc := w.postCreate(t, "r1"); st != 503 || vmErrCode(doc) != "reservation_journal_unavailable" || w.host.count() != 0 {
			t.Fatalf("create: %d %v", st, doc)
		}
		w.heal()
		w.b.vms.mu.Lock()
		observed := float64(w.b.vms.rl.pend["vm-000000000001"].at)
		w.b.vms.mu.Unlock()
		w.reconcile()
		w.reconcile()
		ev := w.journal(t)
		if len(ev) == 2 && ev[1]["effective_at"] != observed {
			t.Fatalf("released at %v, the failure was observed at %v", ev[1]["effective_at"], observed)
		}
		if len(ev) != 2 || ev[1]["reason"] != "create_aborted" || ev[1]["source"] != "live" || ev[1]["vm"] != ev[0]["vm"] {
			t.Fatalf("journal: %v", ev)
		}
		if ev[1]["effective_at"].(float64) <= ev[0]["effective_at"].(float64) || w.hasRecord("vm-000000000001") || len(w.b.vms.rl.pend) != 0 {
			t.Fatalf("release time or state wrong: %v", ev)
		}
	})
	t.Run("birth not landed: nothing is written", func(t *testing.T) {
		w := newWireBroker(t, true)
		w.failLines(func(string) bool { return true }, 0)
		if st, _ := w.postCreate(t, "r1"); st != 503 {
			t.Fatalf("create: %d", st)
		}
		w.heal()
		w.reconcile()
		if len(w.journal(t)) != 0 || len(w.b.vms.rl.pend) != 0 {
			t.Fatalf("journal %v pending %d", w.kinds(t), len(w.b.vms.rl.pend))
		}
	})
	t.Run("record kept, no birth: birth_missing and 409 on replay", func(t *testing.T) {
		w := newWireBroker(t, true)
		w.failLines(func(string) bool { return true }, 0)
		w.failNthSave(2)
		if st, doc := w.postCreate(t, "r1"); st != 500 || vmErrCode(doc) != "state_not_saved" {
			t.Fatalf("create: %d %v", st, doc)
		}
		w.b.vms.saveHook = nil
		w.heal()
		w.reconcile()
		w.reconcile()
		sameKinds(t, w.kinds(t), "unresolved:birth_missing")
		if st, doc := w.postCreate(t, "r1"); st != 409 || vmErrCode(doc) != "vm_create_unresolved" {
			t.Fatalf("replay: %d %v", st, doc)
		}
		if st, doc := w.get(t, "vm-000000000001"); st != 200 || doc["state"] != "unresolved" {
			t.Fatalf("get: %d %v", st, doc)
		}
	})
	t.Run("record kept, birth landed: released and the record cleared", func(t *testing.T) {
		w := newWireBroker(t, true)
		w.b.vms.resv.closeFile = func(f *os.File) error { f.Close(); return errors.New("injected close failure") }
		w.failNthSave(2)
		if st, _ := w.postCreate(t, "r1"); st != 500 {
			t.Fatalf("create: %d", st)
		}
		w.b.vms.saveHook = nil
		w.heal()
		w.reconcile()
		sameKinds(t, w.kinds(t), "reserved", "released:create_aborted/live")
		if w.hasRecord("vm-000000000001") {
			t.Fatal("the record was not cleared")
		}
	})
}

func TestVMResvTerminalPendingRefusal(t *testing.T) {
	refuse := func(w *wireBroker) {
		w.answer(func(args []string) ([]byte, int, error) {
			if args[0] == "create" {
				return []byte(`{}`), 1, nil
			}
			return okAnswer(args)
		})
	}
	t.Run("write failed: record kept, 409 meanwhile, retried", func(t *testing.T) {
		w := newWireBroker(t, true)
		refuse(w)
		w.failLines(lineHas(`"event":"released"`), 0)
		if st, _ := w.postCreate(t, "r1"); st != 502 {
			t.Fatalf("refused create: %d", st)
		}
		id := "vm-000000000001"
		if !w.hasRecord(id) {
			t.Fatal("the record must stay until the refusal is on the journal")
		}
		if st, doc := w.postCreate(t, "r1"); st != 409 || vmErrCode(doc) != "vm_create_refused_pending" {
			t.Fatalf("replay: %d %v", st, doc)
		}
		if st, doc := w.get(t, id); st != 200 || doc["state"] != "refused_pending" {
			t.Fatalf("get: %d %v", st, doc)
		}
		w.reconcile() // still failing: nothing changes, the record is not classified as row C
		if !w.hasRecord(id) || len(w.b.vms.rl.pend) != 1 {
			t.Fatal("pending decision dropped while the journal is down")
		}
		w.heal()
		w.reconcile()
		w.reconcile()
		sameKinds(t, w.kinds(t), "reserved", "released:create_refused/live")
		if w.hasRecord(id) || len(w.b.vms.rl.pend) != 0 {
			t.Fatal("the refused record was not cleared")
		}
	})
	t.Run("written but not acknowledged: exactly one release", func(t *testing.T) {
		w := newWireBroker(t, true)
		refuse(w)
		w.b.vms.resv.write = func(f *os.File, b []byte) (int, error) { // the line reaches the disk, the caller is told it failed
			n, err := f.Write(b)
			if err == nil && strings.Contains(string(b), `"event":"released"`) {
				err = errors.New("injected failure after the write")
			}
			return n, err
		}
		if st, _ := w.postCreate(t, "r1"); st != 502 {
			t.Fatalf("refused create: %d", st)
		}
		w.heal()
		w.reconcile()
		sameKinds(t, w.kinds(t), "reserved", "released:create_refused/live")
		if w.hasRecord("vm-000000000001") {
			t.Fatal("record kept")
		}
	})
}

func TestVMResvUnknownOutcomePublishedOrQueued(t *testing.T) {
	unknown := func(w *wireBroker) {
		w.answer(func(args []string) ([]byte, int, error) {
			if args[0] == "create" {
				return nil, 0, errors.New("ssh timeout")
			}
			return okAnswer(args)
		})
	}
	t.Run("published at once; an idle record answers 409", func(t *testing.T) {
		w := newWireBroker(t, true)
		unknown(w)
		w.postCreate(t, "r1")
		sameKinds(t, w.kinds(t), "reserved", "unresolved:create_outcome_unknown")
		if st, doc := w.postCreate(t, "r1"); st != 409 || vmErrCode(doc) != "vm_create_unresolved" {
			t.Fatalf("replay: %d %v", st, doc)
		}
		if _, doc := w.get(t, "vm-000000000001"); doc["state"] != "unresolved" {
			t.Fatalf("get: %v", doc)
		}
		w.reconcile()
		w.reconcile()
		if len(w.journal(t)) != 2 {
			t.Fatalf("reconcile wrote more: %v", w.kinds(t))
		}
	})
	t.Run("queued while the journal is down, published after it settles", func(t *testing.T) {
		w := newWireBroker(t, true)
		unknown(w)
		w.failLines(lineHas(`"event":"unresolved"`), 0)
		w.postCreate(t, "r1")
		sameKinds(t, w.kinds(t), "reserved")
		w.heal()
		w.reconcile()
		w.reconcile()
		sameKinds(t, w.kinds(t), "reserved", "unresolved:create_outcome_unknown")
		if len(w.b.vms.rl.pend) != 0 {
			t.Fatal("pending decision not dropped")
		}
	})
	t.Run("a delete drops the queue entry", func(t *testing.T) {
		w := newWireBroker(t, true)
		unknown(w)
		w.failLines(lineHas(`"event":"unresolved"`), 0)
		w.postCreate(t, "r1")
		w.answer(okAnswer)
		w.heal()
		if st, doc := w.del(t, "vm-000000000001"); st != 200 {
			t.Fatalf("delete: %d %v", st, doc)
		}
		if len(w.b.vms.rl.pend) != 0 {
			t.Fatal("pending decision survived the delete")
		}
	})
}

func TestVMResvConfirmedCreateWithFailedFinalSaveReplaysAndIsNotHeld(t *testing.T) {
	w := newWireBroker(t, true)
	w.failNthSave(2) // the save after the host's answer
	if st, _ := w.postCreate(t, "r1"); st != 500 {
		t.Fatalf("create: %d", st)
	}
	w.b.vms.saveHook = nil
	if st, doc := w.postCreate(t, "r1"); st != 200 || doc["desired_state"] != "stopped" {
		t.Fatalf("replay of a confirmed create: %d %v", st, doc)
	}
	w.reconcile()
	sameKinds(t, w.kinds(t), "reserved")
	// The pass saves vms.json again, so a restart does not find it creating.
	if !strings.Contains(w.read(t, vmsFile), `"desired_state": "stopped"`) || w.b.vms.rl.unsaved {
		t.Fatalf("the confirmed create was not saved again:\n%s", w.read(t, vmsFile))
	}
}

// ---------------------------------------------------------------- issues, ids, placement

func TestVMResvEndpointUncertainIssueSurvivesAFailedWrite(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "delete" {
			return []byte(`{"deleted":true,"existed":false}` + "\n"), 0, nil
		}
		return okAnswer(args)
	})
	w.failLines(lineHas(`"event":"unresolved"`), 1)
	if st, _ := w.del(t, id); st != 200 {
		t.Fatal("delete")
	}
	sameKinds(t, w.kinds(t), "reserved", "delete_observed", "released:deleted/live")
	w.reconcile()
	w.reconcile()
	sameKinds(t, w.kinds(t), "reserved", "delete_observed", "released:deleted/live", "unresolved:endpoint_uncertain")
}

func TestVMResvClockAnomalyGetsOneIssue(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	var secs atomic.Int64
	secs.Store(1_700_000_000) // the journal clock runs backwards: every new line is behind the last
	w.b.vms.resv.now = func() time.Time { return time.Unix(secs.Add(-1), 0) }
	if st, _ := w.del(t, id); st != 200 {
		t.Fatal("delete")
	}
	for i := 0; i < 3; i++ {
		w.reconcile()
	}
	n := 0
	for _, k := range w.kinds(t) {
		if k == "unresolved:clock_anomaly" {
			n++
		}
	}
	// delete_observed and released are both flagged; the issue lines themselves are not.
	if n != 2 {
		t.Fatalf("clock_anomaly issues: %d in %v", n, w.kinds(t))
	}
}

func TestVMResvIdUsedConsultsTheJournal(t *testing.T) {
	w := newWireBroker(t, true)
	if _, _, err := w.b.vms.resv.Append(resvReserved{resvEnvelope: resvEnvelope{VM: "vm-0000000000ff", Account: "x", AccountSource: "reserved", EffectiveAt: 1}, Host: "h", VCPUs: 1, MemGiB: 1, DiskGiB: 1, CreatedAt: 1, RequestIDSHA256: resvHex(1), Source: "create"}); err != nil {
		t.Fatal(err)
	}
	ids := []string{"vm-0000000000ff", "vm-0000000000ee"}
	w.b.vms.newID = func() string { id := ids[0]; ids = append(ids[1:], "vm-0000000000dd"); return id }
	if doc := w.create(t, nil); doc["id"] != "vm-0000000000ee" {
		t.Fatalf("a journal id was reused: %v", doc["id"])
	}
}

func TestVMResvTombstonedRecordFreesItsPlaceOnlyWithTheJournalOn(t *testing.T) {
	for _, on := range []bool{true, false} {
		w := newWireBroker(t, on)
		// vmh-a: 4 vCPU, 2 ports. Never-started VMs free vCPU/memory (stop-frees) but
		// still hold their port and disk, so two creates fill the host by ports.
		body := map[string]any{"vcpus": 4, "host": "vmh-a"}
		id := w.create(t, body)["id"].(string)
		_ = w.create(t, body)["id"].(string)
		w.failNthSave(1) // the removal from vms.json fails: record and tombstone both stay
		if st, _ := w.del(t, id); st == 200 {
			t.Fatal("delete should stop at the save")
		}
		w.b.vms.saveHook = nil
		req := wireCreateBody("")
		req["vcpus"], req["host"] = 4, "vmh-a"
		st, doc := w.call(t, "operator-key", "POST", "/v1/broker/vms", req)
		if on && (st != 201 || doc["ssh_port"] != float64(22000)) {
			t.Fatalf("journal on: a deleted VM still holds its place: %d %v", st, doc)
		}
		if !on && st != 409 {
			t.Fatalf("journal off: placement changed: %d %v", st, doc)
		}
	}
}

func TestVMResvLoopRetriesWithoutAKick(t *testing.T) {
	w := newWireBroker(t, true)
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "create" {
			return []byte(`{}`), 1, nil
		}
		return okAnswer(args)
	})
	w.failLines(lineHas(`"event":"released"`), 0)
	w.postCreate(t, "r1")
	w.heal()
	w.b.vms.rl.every = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.b.vms.resvLoop(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for w.hasRecord("vm-000000000001") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if w.hasRecord("vm-000000000001") {
		t.Fatal("the loop did not retry the pending refusal")
	}
}

func TestVMResvApplyRechecksTheSnapshotUnderTheLock(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	s := w.b.vms
	if _, _, err := s.resv.Append(resvReleased{resvEnvelope: resvEnvelope{VM: id, Account: "acct-1", AccountSource: "reserved", EffectiveAt: 1_800_000_050}, Reason: "deleted", Source: "live"}); err != nil {
		t.Fatal(err)
	}
	sn := s.resvSnapshot()[id]
	s.mu.Lock()
	cp := *s.recs[id] // another operation replaced the record after the snapshot
	s.recs[id] = &cp
	s.mu.Unlock()
	s.resvApply(id, sn, "E")
	if !w.hasRecord(id) {
		t.Fatal("a record that changed since the snapshot was removed")
	}
	s.resvApply(id, s.resvSnapshot()[id], "E")
	if w.hasRecord(id) {
		t.Fatal("a fresh snapshot should apply")
	}
}

// ---------------------------------------------------------------- PR 850 review fixes

func refuseCreates(w *wireBroker, then func(args []string) ([]byte, int, error)) {
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "create" {
			return []byte(`{}`), 1, nil
		}
		if then != nil {
			return then(args)
		}
		return okAnswer(args)
	})
}

// settle publishes what a failed append left, without retrying the queue.
func (w *wireBroker) settle(t *testing.T) {
	t.Helper()
	if err := w.b.vms.resv.Settle(); err != nil {
		t.Fatal(err)
	}
}

func (w *wireBroker) pending(id string) *resvPending {
	w.b.vms.mu.Lock()
	defer w.b.vms.mu.Unlock()
	return w.b.vms.rl.pend[id]
}

// Finding 1: the tick must not write for, or remove the record of, a VM a
// delete holds. Run with -race.
func TestVMResvRetrySkipsABusyVM(t *testing.T) {
	w := newWireBroker(t, true)
	in, release := make(chan struct{}), make(chan struct{})
	refuseCreates(w, func(args []string) ([]byte, int, error) {
		if args[0] == "delete" {
			close(in)
			<-release
		}
		return okAnswer(args)
	})
	w.failLines(lineHas(`"event":"released"`), 1)
	if st, _ := w.postCreate(t, "r1"); st != 502 {
		t.Fatalf("refused create: %d", st)
	}
	id := "vm-000000000001"
	w.heal()
	w.settle(t)
	done := make(chan int)
	go func() { st, _ := w.del(t, id); done <- st }()
	<-in // the delete holds the busy mark and waits on the host
	w.reconcile()
	sameKinds(t, w.kinds(t), "reserved")
	if !w.hasRecord(id) || w.pending(id) == nil {
		t.Fatal("the tick acted on a VM a delete holds")
	}
	close(release)
	if st := <-done; st != 200 {
		t.Fatalf("delete: %d", st)
	}
	w.reconcile()
	w.reconcile()
	sameKinds(t, w.kinds(t), "reserved", "delete_observed", "released:deleted/live") // one release, never two
	if w.hasRecord(id) || w.pending(id) != nil {
		t.Fatal("record or pending decision left")
	}
}

// Finding 2: idUsedLocked runs under s.mu and must never wait on the journal.
func TestVMResvIdUsedTakesNoJournalLock(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	s := w.b.vms
	s.resv.mu.Lock() // an append is mid-fsync
	done := make(chan bool)
	go func() {
		s.mu.Lock()
		used := s.idUsedLocked(id)
		s.mu.Unlock()
		done <- used
	}()
	select {
	case used := <-done:
		s.resv.mu.Unlock()
		if !used {
			t.Fatal("an id the journal names reads as free")
		}
	case <-time.After(2 * time.Second):
		s.resv.mu.Unlock()
		<-done
		t.Fatal("idUsedLocked waited on the journal lock under s.mu")
	}
}

// Finding 2: the store's copy of the journal ids still covers an id the journal
// alone names, from this process and from an earlier one.
func TestVMResvRefusedIdIsNeverReused(t *testing.T) {
	w := newWireBroker(t, true)
	refuseCreates(w, nil)
	if st, _ := w.postCreate(t, "r1"); st != 502 {
		t.Fatalf("refused create: %d", st)
	}
	if w.hasRecord("vm-000000000001") {
		t.Fatal("refused record kept")
	}
	repeat := func(w *wireBroker) {
		ids := []string{"vm-000000000001", "vm-000000000002"}
		w.b.vms.newID = func() string { id := ids[0]; ids = append(ids[1:], "vm-000000000003"); return id }
	}
	w.answer(okAnswer)
	repeat(w)
	if doc := w.create(t, nil); doc["id"] != "vm-000000000002" {
		t.Fatalf("this process reused a journal id: %v", doc["id"])
	}
	w = w.reload(t, true)
	repeat(w)
	if doc := w.create(t, nil); doc["id"] != "vm-000000000003" {
		t.Fatalf("after a restart a journal id was reused: %v", doc["id"])
	}
}

// Finding 4 (rebutted, pinned): a conflict on an unresolved line means the issue
// id is already in the index, so resvRaise treating it as done drops nothing.
func TestVMResvIssueConflictMeansTheIssueIsOnRecord(t *testing.T) {
	j, _, _ := newResvT(t)
	mustAppend(t, j, tUnresolved(1, "i-1"))
	other := tUnresolved(1, "i-1")
	other.EffectiveAt++
	if _, _, err := j.Append(other); !errors.Is(err, errResvConflict) {
		t.Fatalf("want a conflict, got %v", err)
	}
	if st, ok := issueOf(j, "i-1"); !ok || st.OpenSeq == 0 {
		t.Fatalf("issue not on record: %+v %v", st, ok)
	}
}

// Finding 6: every source, reason and why the live paths write passes
// validation and loads again from disk.
func TestVMResvRepairAbortAndIssueLinesLoadAgain(t *testing.T) {
	j, dir, _ := newResvT(t)
	mustAppend(t, j, tReserved(1))
	mustAppend(t, j, tReserved(2))
	repair := tReleased(1, 1764499000)
	repair.Source = "repair"
	mustAppend(t, j, repair)
	abort := tReleased(2, 1764499000)
	abort.Reason = "create_aborted"
	mustAppend(t, j, abort)
	whys := []string{"birth_missing", "create_outcome_unknown", "delete_incomplete", "endpoint_uncertain", "clock_anomaly"}
	for i, why := range whys {
		u := tUnresolved(1, resvIssueID(resvVMID(1), why, strings.Repeat("1", i+1)))
		u.Why = why
		mustAppend(t, j, u)
	}
	j2, err := openVMResvJournal(dir, resvOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := vmOf(j2, resvVMID(1)); !ok || v.Released == nil || v.Released.Source != "repair" || v.Released.Reason != "deleted" {
		t.Fatalf("repair release after reload: %+v", v.Released)
	}
	if v, ok := vmOf(j2, resvVMID(2)); !ok || v.Released == nil || v.Released.Reason != "create_aborted" || v.Released.Source != "live" {
		t.Fatalf("aborted release after reload: %+v", v.Released)
	}
	for i, why := range whys {
		if st, ok := issueOf(j2, resvIssueID(resvVMID(1), why, strings.Repeat("1", i+1))); !ok || st.Why != why || st.ClosedSeq != 0 {
			t.Fatalf("%s after reload: %+v %v", why, st, ok)
		}
	}
}

// Finding 8: a B2 VM whose issue is already on record is not work, so the pass
// does not take its busy mark every 30 s.
func TestVMResvB2WithItsIssueOnRecordIsNoWork(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	w.b.vms.appendHook = func(name string, line []byte) error {
		if name == vmRunsFile && strings.Contains(string(line), "deleted_at") {
			return errors.New("disk full")
		}
		return nil
	}
	if st, _ := w.del(t, id); st == 200 {
		t.Fatal("the delete should have stopped at the tombstone")
	}
	s := w.b.vms
	v, _, _ := s.resv.VM(id)
	if !s.resvSweepWork(id, "B2", v) {
		t.Fatal("the first pass must raise delete_incomplete")
	}
	w.reconcile()
	v, _, _ = s.resv.VM(id)
	if s.resvSweepWork(id, "B2", v) {
		t.Fatal("a B2 VM with its issue on record is still work")
	}
}

// Finding 8: only a release by delete closes an issue as "deleted".
func TestVMResvRefusedEndDoesNotCloseAsDeleted(t *testing.T) {
	w := newWireBroker(t, true)
	s := w.b.vms
	id := "vm-0000000000aa"
	env := resvEnvelope{VM: id, Account: "acct-1", AccountSource: "reserved", EffectiveAt: 1_800_000_000}
	mustAppend(t, s.resv, resvReserved{resvEnvelope: env, Host: "vmh-a", VCPUs: 2, MemGiB: 4, DiskGiB: 20, CreatedAt: 1_800_000_000, RequestIDSHA256: resvSHA("r1"), Source: "create"})
	if err := s.resvRaiseUnknownCreate(id, "acct-1", 1_800_000_000, "r1"); err != nil {
		t.Fatal(err)
	}
	mustAppend(t, s.resv, resvReleased{resvEnvelope: env, Reason: "create_refused", Source: "live"})
	v, _, _ := s.resv.VM(id)
	if s.resvIssueWork(id, v) {
		t.Fatal("a refused end counted as issue work")
	}
	s.resvEnsureIssues(id, "acct-1")
	sameKinds(t, w.kinds(t), "reserved", "unresolved:create_outcome_unknown", "released:create_refused/live")
}

// Finding 8: a delete whose final save fails keeps the queued decision.
func TestVMResvFailedDeleteSaveKeepsThePendingDecision(t *testing.T) {
	id := "vm-000000000001"
	t.Run("unknown outcome: its issue is still raised, then closed", func(t *testing.T) {
		w := newWireBroker(t, true)
		w.answer(func(args []string) ([]byte, int, error) {
			if args[0] == "create" {
				return nil, 0, errors.New("ssh timeout")
			}
			return okAnswer(args)
		})
		w.failLines(lineHas(`"event":"unresolved"`), 1)
		w.postCreate(t, "r1")
		w.heal()
		w.settle(t)
		w.failNthSave(1) // the record cannot leave vms.json
		if st, _ := w.del(t, id); st == 200 {
			t.Fatal("the delete should have stopped at the save")
		}
		w.b.vms.saveHook = nil
		if w.pending(id) == nil {
			t.Fatal("the pending decision was dropped before the record left vms.json")
		}
		w.reconcile()
		w.reconcile()
		sameKinds(t, w.kinds(t), "reserved", "delete_observed", "released:deleted/live", "unresolved:create_outcome_unknown", "resolved:deleted")
		if w.hasRecord(id) {
			t.Fatal("record left")
		}
	})
	t.Run("refused: never a second release", func(t *testing.T) {
		w := newWireBroker(t, true)
		refuseCreates(w, nil)
		w.failLines(lineHas(`"event":"released"`), 1)
		w.postCreate(t, "r1")
		w.heal()
		w.settle(t)
		w.failNthSave(1)
		if st, _ := w.del(t, id); st == 200 {
			t.Fatal("the delete should have stopped at the save")
		}
		w.b.vms.saveHook = nil
		w.reconcile()
		w.reconcile()
		sameKinds(t, w.kinds(t), "reserved", "delete_observed", "released:deleted/live")
		if w.hasRecord(id) || w.pending(id) != nil {
			t.Fatal("record or pending decision left")
		}
	})
}
