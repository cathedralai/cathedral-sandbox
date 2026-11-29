package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type wireBroker struct {
	*vmTestBroker
	dir string
	cfg config
}

func newWireBroker(t *testing.T, journal bool) *wireBroker {
	t.Helper()
	dir := t.TempDir()
	c := vmConfig(t, true, dir)
	c.VMReservationJournal = journal
	w := &wireBroker{vmTestBroker: loadVMTestBroker(t, writeConfig(t, c)), dir: dir, cfg: c}
	n := 0
	w.b.vms.newID = func() string { n++; return fmt.Sprintf("vm-%012x", n) }
	return w
}

func (w *wireBroker) reload(t *testing.T, journal bool) *wireBroker {
	c := w.cfg
	c.VMReservationJournal = journal
	nw := &wireBroker{vmTestBroker: loadVMTestBroker(t, writeConfig(t, c)), dir: w.dir, cfg: c}
	n := 100
	nw.b.vms.newID = func() string { n++; return fmt.Sprintf("vm-%012x", n) }
	return nw
}

// journal is every line but control lines: with the setting on, the first load
// writes migration_done (vm_reservations_startup.go), which has its own tests.
func (w *wireBroker) journal(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range resvLines(resvRead(t, w.dir)) {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		if m["event"] != "control" {
			out = append(out, m)
		}
	}
	return out
}

func (w *wireBroker) events(t *testing.T) []string {
	var out []string
	for _, m := range w.journal(t) {
		out = append(out, fmt.Sprint(m["event"], ":", m["vm"]))
	}
	return out
}

func (w *wireBroker) del(t *testing.T, id string) (int, map[string]any) {
	t.Helper()
	return w.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id})
}

func (w *wireBroker) answer(fn func(args []string) ([]byte, int, error)) {
	w.host.mu.Lock()
	w.host.answer = fn
	w.host.mu.Unlock()
}

func (w *wireBroker) read(t *testing.T, name string) string {
	b, err := os.ReadFile(filepath.Join(w.dir, name))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

func okAnswer(args []string) ([]byte, int, error) { return []byte(`{"ok":true}` + "\n"), 0, nil }

// ---------------------------------------------------------------- setting off

// stripReservedAt removes reserved_at (journal on only, piece 4) from a list
// answer and says how many views had it.
func stripReservedAt(doc map[string]any) int {
	n := 0
	vms, _ := doc["vms"].([]any)
	for _, v := range vms {
		if m, ok := v.(map[string]any); ok {
			if _, has := m["reserved_at"]; has {
				delete(m, "reserved_at")
				n++
			}
		}
	}
	return n
}

func TestVMResvWireOffCreatesNoFileAndBehavesAsOn(t *testing.T) {
	stripped := map[*wireBroker][]int{}
	scenario := func(w *wireBroker) []string {
		var tr []string
		st, doc := w.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-1", "vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "r1"})
		tr = append(tr, fmt.Sprint(st, doc))
		st, doc = w.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-1", "vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "r1"})
		tr = append(tr, fmt.Sprint(st, doc))
		st, doc = w.call(t, "operator-key", "GET", "/v1/broker/vms", nil)
		stripped[w] = append(stripped[w], stripReservedAt(doc))
		tr = append(tr, fmt.Sprint(st, doc))
		st, doc = w.del(t, "vm-000000000001")
		tr = append(tr, fmt.Sprint(st, doc))
		st, doc = w.del(t, "vm-000000000001")
		tr = append(tr, fmt.Sprint(st, doc))
		st, doc = w.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-1", "vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "r2"})
		tr = append(tr, fmt.Sprint(st, doc))
		for _, c := range w.host.calls {
			tr = append(tr, strings.Join(c, " "))
		}
		tr = append(tr, w.read(t, vmsFile), w.read(t, vmRunsFile), w.read(t, vmHistoryFile))
		// A restart: with the setting on, startup recovery runs and must change nothing.
		nw := w.reload(t, w.cfg.VMReservationJournal)
		st, doc = nw.call(t, "operator-key", "GET", "/v1/broker/vms", nil)
		stripped[w] = append(stripped[w], stripReservedAt(doc))
		tr = append(tr, fmt.Sprint(st, doc), nw.read(t, vmsFile), nw.read(t, vmRunsFile), fmt.Sprint(nw.host.count()))
		return tr
	}
	off, on := newWireBroker(t, false), newWireBroker(t, true)
	a, b := scenario(off), scenario(on)
	if len(a) != len(b) {
		t.Fatalf("transcripts differ in length: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("step %d differs with the journal on:\n off %s\n  on %s", i, a[i], b[i])
		}
	}
	if fmt.Sprint(stripped[off]) != "[0 0]" || fmt.Sprint(stripped[on]) != "[1 1]" {
		t.Fatalf("reserved_at in the list views: off %v, on %v (want only on, once per VM)", stripped[off], stripped[on])
	}
	if off.b.vms.resv != nil {
		t.Fatal("journal opened with the setting off")
	}
	entries, _ := os.ReadDir(off.dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), "reservation") {
			t.Fatalf("a journal file exists with the setting off: %s", e.Name())
		}
	}
	if len(on.journal(t)) == 0 {
		t.Fatal("setting on wrote nothing")
	}
}

func TestVMResvWireConfigNeedsVMs(t *testing.T) {
	c := vmConfig(t, false, t.TempDir())
	c.VMReservationJournal = true
	mustNotLoad(t, c, "vm_reservation_journal needs vms_enabled")
}

// ---------------------------------------------------------------- create

func TestVMResvWireReservedIsDurableBeforeTheHostCall(t *testing.T) {
	w := newWireBroker(t, true)
	var atCreate struct{ journal, vms string }
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "create" {
			atCreate.journal, atCreate.vms = w.read(t, vmResvFile), w.read(t, vmsFile)
		}
		return okAnswer(args)
	})
	doc := w.create(t, map[string]any{"request_id": "r1"})
	id := doc["id"].(string)
	if !strings.Contains(atCreate.vms, id) {
		t.Fatalf("vms.json did not hold the record when the host was called: %q", atCreate.vms)
	}
	ls := resvLines([]byte(atCreate.journal))
	if len(ls) != 2 || !strings.Contains(ls[0], `"kind":"migration_done"`) || !strings.Contains(ls[1], `"event":"reserved"`) {
		t.Fatalf("journal at the host call: %q", atCreate.journal)
	}
	var m map[string]any
	json.Unmarshal([]byte(ls[1]), &m)
	if m["vm"] != id || m["account"] != "acct-1" || m["account_source"] != "reserved" || m["host"] != "vmh-a" || m["vcpus"] != float64(2) ||
		m["mem_gib"] != float64(4) || m["disk_gib"] != float64(20) || m["source"] != "create" || m["created_at"] != m["effective_at"] || m["created_at"] != doc["created_at"] {
		t.Fatalf("reserved line: %v (view %v)", m, doc)
	}
}

func TestVMResvWireJournalUnavailableSendsNothingAndKeepsNoPlace(t *testing.T) {
	cases := map[string]func(t *testing.T, w *wireBroker) *wireBroker{
		"corrupt file at start": func(t *testing.T, w *wireBroker) *wireBroker {
			resvWrite(t, w.dir, []byte("{broken}\n"))
			return w.reload(t, true)
		},
		"dirty journal": func(t *testing.T, w *wireBroker) *wireBroker {
			w.b.vms.resv.write = func(*os.File, []byte) (int, error) { return 0, errors.New("injected") }
			w.b.vms.resv.Append(resvControl{resvEnvelope: resvEnvelope{EffectiveAt: 1}, Kind: "probe"})
			return w
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			w := setup(t, newWireBroker(t, true))
			calls := w.host.count()
			req := map[string]any{"account": "acct-1", "vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key()}
			st, doc := w.call(t, "operator-key", "POST", "/v1/broker/vms", req)
			if st != 503 || vmErrCode(doc) != "reservation_journal_unavailable" {
				t.Fatalf("create: %d %v", st, doc)
			}
			if w.host.count() != calls {
				t.Fatal("the host was called")
			}
			if _, list := w.call(t, "operator-key", "GET", "/v1/broker/vms", nil); fmt.Sprint(list["vms"]) != "[]" {
				t.Fatalf("a place is still held: %v", list)
			}
			if strings.Contains(w.read(t, vmsFile), `"id"`) {
				t.Fatalf("vms.json keeps a record: %s", w.read(t, vmsFile))
			}
		})
	}
}

func TestVMResvWireAppendFailureAfterGateRemovesRecord(t *testing.T) {
	w := newWireBroker(t, true)
	fail := true
	w.b.vms.resv.write = func(f *os.File, b []byte) (int, error) {
		if fail {
			return 0, errors.New("injected")
		}
		return f.Write(b)
	}
	req := map[string]any{"account": "acct-1", "vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key()}
	st, doc := w.call(t, "operator-key", "POST", "/v1/broker/vms", req)
	if st != 503 || vmErrCode(doc) != "reservation_journal_unavailable" || w.host.count() != 0 {
		t.Fatalf("create: %d %v, host calls %d", st, doc, w.host.count())
	}
	if _, list := w.call(t, "operator-key", "GET", "/v1/broker/vms", nil); fmt.Sprint(list["vms"]) != "[]" {
		t.Fatalf("a place is still held: %v", list)
	}
	fail = false
	if err := w.b.vms.resv.Settle(); err != nil {
		t.Fatal(err)
	}
	if again := w.create(t, nil); again["ssh_port"] != float64(22000) {
		t.Fatalf("the port was not freed: %v", again)
	}
}

func TestVMResvWireRefusedCreateIsReleasedUnknownIsNot(t *testing.T) {
	w := newWireBroker(t, true)
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "create" {
			return []byte(`{}`), 1, nil // the host refuses
		}
		return okAnswer(args)
	})
	req := map[string]any{"account": "acct-1", "vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key()}
	if st, _ := w.call(t, "operator-key", "POST", "/v1/broker/vms", req); st != 502 {
		t.Fatalf("refused create: %d", st)
	}
	ev := w.journal(t)
	if len(ev) != 2 || ev[0]["event"] != "reserved" || ev[1]["event"] != "released" || ev[1]["reason"] != "create_refused" || ev[1]["source"] != "live" || ev[1]["vm"] != ev[0]["vm"] {
		t.Fatalf("journal: %v", ev)
	}
	// An unknown outcome (the host did not answer) is not evidence of an end.
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "create" {
			return nil, 0, errors.New("ssh timeout")
		}
		return okAnswer(args)
	})
	if st, _ := w.call(t, "operator-key", "POST", "/v1/broker/vms", req); st != 502 {
		t.Fatalf("unknown create: %d", st)
	}
	ev = w.journal(t)
	if len(ev) != 4 || ev[2]["event"] != "reserved" || ev[3]["event"] != "unresolved" || ev[3]["why"] != "create_outcome_unknown" || ev[3]["vm"] != ev[2]["vm"] {
		t.Fatalf("an unknown outcome must raise an issue and write no release: %v", ev)
	}
}

// ---------------------------------------------------------------- delete

func TestVMResvWireDeleteObservedThenTombstoneThenReleased(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	var atTombstone, atRelease struct{ journal, runs string }
	w.b.vms.appendHook = func(name string, line []byte) error {
		if name == vmRunsFile && strings.Contains(string(line), "deleted_at") {
			atTombstone.journal = w.read(t, vmResvFile)
		}
		return nil
	}
	w.b.vms.resv.write = func(f *os.File, b []byte) (int, error) {
		if strings.Contains(string(b), `"event":"released"`) {
			atRelease.journal, atRelease.runs = w.read(t, vmResvFile), w.read(t, vmRunsFile)
		}
		return f.Write(b)
	}
	tick := int64(0) // every clock read is a second later, so the observation and the tombstone differ
	w.b.vms.now = func() time.Time { tick++; return time.Unix(1_800_000_000+tick, 0) }
	if st, doc := w.del(t, id); st != 200 {
		t.Fatalf("delete: %d %v", st, doc)
	}
	if !strings.Contains(atTombstone.journal, `"event":"delete_observed"`) || strings.Contains(atTombstone.journal, `"event":"released"`) {
		t.Fatalf("at the tombstone the journal held: %q", atTombstone.journal)
	}
	if !strings.Contains(atRelease.runs, "deleted_at") || !strings.Contains(atRelease.journal, `"event":"delete_observed"`) {
		t.Fatalf("at the release: runs %q journal %q", atRelease.runs, atRelease.journal)
	}
	ev := w.journal(t)
	if len(ev) != 3 || ev[1]["event"] != "delete_observed" || ev[1]["certain"] != true || ev[2]["event"] != "released" || ev[2]["reason"] != "deleted" || ev[2]["source"] != "live" {
		t.Fatalf("journal: %v", ev)
	}
	if ev[2]["effective_at"] != ev[1]["effective_at"] || ev[2]["endpoint_uncertain"] != nil || ev[2]["account"] != "acct-1" || ev[2]["account_source"] != "reserved" {
		t.Fatalf("release does not copy the observation: %v vs %v", ev[2], ev[1])
	}
	if ev[1]["effective_at"].(float64) <= ev[0]["effective_at"].(float64) {
		t.Fatalf("the end is not after the birth: %v", ev)
	}
}

func TestVMResvWireAlreadyAbsentIsUncertain(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "delete" {
			return []byte(`{"name":"` + id + `","deleted":true,"existed":false}` + "\n"), 0, nil
		}
		return okAnswer(args)
	})
	if st, _ := w.del(t, id); st != 200 {
		t.Fatalf("delete: %d", st)
	}
	ev := w.journal(t)
	if len(ev) != 4 || ev[1]["certain"] != false || ev[2]["endpoint_uncertain"] != true || ev[3]["event"] != "unresolved" || ev[3]["why"] != "endpoint_uncertain" {
		t.Fatalf("journal: %v", ev)
	}
}

func TestVMResvWireDeleteWithoutHostEvidenceWritesNoEnd(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "delete" {
			return nil, 0, errors.New("ssh timeout")
		}
		return okAnswer(args)
	})
	if st, _ := w.del(t, id); st == 200 {
		t.Fatal("delete succeeded without a host answer")
	}
	if ev := w.events(t); len(ev) != 1 {
		t.Fatalf("an unanswered delete wrote lines: %v", ev)
	}
}

func TestVMResvWireJournalFailureNeverBlocksDelete(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	w.b.vms.resv.write = func(*os.File, []byte) (int, error) { return 0, errors.New("injected") }
	if st, doc := w.del(t, id); st != 200 {
		t.Fatalf("delete: %d %v", st, doc)
	}
	if st, _ := w.call(t, "operator-key", "GET", "/v1/broker/vms/"+id, nil); st != 404 {
		t.Fatalf("the VM is still there: %d", st)
	}
	if ev := w.events(t); len(ev) != 1 {
		t.Fatalf("journal: %v", ev)
	}
	// With the journal unreadable from the start the delete still works.
	w2 := newWireBroker(t, false)
	id2 := w2.create(t, nil)["id"].(string)
	resvWrite(t, w2.dir, []byte("{broken}\n"))
	w2 = w2.reload(t, true)
	if st, doc := w2.del(t, id2); st != 200 {
		t.Fatalf("delete with an unreadable journal: %d %v", st, doc)
	}
}

func TestVMResvWireReplayedDeleteWritesNothingTwiceAndNoJournalIOUnderLock(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	s := w.b.vms
	locked := func(op string) {
		if !s.mu.TryLock() {
			t.Errorf("journal %s while vmStore.mu is held", op)
			return
		}
		s.mu.Unlock()
	}
	s.resv.read = func(f *os.File, p []byte, off int64) (int, error) { locked("read"); return f.ReadAt(p, off) }
	s.resv.write = func(f *os.File, b []byte) (int, error) { locked("write"); return f.Write(b) }
	s.saveHook = func() error { return errors.New("crash") } // the removal from vms.json fails once
	if st, _ := w.del(t, id); st == 200 {
		t.Fatal("the delete should have stopped at the save")
	}
	s.saveHook = nil
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "delete" {
			return []byte(`{"deleted":true,"existed":false}` + "\n"), 0, nil // the host has nothing left
		}
		return okAnswer(args)
	})
	if st, doc := w.del(t, id); st != 200 {
		t.Fatalf("replayed delete: %d %v", st, doc)
	}
	ev := w.journal(t)
	if len(ev) != 3 || ev[1]["event"] != "delete_observed" || ev[1]["certain"] != true || ev[2]["event"] != "released" || ev[2]["endpoint_uncertain"] != nil {
		t.Fatalf("a replay changed the journal: %v", ev)
	}
}

// birthlessVM is a VM the journal has no birth for: created while the setting
// was off after migration_done was written, so startup holds it (birth_missing).
func birthlessVM(t *testing.T) (*wireBroker, string) {
	t.Helper()
	w := newWireBroker(t, true).reload(t, false)
	id := w.create(t, nil)["id"].(string)
	return w.reload(t, true), id
}

func TestVMResvWireDeleteOfAVMWithNoBirth(t *testing.T) {
	w, id := birthlessVM(t)
	if st, doc := w.del(t, id); st != 200 {
		t.Fatalf("delete: %d %v", st, doc)
	}
	ev := w.journal(t)
	if len(ev) != 3 || ev[0]["why"] != "birth_missing" || ev[1]["event"] != "delete_observed" || ev[1]["account_source"] != "record" || ev[2]["event"] != "released" || ev[2]["account_source"] != "record" {
		t.Fatalf("journal: %v", ev)
	}
}

func vmErrMsg(doc map[string]any) string {
	e, _ := doc["error"].(map[string]any)
	m, _ := e["message"].(string)
	return m
}

func wireCreateBody(requestID string) map[string]any {
	b := map[string]any{"account": "acct-1", "vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key()}
	if requestID != "" {
		b["request_id"] = requestID
	}
	return b
}

func TestVMResvWireReplayIsAnsweredWhileTheJournalIsUnavailable(t *testing.T) {
	w := newWireBroker(t, true)
	first := w.create(t, map[string]any{"request_id": "r1"})
	// Make the journal unavailable: a failed append leaves it dirty.
	w.b.vms.resv.write = func(*os.File, []byte) (int, error) { return 0, errors.New("injected") }
	w.b.vms.resv.Append(resvControl{resvEnvelope: resvEnvelope{EffectiveAt: 1}, Kind: "probe"})
	calls := w.host.count()
	st, doc := w.call(t, "operator-key", "POST", "/v1/broker/vms", wireCreateBody("r1"))
	if st != 200 || doc["id"] != first["id"] {
		t.Fatalf("replay: %d %v", st, doc)
	}
	// The same id with another body is still the idempotency error, not a 503.
	other := wireCreateBody("r1")
	other["vcpus"] = 3
	if st, doc := w.call(t, "operator-key", "POST", "/v1/broker/vms", other); st != 409 || vmErrCode(doc) != "idempotency_key_reused" {
		t.Fatalf("reused id: %d %v", st, doc)
	}
	// A new create is refused, in words a customer can read.
	st, doc = w.call(t, "operator-key", "POST", "/v1/broker/vms", wireCreateBody("r2"))
	if st != 503 || vmErrCode(doc) != "reservation_journal_unavailable" || vmErrMsg(doc) != "the VM was not created" {
		t.Fatalf("new create: %d %v", st, doc)
	}
	if w.host.count() != calls {
		t.Fatal("the host was called")
	}
}

func TestVMResvWireFailedClearAfterRefusedBirthKeepsMemoryEqualToDisk(t *testing.T) {
	w := newWireBroker(t, true)
	s := w.b.vms
	s.resv.write = func(*os.File, []byte) (int, error) { return 0, errors.New("injected") }
	saves := 0
	s.saveHook = func() error { // the first save places the record; the one that clears it fails
		saves++
		if saves == 2 {
			return errors.New("disk full")
		}
		return nil
	}
	st, doc := w.call(t, "operator-key", "POST", "/v1/broker/vms", wireCreateBody("r1"))
	msg := fmt.Sprint(doc["error"])
	if st != 500 || vmErrCode(doc) != "state_not_saved" || !strings.Contains(msg, "not sent to the host") || !strings.Contains(msg, "delete") {
		t.Fatalf("create: %d %v", st, doc)
	}
	if w.host.count() != 0 {
		t.Fatal("the host was called")
	}
	if !strings.Contains(w.read(t, vmsFile), "vm-000000000001") {
		t.Fatalf("test setup: vms.json should still hold the record: %s", w.read(t, vmsFile))
	}
	s.mu.Lock()
	rec, held, busy := s.recs["vm-000000000001"], len(s.recs), s.busy["vm-000000000001"]
	s.mu.Unlock()
	if rec == nil || held != 1 || busy {
		t.Fatalf("memory differs from disk: record %v, %d records, busy %v", rec, held, busy)
	}
	// The way out is the delete, as the answer says.
	s.saveHook = nil
	if st, doc := w.del(t, "vm-000000000001"); st != 200 {
		t.Fatalf("delete: %d %v", st, doc)
	}
	if strings.Contains(w.read(t, vmsFile), "vm-000000000001") {
		t.Fatal("record still on disk after the delete")
	}
}

func TestVMResvWireReleaseWindowIsPanicSafe(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	s := w.b.vms
	s.resv.write = func(f *os.File, b []byte) (int, error) {
		if strings.Contains(string(b), `"event":"released"`) {
			panic("injected panic in the journal")
		}
		return f.Write(b)
	}
	func() {
		defer func() { recover() }()
		w.del(t, id)
	}()
	// An unbalanced Unlock would have killed the process; the lock must also be free.
	if !s.mu.TryLock() {
		t.Fatal("vmStore.mu is held after a panic in the release window")
	}
	s.mu.Unlock()
}

func TestVMResvWireSameRequestIdDuringTheGateIsPlacedOnce(t *testing.T) {
	w := newWireBroker(t, true)
	j := w.b.vms.resv
	j.mu.Lock() // holds both creates inside the gate, after their first replay check
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i], _ = w.call(t, "operator-key", "POST", "/v1/broker/vms", wireCreateBody("same"))
		}(i)
	}
	time.Sleep(300 * time.Millisecond)
	j.mu.Unlock()
	wg.Wait()
	created := 0
	for _, c := range codes {
		if c == 201 {
			created++
		} else if c != 200 && c != 409 {
			t.Fatalf("answers %v", codes)
		}
	}
	hostCreates := 0
	for _, c := range w.host.calls {
		if c[1] == "create" {
			hostCreates++
		}
	}
	if created != 1 || hostCreates != 1 || len(w.journal(t)) != 1 {
		t.Fatalf("answers %v, host creates %d, journal lines %d", codes, hostCreates, len(w.journal(t)))
	}
}

func TestVMResvWireLongestAccountIsRecorded(t *testing.T) {
	w := newWireBroker(t, true)
	acct := strings.Repeat("a", 128)
	doc := w.create(t, map[string]any{"account": acct})
	ev := w.journal(t)
	if len(ev) != 1 || ev[0]["account"] != acct || ev[0]["vm"] != doc["id"] {
		t.Fatalf("journal: %v", ev)
	}
}
