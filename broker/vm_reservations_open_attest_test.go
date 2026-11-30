package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func tOpenAttest(n int) resvOpenAttest {
	vm := resvVMID(n)
	pass := strings.Repeat("a", 16)
	return resvOpenAttest{
		resvEnvelope: resvEnvelope{VM: vm, Account: "acct-1", AccountSource: "reserved", EffectiveAt: 1_800_000_100},
		AsOf:         1_800_000_100, Host: "vmh-a", PassID: pass, ReservedSeq: 1, HeldFrom: 1_800_000_000, PrefixSeq: 1,
	}
}

func tOpenSkip(n int, why string) resvOpenSkip {
	vm := resvVMID(n)
	return resvOpenSkip{
		resvEnvelope: resvEnvelope{VM: vm, Account: "acct-1", AccountSource: "reserved", EffectiveAt: 1_800_000_200},
		Host:         "vmh-a", PassID: strings.Repeat("b", 16), Why: why, Since: 1_800_000_150,
	}
}

func TestVMResvAppendOpenAttestAndSkip(t *testing.T) {
	j, dir, _ := newResvT(t)
	mustAppend(t, j, tReserved(1))
	if _, _, err := j.Append(tOpenAttest(1)); err != nil {
		t.Fatalf("open_attest: %v", err)
	}
	if _, _, err := j.Append(tOpenSkip(1, "creating")); err != nil {
		t.Fatalf("open_skip: %v", err)
	}
	st, err := j.Stats()
	if err != nil || st.Kinds["open_attest"] != 1 || st.Kinds["open_skip"] != 1 {
		t.Fatalf("stats: %v %#v", err, st.Kinds)
	}
	v, ok := vmOf(j, resvVMID(1))
	if !ok || v.UsableAttestAsOf != 1_800_000_100 || v.LastOpenSkipWhy != "creating" {
		t.Fatalf("view: ok=%v %+v", ok, v)
	}
	if len(resvLines(resvRead(t, dir))) != 3 {
		t.Fatal("file lines")
	}
}

func TestVMResvOpenAttestAppendValidation(t *testing.T) {
	j, dir, _ := newResvT(t)
	mustAppend(t, j, tReserved(1))
	bad := map[string]resvPayload{
		"bad pass id": func() resvPayload { p := tOpenAttest(1); p.PassID = "short"; return p }(),
		"bad why":     tOpenSkip(1, "nope"),
		"as_of mismatch": func() resvPayload {
			p := tOpenAttest(1)
			p.EffectiveAt = 1
			return p
		}(),
	}
	for name, p := range bad {
		if _, _, err := j.Append(p); !errors.Is(err, errResvBadEvent) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if len(resvLines(resvRead(t, dir))) != 1 {
		t.Fatal("refused kinds touched the journal")
	}
}

func TestResvOpenAttestEligibility(t *testing.T) {
	birth := &resvReserved{resvEnvelope: resvEnvelope{EffectiveAt: 1}}
	vOpen := resvVMView{Reserved: birth, ReservedSeq: 1}
	vIssue := resvVMView{Reserved: birth, ReservedSeq: 1, OpenIssueIDs: []string{"i"}}
	s := &vmStore{busy: map[string]bool{}, rl: resvLive{recovered: true, pend: map[string]*resvPending{}}}
	id := "vm-000000000001"
	cases := []struct {
		rec *vmRecord
		v   resvVMView
		ok  bool
		why string
	}{
		{nil, vOpen, true, ""},
		{&vmRecord{DesiredState: vmStateCreating}, vOpen, false, "creating"},
		{nil, vIssue, false, "issue_open"},
	}
	for _, c := range cases {
		ok, why := resvOpenAttestEligibility(s, id, c.rec, c.v)
		if ok != c.ok || why != c.why {
			t.Fatalf("rec=%v ok=%v why=%q want ok=%v why=%q", c.rec, ok, why, c.ok, c.why)
		}
	}
	s.busy[id] = true
	if ok, why := resvOpenAttestEligibility(s, id, nil, vOpen); ok || why != "op_in_flight" {
		t.Fatalf("busy: ok=%v why=%q", ok, why)
	}
	s.busy[id] = false
	s.rl.pend[id] = &resvPending{kind: "unknown"}
	if ok, why := resvOpenAttestEligibility(s, id, nil, vOpen); ok || why != "outcome_unknown" {
		t.Fatalf("pend: ok=%v why=%q", ok, why)
	}
}

func TestResvOpenAttestCadenceGating(t *testing.T) {
	v := resvVMView{}
	if !resvOpenAttestShouldWrite(v, 1_000) {
		t.Fatal("no usable anchor yet")
	}
	v = resvVMView{UsableAttestAsOf: 1_000}
	v.UsableAttestAsOf = 1_000
	if resvOpenAttestShouldWrite(v, 2_000) {
		t.Fatal("within cadence")
	}
	if !resvOpenAttestShouldWrite(v, 4_601) {
		t.Fatal("after cadence")
	}
	v2 := resvVMView{}
	if ok, _ := resvOpenSkipShouldWrite(v2, "creating", 5_000); !ok {
		t.Fatal("new why")
	}
	v2.LastOpenSkipWhy, v2.LastOpenSkipAt, v2.LastOpenSkipSince = "creating", 5_000, 4_900
	if ok, _ := resvOpenSkipShouldWrite(v2, "creating", 5_100); ok {
		t.Fatal("same why inside hour")
	}
	if ok, since := resvOpenSkipShouldWrite(v2, "creating", 9_001); !ok || since != 4_900 {
		t.Fatalf("hourly skip since=%d", since)
	}
	if ok, since := resvOpenSkipShouldWrite(v2, "issue_open", 9_100); !ok || since != 9_100 {
		t.Fatalf("why change since=%d", since)
	}
}

func TestVMResvOpenAttestConfigGate(t *testing.T) {
	c := vmConfig(t, true, t.TempDir())
	c.VMReservationJournal = true
	c.VMReservationOpenAttest = true
	mustNotLoad(t, c, "vm_reservation_open_attest_reader_release")
	c.VMReservationOpenAttestReaderRelease = "polaris-v2-r8"
	if err := validateVMConfig(c); err != nil {
		t.Fatal(err)
	}
	c.VMReservationOpenAttest = true
	c.VMReservationJournal = false
	mustNotLoad(t, c, "vm_reservation_open_attest needs vm_reservation_journal")
}

// openAttestWire is a journalled broker with three VMs on one host and the pass writer armed.
func openAttestWire(t *testing.T) (*wireBroker, string, []string) {
	t.Helper()
	w := newWireBroker(t, true)
	w.now = time.Now().Add(time.Hour) // after the journal's own clock, so the pass clock is healthy
	w.answer(okAnswer)
	var ids []string
	for i := 0; i < 3; i++ {
		ids = append(ids, w.create(t, map[string]any{"vcpus": 1, "host": "vmh-b", "request_id": fmt.Sprintf("r%d", i)})["id"].(string))
	}
	host := w.b.vms.recs[ids[0]].Host
	for _, id := range ids {
		if w.b.vms.recs[id].Host != host {
			t.Fatalf("VMs landed on different hosts")
		}
	}
	w.b.vms.oa = &resvOpenAttestLive{readerRelease: "r", lastPass: map[string]time.Time{}}
	return w, host, ids
}

func (w *wireBroker) linesOf(t *testing.T, kind string) []map[string]any {
	var out []map[string]any
	for _, m := range w.journal(t) {
		if m["event"] == kind {
			out = append(out, m)
		}
	}
	return out
}

func TestResvOpenAttestHostPassAttestsEveryVMOnTheHost(t *testing.T) {
	w, host, ids := openAttestWire(t)
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "list" {
			var names []string
			for _, id := range ids {
				names = append(names, fmt.Sprintf(`{"name":%q}`, id))
			}
			return []byte(`{"vms":[` + strings.Join(names, ",") + `]}`), 0, nil
		}
		return okAnswer(args)
	})
	w.b.vms.resvOpenAttestHostPass(context.Background(), host, w.b.vms.hosts[host])
	if got := len(w.linesOf(t, "open_attest")); got != len(ids) {
		t.Fatalf("open_attest lines = %d, want %d (one per VM); skips: %v", got, len(ids), w.linesOf(t, "open_skip"))
	}
	if skips := w.linesOf(t, "open_skip"); len(skips) != 0 {
		t.Fatalf("unexpected skips: %v", skips)
	}
}

func TestResvOpenAttestHostPassSkipsAVMThatChangedNotOneThatDidNot(t *testing.T) {
	w, host, ids := openAttestWire(t)
	rel := tReleased(0, w.now.Unix())
	rel.VM = ids[0]
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "list" {
			w.b.vms.resv.Append(rel)
			var names []string
			for _, id := range ids {
				names = append(names, fmt.Sprintf(`{"name":%q}`, id))
			}
			return []byte(`{"vms":[` + strings.Join(names, ",") + `]}`), 0, nil
		}
		return okAnswer(args)
	})
	w.b.vms.resvOpenAttestHostPass(context.Background(), host, w.b.vms.hosts[host])
	if got := len(w.linesOf(t, "open_attest")); got != len(ids)-1 {
		t.Fatalf("open_attest lines = %d, want %d", got, len(ids)-1)
	}
	skips := w.linesOf(t, "open_skip")
	if len(skips) != 1 || skips[0]["vm"] != ids[0] || skips[0]["why"] != "changed_during_pass" {
		t.Fatalf("skips: %v", skips)
	}
}

func TestResvOpenAttestHostPassNoVMsArrayIsAFailedListing(t *testing.T) {
	for name, answer := range map[string]string{"missing": `{"ok":true}`, "null": `{"vms":null}`, "not an array": `{"vms":"x"}`} {
		t.Run(name, func(t *testing.T) {
			w, host, ids := openAttestWire(t)
			w.answer(func(args []string) ([]byte, int, error) {
				if args[0] == "list" {
					return []byte(answer), 0, nil
				}
				return okAnswer(args)
			})
			w.b.vms.resvOpenAttestHostPass(context.Background(), host, w.b.vms.hosts[host])
			if n := len(w.linesOf(t, "unresolved")); n != 0 {
				t.Fatalf("a listing with no vms array raised %d issue(s)", n)
			}
			skips := w.linesOf(t, "open_skip")
			if len(skips) != len(ids) {
				t.Fatalf("skips = %d, want %d", len(skips), len(ids))
			}
			for _, sk := range skips {
				if sk["why"] != "listing_failed" {
					t.Fatalf("skip: %v", sk)
				}
			}
		})
	}
}
