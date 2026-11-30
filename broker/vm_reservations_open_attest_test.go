package main

import (
	"errors"
	"strings"
	"testing"
)

func tOpenAttest(n int) resvOpenAttest {
	vm := resvVMID(n)
	pass := strings.Repeat("a", 16)
	return resvOpenAttest{
		resvEnvelope: resvEnvelope{VM: vm, Account: "acct-1", AccountSource: "reserved", EffectiveAt: 1_800_000_100},
		AsOf: 1_800_000_100, Host: "vmh-a", PassID: pass, ReservedSeq: 1, HeldFrom: 1_800_000_000, PrefixSeq: 1,
	}
}

func tOpenSkip(n int, why string) resvOpenSkip {
	vm := resvVMID(n)
	return resvOpenSkip{
		resvEnvelope: resvEnvelope{VM: vm, Account: "acct-1", AccountSource: "reserved", EffectiveAt: 1_800_000_200},
		Host: "vmh-a", PassID: strings.Repeat("b", 16), Why: why, Since: 1_800_000_150,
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
		"bad pass id":  func() resvPayload { p := tOpenAttest(1); p.PassID = "short"; return p }(),
		"bad why":      tOpenSkip(1, "nope"),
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
	mustNotLoad(t, c, "vm_reservation_open_attest_reader_release")
	c.VMReservationOpenAttest = true
	c.VMReservationOpenAttestReaderRelease = "polaris-v2-r8"
	if err := validateVMConfig(c); err != nil {
		t.Fatal(err)
	}
	c.VMReservationOpenAttest = true
	c.VMReservationJournal = false
	mustNotLoad(t, c, "vm_reservation_open_attest needs vm_reservation_journal")
}