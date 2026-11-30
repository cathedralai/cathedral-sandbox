package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func feedSeqs(t *testing.T, events []any) []int64 {
	t.Helper()
	out := make([]int64, len(events))
	for i, e := range events {
		m := e.(map[string]any)
		out[i] = int64(m["seq"].(float64))
	}
	return out
}

func TestVMResvFeedJournalOffAnswers503(t *testing.T) {
	w := newWireBroker(t, false)
	for _, path := range []string{"/v1/broker/vm-reservation-events", "/v1/broker/vm-reservation-events?after=0&limit=10"} {
		if st, doc := w.call(t, "operator-key", "GET", path, nil); st != 503 || vmErrCode(doc) != "reservation_journal_unavailable" {
			t.Fatalf("%s: %d %v, want 503 reservation_journal_unavailable", path, st, doc)
		}
	}
}

func TestVMResvFeedOperatorKeyOnly(t *testing.T) {
	w := newWireBroker(t, true)
	for _, key := range []string{"", "key1"} {
		if st, doc := w.call(t, key, "GET", "/v1/broker/vm-reservation-events", nil); st != 401 || vmErrCode(doc) != "unauthorized" {
			t.Fatalf("key %q: %d %v, want 401", key, st, doc)
		}
	}
}

func TestVMResvFeedQueryValidation(t *testing.T) {
	w := newWireBroker(t, true)
	for _, path := range []string{
		"/v1/broker/vm-reservation-events?after=x",
		"/v1/broker/vm-reservation-events?after=-1",
		"/v1/broker/vm-reservation-events?limit=0",
		"/v1/broker/vm-reservation-events?limit=501",
		"/v1/broker/vm-reservation-events?account=bad%20space",
	} {
		if st, _ := w.call(t, "operator-key", "GET", path, nil); st != 400 {
			t.Fatalf("%s: status %d, want 400", path, st)
		}
	}
	if st, _ := w.call(t, "operator-key", "POST", "/v1/broker/vm-reservation-events", nil); st != 405 {
		t.Fatalf("POST: %d, want 405", st)
	}
}

func TestVMResvFeedPagesMatchJournal(t *testing.T) {
	noSync(t)
	w := newWireBroker(t, true)
	j := w.b.vms.resv
	for i := 1; i <= 12; i++ {
		mustAppend(t, j, tReserved(i))
	}
	hw := hw(j)
	cases := []struct {
		after, limit int
		wantNext     int64
		wantN        int
		wantFirst    int64
	}{
		{0, 5, 5, 5, 1},
		{5, 5, 10, 5, 6},
		{10, 5, 13, 3, 11},
		{13, 10, 13, 0, 0},
	}
	for _, c := range cases {
		path := fmt.Sprintf("/v1/broker/vm-reservation-events?after=%d&limit=%d", c.after, c.limit)
		st, doc := w.call(t, "operator-key", "GET", path, nil)
		if st != 200 {
			t.Fatalf("%s: %d %v", path, st, doc)
		}
		if int64(doc["next_after"].(float64)) != c.wantNext {
			t.Fatalf("%s: next_after %v, want %d", path, doc["next_after"], c.wantNext)
		}
		if int64(doc["high_water"].(float64)) != hw {
			t.Fatalf("%s: high_water %v, want %d", path, doc["high_water"], hw)
		}
		events := doc["events"].([]any)
		if len(events) != c.wantN {
			t.Fatalf("%s: %d events, want %d", path, len(events), c.wantN)
		}
		if c.wantN > 0 {
			first := int64(events[0].(map[string]any)["seq"].(float64))
			if first != c.wantFirst {
				t.Fatalf("%s: first seq %d, want %d", path, first, c.wantFirst)
			}
		}
	}
}

func TestVMResvFeedAccountFilterKeepsControlAndCursor(t *testing.T) {
	noSync(t)
	w := newWireBroker(t, true)
	j := w.b.vms.resv
	a := tReserved(1)
	a.Account = "acct-a"
	b := tReserved(2)
	b.Account = "acct-b"
	mustAppend(t, j, a)
	mustAppend(t, j, b)
	a2 := tReserved(3)
	a2.Account = "acct-a"
	mustAppend(t, j, a2)

	st, doc := w.call(t, "operator-key", "GET", "/v1/broker/vm-reservation-events?after=0&limit=10&account=acct-a", nil)
	if st != 200 {
		t.Fatalf("status %d %v", st, doc)
	}
	seqs := feedSeqs(t, doc["events"].([]any))
	want := []int64{1, 2, 4} // migration_done, first acct-a, third acct-a; not acct-b at seq 3
	if len(seqs) != len(want) {
		t.Fatalf("events %v, want %v", seqs, want)
	}
	for i := range want {
		if seqs[i] != want[i] {
			t.Fatalf("seqs %v, want %v", seqs, want)
		}
	}
	if int64(doc["next_after"].(float64)) != 4 {
		t.Fatalf("next_after %v, want 4", doc["next_after"])
	}
}

func TestVMResvFeedUnavailableJournalAnswers503(t *testing.T) {
	dir := t.TempDir()
	resvWrite(t, dir, []byte("{broken}\n"))
	c := vmConfig(t, true, dir)
	c.VMReservationJournal = true
	tb := loadVMTestBroker(t, writeConfig(t, c))
	if st, doc := tb.call(t, "operator-key", "GET", "/v1/broker/vm-reservation-events", nil); st != 503 {
		t.Fatalf("corrupt at load: %d %v", st, doc)
	}

	w := newWireBroker(t, true)
	w.b.vms.resv.write = func(*os.File, []byte) (int, error) { return 0, errors.New("injected") }
	_, _, _ = w.b.vms.resv.Append(tControl("probe"))
	if st, doc := w.call(t, "operator-key", "GET", "/v1/broker/vm-reservation-events", nil); st != 503 || vmErrCode(doc) != "reservation_journal_unavailable" {
		t.Fatalf("dirty: %d %v", st, doc)
	}
}

func TestVMResvFeedFixturePages(t *testing.T) {
	fixtures := filepath.Join("..", "..", "polariscomputer", "docs", "fixtures")
	jsonl := filepath.Join(fixtures, "vm-reservation-events-v1.jsonl")
	expectedPath := filepath.Join(fixtures, "vm-reservation-events-v1.expected.json")
	raw, err := os.ReadFile(jsonl)
	if err != nil {
		t.Skip("fixture file not present:", err)
	}
	var expected struct {
		Pages []struct {
			Request   string `json:"request"`
			NextAfter int64  `json:"next_after"`
			HighWater int64  `json:"high_water"`
		} `json:"pages"`
		Filtered struct {
			Request   string  `json:"request"`
			Seqs      []int64 `json:"seqs"`
			NextAfter int64   `json:"next_after"`
		} `json:"filtered_account_B"`
	}
	expRaw, err := os.ReadFile(expectedPath)
	if err != nil {
		t.Skip("expected fixture not present:", err)
	}
	if err := json.Unmarshal(expRaw, &expected); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	resvWrite(t, dir, raw)
	c := vmConfig(t, true, dir)
	c.VMReservationJournal = true
	w := &wireBroker{vmTestBroker: loadVMTestBroker(t, writeConfig(t, c)), dir: dir, cfg: c}

	for _, pg := range expected.Pages {
		st, doc := w.call(t, "operator-key", "GET", "/v1/broker/vm-reservation-events?"+pg.Request, nil)
		if st != 200 {
			t.Fatalf("%s: %d %v", pg.Request, st, doc)
		}
		if int64(doc["next_after"].(float64)) != pg.NextAfter {
			t.Fatalf("%s: next_after %v, want %d", pg.Request, doc["next_after"], pg.NextAfter)
		}
		if int64(doc["high_water"].(float64)) != pg.HighWater {
			t.Fatalf("%s: high_water %v, want %d", pg.Request, doc["high_water"], pg.HighWater)
		}
	}

	st, doc := w.call(t, "operator-key", "GET", "/v1/broker/vm-reservation-events?"+expected.Filtered.Request, nil)
	if st != 200 {
		t.Fatalf("filtered: %d %v", st, doc)
	}
	if int64(doc["next_after"].(float64)) != expected.Filtered.NextAfter {
		t.Fatalf("filtered next_after %v, want %d", doc["next_after"], expected.Filtered.NextAfter)
	}
	got := feedSeqs(t, doc["events"].([]any))
	if len(got) != len(expected.Filtered.Seqs) {
		t.Fatalf("filtered seqs %v, want %v", got, expected.Filtered.Seqs)
	}
	for i := range expected.Filtered.Seqs {
		if got[i] != expected.Filtered.Seqs[i] {
			t.Fatalf("filtered seqs %v, want %v", got, expected.Filtered.Seqs)
		}
	}
}
