package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------- helpers

type resvClock struct{ sec atomic.Int64 }

func (c *resvClock) now() time.Time { return time.Unix(c.sec.Load(), 0) }

func newResvT(t *testing.T) (*vmResvJournal, string, *resvClock) {
	t.Helper()
	dir := t.TempDir()
	clk := &resvClock{}
	clk.sec.Store(1764412801)
	j, err := openVMResvJournal(dir, resvOptions{now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	return j, dir, clk
}

// noSync replaces durableSync with a no-op for tests that write many lines.
func noSync(t *testing.T) {
	t.Helper()
	orig := durableSync
	durableSync = func(*os.File) error { return nil }
	t.Cleanup(func() { durableSync = orig })
}

// failSync makes durableSync fail on files (dir=false) or directories (dir=true).
func failSync(t *testing.T, dir bool) *atomic.Bool {
	t.Helper()
	on := &atomic.Bool{}
	on.Store(true)
	orig := durableSync
	durableSync = func(f *os.File) error {
		st, _ := f.Stat()
		isDir := st != nil && st.IsDir()
		if on.Load() && isDir == dir {
			return errors.New("injected sync failure")
		}
		return orig(f)
	}
	t.Cleanup(func() { durableSync = orig })
	return on
}

func hw(j *vmResvJournal) int64 { n, _ := j.HighWater(); return n }

func vmOf(j *vmResvJournal, id string) (resvVMView, bool) { v, ok, _ := j.VM(id); return v, ok }

func statsOf(j *vmResvJournal) resvStats { s, _ := j.Stats(); return s }

func issueOf(j *vmResvJournal, id string) (resvIssueState, bool) {
	s, ok, _ := j.Issue(id)
	return s, ok
}

func resvVMID(n int) string { return fmt.Sprintf("vm-%012x", n) }

func resvHex(n int) string { return fmt.Sprintf("%064x", n) }

func tReserved(n int) resvReserved {
	return resvReserved{
		resvEnvelope: resvEnvelope{VM: resvVMID(n), Account: "acct-1", AccountSource: "reserved", EffectiveAt: 1764412800},
		Host:         "host-a", VCPUs: 4, MemGiB: 16, DiskGiB: 50, CreatedAt: 1764412800, RequestIDSHA256: resvHex(n), Source: "create",
	}
}

func tReleased(n int, at int64) resvReleased {
	return resvReleased{resvEnvelope: resvEnvelope{VM: resvVMID(n), Account: "acct-1", AccountSource: "reserved", EffectiveAt: at}, Reason: "deleted", Source: "live"}
}

func tObserved(n int, certain bool) resvDeleteObserved {
	return resvDeleteObserved{resvEnvelope: resvEnvelope{VM: resvVMID(n), Account: "acct-1", AccountSource: "reserved", EffectiveAt: 1764499200}, Certain: certain}
}

func tUnresolved(n int, id string) resvUnresolved {
	return resvUnresolved{resvEnvelope: resvEnvelope{VM: resvVMID(n), Account: "acct-1", AccountSource: "reserved", EffectiveAt: 1764499300}, IssueID: id, Why: "endpoint_uncertain", Detail: json.RawMessage(`{"release_seq":4}`)}
}

func tResolved(n int, id, outcome string) resvResolved {
	return resvResolved{resvEnvelope: resvEnvelope{VM: resvVMID(n), Account: "acct-1", AccountSource: "reserved", EffectiveAt: 1764500000}, IssueID: id, Outcome: outcome}
}

func tControl(kind string) resvControl {
	return resvControl{resvEnvelope: resvEnvelope{EffectiveAt: 1764500100}, Kind: kind}
}

func mustAppend(t *testing.T, j *vmResvJournal, p resvPayload) resvLine {
	t.Helper()
	l, _, err := j.Append(p)
	if err != nil {
		t.Fatalf("append %s: %v", p.kind(), err)
	}
	return l
}

func resvRead(t *testing.T, dir string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, vmResvFile))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return b
}

func resvWrite(t *testing.T, dir string, b []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, vmResvFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func resvLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func reopen(t *testing.T, dir string) (*vmResvJournal, error) {
	t.Helper()
	return openVMResvJournal(dir, resvOptions{})
}

// rawLine builds a line by hand: envelope plus extra JSON members.
func rawLine(seq int64, event, vm, extra string) string {
	acct := ""
	if vm != "" {
		acct = "acct-1"
	}
	s := fmt.Sprintf(`{"seq":%d,"event":%q,"vm":%q,"account":%q,"account_source":"","effective_at":1764412800,"appended_at":1764412801`, seq, event, vm, acct)
	if extra != "" {
		s += "," + extra
	}
	return s + "}\n"
}

// ---------------------------------------------------------------- tests

func TestVMResvLineFormatGolden(t *testing.T) {
	j, dir, clk := newResvT(t)
	vm := "vm-0123456789ab"
	rid := resvHex(7)
	set := func(at int64) { clk.sec.Store(at) }
	env := func(at int64) resvEnvelope {
		return resvEnvelope{VM: vm, Account: "acct-1", AccountSource: "reserved", EffectiveAt: at}
	}
	set(1764412801)
	mustAppend(t, j, resvReserved{resvEnvelope: env(1764412800), Host: "host-a", VCPUs: 4, MemGiB: 16, DiskGiB: 50, CreatedAt: 1764412800, RequestIDSHA256: rid, Source: "create"})
	set(1764499201)
	mustAppend(t, j, resvDeleteObserved{resvEnvelope: env(1764499200), Certain: true})
	set(1764499202)
	mustAppend(t, j, resvReleased{resvEnvelope: env(1764499200), Reason: "deleted", Source: "live"})
	set(1764499300)
	mustAppend(t, j, resvReleased{resvEnvelope: env(1764499200), Reason: "deleted", Source: "repair", EndpointUncertain: true})
	set(1764499301)
	mustAppend(t, j, resvUnresolved{resvEnvelope: env(1764499300), IssueID: "q:endpoint:vm-0123456789ab:4", Why: "endpoint_uncertain", Detail: json.RawMessage(`{"release_seq":4}`)})
	set(1764500001)
	mustAppend(t, j, resvResolved{resvEnvelope: env(1764500000), IssueID: "q:endpoint:vm-0123456789ab:4", Outcome: "operator_closed_billable", EffectiveFrom: 1764412800, EffectiveTo: 1764499200})
	set(1764500101)
	mustAppend(t, j, resvControl{resvEnvelope: resvEnvelope{EffectiveAt: 1764500100}, Kind: "migration_done"})

	head := func(seq int, event string, eff, app int64) string {
		return fmt.Sprintf(`{"seq":%d,"event":%q,"vm":"vm-0123456789ab","account":"acct-1","account_source":"reserved","effective_at":%d,"appended_at":%d`, seq, event, eff, app)
	}
	want := []string{
		head(1, "reserved", 1764412800, 1764412801) + `,"host":"host-a","vcpus":4,"mem_gib":16,"disk_gib":50,"created_at":1764412800,"request_id_sha256":"` + rid + `","source":"create"}`,
		head(2, "delete_observed", 1764499200, 1764499201) + `,"certain":true}`,
		head(3, "released", 1764499200, 1764499202) + `,"reason":"deleted","source":"live"}`,
		head(4, "released", 1764499200, 1764499300) + `,"reason":"deleted","source":"repair","endpoint_uncertain":true}`,
		head(5, "unresolved", 1764499300, 1764499301) + `,"issue_id":"q:endpoint:vm-0123456789ab:4","why":"endpoint_uncertain","detail":{"release_seq":4}}`,
		head(6, "resolved", 1764500000, 1764500001) + `,"issue_id":"q:endpoint:vm-0123456789ab:4","outcome":"operator_closed_billable","effective_from":1764412800,"effective_to":1764499200}`,
		`{"seq":7,"event":"control","vm":"","account":"","account_source":"","effective_at":1764500100,"appended_at":1764500101,"kind":"migration_done"}`,
	}
	got := resvLines(resvRead(t, dir))
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("lines differ:\n got %q\nwant %q", got, want)
	}
	for i, l := range got {
		if len(l)+1 > vmResvMaxLine {
			t.Fatalf("line %d is %d bytes", i+1, len(l)+1)
		}
	}
}

func TestVMResvSeqGaplessAcrossReload(t *testing.T) {
	noSync(t)
	j, dir, _ := newResvT(t)
	for i := 1; i <= 50; i++ {
		mustAppend(t, j, tReserved(i))
	}
	for r := 0; r < 2; r++ {
		j2, err := reopen(t, dir)
		if err != nil {
			t.Fatal(err)
		}
		if hw(j2) != 50 || !reflect.DeepEqual(j.idx, j2.idx) {
			t.Fatalf("reload %d: high water %d, index differs from the live one", r, hw(j2))
		}
	}
}

func TestVMResvFileCreatedLazilyWithMode0600(t *testing.T) {
	j, dir, _ := newResvT(t)
	if _, err := os.Stat(filepath.Join(dir, vmResvFile)); !os.IsNotExist(err) {
		t.Fatalf("file exists after open: %v", err)
	}
	mustAppend(t, j, tReserved(1))
	st, err := os.Stat(filepath.Join(dir, vmResvFile))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("stat %v, %v", st, err)
	}
}

func TestVMResvSyncOrder(t *testing.T) {
	var order []string
	orig := durableSync
	defer func() { durableSync = orig }()
	durableSync = func(f *os.File) error {
		st, _ := f.Stat()
		if st != nil && st.IsDir() {
			order = append(order, "dir")
		} else {
			order = append(order, "file")
		}
		return orig(f)
	}
	j, _, _ := newResvT(t)
	mustAppend(t, j, tReserved(1))
	if !reflect.DeepEqual(order, []string{"file", "dir"}) {
		t.Fatalf("creating append synced %v", order)
	}
	order = nil
	mustAppend(t, j, tReserved(2))
	if !reflect.DeepEqual(order, []string{"file"}) {
		t.Fatalf("later append synced %v", order)
	}
}

func TestVMResvWriteFaultMatrix(t *testing.T) {
	cases := []struct {
		name      string
		opts      func(*resvOptions)
		syncFault string // "file", "dir" or ""
		dirty     bool
		lands     bool // the whole line is on disk after the failure
	}{
		{name: "write fails", opts: func(o *resvOptions) {
			o.write = func(*os.File, []byte) (int, error) { return 0, errors.New("injected write failure") }
		}, dirty: true},
		{name: "short write", opts: func(o *resvOptions) {
			o.write = func(f *os.File, b []byte) (int, error) { return f.Write(b[:len(b)/2]) }
		}, dirty: true},
		{name: "file fsync fails", syncFault: "file", dirty: true, lands: true},
		{name: "close fails", opts: func(o *resvOptions) {
			o.close = func(f *os.File) error { f.Close(); return errors.New("injected close failure") }
		}, dirty: true, lands: true},
		{name: "dir fsync fails", syncFault: "dir", dirty: true, lands: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			o := resvOptions{}
			if c.opts != nil {
				c.opts(&o)
			}
			j, err := openVMResvJournal(dir, o)
			if err != nil {
				t.Fatal(err)
			}
			var gate *atomic.Bool
			if c.syncFault != "" {
				gate = failSync(t, c.syncFault == "dir")
			}
			if _, _, err := j.Append(tReserved(1)); err == nil {
				t.Fatal("append succeeded")
			}
			if !j.Dirty() || hw(j) != 0 {
				t.Fatalf("dirty %v high water %d", j.Dirty(), hw(j))
			}
			if _, _, err := j.Append(tReserved(2)); !errors.Is(err, errResvDirty) {
				t.Fatalf("append on a dirty journal: %v", err)
			}
			if gate != nil {
				gate.Store(false)
			}
			j.write, j.closeFile = (*os.File).Write, (*os.File).Close
			if err := j.Settle(); err != nil {
				t.Fatal(err)
			}
			want := int64(0)
			if c.lands {
				want = 1
			}
			if hw(j) != want || int64(len(resvLines(resvRead(t, dir)))) != want {
				t.Fatalf("high water %d, file %q", hw(j), resvRead(t, dir))
			}
			if b := resvRead(t, dir); len(b) > 0 && b[len(b)-1] != '\n' {
				t.Fatalf("fragment left: %q", b)
			}
			if l := mustAppend(t, j, tReserved(3)); l.Seq != want+1 {
				t.Fatalf("next seq %d, want %d", l.Seq, want+1)
			}
		})
	}
	t.Run("mkdir fails, journal stays clean", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "state")
		j, err := openVMResvJournal(dir, resvOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := j.Append(tReserved(1)); err == nil || j.Dirty() {
			t.Fatalf("err %v dirty %v", err, j.Dirty())
		}
		os.Remove(dir)
		if l := mustAppend(t, j, tReserved(1)); l.Seq != 1 {
			t.Fatalf("seq %d", l.Seq)
		}
	})
}

func TestVMResvReadableButUnsyncedLineNotPublished(t *testing.T) {
	j, dir, _ := newResvT(t)
	gate := failSync(t, false)
	if _, _, err := j.Append(tReserved(1)); err == nil {
		t.Fatal("append succeeded")
	}
	if len(resvLines(resvRead(t, dir))) != 1 {
		t.Fatal("the line should be readable on disk")
	}
	if pg, _, _ := j.Page(0, 10); hw(j) != 0 || len(pg) != 0 {
		t.Fatalf("an unsynced line is visible: high water %d, page %d", hw(j), len(pg))
	}
	if err := j.Settle(); err == nil || !j.Dirty() || hw(j) != 0 {
		t.Fatalf("settle with failing sync: %v dirty %v hw %d", err, j.Dirty(), hw(j))
	}
	gate.Store(false)
	if err := j.Settle(); err != nil || hw(j) != 1 || j.Dirty() {
		t.Fatalf("settle: %v hw %d dirty %v", err, hw(j), j.Dirty())
	}
}

func TestVMResvCrashBetweenWriteAndFsyncByTruncation(t *testing.T) {
	noSync(t)
	j, dir, _ := newResvT(t)
	mustAppend(t, j, tReserved(1))
	mustAppend(t, j, tReserved(2))
	mustAppend(t, j, tReserved(3))
	full := resvRead(t, dir)
	lastStart := bytes.LastIndexByte(full[:len(full)-1], '\n') + 1
	good := full[:lastStart]
	for cut := lastStart; cut < len(full); cut++ { // every fragment, including a complete JSON object without its newline
		resvWrite(t, dir, full[:cut])
		j2, err := reopen(t, dir)
		if err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		if hw(j2) != 2 || !bytes.Equal(resvRead(t, dir), good) {
			t.Fatalf("cut %d: high water %d, file %d bytes", cut, hw(j2), len(resvRead(t, dir)))
		}
		if l := mustAppend(t, j2, tReserved(3)); l.Seq != 3 {
			t.Fatalf("cut %d: next seq %d", cut, l.Seq)
		}
		if got := resvLines(resvRead(t, dir)); len(got) != 3 {
			t.Fatalf("cut %d: %d lines", cut, len(got))
		}
	}
}

func TestVMResvTornTailNotCutWhenEarlierLineCorrupt(t *testing.T) {
	dir := t.TempDir()
	body := []byte("{not json}\n" + rawLine(2, "control", "", `"kind":"x"`)[:40])
	resvWrite(t, dir, body)
	sum := sha256.Sum256(body)
	j, err := reopen(t, dir)
	if !errors.Is(err, errResvCorrupt) {
		t.Fatalf("open: %v", err)
	}
	if got := sha256.Sum256(resvRead(t, dir)); got != sum {
		t.Fatal("a corrupt journal was modified")
	}
	if _, _, err := j.Append(tReserved(1)); !errors.Is(err, errResvCorrupt) {
		t.Fatalf("append on an unavailable journal: %v", err)
	}
}

func TestVMResvCorruptCompleteLineUnavailable(t *testing.T) {
	ok := func(seq int64) string { return rawLine(seq, "control", "", `"kind":"k`+fmt.Sprint(seq)+`"`) }
	cases := map[string]string{
		"not json":             "{nope}\n",
		"array":                "[1]\n",
		"null":                 "null\n",
		"missing seq":          strings.Replace(ok(1), `"seq":1,`, "", 1),
		"null seq":             strings.Replace(ok(1), `"seq":1`, `"seq":null`, 1),
		"fractional seq":       strings.Replace(ok(1), `"seq":1`, `"seq":1.5`, 1),
		"gap":                  ok(1) + ok(3),
		"repeat":               ok(1) + ok(1),
		"out of order":         ok(2),
		"empty event":          rawLine(1, "", "", ""),
		"long vm":              rawLine(1, "future", strings.Repeat("v", 65), ""),
		"reserved no host":     rawLine(1, "reserved", resvVMID(1), `"vcpus":1,"mem_gib":1,"disk_gib":1,"created_at":1,"request_id_sha256":"a","source":"create"`),
		"released no reason":   rawLine(1, "released", resvVMID(1), `"source":"live"`),
		"observed no certain":  rawLine(1, "delete_observed", resvVMID(1), ""),
		"unresolved no id":     rawLine(1, "unresolved", resvVMID(1), `"why":"w","detail":null`),
		"unresolved no detail": rawLine(1, "unresolved", resvVMID(1), `"issue_id":"i","why":"w"`),
		"issue id with space":  rawLine(1, "resolved", resvVMID(1), `"issue_id":"a b","outcome":"o"`),
		"known kind no vm":     rawLine(1, "released", "", `"reason":"deleted","source":"live"`),
		"line over 1024":       rawLine(1, "future", "", `"pad":"`+strings.Repeat("p", 1024)+`"`),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			resvWrite(t, dir, []byte(body))
			j, err := reopen(t, dir)
			if !errors.Is(err, errResvCorrupt) {
				t.Fatalf("open: %v", err)
			}
			if string(resvRead(t, dir)) != body {
				t.Fatal("file modified")
			}
			if _, _, err := j.Append(tReserved(1)); err == nil {
				t.Fatal("append accepted")
			}
		})
	}
}

func TestVMResvOversizeFragmentIsCorruptNotTorn(t *testing.T) {
	dir := t.TempDir()
	body := rawLine(1, "control", "", `"kind":"k"`) + strings.Repeat("x", 1100)
	resvWrite(t, dir, []byte(body))
	if _, err := reopen(t, dir); !errors.Is(err, errResvCorrupt) {
		t.Fatalf("open: %v", err)
	}
	if string(resvRead(t, dir)) != body {
		t.Fatal("file modified")
	}
}

func TestVMResvOversizeLineRefused(t *testing.T) {
	noSync(t)
	j, dir, _ := newResvT(t)
	mk := func(pad int) resvUnresolved {
		u := tUnresolved(1, "id-1")
		u.Detail = json.RawMessage(`{"p":"` + strings.Repeat("p", pad) + `"}`)
		return u
	}
	// Find the largest pad that fits, then check one more byte is refused.
	fit := 0
	for pad := 600; pad < 1100; pad++ {
		raw, _ := json.Marshal(mk(pad).stamped(1, 1764412801, false))
		if len(raw)+1 <= vmResvMaxLine {
			fit = pad
		}
	}
	if _, _, err := j.Append(mk(fit + 1)); !errors.Is(err, errResvLineTooLong) {
		t.Fatalf("over limit: %v", err)
	}
	if j.Dirty() || len(resvRead(t, dir)) != 0 {
		t.Fatal("a refused line touched the journal")
	}
	l, _, err := j.Append(mk(fit))
	if err != nil || l.Seq != 1 {
		t.Fatalf("exactly at the limit: %v seq %d", err, l.Seq)
	}
	if got := len(resvRead(t, dir)); got != vmResvMaxLine {
		t.Fatalf("line is %d bytes including the newline, want %d", got, vmResvMaxLine)
	}
}

func TestVMResvDuplicateAppend(t *testing.T) {
	noSync(t)
	j, dir, _ := newResvT(t)
	first := mustAppend(t, j, tReserved(1))
	cases := []struct {
		name  string
		first resvPayload // appended once before the repeat (nil: none)
		again resvPayload
		same  bool // true: repeat is a no-op
	}{
		{"reserved exact repeat", nil, tReserved(1), true},
		{"delete_observed exact repeat", tObserved(1, false), tObserved(1, false), true},
		{"released exact repeat", tReleased(1, 1764499200), tReleased(1, 1764499200), true},
		{"unresolved same id", tUnresolved(1, "i-1"), tUnresolved(1, "i-1"), true},
		{"control same kind", tControl("migration_done"), tControl("migration_done"), true},
		{"resolved same body", tResolved(1, "i-1", "deleted"), tResolved(1, "i-1", "deleted"), true},
		{"unresolved after resolved is not reissued", nil, tUnresolved(1, "i-1"), true},
	}
	for _, c := range cases {
		before := len(resvLines(resvRead(t, dir)))
		var firstSeq int64
		if c.first != nil {
			firstSeq = mustAppend(t, j, c.first).Seq
		} else if c.name == "reserved exact repeat" {
			firstSeq = first.Seq
		}
		mid := len(resvLines(resvRead(t, dir)))
		l, existed, err := j.Append(c.again)
		if err != nil || existed != c.same {
			t.Fatalf("%s: existed %v err %v", c.name, existed, err)
		}
		if got := len(resvLines(resvRead(t, dir))); got != mid {
			t.Fatalf("%s: repeat wrote a line (%d -> %d, before %d)", c.name, mid, got, before)
		}
		if firstSeq != 0 && l.Seq != firstSeq {
			t.Fatalf("%s: returned seq %d, want %d", c.name, l.Seq, firstSeq)
		}
		if len(l.Raw) == 0 {
			t.Fatalf("%s: stored line not returned", c.name)
		}
	}
	// A different resolution of a closed issue is refused, not written.
	n := len(resvLines(resvRead(t, dir)))
	if _, _, err := j.Append(tResolved(1, "i-1", "operator_closed_not_billable")); !errors.Is(err, errResvConflict) {
		t.Fatalf("different resolution: %v", err)
	}
	if len(resvLines(resvRead(t, dir))) != n {
		t.Fatal("conflicting resolution was written")
	}
}

func TestVMResvRetryAfterFailedButLandedAppend(t *testing.T) {
	j, dir, _ := newResvT(t)
	gate := failSync(t, false)
	if _, _, err := j.Append(tReserved(1)); err == nil {
		t.Fatal("append succeeded")
	}
	gate.Store(false)
	if err := j.Settle(); err != nil {
		t.Fatal(err)
	}
	l, existed, err := j.Append(tReserved(1))
	if err != nil || !existed || l.Seq != 1 {
		t.Fatalf("retry: %v existed %v seq %d", err, existed, l.Seq)
	}
	if len(resvLines(resvRead(t, dir))) != 1 {
		t.Fatalf("file: %q", resvRead(t, dir))
	}
}

func TestVMResvConflictingReservedAndReleasedWritten(t *testing.T) {
	noSync(t)
	j, dir, _ := newResvT(t)
	mustAppend(t, j, tReserved(1))
	other := tReserved(1)
	other.Host = "host-b"
	mustAppend(t, j, other)
	mustAppend(t, j, tReleased(1, 1764499200))
	rel2 := tReleased(1, 1764499200)
	rel2.Source = "repair"
	mustAppend(t, j, rel2)
	check := func(j *vmResvJournal) {
		v, ok := vmOf(j, resvVMID(1))
		if !ok || !v.ReservedConflict || !v.ReleasedConflict || v.ReservedCount != 2 || v.ReleasedCount != 2 {
			t.Fatalf("view: %+v", v)
		}
		if v.Reserved.Host != "host-a" || v.ReservedSeq != 1 || v.Released.Source != "live" || v.ReleasedSeq != 3 {
			t.Fatalf("first line must stay the accepted one: %+v", v)
		}
	}
	check(j)
	j2, err := reopen(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	check(j2)
}

func TestVMResvOwnerFixedAtFirstSight(t *testing.T) {
	noSync(t)
	j, dir, _ := newResvT(t)
	mustAppend(t, j, tReserved(1))
	r := tReleased(1, 1764499200)
	r.Account = "acct-2"
	mustAppend(t, j, r)
	for _, jj := range []*vmResvJournal{j, func() *vmResvJournal { x, _ := reopen(t, dir); return x }()} {
		v, _ := vmOf(jj, resvVMID(1))
		if v.Account != "acct-1" || v.AccountSource != "reserved" || !v.OwnerConflict {
			t.Fatalf("owner: %+v", v)
		}
	}
}

func TestVMResvUnknownKindKeptOnDisk(t *testing.T) {
	vm := resvVMID(1)
	pass := "0123456789abcdef"
	seeded := []string{
		rawLine(1, "reserved", vm, `"host":"host-a","vcpus":4,"mem_gib":16,"disk_gib":50,"created_at":1764412800,"request_id_sha256":"`+resvHex(1)+`","source":"create","future_field":7`),
		rawLine(2, "op_intent", vm, `"op":"delete","op_id":"`+resvHex(2)[:32]+`","host":"host-a"`),
		rawLine(3, "open_attest", vm, `"as_of":1764412900,"host":"host-a","pass_id":"`+pass+`","reserved_seq":1,"held_from":1764412800,"prefix_seq":2`),
		rawLine(4, "open_skip", vm, `"host":"host-a","pass_id":"`+pass+`","why":"creating","since":1764412900`),
		rawLine(5, "feed_hold", "", `"issue_id":"`+resvHex(3)[:32]+`","why":"clock_anomaly","scope":"broker","last_good_seq":4`),
		rawLine(6, "feed_release", "", `"issue_id":"`+resvHex(3)[:32]+`","disposition":"clock_restored","anchor_as_of":1764413000,"void_from_seq":3,"void_to_seq":5,"note":"n"`),
		rawLine(7, "op_done", vm, `"op_id":"`+resvHex(2)[:32]+`","outcome":"ok"`),
	}
	body := strings.Join(seeded, "")
	dir := t.TempDir()
	resvWrite(t, dir, []byte(body))
	j, err := reopen(t, dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	st := statsOf(j)
	if st.Lines != 7 || st.Unknown != 4 || st.Kinds["reserved"] != 1 || st.Kinds["open_attest"] != 1 ||
		st.Kinds["open_skip"] != 1 || st.Kinds["feed_hold"] != 1 {
		t.Fatalf("stats: %+v", st)
	}
	if v, ok := vmOf(j, vm); !ok || v.Reserved == nil || v.ReservedSeq != 1 ||
		v.UsableAttestAsOf != 1764412900 || v.LastOpenSkipWhy != "creating" {
		t.Fatalf("the known line beside unknown ones did not load: %+v", v)
	}
	if string(resvRead(t, dir)) != body {
		t.Fatal("load changed the file")
	}

	// Append, settle, reopen, and cut a torn tail right after an unknown line:
	// the bytes of every original line stay identical, seq continues.
	noSync(t)
	if l := mustAppend(t, j, tReserved(2)); l.Seq != 8 {
		t.Fatalf("seq after unknown lines: %d", l.Seq)
	}
	f, _ := os.OpenFile(filepath.Join(dir, vmResvFile), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"seq":9,"event":"op_do`) // a torn write after the last known line
	f.Close()
	j2, err := reopen(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if hw(j2) != 8 {
		t.Fatalf("high water %d", hw(j2))
	}
	now := resvRead(t, dir)
	if !bytes.HasPrefix(now, []byte(body)) {
		t.Fatal("original bytes changed")
	}
	if got := len(resvLines(now)); got != 8 {
		t.Fatalf("%d lines", got)
	}
	pg, next, err := j2.Page(0, 500)
	if err != nil || next != 8 || len(pg) != 8 {
		t.Fatalf("page: %v next %d len %d", err, next, len(pg))
	}
	for i, l := range pg[:7] {
		if string(l.Raw)+"\n" != seeded[i] || l.Seq != int64(i+1) {
			t.Fatalf("page line %d: %q", i+1, l.Raw)
		}
	}
	if pg[1].Event != "op_intent" {
		t.Fatalf("page event %q", pg[1].Event)
	}
}

func TestVMResvUnknownKindNeedsEnvelope(t *testing.T) {
	for name, body := range map[string]string{
		"no seq":    `{"event":"future","vm":"","account":"","account_source":"","effective_at":1,"appended_at":1}` + "\n",
		"no vm key": `{"seq":1,"event":"future","account":"","account_source":"","effective_at":1,"appended_at":1}` + "\n",
	} {
		dir := t.TempDir()
		resvWrite(t, dir, []byte(body))
		if _, err := reopen(t, dir); !errors.Is(err, errResvCorrupt) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

type resvFutureKind struct{}

func (resvFutureKind) kind() string                             { return "op_intent" }
func (resvFutureKind) envelopeOf() resvEnvelope                 { return resvEnvelope{} }
func (p resvFutureKind) stamped(int64, int64, bool) resvPayload { return p }

func TestVMResvAppendRefusesNonV1Kinds(t *testing.T) {
	j, dir, _ := newResvT(t)
	if _, _, err := j.Append(resvFutureKind{}); !errors.Is(err, errResvKind) {
		t.Fatalf("err %v", err)
	}
	if len(resvRead(t, dir)) != 0 || j.Dirty() {
		t.Fatal("refused kind touched the journal")
	}
}

func TestVMResvAppendValidation(t *testing.T) {
	j, dir, _ := newResvT(t)
	bad := map[string]resvPayload{}
	add := func(name string, p resvPayload) { bad[name] = p }
	r := tReserved(1)
	r.VM = "vm-xyz"
	add("bad vm id", r)
	r = tReserved(1)
	r.Host = ""
	add("empty host", r)
	r = tReserved(1)
	r.Host = strings.Repeat("h", 65)
	add("long host", r)
	r = tReserved(1)
	r.VCPUs = 0
	add("zero vcpus", r)
	r = tReserved(1)
	r.Source = "other"
	add("bad source", r)
	r = tReserved(1)
	r.RequestIDSHA256 = "ABC"
	add("bad request id", r)
	r = tReserved(1)
	r.AccountSource = "nobody"
	add("bad account source", r)
	r = tReserved(1)
	r.EffectiveAt = 0
	add("zero effective_at", r)
	r = tReserved(1)
	r.Account = strings.Repeat("a", 129)
	add("long account", r)
	rel := tReleased(1, 1)
	rel.Reason = "gone"
	add("bad reason", rel)
	rel = tReleased(1, 1)
	rel.Source = "x"
	add("bad release source", rel)
	u := tUnresolved(1, "has space")
	add("issue id with space", u)
	u = tUnresolved(1, strings.Repeat("i", 97))
	add("issue id too long", u)
	u = tUnresolved(1, "ok")
	u.Why = ""
	add("empty why", u)
	u = tUnresolved(1, "ok")
	u.Detail = json.RawMessage(`{broken`)
	add("invalid detail", u)
	add("empty outcome", tResolved(1, "i", ""))
	c := tControl("migration_done")
	c.VM = resvVMID(1)
	add("control with vm", c)
	add("empty control kind", tControl(""))
	for name, p := range bad {
		if _, _, err := j.Append(p); !errors.Is(err, errResvBadEvent) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if len(resvRead(t, dir)) != 0 || j.Dirty() || hw(j) != 0 {
		t.Fatal("a refused event touched the journal")
	}
	// Opaque ids that are not hex are fine.
	mustAppend(t, j, tUnresolved(1, "q:void:vm-000000000001:12"))
}

// TestVMResvClaimBirthAccepted: piece 13 (AB#1033) allows a pool claim to write
// the journal's birth with Source "claim" (VM GA spec r6 2.3). It is inert
// today: nothing on main writes it yet. This guards the contract so a later
// piece that appends Source "claim" is not a data-refusal surprise.
func TestVMResvClaimBirthAccepted(t *testing.T) {
	j, dir, _ := newResvT(t)
	r := tReserved(1)
	r.Source = "claim"
	l, existed, err := j.Append(r)
	if err != nil {
		t.Fatalf("append claim birth: %v", err)
	}
	if existed {
		t.Fatal("claim birth reported as an existing repeat")
	}
	if l.Event != "reserved" || l.Seq != 1 {
		t.Fatalf("claim birth line: %+v", l)
	}
	// The claim birth must load back exactly.
	v, seen, err := j.VM(resvVMID(1))
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !seen || v.Reserved == nil || v.Reserved.Source != "claim" {
		t.Fatalf("claim birth not read back: seen=%v view=%+v", seen, v.Reserved)
	}
	if f, err := os.Stat(filepath.Join(dir, "vm-reservation-events.jsonl")); err != nil || f.Size() == 0 {
		t.Fatalf("journal file not written: %v", err)
	}
}

func TestVMResvConcurrentAppends(t *testing.T) {
	noSync(t)
	j, dir, _ := newResvT(t)
	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				n := g*20 + i + 1
				if _, _, err := j.Append(tReserved(n)); err != nil {
					t.Errorf("append %d: %v", n, err)
					return
				}
				hw(j)
				vmOf(j, resvVMID(n))
				j.Page(0, 5)
			}
		}(g)
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	if hw(j) != 640 || len(resvLines(resvRead(t, dir))) != 640 {
		t.Fatalf("high water %d", hw(j))
	}
	j2, err := reopen(t, dir)
	if err != nil || !reflect.DeepEqual(j.idx, j2.idx) {
		t.Fatalf("reload: %v, index equal %v", err, err == nil && reflect.DeepEqual(j.idx, j2.idx))
	}
}

func TestVMResvConcurrentAppendAndSettleOnDirty(t *testing.T) {
	noSync(t)
	j, dir, _ := newResvT(t)
	j.write = func(*os.File, []byte) (int, error) { return 0, errors.New("injected") }
	if _, _, err := j.Append(tReserved(1)); err == nil {
		t.Fatal("append succeeded")
	}
	j.mu.Lock()
	j.write = (*os.File).Write
	j.mu.Unlock()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				_ = j.Settle()
				_, _, err := j.Append(tReserved(g*10 + i + 1))
				if err != nil && !errors.Is(err, errResvDirty) {
					t.Errorf("append: %v", err)
				}
			}
		}(g)
	}
	wg.Wait()
	if err := j.Settle(); err != nil {
		t.Fatal(err)
	}
	j2, err := reopen(t, dir)
	if err != nil || hw(j2) != hw(j) || int64(len(resvLines(resvRead(t, dir)))) != hw(j) {
		t.Fatalf("reload %v: hw %d vs %d", err, hw(j2), hw(j))
	}
}

func TestVMResvClockAnomalyFlags(t *testing.T) {
	noSync(t)
	j, _, clk := newResvT(t)
	clk.sec.Store(2000)
	r := tReserved(1)
	r.EffectiveAt, r.CreatedAt = 1764412800, 1764412800
	a := mustAppend(t, j, r)
	clk.sec.Store(1990) // the clock stepped back
	b := mustAppend(t, j, tObserved(1, true))
	clk.sec.Store(2100)
	c := mustAppend(t, j, tReleased(1, 1764412700)) // ends before the birth
	d := mustAppend(t, j, tReleased(1, 1764499200))
	has := func(l resvLine) bool { return strings.Contains(string(l.Raw), `"clock_anomaly":true`) }
	if has(a) || !has(b) || !has(c) || has(d) {
		t.Fatalf("flags: %v %v %v %v", has(a), has(b), has(c), has(d))
	}
	if !strings.Contains(string(c.Raw), `"effective_at":1764412700`) {
		t.Fatalf("a time was clamped: %s", c.Raw)
	}
}

func TestVMResvPageReadsOnlyThePage(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	for i := 1; i <= 10000; i++ {
		r := tReserved(i)
		r.stamp("reserved", int64(i), 1764412801, false)
		raw, _ := json.Marshal(r)
		buf.Write(raw)
		buf.WriteByte('\n')
	}
	resvWrite(t, dir, buf.Bytes())
	var read atomic.Int64
	j, err := openVMResvJournal(dir, resvOptions{read: func(f *os.File, p []byte, off int64) (int, error) {
		read.Add(int64(len(p)))
		return f.ReadAt(p, off)
	}})
	if err != nil {
		t.Fatal(err)
	}
	pg, next, err := j.Page(9000, 10)
	if err != nil || next != 9010 || len(pg) != 10 || pg[0].Seq != 9001 || pg[9].Seq != 9010 {
		t.Fatalf("page: %v next %d len %d", err, next, len(pg))
	}
	if read.Load() > 10*vmResvMaxLine {
		t.Fatalf("read %d bytes for a page of 10", read.Load())
	}
	if pg, next, _ := j.Page(10000, 10); len(pg) != 0 || next != 10000 {
		t.Fatalf("empty page: %d next %d", len(pg), next)
	}
	if pg, next, _ := j.Page(9995, 500); len(pg) != 5 || next != 10000 {
		t.Fatalf("last page: %d next %d", len(pg), next)
	}
}

func TestVMResvMigrationDoneAndIssueIndex(t *testing.T) {
	noSync(t)
	j, dir, _ := newResvT(t)
	if statsOf(j).MigrationDone {
		t.Fatal("migration_done before any control line")
	}
	mustAppend(t, j, tControl("migration_done"))
	mustAppend(t, j, tReserved(1))
	mustAppend(t, j, tUnresolved(1, "i-1"))
	if v, _ := vmOf(j, resvVMID(1)); !reflect.DeepEqual(v.OpenIssueIDs, []string{"i-1"}) {
		t.Fatalf("open issues: %v", v.OpenIssueIDs)
	}
	mustAppend(t, j, tResolved(1, "i-1", "deleted"))
	mustAppend(t, j, tResolved(1, "q:void:vm-000000000001:3", "birth_corrected")) // never seen open
	j2, err := reopen(t, dir)
	if err != nil || !statsOf(j2).MigrationDone {
		t.Fatalf("reload: %v", err)
	}
	if v, _ := vmOf(j2, resvVMID(1)); len(v.OpenIssueIDs) != 0 {
		t.Fatalf("open issues after resolve: %v", v.OpenIssueIDs)
	}
	if s, ok := issueOf(j2, "i-1"); !ok || s.ClosedSeq != 4 || s.OpenSeq != 3 {
		t.Fatalf("issue: %+v", s)
	}
	if s, ok := issueOf(j2, "q:void:vm-000000000001:3"); !ok || s.OpenSeq != 0 || s.ClosedSeq == 0 {
		t.Fatalf("unseen issue: %+v", s)
	}
	if _, existed, _ := j2.Append(tUnresolved(1, "i-1")); !existed {
		t.Fatal("a closed condition was reissued after reload")
	}
}

func TestVMResvDeleteObservedBodies(t *testing.T) {
	noSync(t)
	j, dir, _ := newResvT(t)
	mustAppend(t, j, tReserved(1))
	mustAppend(t, j, tObserved(1, false))
	late := tObserved(1, true)
	late.EffectiveAt = 1764499500
	l := mustAppend(t, j, late) // new evidence: written, not deduplicated
	if l.Seq != 3 || len(resvLines(resvRead(t, dir))) != 3 {
		t.Fatalf("certain observation after an uncertain one: seq %d, file %q", l.Seq, resvRead(t, dir))
	}
	check := func(j *vmResvJournal, wantSeq int64) {
		v, _ := vmOf(j, resvVMID(1))
		if !v.DeleteObservedCertain || v.DeleteObservedSeq != wantSeq {
			t.Fatalf("index: %+v", v)
		}
	}
	check(j, 3)
	// An uncertain one after a certain one is written and never downgrades it.
	again := tObserved(1, false)
	again.EffectiveAt = 1764499900
	mustAppend(t, j, again)
	check(j, 3)
	// Exact repeats of either are not written.
	for _, p := range []resvDeleteObserved{tObserved(1, false), late, again} {
		if _, existed, err := j.Append(p); err != nil || !existed {
			t.Fatalf("exact repeat: existed %v err %v", existed, err)
		}
	}
	if len(resvLines(resvRead(t, dir))) != 4 {
		t.Fatalf("file: %q", resvRead(t, dir))
	}
	j2, err := reopen(t, dir)
	if err != nil || !reflect.DeepEqual(j.idx, j2.idx) {
		t.Fatalf("reload: %v", err)
	}
	check(j2, 3)
}

func TestVMResvControlBodies(t *testing.T) {
	noSync(t)
	j, dir, _ := newResvT(t)
	mustAppend(t, j, tControl("migration_done"))
	later := tControl("migration_done")
	later.EffectiveAt = 1764600000
	if l := mustAppend(t, j, later); l.Seq != 2 {
		t.Fatalf("different body must be written: seq %d", l.Seq)
	}
	for _, p := range []resvControl{tControl("migration_done"), later} {
		if _, existed, err := j.Append(p); err != nil || !existed {
			t.Fatalf("exact repeat: existed %v err %v", existed, err)
		}
	}
	if len(resvLines(resvRead(t, dir))) != 2 || !statsOf(j).MigrationDone {
		t.Fatalf("file %q", resvRead(t, dir))
	}
}

func TestVMResvUnresolvedKnownIdDifferentBodyRefused(t *testing.T) {
	noSync(t)
	j, dir, _ := newResvT(t)
	mustAppend(t, j, tReserved(1))
	mustAppend(t, j, tUnresolved(1, "i-1"))
	before := resvRead(t, dir)
	other := map[string]resvUnresolved{}
	u := tUnresolved(1, "i-1")
	u.Why = "birth_missing"
	other["why"] = u
	u = tUnresolved(1, "i-1")
	u.Detail = json.RawMessage(`{"release_seq":5}`)
	other["detail"] = u
	u = tUnresolved(1, "i-1")
	u.EffectiveAt++
	other["effective_at"] = u
	u = tUnresolved(1, "i-1")
	u.Account = "acct-2"
	other["account"] = u
	for name, p := range other {
		if _, _, err := j.Append(p); !errors.Is(err, errResvConflict) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if !bytes.Equal(resvRead(t, dir), before) {
		t.Fatal("a refused unresolved was written")
	}
	// The same body written with other whitespace is still the same body.
	same := tUnresolved(1, "i-1")
	same.Detail = json.RawMessage(`{ "release_seq" : 4 }`)
	if _, existed, err := j.Append(same); err != nil || !existed {
		t.Fatalf("same body, other spacing: existed %v err %v", existed, err)
	}
}

func TestVMResvUnresolvedAfterResolvedReturnsItsOwnLine(t *testing.T) {
	noSync(t)
	j, dir, _ := newResvT(t)
	mustAppend(t, j, tReserved(1))
	open := mustAppend(t, j, tUnresolved(1, "i-1"))  // seq 2
	mustAppend(t, j, tResolved(1, "i-1", "deleted")) // seq 3
	l, existed, err := j.Append(tUnresolved(1, "i-1"))
	if err != nil || !existed || l.Seq != open.Seq || l.Event != "unresolved" || !bytes.Equal(l.Raw, open.Raw) {
		t.Fatalf("got seq %d event %q existed %v err %v raw %s", l.Seq, l.Event, existed, err, l.Raw)
	}
	if !strings.Contains(string(l.Raw), `"event":"unresolved"`) {
		t.Fatalf("event and bytes disagree: %s", l.Raw)
	}
	// A re-open of a closed id with another body is refused; so is one for an
	// id that was only ever seen resolved.
	why := tUnresolved(1, "i-1")
	why.Why = "other"
	if _, _, err := j.Append(why); !errors.Is(err, errResvConflict) {
		t.Fatalf("different body after resolve: %v", err)
	}
	mustAppend(t, j, tResolved(1, "q:void:vm-000000000001:9", "birth_corrected"))
	if _, _, err := j.Append(tUnresolved(1, "q:void:vm-000000000001:9")); !errors.Is(err, errResvConflict) {
		t.Fatalf("unresolved after a resolve-only id: %v", err)
	}
	if got := len(resvLines(resvRead(t, dir))); got != 4 {
		t.Fatalf("%d lines", got)
	}
}

func TestVMResvReadersErrorWhenNeverLoaded(t *testing.T) {
	dir := t.TempDir()
	resvWrite(t, dir, []byte("{not json}\n"))
	j, err := reopen(t, dir)
	if !errors.Is(err, errResvCorrupt) {
		t.Fatalf("open: %v", err)
	}
	if _, err := j.HighWater(); !errors.Is(err, errResvNotLoaded) {
		t.Fatalf("HighWater: %v", err)
	}
	if _, _, err := j.Page(0, 10); !errors.Is(err, errResvNotLoaded) {
		t.Fatalf("Page: %v", err)
	}
	if _, _, err := j.VM(resvVMID(1)); !errors.Is(err, errResvNotLoaded) {
		t.Fatalf("VM: %v", err)
	}
	if _, _, err := j.Issue("i"); !errors.Is(err, errResvNotLoaded) {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := j.Stats(); !errors.Is(err, errResvNotLoaded) {
		t.Fatalf("Stats: %v", err)
	}
	// Once the file is whole and a settle succeeds, readers answer.
	resvWrite(t, dir, []byte(rawLine(1, "control", "", `"kind":"k"`)))
	if err := j.Settle(); err != nil {
		t.Fatal(err)
	}
	if n, err := j.HighWater(); err != nil || n != 1 {
		t.Fatalf("after settle: %d %v", n, err)
	}
	// A missing file is a loaded, empty journal.
	j2, err := reopen(t, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := j2.VM(resvVMID(1)); ok || err != nil {
		t.Fatalf("empty journal: %v %v", ok, err)
	}
}

func TestVMResvCreatedStateDirParentIsSynced(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "a", "b", "state")
	var mu sync.Mutex
	synced := map[string]int{}
	failName := ""
	orig := durableSync
	defer func() { durableSync = orig }()
	durableSync = func(f *os.File) error {
		if st, _ := f.Stat(); st != nil && st.IsDir() {
			mu.Lock()
			defer mu.Unlock()
			if f.Name() == failName {
				return errors.New("injected parent sync failure")
			}
			synced[f.Name()]++
		}
		return orig(f)
	}
	j, err := openVMResvJournal(dir, resvOptions{})
	if err != nil {
		t.Fatal(err)
	}
	failName = root
	if _, _, err := j.Append(tReserved(1)); err == nil {
		t.Fatal("append succeeded although a parent sync failed")
	}
	if j.Dirty() || len(resvRead(t, dir)) != 0 {
		t.Fatalf("a failed parent sync wrote or dirtied: dirty %v", j.Dirty())
	}
	failName = ""
	mustAppend(t, j, tReserved(1))
	for _, d := range []string{root, filepath.Join(root, "a"), filepath.Join(root, "a", "b"), dir} {
		if synced[d] == 0 {
			t.Fatalf("directory %s was never fsynced: %v", d, synced)
		}
	}
	// An existing state directory needs no parent sync.
	before := synced[root]
	mustAppend(t, j, tReserved(2))
	if synced[root] != before {
		t.Fatal("parent synced again")
	}
}

// Every kind at its longest still fits in one line: all strings at their
// bounds, the largest numbers, the anomaly flag, and the account at 128 bytes.
func TestVMResvLongestLinesFit(t *testing.T) {
	max := int64(9223372036854775807)
	env := resvEnvelope{VM: resvVMID(0xabcdef012345), Account: strings.Repeat("a", vmResvMaxAccount), AccountSource: "tombstone", EffectiveAt: max}
	id := strings.Repeat("i", vmResvMaxIssueID)
	s64 := strings.Repeat("s", vmResvMaxField)
	payloads := []resvPayload{
		resvReserved{resvEnvelope: env, Host: s64, VCPUs: 1 << 30, MemGiB: 1 << 30, DiskGiB: 1 << 30, CreatedAt: max, RequestIDSHA256: resvHex(1), Source: "migration"},
		resvReleased{resvEnvelope: env, Reason: "create_refused", Source: "repair", EndpointUncertain: true},
		resvDeleteObserved{resvEnvelope: env, Certain: true},
		resvUnresolved{resvEnvelope: env, IssueID: id, Why: s64, Detail: json.RawMessage("null")},
		resvResolved{resvEnvelope: env, IssueID: id, Outcome: s64, EffectiveFrom: max, EffectiveTo: max},
		resvControl{resvEnvelope: resvEnvelope{EffectiveAt: max}, Kind: s64},
	}
	for _, p := range payloads {
		raw, err := json.Marshal(p.stamped(max, max, true))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d bytes", p.kind(), len(raw)+1)
		if n := len(raw) + 1; n > vmResvMaxLine {
			t.Fatalf("%s: %d bytes with the newline", p.kind(), n)
		}
		if p.kind() == "unresolved" {
			if room := vmResvMaxLine - len(raw) - 1; room < 200 {
				t.Fatalf("unresolved leaves only %d bytes for detail", room)
			}
		}
		if _, err := parseResvLine(raw); err != nil {
			t.Fatalf("%s: %v", p.kind(), err)
		}
	}
}
