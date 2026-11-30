package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// ---------------------------------------------------------------- helpers

func (w *wireBroker) rawCall(t *testing.T, key, method, path, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	rec := httptest.NewRecorder()
	w.b.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func (w *wireBroker) resolve(t *testing.T, id string, body any) (int, map[string]any) {
	t.Helper()
	return w.call(t, "operator-key", "POST", resvIssuesPath+id+"/resolve", body)
}

func (w *wireBroker) feed(t *testing.T, query string) (int, map[string]any) {
	t.Helper()
	return w.call(t, "operator-key", "GET", resvEventsPath+query, nil)
}

func (w *wireBroker) lineCount(t *testing.T) int { return len(resvLines(resvRead(t, w.dir))) }

func notBilled(note string) map[string]any {
	return map[string]any{"outcome": "operator_closed_not_billable", "note": note}
}

func billed(from, to int64, note string) map[string]any {
	return map[string]any{"outcome": "operator_closed_billable", "effective_from": from, "effective_to": to, "note": note}
}

// deletedBirthless: a VM with no birth, deleted (row I). Its birth_missing
// issue is open and no record is left.
func deletedBirthless(t *testing.T) (*wireBroker, string, string) {
	t.Helper()
	w, id := birthlessVM(t)
	if st, doc := w.del(t, id); st != 200 {
		t.Fatalf("delete: %d %v", st, doc)
	}
	return w, id, w.issue(t, "birth_missing")["issue_id"].(string)
}

// uncertainEnd: a VM with a birth, deleted while the host said it was already
// absent. Its endpoint_uncertain issue is open and no record is left.
func uncertainEnd(t *testing.T) (*wireBroker, string, string) {
	t.Helper()
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	w.answer(func(args []string) ([]byte, int, error) {
		if args[0] == "delete" {
			return []byte(`{"name":"` + id + `","deleted":true,"existed":false}` + "\n"), 0, nil
		}
		return okAnswer(args)
	})
	if st, doc := w.del(t, id); st != 200 {
		t.Fatalf("delete: %d %v", st, doc)
	}
	return w, id, w.issue(t, "endpoint_uncertain")["issue_id"].(string)
}

// openIssue journals an extra open issue for vm, owned like its other lines.
func openIssue(t *testing.T, w *wireBroker, vm, why string) string {
	t.Helper()
	id := resvIssueID(vm, why, "test")
	mustAppend(t, w.b.vms.resv, resvUnresolved{resvEnvelope: resvEnvelope{VM: vm, Account: "acct-1", AccountSource: "reserved", EffectiveAt: 1_800_000_000}, IssueID: id, Why: why, Detail: json.RawMessage(`{}`)})
	return id
}

func lastResvLine(t *testing.T, w *wireBroker) map[string]any {
	t.Helper()
	ls := resvLines(resvRead(t, w.dir))
	var m map[string]any
	if err := json.Unmarshal([]byte(ls[len(ls)-1]), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func resolution(doc map[string]any) map[string]any {
	m, _ := doc["resolution"].(map[string]any)
	return m
}

// checkV1Page applies the merged API reader's page rules (polariscomputer
// polaris/services/vm_reservation_feed.py validate_page), so the broker can
// never send a page that reader refuses.
func checkV1Page(t *testing.T, page map[string]any, after int64, account string, limit int) (int64, []map[string]any) {
	t.Helper()
	num := func(v any) int64 {
		f, ok := v.(float64)
		if !ok || f < 0 || f != float64(int64(f)) {
			t.Fatalf("not a non-negative integer: %v", v)
		}
		return int64(f)
	}
	next, hw := num(page["next_after"]), num(page["high_water"])
	if after > next || next > hw {
		t.Fatalf("checkpoint bounds: after %d, next_after %d, high_water %d", after, next, hw)
	}
	raw, ok := page["events"].([]any)
	if !ok || len(raw) > limit {
		t.Fatalf("events: %v", page["events"])
	}
	kinds := map[string]bool{"reserved": true, "released": true, "unresolved": true, "resolved": true, "delete_observed": true, "control": true}
	var out []map[string]any
	prev := after
	for _, x := range raw {
		e, _ := x.(map[string]any)
		kind := stringOf(e["event"])
		if !kinds[kind] {
			t.Fatalf("unknown event type %q", kind)
		}
		seq := num(e["seq"])
		if seq <= prev || seq > next {
			t.Fatalf("events not strictly ordered within checkpoint: %d after %d (next_after %d)", seq, prev, next)
		}
		if account == "" && seq != prev+1 {
			t.Fatalf("unfiltered feed skipped an event: %d after %d", seq, prev)
		}
		prev = seq
		vm, acct, src := stringOf(e["vm"]), stringOf(e["account"]), stringOf(e["account_source"])
		if kind == "control" {
			if vm != "" || acct != "" || src != "" {
				t.Fatalf("control identity must be empty: %v", e)
			}
		} else {
			if vm == "" || acct == "" || (src != "reserved" && src != "record" && src != "tombstone") {
				t.Fatalf("identity: %v", e)
			}
			if account != "" && acct != account {
				t.Fatalf("event outside account scope %q: %v", account, e)
			}
		}
		num(e["effective_at"])
		num(e["appended_at"])
		out = append(out, e)
	}
	if account == "" && prev != next {
		t.Fatalf("unfiltered checkpoint skipped evidence: last %d, next_after %d", prev, next)
	}
	return next, out
}

// readFeed pages from 0 to the high water, checking every page, and returns
// the events and the number of pages.
func (w *wireBroker) readFeed(t *testing.T, account string, limit int) ([]map[string]any, int) {
	t.Helper()
	var all []map[string]any
	after := int64(0)
	for pages := 1; pages < 10_000; pages++ {
		q := fmt.Sprintf("?after=%d&limit=%d", after, limit)
		if account != "" {
			q += "&account=" + account
		}
		st, page := w.feed(t, q)
		if st != 200 {
			t.Fatalf("feed %s: %d %v", q, st, page)
		}
		next, ev := checkV1Page(t, page, after, account, limit)
		all = append(all, ev...)
		if next == int64(page["high_water"].(float64)) {
			return all, pages
		}
		if next == after {
			t.Fatalf("no progress at %d", after)
		}
		after = next
	}
	t.Fatal("feed never reached its high water")
	return nil, 0
}

// ---------------------------------------------------------------- off and auth

func TestVMResvRoutesOffAnswerLikeAPathTheBrokerDoesNotHave(t *testing.T) {
	w := newWireBroker(t, false)
	const other = "/v1/broker/vm-reservation-nothing-here"
	paths := []struct{ method, path, body string }{
		{"GET", resvEventsPath + "?after=0&limit=10", ""},
		{"POST", resvIssuesPath + strings.Repeat("a", 32) + "/resolve", `{"outcome":"operator_closed_not_billable","note":"x"}`},
	}
	for _, key := range []string{"operator-key", "key1", "read-key", ""} {
		for _, p := range paths {
			st, body := w.rawCall(t, key, p.method, p.path, p.body)
			path, _, _ := strings.Cut(p.path, "?")
			wst, wbody := w.rawCall(t, key, p.method, other, p.body)
			if st != wst || body != strings.ReplaceAll(wbody, other, path) {
				t.Fatalf("%s %s with key %q: %d %q, an unknown path answers %d %q", p.method, p.path, key, st, body, wst, wbody)
			}
		}
	}
	if w.b.vms.resv != nil {
		t.Fatal("journal opened")
	}
}

// With the setting on, only the two exact routes are taken: a trailing slash
// on the feed still answers like a path the broker does not have.
func TestVMResvRoutesOnLeaveTheFeedWithASlashUnrouted(t *testing.T) {
	w := newWireBroker(t, true)
	const other = "/v1/broker/vm-reservation-nothing-here"
	for _, key := range []string{"operator-key", "key1", ""} {
		st, body := w.rawCall(t, key, "GET", resvEventsPath+"/?after=0", "")
		wst, wbody := w.rawCall(t, key, "GET", other, "")
		if st != wst || body != strings.ReplaceAll(wbody, other, resvEventsPath+"/") {
			t.Fatalf("key %q: %d %q, an unknown path answers %d %q", key, st, body, wst, wbody)
		}
	}
}

// Setting on, journal unreadable at start: the routes are still taken and
// answer 503, never the unrouted 404.
func TestVMResvRoutesAnswer503WhenTheJournalDidNotOpen(t *testing.T) {
	w := newWireBroker(t, true)
	resvWrite(t, w.dir, []byte("{broken}\n"))
	w = w.reload(t, true)
	if w.b.vms.resv == nil {
		t.Fatal("no journal attached")
	}
	if st, doc := w.feed(t, "?after=0"); st != 503 || vmErrCode(doc) != "reservation_journal_unavailable" {
		t.Fatalf("feed: %d %v", st, doc)
	}
	if st, doc := w.resolve(t, strings.Repeat("a", 32), notBilled("x")); st != 503 || vmErrCode(doc) != "reservation_journal_unavailable" {
		t.Fatalf("resolve: %d %v", st, doc)
	}
}

func TestVMResvRoutesTakeTheOperatorKeyOnly(t *testing.T) {
	w := newWireBroker(t, true)
	w.cfg.OperatorReadKeySHA256 = sha("read-key")
	w = w.reload(t, true)
	for _, key := range []string{"", "key1", "read-key", "wrong"} {
		for _, p := range []struct{ method, path string }{{"GET", resvEventsPath}, {"POST", resvIssuesPath + strings.Repeat("a", 32) + "/resolve"}} {
			st, doc := w.call(t, key, p.method, p.path, notBilled("x"))
			if st != 401 || vmErrCode(doc) != "unauthorized" {
				t.Fatalf("%s %s with key %q: %d %v", p.method, p.path, key, st, doc)
			}
		}
	}
	if st, doc := w.feed(t, ""); st != 200 {
		t.Fatalf("operator key: %d %v", st, doc)
	}
}

// ---------------------------------------------------------------- resolve

func TestVMResvResolveClosesAnIssueOnceAndReplays(t *testing.T) {
	w, id, iss := deletedBirthless(t)
	n := w.lineCount(t)
	st, doc := w.resolve(t, iss, notBilled("no reservation existed"))
	if st != 200 || doc["existed"] != false {
		t.Fatalf("resolve: %d %v", st, doc)
	}
	ev, _ := doc["event"].(map[string]any)
	want := w.issue(t, "birth_missing")
	if ev["event"] != "resolved" || ev["vm"] != id || ev["issue_id"] != iss || ev["outcome"] != "operator_closed_not_billable" || ev["note"] != "no reservation existed" ||
		ev["account"] != want["account"] || ev["account_source"] != want["account_source"] || ev["effective_from"] != nil || ev["effective_to"] != nil {
		t.Fatalf("resolved line: %v (issue %v)", ev, want)
	}
	if w.lineCount(t) != n+1 || fmt.Sprint(lastResvLine(t, w)) != fmt.Sprint(ev) {
		t.Fatalf("journal: %d lines (was %d), last %v", w.lineCount(t), n, lastResvLine(t, w))
	}
	if s, ok, _ := w.b.vms.resv.Issue(iss); !ok || s.ClosedSeq == 0 {
		t.Fatalf("issue not closed: %+v", s)
	}

	// The same decision again is a replay; any change is a conflict.
	if st, again := w.resolve(t, iss, notBilled("no reservation existed")); st != 200 || again["existed"] != true || fmt.Sprint(again["event"]) != fmt.Sprint(ev) {
		t.Fatalf("replay: %d %v", st, again)
	}
	for name, body := range map[string]map[string]any{
		"note":    notBilled("another note"),
		"outcome": billed(1_799_000_000, 1_799_000_100, "no reservation existed"),
	} {
		st, doc := w.resolve(t, iss, body)
		if st != 409 || vmErrCode(doc) != "vm_reservation_issue_resolved" || resolution(doc)["outcome"] != "operator_closed_not_billable" || resolution(doc)["note"] != "no reservation existed" {
			t.Fatalf("changed %s: %d %v", name, st, doc)
		}
	}
	if w.lineCount(t) != n+1 {
		t.Fatal("a replay or conflict wrote a line")
	}

	// Restarts write nothing and the replay still answers.
	w = w.recoverTwice(t)
	if w.lineCount(t) != n+1 {
		t.Fatalf("startup recovery wrote %d line(s) after the resolution", w.lineCount(t)-n-1)
	}
	if st, again := w.resolve(t, iss, notBilled("no reservation existed")); st != 200 || again["existed"] != true {
		t.Fatalf("replay after restart: %d %v", st, again)
	}
}

func TestVMResvResolveBillableCarriesTheInterval(t *testing.T) {
	w, _, iss := uncertainEnd(t)
	st, doc := w.resolve(t, iss, billed(1_799_999_000, 1_800_000_000, "operator fixed the interval"))
	if st != 200 {
		t.Fatalf("resolve: %d %v", st, doc)
	}
	ls := resvLines(resvRead(t, w.dir))
	if l := ls[len(ls)-1]; !strings.Contains(l, `"effective_from":1799999000,"effective_to":1800000000,"note":"operator fixed the interval"`) {
		t.Fatalf("resolved line: %s", l)
	}
	// A zero-length interval at now: the reader accepts from == to.
	w2, _, iss2 := uncertainEnd(t)
	if st, doc := w2.resolve(t, iss2, billed(1_800_000_000, 1_800_000_000, "zero")); st != 200 {
		t.Fatalf("from == to == now: %d %v", st, doc)
	}
}

func TestVMResvResolveRefusesBadRequests(t *testing.T) {
	w, _, iss := deletedBirthless(t)
	n := w.lineCount(t)
	long := strings.Repeat("n", 121)
	bad := map[string]any{
		"deleted":              map[string]any{"outcome": "deleted", "note": "x"},
		"birth_corrected":      map[string]any{"outcome": "birth_corrected", "effective_from": 1_799_000_000, "note": "x"},
		"confirmed_present":    map[string]any{"outcome": "confirmed_present", "note": "x"},
		"attest_void":          map[string]any{"outcome": "attest_void", "note": "x"},
		"no outcome":           map[string]any{"note": "x"},
		"billable, no to":      map[string]any{"outcome": "operator_closed_billable", "effective_from": 1_799_000_000, "note": "x"},
		"billable, no from":    map[string]any{"outcome": "operator_closed_billable", "effective_to": 1_799_000_000, "note": "x"},
		"billable, from 0":     billed(0, 1_799_000_000, "x"),
		"billable, negative":   billed(-5, 1_799_000_000, "x"),
		"billable, reversed":   billed(1_799_000_100, 1_799_000_000, "x"),
		"billable, future":     billed(1_799_000_000, 1_800_000_001, "x"),
		"not billable, times":  map[string]any{"outcome": "operator_closed_not_billable", "effective_from": 1_799_000_000, "note": "x"},
		"no note":              map[string]any{"outcome": "operator_closed_not_billable"},
		"empty note":           notBilled(""),
		"long note":            notBilled(long),
		"control in note":      notBilled("a\nb"),
		"unknown field":        map[string]any{"outcome": "operator_closed_not_billable", "note": "x", "why": "x"},
		"not an object":        "not json",
		"fractional timestamp": `{"outcome":"operator_closed_billable","effective_from":1799000000.5,"effective_to":1799000001,"note":"x"}`,
	}
	for name, body := range bad {
		st, doc := w.resolve(t, iss, body)
		if st != 400 || (vmErrCode(doc) != "invalid_resolution" && vmErrCode(doc) != "invalid_json") {
			t.Fatalf("%s: %d %v", name, st, doc)
		}
	}
	// An id only ever seen resolved (another writer's line) has no issue to close.
	mustAppend(t, w.b.vms.resv, resvResolved{resvEnvelope: resvEnvelope{VM: "vm-0000000000ee", Account: "acct-1", AccountSource: "record", EffectiveAt: 1_800_000_000}, IssueID: strings.Repeat("e", 32), Outcome: resvNotBilled})
	n = w.lineCount(t)
	for name, path := range map[string]string{
		"resolved only": resvIssuesPath + strings.Repeat("e", 32) + "/resolve",
		"unknown id":    resvIssuesPath + strings.Repeat("f", 32) + "/resolve",
		"id too long":   resvIssuesPath + strings.Repeat("f", 97) + "/resolve",
		"id with a /":   resvIssuesPath + "a/b/resolve",
		"no /resolve":   resvIssuesPath + iss,
		"other action":  resvIssuesPath + iss + "/reopen",
	} {
		st, doc := w.call(t, "operator-key", "POST", path, notBilled("x"))
		if st != 404 {
			t.Fatalf("%s: %d %v", name, st, doc)
		}
	}
	if st, _ := w.call(t, "operator-key", "GET", resvIssuesPath+iss+"/resolve", nil); st != 405 {
		t.Fatalf("GET resolve: %d", st)
	}
	if st, _ := w.call(t, "operator-key", "POST", resvEventsPath, nil); st != 405 {
		t.Fatalf("POST events: %d", st)
	}
	if w.lineCount(t) != n {
		t.Fatal("a refused request wrote a line")
	}
	if st, doc := w.resolve(t, iss, notBilled(strings.Repeat("n", 120))); st != 200 {
		t.Fatalf("a 120 byte note: %d %v", st, doc)
	}
}

// An issue the issue pass closed as deleted is not reopened by an operator.
func TestVMResvResolveAnIssueThePassClosed(t *testing.T) {
	w := newWireBroker(t, true)
	unknownAll(w)
	st, doc := w.postCreate(t, "r1")
	if st < 500 {
		t.Fatalf("create: %d %v", st, doc)
	}
	id := w.journal(t)[0]["vm"].(string)
	w.answer(okAnswer)
	if st, doc := w.del(t, id); st != 200 {
		t.Fatalf("delete: %d %v", st, doc)
	}
	iss := w.issue(t, "create_outcome_unknown")["issue_id"].(string)
	if s, _, _ := w.b.vms.resv.Issue(iss); s.Outcome != "deleted" {
		t.Fatalf("the issue pass did not close it: %+v (journal %v)", s, w.kinds(t))
	}
	n := w.lineCount(t)
	st, doc = w.resolve(t, iss, notBilled("no reservation existed"))
	if st != 409 || vmErrCode(doc) != "vm_reservation_issue_resolved" || resolution(doc)["outcome"] != "deleted" || w.lineCount(t) != n {
		t.Fatalf("resolve: %d %v", st, doc)
	}
}

func TestVMResvResolveRefusesAVMThatStillExists(t *testing.T) {
	w := newWireBroker(t, true)
	id := w.create(t, nil)["id"].(string)
	iss := openIssue(t, w, id, "clock_anomaly")
	n := w.lineCount(t)
	st, doc := w.resolve(t, iss, notBilled("x"))
	if st != 409 || vmErrCode(doc) != "vm_reservation_vm_present" || w.lineCount(t) != n {
		t.Fatalf("live VM: %d %v", st, doc)
	}
	// Deleted on the host and tombstoned, its record still in vms.json: closable.
	w.failNthSave(1)
	if st, _ := w.del(t, id); st == 200 {
		t.Fatal("the delete should have stopped at the save")
	}
	w.b.vms.saveHook = nil
	if !w.hasRecord(id) {
		t.Fatal("the record should still be there")
	}
	if st, doc := w.resolve(t, iss, billed(1_799_999_000, 1_800_000_000, "x")); st != 200 {
		t.Fatalf("tombstoned VM: %d %v", st, doc)
	}
}

func TestVMResvResolveRefusesAConflictingDecision(t *testing.T) {
	w, id, first := uncertainEnd(t)
	second := openIssue(t, w, id, "clock_anomaly")
	third := openIssue(t, w, id, "identity_conflict")
	if st, doc := w.resolve(t, first, billed(1_799_999_000, 1_800_000_000, "a")); st != 200 {
		t.Fatalf("first: %d %v", st, doc)
	}
	n := w.lineCount(t)
	for name, body := range map[string]map[string]any{
		"other interval": billed(1_799_999_000, 1_799_999_999, "a"),
		"not billable":   notBilled("a"),
	} {
		st, doc := w.resolve(t, second, body)
		if st != 409 || vmErrCode(doc) != "vm_reservation_decision_conflict" || resolution(doc)["issue_id"] != first || w.lineCount(t) != n {
			t.Fatalf("%s: %d %v", name, st, doc)
		}
	}
	// The same decision closes the others; the note is not part of it.
	for _, iss := range []string{second, third} {
		if st, doc := w.resolve(t, iss, billed(1_799_999_000, 1_800_000_000, "another note")); st != 200 {
			t.Fatalf("same decision: %d %v", st, doc)
		}
	}
}

func TestVMResvResolveWaitsForASettledRecoveredJournal(t *testing.T) {
	w, _, iss := deletedBirthless(t)
	w.failLines(func(string) bool { return true }, 0)
	w.b.vms.resv.Append(resvControl{resvEnvelope: resvEnvelope{EffectiveAt: 1}, Kind: "probe"})
	journal := w.read(t, vmResvFile)
	if st, doc := w.resolve(t, iss, notBilled("x")); st != 503 || vmErrCode(doc) != "reservation_journal_unavailable" || w.read(t, vmResvFile) != journal {
		t.Fatalf("dirty: %d %v", st, doc)
	}
	w.heal()
	w.settle(t)
	w.b.vms.mu.Lock()
	w.b.vms.rl.recovered = false
	w.b.vms.mu.Unlock()
	if st, doc := w.resolve(t, iss, notBilled("x")); st != 503 {
		t.Fatalf("not recovered: %d %v", st, doc)
	}
	// A queued decision holds the feed back, not an operator resolution.
	w.b.vms.mu.Lock()
	w.b.vms.rl.recovered = true
	w.b.vms.rl.pend["vm-0000000000aa"] = &resvPending{kind: "refused", account: "acct-1", at: 1}
	w.b.vms.mu.Unlock()
	if st, doc := w.resolve(t, iss, notBilled("x")); st != 200 {
		t.Fatalf("settled: %d %v", st, doc)
	}
}

func TestVMResvModuleBoundsTheNote(t *testing.T) {
	j, _, _ := newResvT(t)
	p := resvResolved{resvEnvelope: resvEnvelope{VM: "vm-0000000000ee", Account: "acct-1", AccountSource: "record", EffectiveAt: 1}, IssueID: "i", Outcome: resvNotBilled, Note: strings.Repeat("n", 121)}
	if _, _, err := j.Append(p); !errors.Is(err, errResvBadEvent) {
		t.Fatalf("a 121 byte note: %v", err)
	}
	p.Note = strings.Repeat("n", 120)
	mustAppend(t, j, p)
	if s, _, _ := j.Issue("i"); s.Note != p.Note {
		t.Fatalf("issue state: %+v", s)
	}
}

// A resolution that lands between the route's check and its append: one line,
// and the route answers from it.
func TestVMResvResolveRaceWritesOneLine(t *testing.T) {
	for name, tc := range map[string]struct {
		note   string
		status int
		code   string
	}{"same decision": {"x", 200, ""}, "other note": {"y", 409, "vm_reservation_issue_resolved"}} {
		t.Run(name, func(t *testing.T) {
			w, _, iss := deletedBirthless(t)
			st0, _, _ := w.b.vms.resv.Issue(iss)
			w.b.vms.resolveHook = func() {
				w.b.vms.resolveHook = nil
				mustAppend(t, w.b.vms.resv, resvResolved{resvEnvelope: resvEnvelope{VM: st0.VM, Account: st0.Account, AccountSource: st0.AccountSource, EffectiveAt: 1_800_000_000},
					IssueID: iss, Outcome: resvNotBilled, Note: tc.note})
			}
			n := w.lineCount(t)
			st, doc := w.resolve(t, iss, notBilled("x"))
			if st != tc.status || vmErrCode(doc) != tc.code || w.lineCount(t) != n+1 {
				t.Fatalf("resolve: %d %v, %d new line(s)", st, doc, w.lineCount(t)-n)
			}
			if st == 200 && doc["existed"] != true {
				t.Fatalf("the route wrote nothing but says existed false: %v", doc)
			}
		})
	}
}

// Two operators closing two issues of one VM with different decisions: the
// second decision lands between the route's check and its append. The journal
// refuses it under its lock: one line, and 409 for the loser.
func TestVMResvResolveDecisionRaceWritesOneLine(t *testing.T) {
	w, _, first := uncertainEnd(t)
	st0, _, _ := w.b.vms.resv.Issue(first)
	second := openIssue(t, w, st0.VM, "clock_anomaly")
	w.b.vms.resolveHook = func() {
		w.b.vms.resolveHook = nil
		mustAppend(t, w.b.vms.resv, resvResolved{resvEnvelope: resvEnvelope{VM: st0.VM, Account: st0.Account, AccountSource: st0.AccountSource, EffectiveAt: 1_800_000_000},
			IssueID: first, Outcome: resvBillable, EffectiveFrom: 1_799_999_000, EffectiveTo: 1_800_000_000, Note: "a"})
	}
	n := w.lineCount(t)
	st, doc := w.resolve(t, second, notBilled("b"))
	if st != 409 || vmErrCode(doc) != "vm_reservation_decision_conflict" || resolution(doc)["issue_id"] != first || w.lineCount(t) != n+1 {
		t.Fatalf("resolve: %d %v, %d new line(s)", st, doc, w.lineCount(t)-n)
	}
	if s, _, _ := w.b.vms.resv.Issue(second); s.ClosedSeq != 0 {
		t.Fatalf("the loser was closed: %+v", s)
	}
}

func TestVMResvModuleOneOperatorDecisionPerVM(t *testing.T) {
	j, _, _ := newResvT(t)
	env := func(vm string) resvEnvelope {
		return resvEnvelope{VM: vm, Account: "acct-1", AccountSource: "record", EffectiveAt: 1}
	}
	for _, x := range []struct{ vm, id string }{{"vm-0000000000a1", "u"}, {"vm-0000000000a1", "x"}, {"vm-0000000000a1", "y"}, {"vm-0000000000a1", "z"}, {"vm-0000000000b2", "w"}} {
		mustAppend(t, j, resvUnresolved{resvEnvelope: env(x.vm), IssueID: x.id, Why: "birth_missing", Detail: json.RawMessage(`{}`)})
	}
	res := func(vm, id, outcome string, from, to int64) resvResolved {
		return resvResolved{resvEnvelope: env(vm), IssueID: id, Outcome: outcome, EffectiveFrom: from, EffectiveTo: to, Note: "n"}
	}
	mustAppend(t, j, res("vm-0000000000a1", "u", "deleted", 0, 0)) // not an operator decision
	mustAppend(t, j, res("vm-0000000000a1", "x", resvBillable, 10, 20))
	for name, p := range map[string]resvResolved{
		"other interval": res("vm-0000000000a1", "y", resvBillable, 10, 30),
		"not billable":   res("vm-0000000000a1", "y", resvNotBilled, 0, 0),
	} {
		if _, _, err := j.Append(p); !errors.Is(err, errResvConflict) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	mustAppend(t, j, res("vm-0000000000a1", "y", resvBillable, 10, 20)) // the same decision
	mustAppend(t, j, res("vm-0000000000a1", "z", "deleted", 0, 0))      // not an operator decision
	mustAppend(t, j, res("vm-0000000000b2", "w", resvNotBilled, 0, 0))  // another VM
}

// ---------------------------------------------------------------- feed

// feedLife: two VMs of acct-1 (one deleted) and one of acct-2.
func feedLife(t *testing.T) (*wireBroker, []string) {
	t.Helper()
	w := newWireBroker(t, true)
	a := w.create(t, nil)["id"].(string)
	b := w.create(t, nil)["id"].(string)
	c := w.create(t, map[string]any{"account": "acct-2", "host": "vmh-b"})["id"].(string)
	if st, doc := w.del(t, a); st != 200 {
		t.Fatalf("delete: %d %v", st, doc)
	}
	return w, []string{a, b, c}
}

func TestVMResvFeedPagesEveryEventAsStored(t *testing.T) {
	w, _ := feedLife(t)
	stored := resvLines(resvRead(t, w.dir))
	for _, limit := range []int{1, 2, 3, 500} {
		all, pages := w.readFeed(t, "", limit)
		if len(all) != len(stored) || pages != (len(stored)+limit-1)/limit {
			t.Fatalf("limit %d: %d events in %d pages, %d stored", limit, len(all), pages, len(stored))
		}
	}
	// The events are the stored bytes, so a replayed page is identical.
	_, body := w.rawCall(t, "operator-key", "GET", resvEventsPath+"?after=0&limit=500", "")
	for _, l := range stored {
		if !strings.Contains(body, l) {
			t.Fatalf("line not served as stored: %s\nin %s", l, body)
		}
	}
	// Defaults: after 0, limit 500. At the high water: empty, cursor kept.
	if st, page := w.feed(t, ""); st != 200 || len(page["events"].([]any)) != len(stored) {
		t.Fatalf("defaults: %d %v", st, page)
	}
	hw := len(stored)
	st, page := w.feed(t, fmt.Sprintf("?after=%d", hw))
	if st != 200 || len(page["events"].([]any)) != 0 || page["next_after"] != float64(hw) || page["high_water"] != float64(hw) {
		t.Fatalf("at the high water: %d %v", st, page)
	}
}

func TestVMResvFeedFiltersByAccount(t *testing.T) {
	w, ids := feedLife(t)
	stored := w.journal(t)
	count := func(acct string) int {
		n := 0
		for _, m := range stored {
			if m["account"] == acct {
				n++
			}
		}
		return n
	}
	controls := w.markers(t)
	for acct, vms := range map[string][]string{"acct-1": ids[:2], "acct-2": ids[2:], "acct-9": nil} {
		all, pages := w.readFeed(t, acct, 1)
		got := 0
		for _, e := range all {
			if e["event"] == "control" {
				continue
			}
			if !strings.Contains(strings.Join(vms, " "), e["vm"].(string)) {
				t.Fatalf("%s got a line of %v", acct, e["vm"])
			}
			got++
		}
		if got != count(acct) || len(all) != got+controls || pages != len(stored)+controls {
			t.Fatalf("%s: %d lines (want %d) and %d control in %d pages", acct, got, count(acct), len(all)-got, pages)
		}
	}
}

// A line whose account is not its VM's owner (only another writer makes one)
// is on the unfiltered feed only.
func TestVMResvFeedOwnerMismatchIsUnfilteredOnly(t *testing.T) {
	w, id := heldAVM(t)
	foreign := func(all []map[string]any) bool {
		for _, e := range all {
			if e["vm"] == id && e["account"] == "acct-other" {
				return true
			}
		}
		return false
	}
	if all, _ := w.readFeed(t, "", 500); !foreign(all) {
		t.Fatal("the unfiltered feed lost the line")
	}
	for _, acct := range []string{"acct-1", "acct-other"} {
		if all, _ := w.readFeed(t, acct, 500); foreign(all) {
			t.Fatalf("the %s feed has the foreign line", acct)
		}
	}
	if all, _ := w.readFeed(t, "acct-1", 500); len(all) < 2 {
		t.Fatalf("the owner's feed lost its own lines: %v", all)
	}
}

// A line with no vm, of a kind a newer writer adds, reaches every filter (as
// control does); the old reader then stops on it, as the contract wants.
func TestVMResvFeedPassesFeedWideLines(t *testing.T) {
	w := newWireBroker(t, true)
	f, err := os.OpenFile(w.dir+"/"+vmResvFile, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(f, `{"seq":2,"event":"feed_hold","vm":"","account":"","account_source":"","effective_at":1800000000,"appended_at":1800000000,"issue_id":"h","why":"clock_anomaly"}`+"\n")
	f.Close()
	w = w.reload(t, true)
	st, page := w.feed(t, "?account=acct-1")
	if ev, _ := page["events"].([]any); st != 200 || len(ev) != 2 || !strings.Contains(fmt.Sprint(ev), "feed_hold") || !strings.Contains(fmt.Sprint(ev), "migration_done") {
		t.Fatalf("filtered feed: %d %v", st, page)
	}
}

func TestVMResvFeedAnswers503UntilReady(t *testing.T) {
	w, _ := feedLife(t)
	unavailable := func(name string) {
		t.Helper()
		if st, doc := w.feed(t, "?after=0"); st != 503 || vmErrCode(doc) != "reservation_journal_unavailable" {
			t.Fatalf("%s: %d %v", name, st, doc)
		}
	}
	w.failLines(func(string) bool { return true }, 0)
	w.b.vms.resv.Append(resvControl{resvEnvelope: resvEnvelope{EffectiveAt: 1}, Kind: "probe"})
	unavailable("dirty")
	w.heal()
	w.settle(t)
	w.b.vms.mu.Lock()
	w.b.vms.rl.recovered = false
	w.b.vms.mu.Unlock()
	unavailable("not recovered")
	w.b.vms.mu.Lock()
	w.b.vms.rl.recovered = true
	w.b.vms.rl.pend["vm-0000000000aa"] = &resvPending{kind: "refused", account: "acct-1", at: 1}
	w.b.vms.mu.Unlock()
	unavailable("a decision queued")
	w.b.vms.mu.Lock()
	delete(w.b.vms.rl.pend, "vm-0000000000aa")
	w.b.vms.mu.Unlock()
	if st, doc := w.feed(t, "?after=0"); st != 200 {
		t.Fatalf("ready: %d %v", st, doc)
	}
}

// A deleted VM whose release is not on the journal yet (here the delete's
// release append failed; the reconcile pass repairs it). A decision written
// now lands before the release, and the API reader then holds the VM for good:
// the release's birth_missing hold arrives after the decision that clears it
// (vm_reservation_projection.py). The route answers 409 until the release is
// in; the live pass does not write it, startup recovery does (row G2).
func TestVMResvResolveWaitsForTheDeletedVMsRelease(t *testing.T) {
	w, id := birthlessVM(t)
	iss := w.issue(t, "birth_missing")["issue_id"].(string)
	w.failLines(lineHas(`"event":"released"`), 0)
	if st, doc := w.del(t, id); st != 200 {
		t.Fatalf("delete: %d %v", st, doc)
	}
	w.heal()
	w.settle(t)
	n := w.lineCount(t)
	if st, doc := w.resolve(t, iss, notBilled("x")); st != 409 || vmErrCode(doc) != "vm_reservation_release_pending" || w.lineCount(t) != n {
		t.Fatalf("release not on the journal: %d %v", st, doc)
	}
	w = w.reload(t, true)
	if st, doc := w.resolve(t, iss, notBilled("x")); st != 200 {
		t.Fatalf("after the repair release: %d %v (%v)", st, doc, w.kinds(t))
	}
	sameKinds(t, w.kinds(t), "unresolved:birth_missing", "delete_observed", "released:deleted/repair", "resolved:operator_closed_not_billable")
}

// The replay answer reads the closing line back and checks it is that issue's
// resolution before serving it.
func TestVMResvResolveReplayChecksTheStoredLine(t *testing.T) {
	w, _, iss := deletedBirthless(t)
	if st, doc := w.resolve(t, iss, notBilled("x")); st != 200 {
		t.Fatalf("resolve: %d %v", st, doc)
	}
	captureLog(t)
	w.b.vms.resv.read = func(f *os.File, buf []byte, off int64) (int, error) {
		n, err := f.ReadAt(buf, off)
		copy(buf, bytes.ReplaceAll(buf, []byte(iss), bytes.Repeat([]byte("f"), len(iss))))
		return n, err
	}
	if st, doc := w.resolve(t, iss, notBilled("x")); st != 503 {
		t.Fatalf("replay of a line that is not the issue's: %d %v", st, doc)
	}
}

// A journal error after the gate is logged before the 503 (from PR 858).
func TestVMResvRoutesLogJournalErrors(t *testing.T) {
	w, _, iss := deletedBirthless(t)
	logs := captureLog(t)
	w.b.vms.resv.read = func(*os.File, []byte, int64) (int, error) { return 0, errors.New("injected read failure") }
	if st, doc := w.feed(t, "?after=0"); st != 503 || !strings.Contains(logs.String(), "vms: reservation feed: page: injected read failure") {
		t.Fatalf("feed: %d %v, log %q", st, doc, logs.String())
	}
	w.b.vms.resv.read = (*os.File).ReadAt
	w.b.vms.resv.write = func(*os.File, []byte) (int, error) { return 0, errors.New("injected write failure") }
	if st, doc := w.resolve(t, iss, notBilled("x")); st != 503 || !strings.Contains(logs.String(), "vms: reservation resolve: append: injected write failure") {
		t.Fatalf("resolve: %d %v, log %q", st, doc, logs.String())
	}
}

// A stored line that no longer reads as the journal wrote it fails the page
// closed (503) instead of passing an account filter as a feed-wide line.
func TestVMResvFeedFailsClosedOnAnUnreadableLine(t *testing.T) {
	w, _, _ := deletedBirthless(t)
	captureLog(t)
	corrupt := func(re, with string) {
		w.b.vms.resv.read = func(f *os.File, buf []byte, off int64) (int, error) {
			n, err := f.ReadAt(buf, off)
			copy(buf, regexp.MustCompile(re).ReplaceAllFunc(buf, func(m []byte) []byte { return bytes.Repeat([]byte(with), len(m)) }))
			return n, err
		}
	}
	corrupt(`"vm-[0-9a-f]{12}"`, "1") // still JSON, same length; vm is now a number
	if st, doc := w.feed(t, "?after=0&account=acct-1"); st != 503 {
		t.Fatalf("filtered: %d %v", st, doc)
	}
	corrupt(`"`, "'") // not JSON at all
	if st, doc := w.feed(t, "?after=0"); st != 503 {
		t.Fatalf("unfiltered: %d %v", st, doc)
	}
}

func TestVMResvFeedRefusesBadQueries(t *testing.T) {
	w, _ := feedLife(t)
	for q, code := range map[string]string{
		"?after=-1": "invalid_after", "?after=x": "invalid_after", "?after=1.5": "invalid_after",
		"?limit=0": "invalid_limit", "?limit=501": "invalid_limit", "?limit=x": "invalid_limit",
		"?account=bad%20account": "invalid_account", "?account=" + strings.Repeat("a", 129): "invalid_account",
	} {
		if st, doc := w.feed(t, q); st != 400 || vmErrCode(doc) != code {
			t.Fatalf("%s: %d %v, want 400 %s", q, st, doc, code)
		}
	}
	hw := w.lineCount(t)
	if st, doc := w.feed(t, fmt.Sprintf("?after=%d", hw+1)); st != 409 || vmErrCode(doc) != "vm_reservation_cursor_ahead" {
		t.Fatalf("cursor ahead: %d %v", st, doc)
	}
}

// A page reads only its own lines: the index gives the offsets.
func TestVMResvFeedReadsOnlyThePage(t *testing.T) {
	w := newWireBroker(t, true)
	var b strings.Builder
	const n = 5000
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, `{"seq":%d,"event":"control","vm":"","account":"","account_source":"","effective_at":1,"appended_at":1,"kind":"probe-%d"}`+"\n", i, i)
	}
	resvWrite(t, w.dir, []byte(b.String()))
	w = w.reload(t, true)
	stored := resvLines(resvRead(t, w.dir))
	read := 0
	w.b.vms.resv.read = func(f *os.File, p []byte, off int64) (int, error) {
		read += len(p)
		return f.ReadAt(p, off)
	}
	if st, doc := w.feed(t, fmt.Sprintf("?after=%d&limit=2", n-2)); st != 200 {
		t.Fatalf("feed: %d %v", st, doc)
	}
	if want := len(stored[n-2]) + len(stored[n-1]) + 2; read != want {
		t.Fatalf("read %d bytes for a two line page, want %d", read, want)
	}
}

// ---------------------------------------------------------------- reserved_at

func TestVMResvReservedAtOnGetAndList(t *testing.T) {
	w := newWireBroker(t, true)
	born := w.create(t, nil)
	w2, birthless := birthlessVM(t)
	views := func(w *wireBroker, id string) []map[string]any {
		_, one := w.get(t, id)
		_, list := w.call(t, "operator-key", "GET", "/v1/broker/vms", nil)
		out := []map[string]any{one}
		for _, v := range list["vms"].([]any) {
			if m := v.(map[string]any); m["id"] == id {
				out = append(out, m)
			}
		}
		if len(out) != 2 {
			t.Fatalf("views of %s: %v", id, out)
		}
		return out
	}
	for _, v := range views(w, born["id"].(string)) {
		if v["reserved_at"] != born["created_at"] {
			t.Fatalf("a VM with a birth: %v", v)
		}
	}
	for _, v := range views(w2, birthless) {
		if _, has := v["reserved_at"]; has {
			t.Fatalf("a VM with no birth: %v", v)
		}
	}
	// A migration birth: created with the setting off, then migrated at load.
	w3 := newWireBroker(t, false)
	old := w3.create(t, nil)
	w3 = w3.reload(t, true)
	for _, v := range views(w3, old["id"].(string)) {
		if v["reserved_at"] != old["created_at"] {
			t.Fatalf("a migrated VM: %v", v)
		}
	}
	// An unreadable journal: GET still answers, without the field.
	resvWrite(t, w.dir, []byte("{broken}\n"))
	w = w.reload(t, true)
	for _, v := range views(w, born["id"].(string)) {
		if _, has := v["reserved_at"]; has {
			t.Fatalf("unreadable journal: %v", v)
		}
	}
}

// ---------------------------------------------------------------- the API reader's fixture

// TestVMResvFeedServesTheAPIFixture loads the API reader's own v1 feed fixture
// as the journal. Every expected page must come back from the route, pass the
// reader's page rules and carry the fixture's events. The two files in
// testdata are copied byte for byte from bigailabs/polariscomputer main at
// 80f3f990b984c3e3c68737f7795f7c79a28fdbd5: docs/fixtures/vm-reservation-events-v1.jsonl
// and docs/fixtures/vm-reservation-events-v1.expected.json (both last changed in
// 0e5775f90a4d57881b247e4877ac3de2a65f058e). Refresh them from there; never edit them here.
func TestVMResvFeedServesTheAPIFixture(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "vm-reservation-events-v1.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	rawExpected, err := os.ReadFile(filepath.Join("testdata", "vm-reservation-events-v1.expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	type page struct {
		Request   string  `json:"request"`
		NextAfter int64   `json:"next_after"`
		HighWater *int64  `json:"high_water"`
		Seqs      []int64 `json:"seqs"`
		Events    *[]any  `json:"events"`
	}
	var expected struct {
		Pages    []page `json:"pages"`
		Filtered page   `json:"filtered_account_B"`
	}
	if err := json.Unmarshal(rawExpected, &expected); err != nil {
		t.Fatal(err)
	}
	if len(expected.Pages) == 0 || expected.Filtered.Request == "" {
		t.Fatalf("fixture has no pages: %s", rawExpected)
	}
	stored := map[int64]map[string]any{}
	for _, l := range resvLines(fixture) {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		stored[int64(m["seq"].(float64))] = m
	}

	w := newWireBroker(t, true)
	resvWrite(t, w.dir, fixture)
	w = w.reload(t, true)
	// Startup recovery must add nothing, or high_water and the pages move. It
	// adds nothing today because the fixture's vm ids (vm-normal01 ...) are not
	// broker ids, so every line recovery would write is refused as invalid. A
	// fixture with broker ids would get the broker's own issues here (no record
	// for vm-legacy01 is row H) and fail this check first.
	if got := w.read(t, vmResvFile); got != string(fixture) {
		t.Fatalf("loading the fixture changed the journal:\n%s", strings.TrimPrefix(got, string(fixture)))
	}

	run := func(p page) []int64 {
		t.Helper()
		q, err := url.ParseQuery(p.Request)
		if err != nil {
			t.Fatal(err)
		}
		after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
		limit, _ := strconv.Atoi(q.Get("limit"))
		st, doc := w.feed(t, "?"+p.Request)
		if st != 200 {
			t.Fatalf("%s: %d %v", p.Request, st, doc)
		}
		next, events := checkV1Page(t, doc, after, q.Get("account"), limit)
		if next != p.NextAfter || (p.HighWater != nil && int64(doc["high_water"].(float64)) != *p.HighWater) {
			t.Fatalf("%s: next_after %d high_water %v, fixture says next_after %d", p.Request, next, doc["high_water"], p.NextAfter)
		}
		if p.Events != nil && len(events) != len(*p.Events) {
			t.Fatalf("%s: %d events, fixture says %d", p.Request, len(events), len(*p.Events))
		}
		var seqs []int64
		for _, e := range events {
			seq := int64(e["seq"].(float64))
			if !reflect.DeepEqual(e, stored[seq]) {
				t.Fatalf("%s: seq %d served as %v, fixture line %v", p.Request, seq, e, stored[seq])
			}
			seqs = append(seqs, seq)
		}
		return seqs
	}
	var all []int64
	for _, p := range expected.Pages {
		all = append(all, run(p)...)
	}
	if len(all) != len(stored) {
		t.Fatalf("the pages served %d of %d events: %v", len(all), len(stored), all)
	}
	if got := run(expected.Filtered); fmt.Sprint(got) != fmt.Sprint(expected.Filtered.Seqs) {
		t.Fatalf("filtered: seqs %v, fixture says %v", got, expected.Filtered.Seqs)
	}
	// Not in the fixture: account A's feed carries vm-nobirth1 (no birth; owner
	// from its own lines): the birth_missing issue, the release and the
	// operator's decision, so the reader can close the hold it opens.
	got := fmt.Sprint(run(page{Request: "after=0&limit=500&account=acct_11111111-1111-4111-8111-111111111111", NextAfter: 25}))
	if !strings.Contains(got, " 19 20 21 ") {
		t.Fatalf("account A: seqs %v, want 19 20 21 (vm-nobirth1)", got)
	}
}
