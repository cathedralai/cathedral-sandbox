package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tests for vm-pool.jsonl (vm_pool_history.go): the claim line inside a
// generation and the pool create and retire lines (VM GA spec r6 section 8,
// R10, R11). No route writes these lines yet, so the tests append through the
// store, as sbx-10a and sbx-10b will.

var poolSHA = strings.Repeat("ab", 32)

func (c *histCase) poolLine(t *testing.T, l vmPoolLine) (vmPoolLine, error) {
	t.Helper()
	s := c.tb.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendPoolLineLocked(l)
}

func (c *histCase) hostID(t *testing.T) string { return onDiskRecord(t, c.tb, c.id).Host }

func (c *histCase) poolCreate(t *testing.T) {
	t.Helper()
	h := c.hostID(t)
	if _, err := c.poolLine(t, vmPoolLine{Event: "pool_create", VM: c.id, Host: h, Account: vmPoolAccount(h)}); err != nil {
		t.Fatal(err)
	}
}

func (c *histCase) claim(t *testing.T, account string, gen uint64, sha string) (vmPoolLine, error) {
	t.Helper()
	h := c.hostID(t)
	return c.poolLine(t, vmPoolLine{Event: "claim", VM: c.id, Host: h, Account: account, From: vmPoolAccount(h),
		Generation: gen, AssignmentSHA256: sha})
}

func poolFileLines(t *testing.T, tb *vmTestBroker) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(tb.b.cfg.StateDir, vmPoolFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Split(bytes.TrimSuffix(raw, []byte{'\n'}), []byte{'\n'})
}

// A VM never in the pool: no file, and the run route answers exactly as before,
// with or without the claim view.
func TestVMPoolHistoryNonPoolVMIsUnchanged(t *testing.T) {
	c := newHistCase(t)
	c.run(t)
	c.must(t, "stop", map[string]any{"generation": 1})
	st, plain := c.tb.call(t, "operator-key", "GET", c.base+"/runs/1", nil)
	st2, view := c.tb.call(t, "operator-key", "GET", c.base+"/runs/1?claim=v1", nil)
	if st != 200 || st2 != 200 || fmt.Sprint(plain) != fmt.Sprint(view) || len(plain) != 8 || plain["claimed_at"] != nil {
		t.Fatalf("route: %d %v / %d %v", st, plain, st2, view)
	}
	if st, _ := c.tb.call(t, "operator-key", "DELETE", c.base, map[string]any{"confirm": c.id}); st != 200 {
		t.Fatal("delete")
	}
	if _, err := os.Stat(filepath.Join(c.tb.b.cfg.StateDir, vmPoolFile)); !os.IsNotExist(err) {
		t.Fatalf("%s exists for a VM never in the pool: %v", vmPoolFile, err)
	}
}

// The claimed generation's history starts under the pool account: the route
// refuses a reader that does not ask for the claim view, and the view names
// the hand-over. Other generations of the VM are not touched.
func TestVMPoolHistoryClaimMarksTheHandOverAndFencesTheRunRoute(t *testing.T) {
	c := newHistCase(t)
	c.poolCreate(t)
	c.run(t) // generation 1, authorized and started while in the pool
	c.tb.now = c.tb.now.Add(90 * time.Minute)
	claimedAt := c.tb.now.Unix()
	if l, err := c.claim(t, "acct-1", 1, poolSHA); err != nil || l.At != claimedAt {
		t.Fatalf("claim: %+v %v", l, err)
	}
	c.must(t, "stop", map[string]any{"generation": 1})
	pool := vmPoolAccount(c.hostID(t))
	check := func(tb *vmTestBroker, why string) {
		t.Helper()
		if st, doc := tb.call(t, "operator-key", "GET", c.base+"/runs/1", nil); st != 409 || vmErrCode(doc) != "vm_run_claimed" {
			t.Fatalf("%s: plain read of a claimed run: %d %v", why, st, doc)
		}
		st, doc := tb.call(t, "operator-key", "GET", c.base+"/runs/1?claim=v1", nil)
		if st != 200 || doc["claimed_at"] != float64(claimedAt) || doc["pool_account"] != pool ||
			doc["started_at"] != histStartedAt || doc["account"] != "acct-1" || doc["stopped_at"] != float64(histStopBase+1) {
			t.Fatalf("%s: claim view: %d %v", why, st, doc)
		}
	}
	check(c.tb, "live")
	c.run(t)
	c.must(t, "stop", map[string]any{"generation": 2})
	if st, doc := c.tb.call(t, "operator-key", "GET", c.base+"/runs/2", nil); st != 200 || doc["claimed_at"] != nil {
		t.Fatalf("generation 2 is the customer's own: %d %v", st, doc)
	}
	tb2 := c.tb.restart(t, true)
	check(tb2, "after a restart")
	if st, _ := tb2.call(t, "operator-key", "DELETE", c.base, map[string]any{"confirm": c.id}); st != 200 {
		t.Fatal("delete")
	}
	check(tb2, "after delete")
	if raw, _ := os.ReadFile(filepath.Join(c.tb.b.cfg.StateDir, vmRunsFile)); bytes.Contains(raw, []byte(`"event"`)) {
		t.Fatalf("a pool line reached %s, which an older broker refuses: %s", vmRunsFile, raw)
	}
}

func TestVMPoolHistoryClaimForAnotherAccountThanTheReceiptIsRefused(t *testing.T) {
	c := newHistCase(t)
	c.poolCreate(t)
	c.run(t)
	if _, err := c.claim(t, "acct-2", 1, poolSHA); err != nil {
		t.Fatal(err)
	}
	c.must(t, "stop", map[string]any{"generation": 1})
	if st, doc := c.tb.call(t, "operator-key", "GET", c.base+"/runs/1?claim=v1", nil); st != 409 || vmErrCode(doc) != "vm_claim_mismatch" {
		t.Fatalf("%d %v", st, doc)
	}
}

func TestVMPoolHistoryLineRules(t *testing.T) {
	c := newHistCase(t)
	h := c.hostID(t)
	pool := vmPoolAccount(h)
	refused := func(l vmPoolLine, why string) {
		t.Helper()
		if _, err := c.poolLine(t, l); !errors.Is(err, errPoolRefused) {
			t.Fatalf("%s: %v", why, err)
		}
	}
	claim := vmPoolLine{Event: "claim", VM: c.id, Host: h, Account: "acct-1", From: pool, Generation: 1, AssignmentSHA256: poolSHA}
	refused(claim, "claim before pool_create")
	refused(vmPoolLine{Event: "pool_retire", VM: c.id, Host: h, Reason: "aged"}, "retire before pool_create")
	refused(vmPoolLine{Event: "pool_create", VM: c.id, Host: h, Account: "acct-1"}, "pool_create under a customer account")
	refused(vmPoolLine{Event: "pool_open", VM: c.id, Host: h}, "unknown event")
	c.poolCreate(t)
	c.poolCreate(t) // the same again: nothing appended
	refused(vmPoolLine{Event: "pool_create", VM: c.id, Host: "vmh-x", Account: "pool:vmh-x"}, "pool_create on another host")
	for why, change := range map[string]func(l *vmPoolLine){
		"pool account":      func(l *vmPoolLine) { l.Account = "pool:" + h },
		"no account":        func(l *vmPoolLine) { l.Account = "" },
		"from another pool": func(l *vmPoolLine) { l.From = "pool:vmh-x" },
		"generation 0":      func(l *vmPoolLine) { l.Generation = 0 },
		"short sha":         func(l *vmPoolLine) { l.AssignmentSHA256 = poolSHA[:62] },
		"upper-case sha":    func(l *vmPoolLine) { l.AssignmentSHA256 = strings.ToUpper(poolSHA) },
		"another host":      func(l *vmPoolLine) { l.Host = "vmh-x" },
		"a reason on claim": func(l *vmPoolLine) { l.Reason = "aged" },
		"a bad vm id":       func(l *vmPoolLine) { l.VM = "vm-1" },
	} {
		l := claim
		change(&l)
		refused(l, why)
	}
	first, err := c.poolLine(t, claim)
	if err != nil {
		t.Fatal(err)
	}
	c.tb.now = c.tb.now.Add(time.Minute)
	if again, err := c.poolLine(t, claim); err != nil || again != first {
		t.Fatalf("a replay of the claim must answer the first one: %+v %v", again, err)
	}
	other := claim
	other.AssignmentSHA256 = strings.Repeat("cd", 32)
	refused(other, "a second claim with another assignment")
	refused(vmPoolLine{Event: "pool_retire", VM: c.id, Host: h, Reason: "aged"}, "retire after a claim (R11)")

	d := newHistCase(t)
	d.poolCreate(t)
	retire := vmPoolLine{Event: "pool_retire", VM: d.id, Host: d.hostID(t), Reason: "aged"}
	if _, err := d.poolLine(t, vmPoolLine{Event: "pool_retire", VM: d.id, Host: d.hostID(t), Reason: "Aged!"}); !errors.Is(err, errPoolRefused) {
		t.Fatalf("bad reason: %v", err)
	}
	if _, err := d.poolLine(t, retire); err != nil {
		t.Fatal(err)
	}
	retire.Reason = "evicted"
	if l, err := d.poolLine(t, retire); err != nil || l.Reason != "aged" {
		t.Fatalf("the first retire stands: %+v %v", l, err)
	}
	if _, err := d.poolLine(t, vmPoolLine{Event: "claim", VM: d.id, Host: d.hostID(t), Account: "acct-1",
		From: vmPoolAccount(d.hostID(t)), Generation: 1, AssignmentSHA256: poolSHA}); !errors.Is(err, errPoolRefused) {
		t.Fatalf("claim after retire: %v", err)
	}
	if n := len(poolFileLines(t, c.tb)); n != 2 {
		t.Fatalf("pool VM c: %d lines, want pool_create and claim", n)
	}
	if n := len(poolFileLines(t, d.tb)); n != 2 {
		t.Fatalf("pool VM d: %d lines, want pool_create and pool_retire", n)
	}
}

// A bad pool file never stops the start (nothing may break const or the
// sandbox path). Until it reads again the pool writers and the run history
// route refuse, for every VM; other VM routes keep working; the fixed file is
// used without a restart. A torn tail is a write that never finished: cut, and
// nothing is refused.
func TestVMPoolHistoryBadFileRefusesPoolWorkNotTheStart(t *testing.T) {
	c := newHistCase(t)
	c.poolCreate(t)
	c.run(t)
	if _, err := c.claim(t, "acct-1", 1, poolSHA); err != nil {
		t.Fatal(err)
	}
	c.must(t, "stop", map[string]any{"generation": 1})
	h := c.hostID(t)
	path := filepath.Join(c.tb.b.cfg.StateDir, vmPoolFile)
	good, _ := os.ReadFile(path)
	write := func(raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fenced := func(tb *vmTestBroker, why string) {
		t.Helper()
		if st, doc := tb.call(t, "operator-key", "GET", c.base+"/runs/1", nil); st != 409 || vmErrCode(doc) != "vm_run_claimed" {
			t.Fatalf("%s: %d %v", why, st, doc)
		}
	}
	write(append(append([]byte{}, good...), `{"event":"pool_re`...))
	fenced(c.tb.restart(t, false), "torn tail")
	if got, _ := os.ReadFile(path); !bytes.Equal(got, good) {
		t.Fatalf("torn tail kept: %q", got)
	}
	created := false
	for why, bad := range map[string]string{
		"not JSON":       "{not json}\n",
		"unknown member": fmt.Sprintf(`{"event":"pool_create","vm":"%s","host":"%s","account":"pool:%s","at":1,"extra":1}`+"\n", c.id, h, h),
		"a second claim": fmt.Sprintf(`{"event":"claim","vm":"%s","host":"%s","account":"acct-1","from":"pool:%s","generation":1,"at":2,"assignment_sha256":"%s"}`+"\n", c.id, h, h, strings.Repeat("cd", 32)),
		"claim first":    fmt.Sprintf(`{"event":"claim","vm":"vm-%012d","host":"%s","account":"acct-1","from":"pool:%s","generation":1,"at":2,"assignment_sha256":"%s"}`+"\n", 7, h, h, poolSHA),
	} {
		write(append(append([]byte{}, good...), bad...))
		tb := c.tb.restart(t, false) // loads: a refusal to start fails the test here
		if tb.b.vms.poolErr == nil {
			t.Fatalf("%s: the file is not marked unreadable", why)
		}
		for _, p := range []string{c.base + "/runs/1", c.base + "/runs/1?claim=v1", c.base + "/runs/9"} {
			if st, doc := tb.call(t, "operator-key", "GET", p, nil); st != 503 || vmErrCode(doc) != "vm_pool_unknown" {
				t.Fatalf("%s: %s: %d %v", why, p, st, doc)
			}
		}
		cc := &histCase{tb: tb, host: c.host, id: c.id, base: c.base}
		if _, err := cc.claim(t, "acct-1", 1, poolSHA); !errors.Is(err, errPoolUnknown) {
			t.Fatalf("%s: claim: %v", why, err)
		}
		other := vmPoolLine{Event: "pool_create", VM: "vm-000000000009", Host: h, Account: vmPoolAccount(h)}
		if _, err := cc.poolLine(t, other); !errors.Is(err, errPoolUnknown) {
			t.Fatalf("%s: pool_create: %v", why, err)
		}
		if st, doc := tb.call(t, "operator-key", "GET", c.base, nil); st != 200 {
			t.Fatalf("%s: the VM itself: %d %v", why, st, doc)
		}
		if !created {
			tb.create(t, nil) // VM create keeps working
			created = true
		}
		write(good)
		fenced(tb, why+": fixed, no restart")
		if tb.b.vms.poolErr != nil {
			t.Fatalf("%s: still marked unreadable after the fix", why)
		}
	}
}

// An append that may have half happened (the file fsync failed after the
// write) is settled from disk before the next one: the retry finds the line and
// writes nothing, and the run history in memory is left as it was.
func TestVMPoolHistoryFailedAppendSettlesWithoutDuplicates(t *testing.T) {
	c := newHistCase(t)
	c.poolCreate(t)
	c.run(t)
	c.must(t, "stop", map[string]any{"generation": 1}) // a stored history line for generation 1
	orig := durableSync
	defer func() { durableSync = orig }()
	durableSync = func(f *os.File) error {
		if filepath.Base(f.Name()) == vmPoolFile {
			return errors.New("fsync failed")
		}
		return orig(f)
	}
	if _, err := c.claim(t, "acct-1", 1, poolSHA); err == nil {
		t.Fatal("a failed fsync must fail the append")
	}
	durableSync = orig
	// The line is on disk although its append failed: the route settles the file
	// first, so the run is fenced before any retry.
	if st, doc := c.tb.call(t, "operator-key", "GET", c.base+"/runs/1", nil); st != 409 || vmErrCode(doc) != "vm_run_claimed" {
		t.Fatalf("a claim on disk must fence its run: %d %v", st, doc)
	}
	if l, err := c.claim(t, "acct-1", 1, poolSHA); err != nil || l.Generation != 1 {
		t.Fatalf("retry: %+v %v", l, err)
	}
	if n := len(poolFileLines(t, c.tb)); n != 2 {
		t.Fatalf("%d lines, want pool_create and one claim", n)
	}
	s := c.tb.b.vms
	s.mu.Lock()
	_, kept := s.hist[vmRunKey{c.id, 1}]
	s.mu.Unlock()
	if !kept {
		t.Fatal("settling vm-pool.jsonl dropped the stored run history")
	}
}
