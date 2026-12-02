package main

// Per-account pool ready-room claim cap (AB#1142): off by default
// (vm_pool_account_cap 0). When on, an account is granted at most the cap
// ready rooms in one window; a claim over it is refused to the account (code
// "account_limit"), the rooms it already holds are never evicted, and once
// the window passes the account may claim again.

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// newCapClaimTest is a pool of count ready VMs with vm_pool_claims and the
// per-account claim cap set to capReady.
func newCapClaimTest(t *testing.T, count, capReady int) *claimTest {
	t.Helper()
	dir := t.TempDir()
	c := poolConfig(t, dir, count)
	c.VMPoolClaims = true
	c.VMPoolAccountCap = capReady
	return loadClaimTest(t, writeConfig(t, c), dir)
}

// setClaimWindow shortens the account claim window to d, so a test can expire
// granted claims without waiting the operator default (30 minutes).
func (ct *claimTest) setClaimWindow(d time.Duration) {
	ct.b.vms.mu.Lock()
	ct.b.vms.poolClaimWinSecs = int64(d / time.Second)
	ct.b.vms.mu.Unlock()
}

func TestVMPoolAccountCapOverLimitRefusal(t *testing.T) {
	ct := newCapClaimTest(t, 3, 2) // cap 2, pool 3
	ids := ct.fill(t, 3)

	// Two new claims grant two ready rooms.
	st, doc := ct.claim(t, nil) // request_id req-1
	if st != 201 {
		t.Fatalf("first claim: got %d %v, want 201", st, doc)
	}
	st, doc = ct.claim(t, map[string]any{"request_id": "req-2"})
	if st != 201 {
		t.Fatalf("second claim: got %d %v, want 201", st, doc)
	}

	// A third new claim is over the cap: refused to the account, told why.
	st, doc = ct.claim(t, map[string]any{"request_id": "req-3"})
	if st != 409 || vmErrCode(doc) != "account_limit" {
		t.Fatalf("third claim: got %d %v, want 409 account_limit", st, doc)
	}
	msg, _ := doc["error"].(map[string]any)["message"].(string)
	for _, want := range []string{"pool accounted", "cap", "keep the rooms", "request more"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("refusal message %q lacks %q", msg, want)
		}
	}

	// The over-cap request spent nothing: the third ready room stays ready
	// and untouched, the two granted rooms are still the account's.
	s := ct.b.vms
	s.mu.Lock()
	var stillReady []string
	for _, id := range ids {
		if pr := s.poolRecs[id]; pr != nil && pr.State == vmPoolReady {
			stillReady = append(stillReady, id)
		}
	}
	s.mu.Unlock()
	if len(stillReady) != 1 {
		t.Fatalf("ready rooms after refusal: %v, want exactly one (the third)", stillReady)
	}
	for grantedID := range map[string]bool{ids[0]: true, ids[1]: true} {
		if rec := ct.rec(grantedID); rec == nil || rec.State != vmPoolClaimed || rec.Claim.Account != "acct-1" {
			t.Fatalf("granted room %s: %+v, want claimed by acct-1", grantedID, rec)
		}
	}
}

func TestVMPoolAccountCapKeepWhatYouHave(t *testing.T) {
	ct := newCapClaimTest(t, 2, 1) // cap 1, pool 2
	ct.fill(t, 2)

	st, doc := ct.claim(t, nil) // grants one room
	if st != 201 {
		t.Fatalf("first claim: got %d %v, want 201", st, doc)
	}
	id := doc["id"].(string)

	// A new request is refused, but the granted room is untouched.
	st, doc = ct.claim(t, map[string]any{"request_id": "req-2"})
	if st != 409 || vmErrCode(doc) != "account_limit" {
		t.Fatalf("second claim: got %d %v, want 409 account_limit", st, doc)
	}
	if rec := ct.rec(id); rec == nil || rec.State != vmPoolClaimed {
		t.Fatalf("granted room %s after refusal: %+v, want claimed", id, rec)
	}

	// A replay of the granted claim still answers the account's room (200),
	// even though the account is at its cap.
	st, doc = ct.claim(t, nil) // request_id req-1 again
	if st != 200 || doc["id"] != id {
		t.Fatalf("replay of a granted claim: got %d %v, want 200 %s", st, doc, id)
	}
}

func TestVMPoolAccountCapWindowExpiry(t *testing.T) {
	ct := newCapClaimTest(t, 3, 1) // cap 1, pool 3
	ct.fill(t, 3)
	ct.setClaimWindow(60 * time.Second)

	if st, _ := ct.claim(t, nil); st != 201 {
		t.Fatalf("grant: got %d, want 201", st)
	}
	st, doc := ct.claim(t, map[string]any{"request_id": "req-2"})
	if st != 409 || vmErrCode(doc) != "account_limit" {
		t.Fatalf("within the window: got %d %v, want 409 account_limit", st, doc)
	}

	// Once the window has passed, the granted claim falls away and the
	// account may claim again.
	ct.now = ct.now.Add(61 * time.Second)
	st, doc = ct.claim(t, map[string]any{"request_id": "req-2"})
	if st != 201 {
		t.Fatalf("after the window: got %d %v, want 201", st, doc)
	}
}

func TestVMPoolAccountCapOffByDefault(t *testing.T) {
	ct := newClaimTest(t, 3, true) // no vm_pool_account_cap set: 0 (off)
	ct.fill(t, 3)

	for _, rid := range []string{"req-1", "req-2", "req-3"} {
		st, doc := ct.claim(t, map[string]any{"request_id": rid})
		if st != 201 {
			t.Fatalf("claim %s with cap off: got %d %v, want 201", rid, st, doc)
		}
		if vmErrCode(doc) == "account_limit" {
			t.Fatalf("claim %s refused with cap off", rid)
		}
	}
	// The pool is drained (3 of 3), so a fourth declines as pool_empty, never
	// as account_limit: the cap is off, nothing counted.
	st, doc := ct.claim(t, map[string]any{"request_id": "req-4"})
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("fourth claim: got %d %v, want 409 pool_empty (cap off)", st, doc)
	}
}

// TestVMPoolAccountCapConcurrentBurst proves the in-flight count holds the
// cap: a burst of probably-parallel new claims from one account cannot all
// pass the check before any hand-over records a grant.
func TestVMPoolAccountCapConcurrentBurst(t *testing.T) {
	ct := newCapClaimTest(t, 4, 1) // cap 1, pool 4
	ct.fill(t, 4)
	ct.setClaimWindow(30 * time.Minute) // granted claims stay in the window for the whole burst

	const n = 4 // more claims than cap
	results := make([]int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st, doc := ct.claim(t, map[string]any{"request_id": fmt.Sprintf("burst-%d", i)})
			code := vmErrCode(doc)
			// 201 granted, or 409 account_limit; never anything else, and
			// never suggest the pool drained (cap off would empty it).
			if st == 201 {
				results[i] = 1
			} else if st == 409 && code == "account_limit" {
				results[i] = 2
			} else {
				results[i] = -1
			}
		}(i)
	}
	wg.Wait()

	granted, limited := 0, 0
	for _, r := range results {
		switch r {
		case 1:
			granted++
		case 2:
			limited++
		default:
			t.Fatalf("a burst claim got an unexpected status: %v", results)
		}
	}
	if granted != 1 {
		t.Fatalf("burst granted %d rooms, want exactly 1 (the cap)", granted)
	}
	if limited != n-1 {
		t.Fatalf("burst refused %d, want %d (all the rest); the in-flight count held the cap", limited, n-1)
	}
}

func TestVMPoolAccountCapConfig(t *testing.T) {
	dir := t.TempDir()
	c := poolConfig(t, dir, 1)
	c.VMPoolAccountCap = 2 // needs vm_pool_claims
	mustNotLoad(t, c, "vm_pool_claims")

	c = poolConfig(t, t.TempDir(), 1)
	c.VMPoolClaims = true
	c.VMPoolAccountCap = -1 // negative refused
	mustNotLoad(t, c, "vm_pool_account_cap")

	c = poolConfig(t, t.TempDir(), 1)
	c.VMPoolClaims = true
	c.VMPoolAccountCap = 0 // off must load
	if _, err := loadBroker(writeConfig(t, c)); err != nil {
		t.Fatalf("load with cap 0: %v", err)
	}
}
