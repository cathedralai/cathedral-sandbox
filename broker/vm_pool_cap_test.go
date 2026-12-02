package main

import (
	"strings"
	"testing"
	"time"
)

// poolHeld are the pool records (any state) and the vms.json records under a pool: account.
func poolHeld(pt *poolTest) (recs, vms int) {
	s := pt.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.recs {
		if strings.HasPrefix(r.Account, "pool:") {
			vms++
		}
	}
	return len(s.poolRecs), vms
}

func TestVMPoolSuccessfulPrepSetsNoBackoff(t *testing.T) {
	pt := newPoolTest(t, 2)
	pt.pass(t)

	pt.b.vms.mu.Lock()
	after := pt.b.vms.poolPrepAfter[0]
	pt.b.vms.mu.Unlock()
	if after != 0 {
		t.Fatalf("pass 1: poolPrepAfter[0] = %d, want 0", after)
	}

	recs, _ := poolHeld(pt)
	if recs != 1 {
		t.Fatalf("pass 1: pool records = %d, want 1", recs)
	}

	pt.pass(t)

	recs, _ = poolHeld(pt)
	if recs != 2 {
		t.Fatalf("pass 2: pool records = %d, want 2", recs)
	}
	if got := len(pt.front.asked()); got != 2 {
		t.Fatalf("pass 2: asked = %d, want 2", got)
	}

	pt.b.vms.mu.Lock()
	ids := make([]string, 0, len(pt.b.vms.poolRecs))
	for id := range pt.b.vms.poolRecs {
		ids = append(ids, id)
	}
	pt.b.vms.mu.Unlock()
	for _, id := range ids {
		if r := pt.rec(id); r == nil || r.State != "ready" {
			t.Fatalf("pass 2: record %s state = %v, want ready", id, r)
		}
	}
}

func TestVMPoolRetiringVMsCountTowardTheCount(t *testing.T) {
	pt := newPoolTest(t, 2)
	pt.host.answer = func(args []string) ([]byte, int, error) {
		return []byte(`{"error":{"code":"host_down","message":"no"}}` + "\n"), 1, nil
	}

	for n := 1; n <= 40; n++ {
		pt.pass(t)
		recs, vms := poolHeld(pt)
		if recs > 2 || vms > 2 {
			t.Fatalf("pass %d: recs=%d vms=%d, want both <= 2", n, recs, vms)
		}
		pt.now = pt.now.Add(301 * time.Second)
	}

	recs, _ := poolHeld(pt)
	if recs != 2 {
		t.Fatalf("after loop: pool records = %d, want 2", recs)
	}
	if got := len(pt.front.asked()); got != 2 {
		t.Fatalf("after loop: asked = %d, want 2", got)
	}
}
