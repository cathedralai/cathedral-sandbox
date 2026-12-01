package main

import (
	"testing"
	"time"
)

// frontDown makes the fake front fail every signature (500), or sign again when down is false.
func frontDown(ct *claimTest, down bool) {
	ct.front.mu.Lock()
	defer ct.front.mu.Unlock()
	if !down {
		ct.front.assignAnswer = nil
		return
	}
	ct.front.assignAnswer = func(req map[string]string) (int, []byte) {
		return 500, []byte(`{"error":{"code":"vm_sign_failed","message":"x"}}`)
	}
}

// breaker is the store's breaker state: cool-down seconds, open until, trial held.
func breaker(ct *claimTest) (cool, until int64, trial bool) {
	s := ct.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.poolFrontCool, s.poolFrontOpenUntil, s.poolFrontTrial
}

func TestVMPoolClaimFrontBreakerSpendsOneVMPerCoolDown(t *testing.T) {
	ct := newClaimTest(t, 4, true)
	ids := ct.fill(t, 4)
	frontDown(ct, true)
	t0 := ct.now.Unix()

	st, doc := ct.claim(t, map[string]any{"request_id": "req-1"})
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("claim req-1: got %d %s, want 409 pool_empty", st, vmErrCode(doc))
	}
	if len(ct.front.signed()) != 1 {
		t.Fatalf("signed count after req-1: got %d, want 1", len(ct.front.signed()))
	}
	if ct.rec(ids[0]).State != vmPoolRetiring {
		t.Fatalf("ids[0] state: got %s, want %s", ct.rec(ids[0]).State, vmPoolRetiring)
	}
	cool, until, trial := breaker(ct)
	if cool != 60 || until != t0+60 || trial {
		t.Fatalf("breaker after req-1: cool=%d until=%d trial=%v, want 60 %d false", cool, until, trial, t0+60)
	}

	st, doc = ct.claim(t, map[string]any{"request_id": "req-2"})
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("claim req-2: got %d %s, want 409 pool_empty", st, vmErrCode(doc))
	}
	if len(ct.front.signed()) != 1 {
		t.Fatalf("signed count after req-2: got %d, want 1", len(ct.front.signed()))
	}
	for _, id := range ids[1:] {
		if ct.rec(id).State != vmPoolReady {
			t.Fatalf("id %s state: got %s, want %s", id, ct.rec(id).State, vmPoolReady)
		}
	}

	ct.now = ct.now.Add(59 * time.Second)
	st, doc = ct.claim(t, map[string]any{"request_id": "req-3"})
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("claim req-3: got %d %s, want 409 pool_empty", st, vmErrCode(doc))
	}
	if len(ct.front.signed()) != 1 {
		t.Fatalf("signed count after req-3: got %d, want 1", len(ct.front.signed()))
	}

	ct.now = ct.now.Add(time.Second)
	st, doc = ct.claim(t, map[string]any{"request_id": "req-4"})
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("claim req-4: got %d %s, want 409 pool_empty", st, vmErrCode(doc))
	}
	if len(ct.front.signed()) != 2 {
		t.Fatalf("signed count after req-4: got %d, want 2", len(ct.front.signed()))
	}
	if ct.rec(ids[1]).State != vmPoolRetiring {
		t.Fatalf("ids[1] state: got %s, want %s", ct.rec(ids[1]).State, vmPoolRetiring)
	}
	cool, until, trial = breaker(ct)
	if cool != 120 || until != ct.now.Unix()+120 || trial {
		t.Fatalf("breaker after req-4: cool=%d until=%d trial=%v, want 120 %d false", cool, until, trial, ct.now.Unix()+120)
	}

	ct.now = ct.now.Add(119 * time.Second)
	st, doc = ct.claim(t, map[string]any{"request_id": "req-5"})
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("claim req-5: got %d %s, want 409 pool_empty", st, vmErrCode(doc))
	}
	if len(ct.front.signed()) != 2 {
		t.Fatalf("signed count after req-5: got %d, want 2", len(ct.front.signed()))
	}

	ct.now = ct.now.Add(time.Second)
	frontDown(ct, false)
	st, doc = ct.claim(t, map[string]any{"request_id": "req-6"})
	if st != 201 {
		t.Fatalf("claim req-6: got %d %v, want 201", st, doc)
	}
	if len(ct.front.signed()) != 3 {
		t.Fatalf("signed count after req-6: got %d, want 3", len(ct.front.signed()))
	}
	if ct.rec(ids[2]).State != vmPoolClaimed {
		t.Fatalf("ids[2] state: got %s, want %s", ct.rec(ids[2]).State, vmPoolClaimed)
	}
	cool, until, trial = breaker(ct)
	if cool != 0 || until != 0 || trial {
		t.Fatalf("breaker after req-6: cool=%d until=%d trial=%v, want 0 0 false", cool, until, trial)
	}

	frontDown(ct, true)
	st, doc = ct.claim(t, map[string]any{"request_id": "req-7"})
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("claim req-7: got %d %s, want 409 pool_empty", st, vmErrCode(doc))
	}
	if len(ct.front.signed()) != 4 {
		t.Fatalf("signed count after req-7: got %d, want 4", len(ct.front.signed()))
	}
	cool, until, trial = breaker(ct)
	if cool != 60 || until != ct.now.Unix()+60 || trial {
		t.Fatalf("breaker after req-7: cool=%d until=%d trial=%v, want 60 %d false", cool, until, trial, ct.now.Unix()+60)
	}
}

func TestVMPoolClaimFrontBreakerOneTrialAtATime(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)

	ct.b.vms.mu.Lock()
	ct.b.vms.poolFrontCool = 60
	ct.b.vms.poolFrontOpenUntil = ct.now.Unix() - 1
	ct.b.vms.poolFrontTrial = true
	ct.b.vms.mu.Unlock()

	st, doc := ct.claim(t, map[string]any{"request_id": "req-1"})
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("claim req-1: got %d %s, want 409 pool_empty", st, vmErrCode(doc))
	}
	if len(ct.front.signed()) != 0 {
		t.Fatalf("signed count after req-1: got %d, want 0", len(ct.front.signed()))
	}
	if ct.rec(ids[0]).State != vmPoolReady {
		t.Fatalf("ids[0] state: got %s, want %s", ct.rec(ids[0]).State, vmPoolReady)
	}

	ct.b.vms.mu.Lock()
	ct.b.vms.poolFrontTrial = false
	ct.b.vms.mu.Unlock()

	st, doc = ct.claim(t, map[string]any{"request_id": "req-2"})
	if st != 201 {
		t.Fatalf("claim req-2: got %d %v, want 201", st, doc)
	}
	if len(ct.front.signed()) != 1 {
		t.Fatalf("signed count after req-2: got %d, want 1", len(ct.front.signed()))
	}
	cool, until, trial := breaker(ct)
	if cool != 0 || until != 0 || trial {
		t.Fatalf("breaker after req-2: cool=%d until=%d trial=%v, want 0 0 false", cool, until, trial)
	}
}

func TestVMPoolClaimFrontBreakerCoolDownCapsAtOneHour(t *testing.T) {
	ct := newClaimTest(t, 1, true)

	for i := 0; i < 10; i++ {
		ct.b.vms.poolFrontResult(false)
	}
	cool, until, trial := breaker(ct)
	if cool != 3600 || until != ct.now.Unix()+3600 || trial {
		t.Fatalf("breaker after 10 failures: cool=%d until=%d trial=%v, want 3600 %d false", cool, until, trial, ct.now.Unix()+3600)
	}

	ct.b.vms.poolFrontResult(true)
	cool, until, trial = breaker(ct)
	if cool != 0 || until != 0 || trial {
		t.Fatalf("breaker after success: cool=%d until=%d trial=%v, want 0 0 false", cool, until, trial)
	}
}
