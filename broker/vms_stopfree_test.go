package main

import (
	"errors"
	"sync"
	"testing"
)

// A stopped VM holds its disk and its port, not its vCPU and memory
// (holdsComputeLocked). vmh-b has 16 vCPU, 32 GiB, 200 GiB and ten ports.

func stopfreeCreate(t *testing.T, tb *vmTestBroker, extra map[string]any) string {
	t.Helper()
	body := map[string]any{"host": "vmh-b", "vcpus": 8, "mem_gib": 8}
	for k, v := range extra {
		body[k] = v
	}
	return tb.create(t, body)["id"].(string)
}

func stopfreeStart(t *testing.T, tb *vmTestBroker, id string, gen int) (int, map[string]any) {
	t.Helper()
	base := "/v1/broker/vms/" + id
	if st, doc := tb.call(t, "operator-key", "POST", base+"/authorize", map[string]any{"paid_through": tb.now.Unix() + 300, "generation": gen}); st != 200 {
		t.Fatalf("authorize %s generation %d: %d %v", id, gen, st, doc)
	}
	return tb.call(t, "operator-key", "POST", base+"/start", map[string]any{"generation": gen})
}

func stopfreeMustStart(t *testing.T, tb *vmTestBroker, id string, gen int) {
	t.Helper()
	if st, doc := stopfreeStart(t, tb, id, gen); st != 200 || doc["desired_state"] != "running" {
		t.Fatalf("start %s: %d %v", id, st, doc)
	}
}

func stopfreeStop(t *testing.T, tb *vmTestBroker, id string, gen int) (int, map[string]any) {
	t.Helper()
	return tb.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/stop", map[string]any{"generation": gen})
}

func TestVMsStoppedVMFreesComputeForCreateAndStart(t *testing.T) {
	tb := newVMTestBroker(t, true)
	a, b := stopfreeCreate(t, tb, nil), stopfreeCreate(t, tb, nil)
	// Never started: neither holds compute, so a third VM is created beside them.
	c := stopfreeCreate(t, tb, nil)
	stopfreeMustStart(t, tb, a, 1)
	stopfreeMustStart(t, tb, b, 1)
	// The host's 16 vCPU are running: the third start is refused before any host call.
	before := countHostCalls(tb, "start")
	st, doc := stopfreeStart(t, tb, c, 1)
	if st != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("start on a full host: %d %v", st, doc)
	}
	if n := countHostCalls(tb, "start"); n != before {
		t.Fatalf("a refused start reached the host: %d calls, want %d", n, before)
	}
	if st, got := tb.call(t, "operator-key", "GET", "/v1/broker/vms/"+c, nil); st != 200 || got["desired_state"] != "stopped" || got["generation"] != float64(0) {
		t.Fatalf("refused VM changed: %d %v", st, got)
	}
	// A create that needs compute now is not refused either: it starts stopped. Its start is.
	// A proven Stop of A gives its room back: C starts.
	if st, doc := stopfreeStop(t, tb, a, 1); st != 200 || doc["desired_state"] != "stopped" {
		t.Fatalf("stop: %d %v", st, doc)
	}
	if st, doc := tb.call(t, "operator-key", "POST", "/v1/broker/vms/"+c+"/start", map[string]any{"generation": 1}); st != 200 || doc["desired_state"] != "running" {
		t.Fatalf("start after a proven stop: %d %v", st, doc)
	}
	// And A, stopped, cannot start again while B and C run.
	if st, doc := stopfreeStart(t, tb, a, 2); st != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("restart of the stopped VM on a full host: %d %v", st, doc)
	}
}

func TestVMsUnprovenStopStillHoldsCompute(t *testing.T) {
	tb := newVMTestBroker(t, true)
	a, b, c := stopfreeCreate(t, tb, nil), stopfreeCreate(t, tb, nil), stopfreeCreate(t, tb, nil)
	stopfreeMustStart(t, tb, a, 1)
	stopfreeMustStart(t, tb, b, 1)
	// The Stop's answer is lost: the record says stopped, but nothing proves it.
	tb.host.mu.Lock()
	tb.host.answer = func(args []string) ([]byte, int, error) {
		if args[0] == "stop" || args[0] == "history" || args[0] == "cancel" {
			return nil, 255, errors.New("connection lost")
		}
		return []byte(`{"ok":true}` + "\n"), 0, nil
	}
	tb.host.mu.Unlock()
	if st, _ := stopfreeStop(t, tb, a, 1); st == 200 {
		t.Fatalf("a stop with a lost answer answered 200")
	}
	tb.b.vms.mu.Lock()
	rec := tb.b.vms.recs[a]
	state, holds := rec.DesiredState, tb.b.vms.holdsComputeLocked(rec, true)
	tb.b.vms.mu.Unlock()
	if state != vmStateStopped {
		t.Fatalf("state %q after a lost stop: the stop intent must be saved as stopped before the host call", state)
	}
	if !holds {
		t.Fatal("a stop without a receipt freed the VM's compute")
	}
	if st, doc := stopfreeStart(t, tb, c, 1); st != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("start beside an unproven stop: %d %v", st, doc)
	}
}

func TestVMsStoppedVMStillHoldsDiskAndUnknownStateHoldsCompute(t *testing.T) {
	tb := newVMTestBroker(t, true)
	stopfreeCreate(t, tb, map[string]any{"disk_gib": 100})
	b := stopfreeCreate(t, tb, map[string]any{"disk_gib": 100})
	// 200 of 200 GiB are reserved by two VMs that never started.
	if st, doc := tb.call(t, "operator-key", "POST", "/v1/broker/vms", vmCreateBody(map[string]any{"host": "vmh-b", "disk_gib": 20})); st != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("create past the disk limit: %d %v", st, doc)
	}
	// An older record with no desired state is never taken for stopped.
	s := tb.b.vms
	s.mu.Lock()
	s.recs[b].DesiredState = ""
	c, m, _, _ := s.hostUseLocked("vmh-b", "")
	s.recs[b].DesiredState = "something-new"
	c2, _, _, _ := s.hostUseLocked("vmh-b", "")
	s.recs[b].DesiredState = vmStateStopped
	c3, _, _, _ := s.hostUseLocked("vmh-b", "")
	s.mu.Unlock()
	// While the journal cannot be trusted nothing is proven, not even a VM that never started.
	s.mu.Lock()
	never, proven := s.holdsComputeLocked(s.recs[b], false), s.holdsComputeLocked(s.recs[b], true)
	s.mu.Unlock()
	if !never || proven {
		t.Fatalf("never-started VM holds compute: untrusted journal %v, trusted %v; want true, false", never, proven)
	}
	if c != 8 || m != 8 || c2 != 8 || c3 != 0 {
		t.Fatalf("compute held: empty state %d vCPU %d GiB, unknown state %d, stopped %d; want 8, 8, 8, 0", c, m, c2, c3)
	}
}

func TestVMsTwoStartsForOneRoomGiveOneWinner(t *testing.T) {
	tb := newVMTestBroker(t, true)
	a, b, c := stopfreeCreate(t, tb, nil), stopfreeCreate(t, tb, nil), stopfreeCreate(t, tb, nil)
	stopfreeMustStart(t, tb, a, 1)
	for _, id := range []string{b, c} {
		if st, doc := tb.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/authorize", map[string]any{"paid_through": tb.now.Unix() + 300, "generation": 1}); st != 200 {
			t.Fatalf("authorize: %d %v", st, doc)
		}
	}
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i, id := range []string{b, c} {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			codes[i], _ = tb.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/start", map[string]any{"generation": 1})
		}(i, id)
	}
	wg.Wait()
	if !(codes[0] == 200 && codes[1] == 409) && !(codes[0] == 409 && codes[1] == 200) {
		t.Fatalf("two starts for one room: %v, want one 200 and one 409", codes)
	}
}

func TestVMsStartRetryIsNotCountedTwice(t *testing.T) {
	tb := newVMTestBroker(t, true)
	a, b := stopfreeCreate(t, tb, nil), stopfreeCreate(t, tb, nil)
	stopfreeMustStart(t, tb, a, 1)
	// B's first start is lost on the way: it stays starting and holds the last room.
	tb.host.mu.Lock()
	tb.host.answer = func(args []string) ([]byte, int, error) {
		if args[0] == "start" {
			return nil, 255, errors.New("connection lost")
		}
		return []byte(`{"ok":true}` + "\n"), 0, nil
	}
	tb.host.mu.Unlock()
	if st, _ := stopfreeStart(t, tb, b, 1); st == 200 {
		t.Fatal("a start with a lost answer answered 200")
	}
	tb.host.mu.Lock()
	tb.host.answer = nil
	tb.host.mu.Unlock()
	// The retry holds that room already: the host is full, and it is still admitted.
	if st, doc := tb.call(t, "operator-key", "POST", "/v1/broker/vms/"+b+"/start", map[string]any{"generation": 1}); st != 200 || doc["desired_state"] != "running" {
		t.Fatalf("retry of a starting VM: %d %v", st, doc)
	}
}
