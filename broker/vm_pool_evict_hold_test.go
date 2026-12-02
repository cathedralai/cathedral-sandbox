package main

import (
	"errors"
	"testing"
	"time"
)

func TestVMPoolEvictHoldAndVictimsAreOneSave(t *testing.T) {
	et := newEvictTest(t, 8, true)
	r := et.ready()
	before := stateFiles(t, et.dir)

	et.b.vms.mu.Lock()
	et.b.vms.poolSaveHook = func() error { return errors.New("disk full") }
	et.b.vms.mu.Unlock()

	st, doc := et.createOn(t, "req-1", 2, 4)
	if st != 500 {
		t.Fatalf("createOn status = %d, want 500: %v", st, doc)
	}
	if vmErrCode(doc) != "state_not_saved" {
		t.Fatalf("vmErrCode = %q, want state_not_saved", vmErrCode(doc))
	}

	for _, id := range r {
		if et.rec(id).State != vmPoolReady {
			t.Fatalf("rec(%s).State = %q, want %q", id, et.rec(id).State, vmPoolReady)
		}
		if et.calls("cancel", id) != 0 {
			t.Fatalf("calls(cancel, %s) = %d, want 0", id, et.calls("cancel", id))
		}
		if et.calls("delete", id) != 0 {
			t.Fatalf("calls(delete, %s) = %d, want 0", id, et.calls("delete", id))
		}
	}
	if len(et.holds()) != 0 {
		t.Fatalf("holds len = %d, want 0", len(et.holds()))
	}
	sameFiles(t, "after the failed save", before, stateFiles(t, et.dir))

	et.b.vms.mu.Lock()
	et.b.vms.poolSaveHook = nil
	et.b.vms.mu.Unlock()

	st, doc = et.createOn(t, "req-1", 2, 4)
	if st != 201 {
		t.Fatalf("createOn status = %d, want 201: %v", st, doc)
	}
	if et.calls("delete", r[0]) != 1 {
		t.Fatalf("calls(delete, %s) = %d, want 1", r[0], et.calls("delete", r[0]))
	}
	if len(et.holds()) != 0 {
		t.Fatalf("holds len = %d, want 0", len(et.holds()))
	}
}

func TestVMPoolEvictHoldExpires(t *testing.T) {
	et := newEvictTest(t, 8, true)
	et.refuse("cancel")

	st, doc := et.createOn(t, "req-1", 2, 4)
	if st != 409 {
		t.Fatalf("createOn status = %d, want 409: %v", st, doc)
	}
	if vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("vmErrCode = %q, want no_vm_capacity", vmErrCode(doc))
	}
	if _, ok := et.holds()["req-1"]; !ok {
		t.Fatalf("holds missing req-1")
	}

	et.now = et.now.Add(299 * time.Second)
	et.pass(t)
	if _, ok := et.holds()["req-1"]; !ok {
		t.Fatalf("holds missing req-1 after 299s")
	}
	if _, ok := diskHolds(t, et.dir)["req-1"]; !ok {
		t.Fatalf("diskHolds missing req-1 after 299s")
	}

	et.now = et.now.Add(2 * time.Second)
	et.pass(t)
	if len(et.holds()) != 0 {
		t.Fatalf("holds len = %d, want 0 after expiry", len(et.holds()))
	}
	if len(diskHolds(t, et.dir)) != 0 {
		t.Fatalf("diskHolds len = %d, want 0 after expiry", len(diskHolds(t, et.dir)))
	}
}

func TestVMPoolEvictRepeatWithAnotherBodyIsRefused(t *testing.T) {
	et := newEvictTest(t, 8, true)
	r := et.ready()
	et.refuse("cancel")

	st, doc := et.createOn(t, "req-1", 2, 4)
	if st != 409 {
		t.Fatalf("createOn status = %d, want 409: %v", st, doc)
	}
	if vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("vmErrCode = %q, want no_vm_capacity", vmErrCode(doc))
	}

	st, doc = et.createOn(t, "req-1", 4, 8)
	if st != 409 {
		t.Fatalf("createOn status = %d, want 409: %v", st, doc)
	}
	if vmErrCode(doc) != "idempotency_key_reused" {
		t.Fatalf("vmErrCode = %q, want idempotency_key_reused", vmErrCode(doc))
	}

	if len(et.holds()) != 1 {
		t.Fatalf("holds len = %d, want 1", len(et.holds()))
	}
	h := et.holds()["req-1"]
	if len(h.Victims) != 1 || h.Victims[0] != r[0] {
		t.Fatalf("victims = %v, want [%s]", h.Victims, r[0])
	}
	if h.VCPUs != 2 {
		t.Fatalf("h.VCPUs = %d, want 2", h.VCPUs)
	}

	for _, id := range r[1:] {
		if et.rec(id).State != vmPoolReady {
			t.Fatalf("rec(%s).State = %q, want %q", id, et.rec(id).State, vmPoolReady)
		}
		if et.calls("cancel", id) != 0 {
			t.Fatalf("calls(cancel, %s) = %d, want 0", id, et.calls("cancel", id))
		}
	}
}

func TestVMPoolEvictAdmissionCountsEvictableRoom(t *testing.T) {
	on := newEvictTest(t, 8, true)
	before := stateFiles(t, on.dir)
	calls := on.host.count()

	st, doc := on.call(t, "operator-key", "GET", "/v1/broker/vms/admission?vcpus=6&mem_gib=8&disk_gib=20", nil)
	if st != 200 {
		t.Fatalf("admission status = %d, want 200: %v", st, doc)
	}
	if doc["admissible"] != true {
		t.Fatalf("admissible = %v, want true", doc["admissible"])
	}

	st, doc = on.call(t, "operator-key", "GET", "/v1/broker/vms/admission?vcpus=10&mem_gib=20&disk_gib=20", nil)
	if st != 200 {
		t.Fatalf("admission status = %d, want 200: %v", st, doc)
	}
	if doc["admissible"] != false {
		t.Fatalf("admissible = %v, want false", doc["admissible"])
	}

	if on.host.count() != calls {
		t.Fatalf("host count = %d, want %d", on.host.count(), calls)
	}
	sameFiles(t, "admission", before, stateFiles(t, on.dir))

	off := newEvictTest(t, 8, false)
	st, doc = off.call(t, "operator-key", "GET", "/v1/broker/vms/admission?vcpus=6&mem_gib=8&disk_gib=20", nil)
	if st != 200 {
		t.Fatalf("admission status = %d, want 200: %v", st, doc)
	}
	if doc["admissible"] != false {
		t.Fatalf("admissible = %v, want false", doc["admissible"])
	}
}
