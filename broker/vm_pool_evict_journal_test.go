package main

import "testing"

// With vm_reservation_journal on (production runs it on; piece 13b lets the
// pool run with it): eviction writes no journal line for a pool VM, the
// holder gets its own reservation, and a refused stop leaves the victim
// retiring and counted.
func TestVMPoolEvictWithTheJournal(t *testing.T) {
	et := newEvictTestJ(t, 8, true, true)
	r := et.ready()

	st, doc := et.createOn(t, "req-1", 2, 4)
	if st != 201 {
		t.Fatalf("create req-1: %d %v", st, doc)
	}
	id, _ := doc["id"].(string)
	if et.calls("delete", r[0]) != 1 || et.vm(r[0]) != nil {
		t.Fatalf("victim %s: deletes %d, record %v; want deleted", r[0], et.calls("delete", r[0]), et.vm(r[0]))
	}
	if lines := journalOf(t, et.dir, r[0]); len(lines) != 0 {
		t.Fatalf("journal lines for the pool VM %s: %v, want none", r[0], lines)
	}
	if lines := journalOf(t, et.dir, id); len(lines) == 0 {
		t.Fatalf("no journal line for the holder %s", id)
	}
	if len(et.holds()) != 0 || len(diskHolds(t, et.dir)) != 0 {
		t.Fatalf("holds left: memory %v disk %v", et.holds(), diskHolds(t, et.dir))
	}
	et.checkCap(t, "journal: after req-1")

	// 7 pool VMs hold 14 vCPU; 4 more need one victim, whose stop the host refuses.
	et.refuse("cancel")
	st, doc = et.createOn(t, "req-2", 4, 8)
	if st != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("create req-2: %d %v, want 409 no_vm_capacity", st, doc)
	}
	if pr := et.rec(r[1]); pr == nil || pr.State != vmPoolRetiring || et.vm(r[1]) == nil {
		t.Fatalf("victim %s: pool record %v, in vms.json %v; want retiring and kept", r[1], pr, et.vm(r[1]) != nil)
	}
	if c, _, _, _ := et.use(); c != 14 {
		t.Fatalf("vCPUs in use: %d, want 14 (the victim still counts)", c)
	}
	if lines := journalOf(t, et.dir, r[1]); len(lines) != 0 {
		t.Fatalf("journal lines for the pool VM %s: %v, want none", r[1], lines)
	}
	if et.withRequest("req-2") != 0 {
		t.Fatalf("a record holds req-2")
	}
	et.checkCap(t, "journal: stop refused")

	et.setOver(nil)
	st, doc = et.createOn(t, "req-2", 4, 8)
	if st != 201 {
		t.Fatalf("repeat req-2: %d %v", st, doc)
	}
	if et.vm(r[1]) != nil || len(et.holds()) != 0 {
		t.Fatalf("after the repeat: victim %v, holds %v", et.vm(r[1]), et.holds())
	}
	et.checkCap(t, "journal: after req-2")
	et.checkOneVMPerRequest(t, "journal: after req-2")
}
