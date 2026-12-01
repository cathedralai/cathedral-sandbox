package main

import (
	"strings"
	"testing"
)

func TestVMPoolEvictsTheOldestFewestReadyVMs(t *testing.T) {
	et := newEvictTest(t, 8, true)
	r := et.ready()
	if len(r) != 8 {
		t.Fatalf("ready pool: %v, want 8", r)
	}

	st, doc := et.createOn(t, "req-1", 2, 4)
	if st != 201 {
		t.Fatalf("create req-1: %d %v", st, doc)
	}
	if et.calls("delete", r[0]) != 1 {
		t.Fatalf("delete %s: %d, want 1", r[0], et.calls("delete", r[0]))
	}
	if et.vm(r[0]) != nil {
		t.Fatalf("VM %s still present: %v", r[0], et.vm(r[0]))
	}
	if et.rec(r[0]) != nil {
		t.Fatalf("pool record %s still present: %v", r[0], et.rec(r[0]))
	}
	for _, id := range r[1:] {
		if et.calls("cancel", id) != 0 {
			t.Fatalf("cancel %s: %d, want 0", id, et.calls("cancel", id))
		}
		if et.calls("delete", id) != 0 {
			t.Fatalf("delete %s: %d, want 0", id, et.calls("delete", id))
		}
		if et.rec(id).State != vmPoolReady {
			t.Fatalf("pool record %s state: %s, want %s", id, et.rec(id).State, vmPoolReady)
		}
	}
	found := false
	for _, l := range poolLines(t, et.dir, r[0]) {
		if l["event"] == "pool_retire" && l["reason"] == "evicted" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no pool_retire/evicted line for %s", r[0])
	}
	if len(et.holds()) != 0 {
		t.Fatalf("holds: %v, want empty", et.holds())
	}
	if len(diskHolds(t, et.dir)) != 0 {
		t.Fatalf("disk holds: %v, want empty", diskHolds(t, et.dir))
	}
	if et.withRequest("req-1") != 1 {
		t.Fatalf("withRequest req-1: %d, want 1", et.withRequest("req-1"))
	}
	et.checkCap(t, "after req-1")

	st, doc = et.createOn(t, "req-2", 6, 12)
	if st != 201 {
		t.Fatalf("create req-2: %d %v", st, doc)
	}
	if et.calls("delete", r[1]) != 1 {
		t.Fatalf("delete %s: %d, want 1", r[1], et.calls("delete", r[1]))
	}
	if et.calls("delete", r[2]) != 1 {
		t.Fatalf("delete %s: %d, want 1", r[2], et.calls("delete", r[2]))
	}
	for _, id := range r[3:] {
		if et.calls("delete", id) != 0 {
			t.Fatalf("delete %s: %d, want 0", id, et.calls("delete", id))
		}
		if et.rec(id).State != vmPoolReady {
			t.Fatalf("pool record %s state: %s, want %s", id, et.rec(id).State, vmPoolReady)
		}
	}
	if len(et.holds()) != 0 {
		t.Fatalf("holds: %v, want empty", et.holds())
	}
	et.checkCap(t, "after req-2")
}

// A customer VM (made by a customer create) that looks like a ready pool VM
// in every other field is never evicted: each case differs from a real pool
// VM in one field only, and is the oldest ready record.
func TestVMPoolEvictNeverEvictsACustomerVM(t *testing.T) {
	cases := []struct {
		name  string
		forge func(s *vmStore, rec *vmRecord, x, real string)
	}{
		{"customer account and request id, with a pool_create line", func(s *vmStore, rec *vmRecord, x, real string) {
			s.pool[x] = s.pool[real]
		}},
		{"pool account and its own request id, with a pool_create line", func(s *vmStore, rec *vmRecord, x, real string) {
			rec.Account = vmPoolAccount("vmh-b")
			s.pool[x] = s.pool[real]
		}},
		{"pool account, no request id, no pool_create line", func(s *vmStore, rec *vmRecord, x, real string) {
			rec.Account = vmPoolAccount("vmh-b")
			rec.RequestID, rec.RequestHash = "", ""
			delete(s.pool, x)
		}},
		{"customer account only: no request id, a pool_create line, generation 1", func(s *vmStore, rec *vmRecord, x, real string) {
			rec.RequestID, rec.RequestHash = "", ""
			s.pool[x] = s.pool[real]
		}},
		{"pool account, no request id, a pool_create line, generation 2", func(s *vmStore, rec *vmRecord, x, real string) {
			rec.Account = vmPoolAccount("vmh-b")
			rec.RequestID, rec.RequestHash = "", ""
			rec.Generation, rec.AuthorizedGeneration = 2, 2
			s.pool[x] = s.pool[real]
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			et := newEvictTest(t, 7, true)
			r := et.ready()
			st, doc := et.createOn(t, "req-c", 2, 4)
			if st != 201 {
				t.Fatalf("customer create: %d %v", st, doc)
			}
			x, _ := doc["id"].(string)
			s := et.b.vms
			s.mu.Lock()
			forged := *s.poolRecs[r[0]]
			forged.VM, forged.CreatedAt = x, 1 // the oldest ready record
			s.poolRecs[x] = &forged
			rec := s.recs[x]
			rec.DesiredState, rec.Generation, rec.AuthorizedGeneration = vmStateRunning, 1, 1 // running: vmh-b is full
			c.forge(s, rec, x, r[0])
			s.mu.Unlock()

			st, doc = et.createOn(t, "req-1", 2, 4)
			if st != 201 {
				t.Fatalf("create: %d %v", st, doc)
			}
			if et.vm(x) == nil || et.calls("cancel", x) != 0 || et.calls("delete", x) != 0 {
				t.Fatalf("customer VM %s was touched: record %v, cancels %d, deletes %d", x, et.vm(x), et.calls("cancel", x), et.calls("delete", x))
			}
			if pr := et.rec(x); pr == nil || pr.State != vmPoolReady {
				t.Fatalf("customer VM %s pool record: %v, want it left ready", x, pr)
			}
			if et.calls("delete", r[0]) != 1 {
				t.Fatalf("the oldest real pool VM %s was not the victim", r[0])
			}
			alerted := false
			for _, a := range et.alertsNow() {
				if strings.Contains(a, x) {
					alerted = true
				}
			}
			if !alerted {
				t.Fatalf("no OPS-ALERT names %s: %v", x, et.alertsNow())
			}
			et.checkCap(t, c.name)
		})
	}
}

func TestVMPoolEvictOnlyReadyPoolVMs(t *testing.T) {
	et := newEvictTest(t, 8, true)
	r := et.ready()
	s := et.b.vms
	s.mu.Lock()
	s.poolRecs[r[0]].State = vmPoolPrepping
	s.poolRecs[r[1]].State = vmPoolClaiming
	s.poolRecs[r[2]].State = vmPoolSigned
	s.poolRecs[r[3]].State = vmPoolClaimed
	s.poolActive[r[4]] = true
	s.busy[r[5]] = true
	s.mu.Unlock()

	st, doc := et.createOn(t, "req-1", 2, 4)
	if st != 201 {
		t.Fatalf("create req-1: %d %v", st, doc)
	}
	if et.calls("delete", r[6]) != 1 {
		t.Fatalf("delete %s: %d, want 1", r[6], et.calls("delete", r[6]))
	}
	for _, id := range append(append([]string{}, r[:6]...), r[7]) {
		if et.calls("cancel", id) != 0 {
			t.Fatalf("cancel %s: %d, want 0", id, et.calls("cancel", id))
		}
		if et.calls("delete", id) != 0 {
			t.Fatalf("delete %s: %d, want 0", id, et.calls("delete", id))
		}
	}
	s.mu.Lock()
	delete(s.poolActive, r[4])
	delete(s.busy, r[5])
	s.mu.Unlock()
}

func TestVMPoolEvictNothingWithoutFullCover(t *testing.T) {
	et := newEvictTest(t, 8, true)
	r := et.ready()

	st, doc := et.createOn(t, "req-1", 10, 20)
	if st != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("create req-1: %d %v, want 409 no_vm_capacity", st, doc)
	}
	st, doc = et.createOn(t, "", 2, 4)
	if st != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("create no-request: %d %v, want 409 no_vm_capacity", st, doc)
	}
	body := vmCreateBody(map[string]any{"host": "vmh-b", "account": "pool:vmh-b", "request_id": "req-p"})
	st, doc = et.call(t, "operator-key", "POST", "/v1/broker/vms", body)
	if st != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("pool create: %d %v, want 409 no_vm_capacity", st, doc)
	}
	if countHostCalls(et.vmTestBroker, "capacity") != 0 {
		t.Fatalf("host capacity calls: %d, want 0", countHostCalls(et.vmTestBroker, "capacity"))
	}
	for _, id := range r {
		if et.calls("cancel", id) != 0 {
			t.Fatalf("cancel %s: %d, want 0", id, et.calls("cancel", id))
		}
		if et.calls("delete", id) != 0 {
			t.Fatalf("delete %s: %d, want 0", id, et.calls("delete", id))
		}
		if et.rec(id).State != vmPoolReady {
			t.Fatalf("pool record %s state: %s, want %s", id, et.rec(id).State, vmPoolReady)
		}
	}
	if len(et.holds()) != 0 {
		t.Fatalf("holds: %v, want empty", et.holds())
	}
	if len(diskHolds(t, et.dir)) != 0 {
		t.Fatalf("disk holds: %v, want empty", diskHolds(t, et.dir))
	}
}

func TestVMPoolEvictHostRefusesTheStop(t *testing.T) {
	et := newEvictTest(t, 8, true)
	r := et.ready()
	et.refuse("cancel")

	st, doc := et.createOn(t, "req-1", 2, 4)
	if st != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("create req-1: %d %v, want 409 no_vm_capacity", st, doc)
	}
	if et.rec(r[0]).State != vmPoolRetiring || et.rec(r[0]).Reason != "evicted" {
		t.Fatalf("pool record %s: state %s reason %s, want %s evicted", r[0], et.rec(r[0]).State, et.rec(r[0]).Reason, vmPoolRetiring)
	}
	if diskPool(t, et.dir)[r[0]].State != vmPoolRetiring {
		t.Fatalf("disk pool %s state: %s, want %s", r[0], diskPool(t, et.dir)[r[0]].State, vmPoolRetiring)
	}
	if et.vm(r[0]) == nil {
		t.Fatalf("VM %s missing", r[0])
	}
	if _, ok := diskVMs(t, et.dir)[r[0]]; !ok {
		t.Fatalf("disk VM %s missing", r[0])
	}
	c, _, _, _ := et.use()
	if c != 16 {
		t.Fatalf("vCPUs in use: %d, want 16", c)
	}
	h := et.holds()["req-1"]
	if len(h.Victims) != 1 || h.Victims[0] != r[0] {
		t.Fatalf("holds req-1 victims: %v, want [%s]", h.Victims, r[0])
	}
	if _, ok := diskHolds(t, et.dir)["req-1"]; !ok {
		t.Fatalf("disk hold req-1 missing")
	}
	for _, id := range r[1:] {
		if et.rec(id).State != vmPoolReady {
			t.Fatalf("pool record %s state: %s, want %s", id, et.rec(id).State, vmPoolReady)
		}
		if et.calls("cancel", id) != 0 {
			t.Fatalf("cancel %s: %d, want 0", id, et.calls("cancel", id))
		}
	}
	creates := countHostCalls(et.vmTestBroker, "create")
	cancels := et.calls("cancel", r[0])
	et.pass(t)
	if countHostCalls(et.vmTestBroker, "create") != creates {
		t.Fatalf("create calls: %d, want %d", countHostCalls(et.vmTestBroker, "create"), creates)
	}
	if et.calls("cancel", r[0]) <= cancels {
		t.Fatalf("cancel %s: %d, want > %d", r[0], et.calls("cancel", r[0]), cancels)
	}
	if et.rec(r[0]).State != vmPoolRetiring {
		t.Fatalf("pool record %s state: %s, want %s", r[0], et.rec(r[0]).State, vmPoolRetiring)
	}

	st, doc = et.createOn(t, "req-1", 2, 4)
	if st != 409 {
		t.Fatalf("create req-1: %d %v, want 409", st, doc)
	}
	if len(et.holds()) != 1 {
		t.Fatalf("holds: %v, want 1", et.holds())
	}
	h = et.holds()["req-1"]
	if len(h.Victims) != 1 || h.Victims[0] != r[0] {
		t.Fatalf("holds req-1 victims: %v, want [%s]", h.Victims, r[0])
	}
	for _, id := range r[1:] {
		if et.rec(id).State != vmPoolReady {
			t.Fatalf("pool record %s state: %s, want %s", id, et.rec(id).State, vmPoolReady)
		}
	}

	et.setOver(nil)
	st, doc = et.createOn(t, "req-1", 2, 4)
	if st != 201 {
		t.Fatalf("create req-1: %d %v, want 201", st, doc)
	}
	if et.vm(r[0]) != nil {
		t.Fatalf("VM %s still present: %v", r[0], et.vm(r[0]))
	}
	if len(et.holds()) != 0 {
		t.Fatalf("holds: %v, want empty", et.holds())
	}
	if len(diskHolds(t, et.dir)) != 0 {
		t.Fatalf("disk holds: %v, want empty", diskHolds(t, et.dir))
	}
	if et.withRequest("req-1") != 1 {
		t.Fatalf("withRequest req-1: %d, want 1", et.withRequest("req-1"))
	}
	et.checkCap(t, "after the stop")
}

func TestVMPoolEvictHostRefusesTheDelete(t *testing.T) {
	et := newEvictTest(t, 8, true)
	r := et.ready()
	et.refuse("delete")

	st, doc := et.createOn(t, "req-1", 2, 4)
	if st != 201 {
		t.Fatalf("create req-1: %d %v, want 201", st, doc)
	}
	if et.rec(r[0]).State != vmPoolRetiring {
		t.Fatalf("pool record %s state: %s, want %s", r[0], et.rec(r[0]).State, vmPoolRetiring)
	}
	if et.vm(r[0]) == nil {
		t.Fatalf("VM %s missing", r[0])
	}
	if _, ok := diskVMs(t, et.dir)[r[0]]; !ok {
		t.Fatalf("disk VM %s missing", r[0])
	}
	_, _, d, p := et.use()
	if d != 180 {
		t.Fatalf("disk in use: %d, want 180", d)
	}
	if p != 9 {
		t.Fatalf("ports in use: %d, want 9", p)
	}
	if len(et.holds()) != 0 {
		t.Fatalf("holds: %v, want empty", et.holds())
	}
	creates := countHostCalls(et.vmTestBroker, "create")
	et.pass(t)
	if countHostCalls(et.vmTestBroker, "create") != creates {
		t.Fatalf("create calls: %d, want %d", countHostCalls(et.vmTestBroker, "create"), creates)
	}
	if et.rec(r[0]).State != vmPoolRetiring {
		t.Fatalf("pool record %s state: %s, want %s", r[0], et.rec(r[0]).State, vmPoolRetiring)
	}
	et.checkCap(t, "delete refused")

	et.setOver(nil)
	et.pass(t)
	if et.vm(r[0]) != nil {
		t.Fatalf("VM %s still present: %v", r[0], et.vm(r[0]))
	}
	if et.rec(r[0]) != nil {
		t.Fatalf("pool record %s still present: %v", r[0], et.rec(r[0]))
	}
	et.checkCap(t, "after the delete")
}
