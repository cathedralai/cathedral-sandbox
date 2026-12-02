package main

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestVMPoolEvictKeeperAndOtherCreatesRespectTheHold(t *testing.T) {
	et := loadEvictTest(t, t.TempDir(), 8, true)
	et.fill(t, 7)
	r := et.ready()

	et.openHold(t, et.holdFor(t, "req-x", 2, 4, "vm-00000000abcd"))

	creates := countHostCalls(et.vmTestBroker, "create")
	et.pass(t)
	if countHostCalls(et.vmTestBroker, "create") != creates {
		t.Fatalf("keeper refilled the held room")
	}
	if len(et.ready()) != 7 {
		t.Fatalf("ready count after pass = %d, want 7", len(et.ready()))
	}
	et.checkCap(t, "after the pass")

	st, doc := et.createOn(t, "req-2", 2, 4)
	if st != 201 {
		t.Fatalf("createOn req-2 status = %d, want 201: %v", st, doc)
	}
	if et.calls("delete", r[0]) != 1 {
		t.Fatalf("delete calls for %s = %d, want 1", r[0], et.calls("delete", r[0]))
	}
	for _, id := range r[1:] {
		if et.calls("delete", id) != 0 {
			t.Fatalf("delete calls for %s = %d, want 0", id, et.calls("delete", id))
		}
	}
	if _, ok := et.holds()["req-x"]; !ok {
		t.Fatalf("hold for req-x missing")
	}
	et.checkCap(t, "after req-2")

	deletes := countHostCalls(et.vmTestBroker, "delete")
	st, doc = et.createOn(t, "req-x", 2, 4)
	if st != 201 {
		t.Fatalf("createOn req-x status = %d, want 201: %v", st, doc)
	}
	if countHostCalls(et.vmTestBroker, "delete") != deletes {
		t.Fatalf("holder create caused a delete")
	}

	if len(et.holds()) != 0 {
		t.Fatalf("holds after req-x = %d, want 0", len(et.holds()))
	}
	if len(diskHolds(t, et.dir)) != 0 {
		t.Fatalf("disk holds after req-x = %d, want 0", len(diskHolds(t, et.dir)))
	}
	if et.withRequest("req-x") != 1 {
		t.Fatalf("withRequest req-x = %d, want 1", et.withRequest("req-x"))
	}
	et.checkCap(t, "after req-x")
}

func TestVMPoolEvictUsesTheStricterLedger(t *testing.T) {
	et := newEvictTest(t, 8, true)
	r := et.ready()

	// The ledger counts each VM at 4096 MiB plus 1024 MiB overhead and a 32 GiB
	// reserve (commit 8*5120 + 32768 = 73728 MiB) against MemTotal 72704 MiB:
	// one more VM lacks 6144 MiB, more than one victim gives back (5120 MiB),
	// while the broker's own count needs one victim.
	et.answerCapacity(ledgerAnswer(72704, 64, 100, 73728, 16, 8, 1000, r))

	st, doc := et.createOn(t, "req-1", 2, 4)
	if st != 201 {
		t.Fatalf("createOn status = %d, want 201: %v", st, doc)
	}

	if et.calls("delete", r[0]) != 1 {
		t.Fatalf("delete calls for %s = %d, want 1", r[0], et.calls("delete", r[0]))
	}
	if et.calls("delete", r[1]) != 1 {
		t.Fatalf("delete calls for %s = %d, want 1", r[1], et.calls("delete", r[1]))
	}
	for _, id := range r[2:] {
		if et.calls("delete", id) != 0 {
			t.Fatalf("delete calls for %s = %d, want 0", id, et.calls("delete", id))
		}
	}
	et.checkCap(t, "stricter ledger")
}

func TestVMPoolEvictNothingOnAnUnusableLedger(t *testing.T) {
	cases := []struct {
		name string
		set  func(et *evictTest, r []string)
	}{
		{
			name: "the ledger does not answer",
			set: func(et *evictTest, r []string) {
				et.refuse("capacity")
			},
		},
		{
			name: "an answer without enforced",
			set: func(et *evictTest, r []string) {
				et.answerCapacity(map[string]any{"ok": true})
			},
		},
		{
			name: "commit missing",
			set: func(et *evictTest, r []string) {
				doc := ledgerAnswer(1000000, 64, 100, 73728, 16, 8, 1000, r)
				delete(doc, "commit")
				et.answerCapacity(doc)
			},
		},
		{
			name: "unaccounted items",
			set: func(et *evictTest, r []string) {
				doc := ledgerAnswer(1000000, 64, 100, 73728, 16, 8, 1000, r)
				doc["unaccounted"] = []any{map[string]any{"path": "/var/lib/x"}}
				et.answerCapacity(doc)
			},
		},
		{
			name: "a custom guest host",
			set: func(et *evictTest, r []string) {
				doc := ledgerAnswer(1000000, 64, 100, 73728, 16, 8, 1000, r)
				doc["custom_guest_host"] = []any{"a custom guest is installed"}
				et.answerCapacity(doc)
			},
		},
		{
			name: "more than four victims by the ledger",
			set: func(et *evictTest, r []string) {
				et.answerCapacity(ledgerAnswer(73728-5*5120, 64, 100, 73728, 16, 8, 1000, r))
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			et := newEvictTest(t, 8, true)
			r := et.ready()
			c.set(et, r)

			st, doc := et.createOn(t, "req-1", 2, 4)
			if st != 409 {
				t.Fatalf("createOn status = %d, want 409: %v", st, doc)
			}
			if vmErrCode(doc) != "no_vm_capacity" {
				t.Fatalf("vmErrCode = %q, want no_vm_capacity", vmErrCode(doc))
			}

			if countHostCalls(et.vmTestBroker, "capacity") != 1 {
				t.Fatalf("capacity calls = %d, want 1", countHostCalls(et.vmTestBroker, "capacity"))
			}
			for _, id := range r {
				if et.calls("cancel", id) != 0 {
					t.Fatalf("cancel calls for %s = %d, want 0", id, et.calls("cancel", id))
				}
				if et.calls("delete", id) != 0 {
					t.Fatalf("delete calls for %s = %d, want 0", id, et.calls("delete", id))
				}
				if et.rec(id).State != vmPoolReady {
					t.Fatalf("state for %s = %q, want %q", id, et.rec(id).State, vmPoolReady)
				}
			}

			if len(et.holds()) != 0 {
				t.Fatalf("holds = %d, want 0", len(et.holds()))
			}
			if len(diskHolds(t, et.dir)) != 0 {
				t.Fatalf("disk holds = %d, want 0", len(diskHolds(t, et.dir)))
			}
		})
	}
}

func TestVMPoolEvictPausesWhenTheHostRefusesUnderTheHold(t *testing.T) {
	et := newEvictTest(t, 8, true)
	r := et.ready()

	et.setOver(func(args []string) ([]byte, int, bool) {
		if args[0] == "create" {
			return []byte(`{"error":"host_capacity","resource":"memory"}` + "\n"), 5, true
		}
		return nil, 0, false
	})

	st, doc := et.createOn(t, "req-1", 2, 4)
	if st != 409 {
		t.Fatalf("createOn status = %d, want 409: %v", st, doc)
	}
	if vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("vmErrCode = %q, want no_vm_capacity", vmErrCode(doc))
	}

	if et.calls("delete", r[0]) != 1 {
		t.Fatalf("delete calls for %s = %d, want 1", r[0], et.calls("delete", r[0]))
	}
	if len(et.holds()) != 0 {
		t.Fatalf("holds = %d, want 0", len(et.holds()))
	}
	if len(diskHolds(t, et.dir)) != 0 {
		t.Fatalf("disk holds = %d, want 0", len(diskHolds(t, et.dir)))
	}
	if et.withRequest("req-1") != 0 {
		t.Fatalf("withRequest req-1 = %d, want 0", et.withRequest("req-1"))
	}

	et.b.vms.mu.Lock()
	pause := et.b.vms.poolEvictPause["vmh-b"]
	et.b.vms.mu.Unlock()
	if pause != et.now.Unix()+600 {
		t.Fatalf("poolEvictPause = %d, want %d", pause, et.now.Unix()+600)
	}

	alerts := et.alertsNow()
	found := false
	for _, a := range alerts {
		if strings.Contains(a, "refused create") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no alert contains refused create")
	}

	capacity := countHostCalls(et.vmTestBroker, "capacity")
	st, doc = et.createOn(t, "req-2", 4, 8)
	if st != 409 {
		t.Fatalf("createOn req-2 status = %d, want 409: %v", st, doc)
	}
	if vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("vmErrCode = %q, want no_vm_capacity", vmErrCode(doc))
	}
	if countHostCalls(et.vmTestBroker, "capacity") != capacity {
		t.Fatalf("capacity calls changed on paused host")
	}
	for _, id := range r[1:] {
		if et.calls("delete", id) != 0 {
			t.Fatalf("delete calls for %s = %d, want 0", id, et.calls("delete", id))
		}
	}

	et.now = et.now.Add(601 * time.Second)
	st, doc = et.createOn(t, "req-3", 4, 8)
	if st != 409 {
		t.Fatalf("createOn req-3 status = %d, want 409: %v", st, doc)
	}
	if et.calls("delete", r[1]) != 1 {
		t.Fatalf("delete calls for %s = %d, want 1", r[1], et.calls("delete", r[1]))
	}
	et.checkCap(t, "after the pause")
}

// Random sequences of creates (repeated request ids, three sizes), keeper
// passes, clock steps, host refusals and customer deletes: vmh-b's records
// never hold more than the host has, the records and the holds together never
// do once the victims are gone, and no request id is held by two VMs.
func TestVMPoolEvictCapacityInvariant(t *testing.T) {
	sizes := [][2]int{{2, 4}, {4, 8}, {6, 12}}
	createRefused := func(args []string) ([]byte, int, bool) {
		if args[0] == "create" {
			return []byte(`{"error":"host_capacity","resource":"memory"}` + "\n"), 5, true
		}
		return nil, 0, false
	}
	for seed := int64(1); seed <= 12; seed++ {
		et := newEvictTest(t, 8, true)
		rng := rand.New(rand.NewSource(seed))
		for op := 0; op < 25; op++ {
			label := fmt.Sprintf("seed %d op %d", seed, op)
			switch rng.Intn(6) {
			case 0, 1:
				sz := sizes[rng.Intn(len(sizes))]
				et.createOn(t, fmt.Sprintf("req-%d", rng.Intn(6)), sz[0], sz[1])
			case 2:
				et.pass(t)
			case 3:
				et.now = et.now.Add(time.Duration(rng.Intn(400)) * time.Second)
			case 4:
				switch rng.Intn(4) {
				case 0:
					et.setOver(nil)
				case 1:
					et.refuse("cancel")
				case 2:
					et.refuse("delete")
				case 3:
					et.setOver(createRefused)
				}
			case 5:
				s := et.b.vms
				s.mu.Lock()
				var ids []string
				for id, rec := range s.recs {
					if rec.Account == "acct-1" {
						ids = append(ids, id)
					}
				}
				s.mu.Unlock()
				sort.Strings(ids)
				if len(ids) > 0 {
					id := ids[rng.Intn(len(ids))]
					et.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id})
				}
			}
			et.checkCap(t, label)
			et.checkOneVMPerRequest(t, label)
		}
	}
}
