package main

import "testing"

// GET /v1/broker/vms/admission: would a create of this size be placed now.
// It runs create's own placement and changes nothing.

func askVMAdmission(t *testing.T, tb *vmTestBroker, query string) (int, map[string]any) {
	t.Helper()
	return tb.call(t, "operator-key", "GET", "/v1/broker/vms/admission?"+query, nil)
}

func TestVMAdmissionFollowsPlacementAndStoppedVMsFreeCompute(t *testing.T) {
	tb := newVMTestBroker(t, true)
	// Two hosts: vmh-a 4 vCPUs, vmh-b 16 vCPUs. 20 fit in total, never 17 on one host.
	if st, doc := askVMAdmission(t, tb, "vcpus=16&mem_gib=4&disk_gib=20"); st != 200 || doc["admissible"] != true {
		t.Fatalf("empty broker: %d %v", st, doc)
	}
	if st, doc := askVMAdmission(t, tb, "vcpus=17&mem_gib=4&disk_gib=20"); st != 200 || doc["admissible"] != false {
		t.Fatalf("larger than any host: %d %v", st, doc)
	}
	before := len(tb.b.vms.recs)
	// Fill vmh-b: one 16 vCPU VM, created and left stopped (create leaves a VM stopped).
	// A never-started stopped VM frees vCPU/memory, so another 16 still admits.
	req := map[string]any{"account": "acct-1", "vcpus": 16, "mem_gib": 4, "disk_gib": 20,
		"ssh_public_key": testED25519Key(), "request_id": "req-fill"}
	st, doc := tb.call(t, "operator-key", "POST", "/v1/broker/vms", req)
	if st != 201 {
		t.Fatalf("create: %d %v", st, doc)
	}
	fillID := doc["id"].(string)
	if st, doc := askVMAdmission(t, tb, "vcpus=16&mem_gib=4&disk_gib=20"); st != 200 || doc["admissible"] != true {
		t.Fatalf("a never-started stopped VM frees compute: %d %v", st, doc)
	}
	if st, doc := askVMAdmission(t, tb, "vcpus=4&mem_gib=4&disk_gib=20"); st != 200 || doc["admissible"] != true {
		t.Fatalf("the other host still has room: %d %v", st, doc)
	}
	// The check itself reserves nothing: asking twice changes no answer and adds no record.
	if st, doc := askVMAdmission(t, tb, "vcpus=4&mem_gib=4&disk_gib=20"); st != 200 || doc["admissible"] != true {
		t.Fatalf("second ask: %d %v", st, doc)
	}
	if got := len(tb.b.vms.recs); got != before+1 {
		t.Fatalf("records: %d, want %d", got, before+1)
	}
	// Start the fill VM: it takes compute again, so a second 16 no longer admits or creates.
	if st, doc := tb.call(t, "operator-key", "POST", "/v1/broker/vms/"+fillID+"/authorize", map[string]any{
		"paid_through": tb.now.Unix() + 300, "generation": 1,
	}); st != 200 {
		t.Fatalf("authorize: %d %v", st, doc)
	}
	if st, doc := tb.call(t, "operator-key", "POST", "/v1/broker/vms/"+fillID+"/start", map[string]any{"generation": 1}); st != 200 {
		t.Fatalf("start: %d %v", st, doc)
	}
	if st, doc := askVMAdmission(t, tb, "vcpus=16&mem_gib=4&disk_gib=20"); st != 200 || doc["admissible"] != false {
		t.Fatalf("a running VM must count: %d %v", st, doc)
	}
	req["request_id"], req["vcpus"] = "req-second", 16
	if st, doc := tb.call(t, "operator-key", "POST", "/v1/broker/vms", req); st != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("create after a false admission: %d %v", st, doc)
	}
}

func TestVMAdmissionAnswerShape(t *testing.T) {
	tb := newVMTestBroker(t, true)
	st, doc := askVMAdmission(t, tb, "vcpus=2&mem_gib=4&disk_gib=20")
	if st != 200 {
		t.Fatalf("%d %v", st, doc)
	}
	want := map[string]any{"vcpus": float64(2), "mem_gib": float64(4), "disk_gib": float64(20),
		"admissible": true, "basis": "broker_placement", "checked_at": float64(tb.now.Unix())}
	if len(doc) != len(want) {
		t.Fatalf("fields: %v", doc)
	}
	for k, v := range want {
		if doc[k] != v {
			t.Fatalf("%s: %v, want %v", k, doc[k], v)
		}
	}
}

func TestVMAdmissionRefusesBadInputAndCallers(t *testing.T) {
	tb := newVMTestBroker(t, true)
	for _, q := range []string{"", "vcpus=2&mem_gib=4", "vcpus=0&mem_gib=4&disk_gib=20", "vcpus=two&mem_gib=4&disk_gib=20",
		"vcpus=2&mem_gib=4&disk_gib=0", "vcpus=2&mem_gib=100000&disk_gib=20", "vcpus=2.0&mem_gib=4&disk_gib=20"} {
		if st, doc := askVMAdmission(t, tb, q); st != 400 || vmErrCode(doc) != "invalid_size" {
			t.Fatalf("%q: %d %v", q, st, doc)
		}
	}
	if st, _ := tb.call(t, "key1", "GET", "/v1/broker/vms/admission?vcpus=2&mem_gib=4&disk_gib=20", nil); st != 401 {
		t.Fatalf("a guest key: %d", st)
	}
	if st, doc := tb.call(t, "operator-key", "POST", "/v1/broker/vms/admission?vcpus=2&mem_gib=4&disk_gib=20", nil); st != 405 {
		t.Fatalf("POST: %d %v", st, doc)
	}
	off := newVMTestBroker(t, false)
	if st, _ := askVMAdmission(t, off, "vcpus=2&mem_gib=4&disk_gib=20"); st != 404 {
		t.Fatalf("VMs off: %d", st)
	}
}
