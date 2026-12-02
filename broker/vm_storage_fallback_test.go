package main

import (
	"reflect"
	"strings"
	"testing"
)

func storageCreateBody(extra map[string]any) map[string]any {
	body := map[string]any{"account": "acct-1", "vcpus": 2, "mem_gib": 4, "disk_gib": 100, "ssh_public_key": testED25519Key()}
	for k, v := range extra {
		body[k] = v
	}
	return body
}

// (A) disk-only by the broker's count: the ordered disk on the record and in
// the answer, the boot disk on the host and in the count, no Hippius call
// until the first authorize, one Core post a New York day.
func TestVMStorageFallbackDiskOnlyByCount(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	doc := st.fallbackCreate(t, nil)
	id := doc["id"].(string)
	if doc["disk_gib"] != float64(100) || doc["vcpus"] != float64(2) || doc["mem_gib"] != float64(4) {
		t.Fatalf("answer shape: %v", doc)
	}
	if !reflect.DeepEqual(doc["storage"], map[string]any{"kind": "hippius", "state": "attaching"}) {
		t.Fatalf("storage label: %v", doc["storage"])
	}
	if _, ok := doc["host_status"]; !ok {
		t.Fatal("no host_status")
	}
	if got := st.exec.createCalls(); !reflect.DeepEqual(got, []string{"vmh-a 20"}) {
		t.Fatalf("host creates %v, want one at the boot disk", got)
	}
	e := st.entry(id)
	if e == nil || e.OrderedDiskGiB != 100 || e.Bucket != hippiusTestBucket || e.Prefix != "vm/"+id+"/" || e.State != vmStorageAttaching || e.TokenID != "" {
		t.Fatalf("entry %+v", e)
	}
	if rec := st.b.vms.recs[id]; rec.DiskGiB != 100 {
		t.Fatalf("record disk %d, want the ordered size", rec.DiskGiB)
	}
	s := st.b.vms
	s.mu.Lock()
	_, _, disk, _ := s.hostUseLocked("vmh-a", "")
	s.mu.Unlock()
	if disk != 20 {
		t.Fatalf("host disk counted %d, want 20", disk)
	}
	if st.api.calls != 0 || len(st.signer.signed()) != 0 {
		t.Fatalf("Hippius was called at create: %d API calls, %d signatures", st.api.calls, len(st.signer.signed()))
	}
	posts := st.postsNow()
	if len(posts) != 1 || posts[0] != "core-chat: First Hippius fallback today: VM "+id+", 100 GiB, local disk full on vmh-a, vmh-b." {
		t.Fatalf("Core posts %q", posts)
	}
	st.fallbackCreate(t, nil)
	if n := len(st.postsNow()); n != 1 {
		t.Fatalf("a second fallback the same day posted again (%d posts)", n)
	}
}

func TestVMStorageFallbackShortOfMoreThanDiskAnswersAsToday(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	code, doc := st.call(t, "operator-key", "POST", "/v1/broker/vms", storageCreateBody(map[string]any{"mem_gib": 40}))
	if code != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("memory short too: %d %v", code, doc)
	}
	if len(st.exec.createCalls()) != 0 || len(st.b.vms.st.entries) != 0 {
		t.Fatal("a create or an entry for a VM short of memory")
	}
}

// (B) the host ledger refuses on disk: that host is skipped and the full
// size goes elsewhere first.
func TestVMStorageFallbackLedgerDiskOnAFullSizeOnB(t *testing.T) {
	st := newStorageTest(t, 200)
	st.open(t)
	st.exec.refuse = func(host string, disk int) string {
		if host == "vmh-a" {
			return "disk"
		}
		return ""
	}
	doc := st.fallbackCreate(t, nil)
	if doc["host"] != "vmh-b" || doc["storage"] != nil || doc["disk_gib"] != float64(100) {
		t.Fatalf("want a local VM on vmh-b: %v", doc)
	}
	if got := st.exec.createCalls(); !reflect.DeepEqual(got, []string{"vmh-a 100", "vmh-b 100"}) {
		t.Fatalf("host creates %v", got)
	}
	if len(st.b.vms.recs) != 1 {
		t.Fatalf("the refused attempt left a record: %d", len(st.b.vms.recs))
	}
}

func TestVMStorageFallbackLedgerMemoryAtBootDiskIs409(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	st.exec.refuse = func(string, int) string { return "memory" }
	code, doc := st.call(t, "operator-key", "POST", "/v1/broker/vms", storageCreateBody(nil))
	if code != 409 || vmErrCode(doc) != "no_vm_capacity" || !strings.Contains(doc["error"].(map[string]any)["message"].(string), "memory") {
		t.Fatalf("got %d %v", code, doc)
	}
	if len(st.exec.createCalls()) != 1 || len(st.b.vms.recs) != 0 || len(st.b.vms.st.entries) != 0 {
		t.Fatalf("record or entry left: %d recs, %d entries", len(st.b.vms.recs), len(st.b.vms.st.entries))
	}
	if e, _ := readVMStorageDoc(st.b.vms.dir + "/" + vmStorageFile); len(e) != 0 {
		t.Fatalf("vm-storage.json keeps %d entries", len(e))
	}
}

func TestVMStorageFallbackAtMostThreeHostCalls(t *testing.T) {
	st := newStorageTest(t, 200)
	st.open(t)
	st.exec.refuse = func(string, int) string { return "disk" }
	code, doc := st.call(t, "operator-key", "POST", "/v1/broker/vms", storageCreateBody(nil))
	if code != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("got %d %v", code, doc)
	}
	if got := st.exec.createCalls(); !reflect.DeepEqual(got, []string{"vmh-a 100", "vmh-b 100", "vmh-a 20"}) {
		t.Fatalf("host creates %v, want full size on both, then the boot disk, then stop", got)
	}
	if len(st.b.vms.recs) != 0 || len(st.b.vms.st.entries) != 0 {
		t.Fatal("records or entries left")
	}
}

func TestVMStorageFallbackOffGivesTodaysAnswers(t *testing.T) {
	// By count: 409 and no host call.
	st := newStorageTest(t, 50)
	code, doc := st.call(t, "operator-key", "POST", "/v1/broker/vms", storageCreateBody(nil))
	if code != 409 || vmErrCode(doc) != "no_vm_capacity" || len(st.exec.createCalls()) != 0 {
		t.Fatalf("by count: %d %v %v", code, doc, st.exec.createCalls())
	}
	// By the ledger: today's single refusal, no second host.
	st2 := newStorageTest(t, 200)
	st2.exec.refuse = func(host string, _ int) string {
		if host == "vmh-a" {
			return "disk"
		}
		return ""
	}
	code, doc = st2.call(t, "operator-key", "POST", "/v1/broker/vms", storageCreateBody(nil))
	if code != 409 || vmErrCode(doc) != "no_vm_capacity" || len(st2.exec.createCalls()) != 1 {
		t.Fatalf("by ledger: %d %v %v", code, doc, st2.exec.createCalls())
	}
	// Turned on, then off again by the switch: the next create answers as today.
	st.open(t)
	if c, d := st.call(t, "operator-key", "POST", "/v1/broker/storage/fallback", map[string]any{"on": false}); c != 200 || d["fallback_on"] != false {
		t.Fatalf("switch: %d %v", c, d)
	}
	if code, _ = st.call(t, "operator-key", "POST", "/v1/broker/vms", storageCreateBody(nil)); code != 409 {
		t.Fatalf("switched off: %d", code)
	}
}

func TestVMStorageFallbackGate(t *testing.T) {
	for name, shut := range map[string]func(s *vmStore){
		"pool account":   nil,
		"signer at cap":  func(s *vmStore) { s.st.signer.PaidCallsToday = s.st.signer.Cap },
		"signer stale":   func(s *vmStore) { s.st.signerAt -= vmStorageSignerFresh + 1 },
		"signer down":    func(s *vmStore) { s.st.signerOK = false },
		"under floor":    func(s *vmStore) { s.st.balanceUSD = 0.5 },
		"balance unread": func(s *vmStore) { s.st.balanceOK = false },
		"no master":      func(s *vmStore) { s.st.client.setMaster(nil) },
		"master dead":    func(s *vmStore) { s.st.masterDead = true },
		"no open space":  func(s *vmStore) { s.st.buckets.Buckets[0].Open = false },
		"master file":    func(s *vmStore) { s.st.masterErr = errStorageOff },
	} {
		st := newStorageTest(t, 50)
		st.open(t)
		account := "acct-1"
		if shut == nil {
			account = "pool:vmh-a"
		} else {
			st.b.vms.mu.Lock()
			shut(st.b.vms)
			st.b.vms.mu.Unlock()
		}
		code, doc := st.call(t, "operator-key", "POST", "/v1/broker/vms", storageCreateBody(map[string]any{"account": account}))
		if code != 409 || len(st.exec.createCalls()) != 0 {
			t.Errorf("%s: %d %v", name, code, doc)
		}
	}
}

func TestVMStorageFallbackReplayIsTheSameVM(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	first := st.fallbackCreate(t, map[string]any{"request_id": "req-9"})
	code, again := st.call(t, "operator-key", "POST", "/v1/broker/vms", storageCreateBody(map[string]any{"request_id": "req-9"}))
	if code != 200 || again["id"] != first["id"] || again["disk_gib"] != float64(100) || again["storage"] == nil {
		t.Fatalf("replay: %d %v", code, again)
	}
	if n := len(st.exec.createCalls()); n != 1 {
		t.Fatalf("%d host creates", n)
	}
}

func TestVMStorageAdmissionEchoesTheOrderedSize(t *testing.T) {
	st := newStorageTest(t, 50)
	path := "/v1/broker/vms/admission?vcpus=2&mem_gib=4&disk_gib=100"
	code, doc := st.call(t, "operator-key", "GET", path, nil)
	if code != 200 || doc["admissible"] != false || doc["storage"] != nil {
		t.Fatalf("switch off: %d %v", code, doc)
	}
	st.open(t)
	code, doc = st.call(t, "operator-key", "GET", path, nil)
	if code != 200 || doc["admissible"] != true || doc["storage"] != "hippius" || doc["disk_gib"] != float64(100) || doc["basis"] != "broker_placement" {
		t.Fatalf("switch on: %d %v", code, doc)
	}
	code, doc = st.call(t, "operator-key", "GET", "/v1/broker/vms/admission?vcpus=2&mem_gib=40&disk_gib=100", nil)
	if code != 200 || doc["admissible"] != false || doc["storage"] != nil {
		t.Fatalf("memory short: %d %v", code, doc)
	}
}

func TestVMStorageFallbackVCPUShortAnswersAsToday(t *testing.T) {
	st := newStorageTest(t, 50)
	st.open(t)
	code, doc := st.call(t, "operator-key", "POST", "/v1/broker/vms", storageCreateBody(map[string]any{"vcpus": 32}))
	if code != 409 || vmErrCode(doc) != "no_vm_capacity" || len(st.exec.createCalls()) != 0 || len(st.b.vms.st.entries) != 0 {
		t.Fatalf("vCPU short: %d %v", code, doc)
	}
}
