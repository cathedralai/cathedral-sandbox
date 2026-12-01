package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type bundleTest struct {
	*claimTest
	mu       sync.Mutex
	bundleOf string
	bundles  map[string]string
}

// newBundleTest: more, if any, change the config before the load.
func newBundleTest(t *testing.T, count int, check bool, allowed []string, more ...func(*config)) *bundleTest {
	dir := t.TempDir()
	c := poolConfig(t, dir, count)
	c.VMPoolClaims = true
	c.VMPoolBundleCheck = check
	c.VMPoolBundles = allowed
	for _, f := range more {
		f(&c)
	}
	ct := loadClaimTest(t, writeConfig(t, c), dir)
	bt := &bundleTest{
		claimTest: ct,
		bundleOf:  sha("bundle a"),
		bundles:   map[string]string{},
	}
	ct.status = func(id string) map[string]any {
		bt.mu.Lock()
		defer bt.mu.Unlock()
		doc := claimWaiting(id)
		b := bt.bundles[id]
		if b == "" {
			b = bt.bundleOf
		}
		doc["bundle"] = b
		return doc
	}
	return bt
}

func (bt *bundleTest) setSource(f func() (vmPoolBundleSet, error)) {
	bt.b.vms.mu.Lock()
	defer bt.b.vms.mu.Unlock()
	bt.b.vms.poolBundles = f
}

func TestVMPoolBundleCheckOffIsInert(t *testing.T) {
	bt := newBundleTest(t, 1, false, []string{sha("another bundle")})
	ids := bt.fill(t, 1)
	id := ids[0]
	statePath := filepath.Join(bt.dir, "vm-pool-state.json")
	b, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	if strings.Contains(string(b), `"bundle"`) {
		t.Fatalf("state file contains bundle with check off")
	}
	if bt.rec(id).Bundle != "" {
		t.Fatalf("record bundle = %q, want empty", bt.rec(id).Bundle)
	}
	st, doc := bt.claim(t, nil)
	if st != 201 {
		t.Fatalf("claim status = %d, want 201", st)
	}
	if doc["id"] != id {
		t.Fatalf("claim id = %v, want %q", doc["id"], id)
	}
	b, err = os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state file after claim: %v", err)
	}
	if strings.Contains(string(b), `"bundle"`) {
		t.Fatalf("state file contains bundle after claim with check off")
	}
}

func TestVMPoolBundleCheckRecordsTheBundleAtReady(t *testing.T) {
	bt := newBundleTest(t, 1, true, []string{sha("bundle a")})
	ids := bt.fill(t, 1)
	id := ids[0]
	if got := bt.rec(id).Bundle; got != sha("bundle a") {
		t.Fatalf("record bundle = %q, want %q", got, sha("bundle a"))
	}
	if got := diskPool(t, bt.dir)[id].Bundle; got != sha("bundle a") {
		t.Fatalf("disk bundle = %q, want %q", got, sha("bundle a"))
	}
	st, doc := bt.claim(t, nil)
	if st != 201 {
		t.Fatalf("claim status = %d, want 201", st)
	}
	if doc["id"] != id {
		t.Fatalf("claim id = %v, want %q", doc["id"], id)
	}
}

func TestVMPoolBundleCheckRetiresAnUnlistedVMAndTakesTheNext(t *testing.T) {
	bt := newBundleTest(t, 2, true, []string{sha("bundle b")})
	bt.fill(t, 1)
	bt.mu.Lock()
	bt.bundleOf = sha("bundle b")
	bt.mu.Unlock()
	ids := bt.fill(t, 2)
	first, second := ids[0], ids[1]
	st, doc := bt.claim(t, nil)
	if st != 201 {
		t.Fatalf("claim status = %d, want 201", st)
	}
	if doc["id"] != second {
		t.Fatalf("claim id = %v, want %q", doc["id"], second)
	}
	rec := bt.rec(first)
	if rec == nil {
		t.Fatalf("first record is nil, want retiring")
	}
	if rec.State != vmPoolRetiring || rec.Reason != "bundle_not_listed" {
		t.Fatalf("first record = %+v, want retiring bundle_not_listed", rec)
	}
	dp := diskPool(t, bt.dir)
	if dp[first].State != vmPoolRetiring || dp[first].Reason != "bundle_not_listed" {
		t.Fatalf("first disk record = %+v, want retiring bundle_not_listed", dp[first])
	}
	if got := bt.vm(first).Account; got != "pool:vmh-b" {
		t.Fatalf("first vm account = %q, want pool:vmh-b", got)
	}
	signed := bt.front.signed()
	if len(signed) != 1 {
		t.Fatalf("signed count = %d, want 1", len(signed))
	}
	if signed[0]["slot_id"] != bt.rec(second).SlotID {
		t.Fatalf("signed slot_id = %q, want %q", signed[0]["slot_id"], bt.rec(second).SlotID)
	}
	if got := hostCalls(bt.host, "assign", first); len(got) != 0 {
		t.Fatalf("assign calls for first = %v, want none", got)
	}
	for _, line := range poolLines(t, bt.dir, first) {
		if line["event"] == "claim" {
			t.Fatalf("first has a claim event")
		}
	}
}

func TestVMPoolBundleCheckAllUnlistedAnswersPoolEmpty(t *testing.T) {
	bt := newBundleTest(t, 2, true, []string{sha("another bundle")})
	ids := bt.fill(t, 2)
	st, doc := bt.claim(t, nil)
	if st != 409 {
		t.Fatalf("claim status = %d, want 409", st)
	}
	if vmErrCode(doc) != "pool_empty" {
		t.Fatalf("error code = %q, want pool_empty", vmErrCode(doc))
	}
	for _, id := range ids {
		rec := bt.rec(id)
		if rec.State != vmPoolRetiring || rec.Reason != "bundle_not_listed" {
			t.Fatalf("record %s = %+v, want retiring bundle_not_listed", id, rec)
		}
	}
	if len(bt.front.signed()) != 0 {
		t.Fatalf("signed count = %d, want 0", len(bt.front.signed()))
	}
	if len(bt.ready()) != 0 {
		t.Fatalf("ready count = %d, want 0", len(bt.ready()))
	}
	st, _ = bt.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-9",
		"vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "req-cold"})
	if st != 201 {
		t.Fatalf("cold create status = %d, want 201", st)
	}
}

func TestVMPoolBundleCheckRefusesOnAnUntrustedList(t *testing.T) {
	t.Run("unreadable", func(t *testing.T) {
		bt := newBundleTest(t, 1, true, []string{sha("bundle a")})
		ids := bt.fill(t, 1)
		id := ids[0]
		bt.setSource(func() (vmPoolBundleSet, error) {
			return vmPoolBundleSet{}, errors.New("read failed")
		})
		st, doc := bt.claim(t, nil)
		if st != 409 || vmErrCode(doc) != "pool_empty" {
			t.Fatalf("claim = %d %q, want 409 pool_empty", st, vmErrCode(doc))
		}
		rec := bt.rec(id)
		if rec.State != vmPoolReady || rec.Reason != "" {
			t.Fatalf("record = %+v, want ready", rec)
		}
		if len(bt.front.signed()) != 0 {
			t.Fatalf("signed count = %d, want 0", len(bt.front.signed()))
		}
		if len(hostCalls(bt.host, "assign", id)) != 0 {
			t.Fatalf("assign calls = %v, want none", hostCalls(bt.host, "assign", id))
		}
		st, _ = bt.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-9",
			"vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "req-cold"})
		if st != 201 {
			t.Fatalf("cold create status = %d, want 201", st)
		}
	})
	t.Run("no source", func(t *testing.T) {
		bt := newBundleTest(t, 1, true, []string{sha("bundle a")})
		ids := bt.fill(t, 1)
		id := ids[0]
		bt.setSource(nil)
		st, doc := bt.claim(t, nil)
		if st != 409 || vmErrCode(doc) != "pool_empty" {
			t.Fatalf("claim = %d %q, want 409 pool_empty", st, vmErrCode(doc))
		}
		rec := bt.rec(id)
		if rec.State != vmPoolReady || rec.Reason != "" {
			t.Fatalf("record = %+v, want ready", rec)
		}
		if len(bt.front.signed()) != 0 {
			t.Fatalf("signed count = %d, want 0", len(bt.front.signed()))
		}
		if len(hostCalls(bt.host, "assign", id)) != 0 {
			t.Fatalf("assign calls = %v, want none", hostCalls(bt.host, "assign", id))
		}
		st, _ = bt.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-9",
			"vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "req-cold"})
		if st != 201 {
			t.Fatalf("cold create status = %d, want 201", st)
		}
	})
	t.Run("expired", func(t *testing.T) {
		bt := newBundleTest(t, 1, true, []string{sha("bundle a")})
		ids := bt.fill(t, 1)
		id := ids[0]
		bt.setSource(func() (vmPoolBundleSet, error) {
			return vmPoolBundleSet{IDs: []string{sha("bundle a")}, ValidUntil: bt.now.Unix()}, nil
		})
		st, doc := bt.claim(t, nil)
		if st != 409 || vmErrCode(doc) != "pool_empty" {
			t.Fatalf("claim = %d %q, want 409 pool_empty", st, vmErrCode(doc))
		}
		rec := bt.rec(id)
		if rec.State != vmPoolReady || rec.Reason != "" {
			t.Fatalf("record = %+v, want ready", rec)
		}
		if len(bt.front.signed()) != 0 {
			t.Fatalf("signed count = %d, want 0", len(bt.front.signed()))
		}
		if len(hostCalls(bt.host, "assign", id)) != 0 {
			t.Fatalf("assign calls = %v, want none", hostCalls(bt.host, "assign", id))
		}
		st, _ = bt.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-9",
			"vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "req-cold"})
		if st != 201 {
			t.Fatalf("cold create status = %d, want 201", st)
		}
		bt.setSource(func() (vmPoolBundleSet, error) {
			return vmPoolBundleSet{IDs: []string{sha("bundle a")}, ValidUntil: bt.now.Unix() + 1}, nil
		})
		st, doc = bt.claim(t, map[string]any{"request_id": "req-2"})
		if st != 201 {
			t.Fatalf("second claim status = %d, want 201", st)
		}
		if doc["id"] != id {
			t.Fatalf("second claim id = %v, want %q", doc["id"], id)
		}
	})
	t.Run("empty", func(t *testing.T) {
		bt := newBundleTest(t, 1, true, []string{sha("bundle a")})
		ids := bt.fill(t, 1)
		id := ids[0]
		bt.setSource(func() (vmPoolBundleSet, error) {
			return vmPoolBundleSet{IDs: nil, ValidUntil: bt.now.Unix() + 3600}, nil
		})
		st, doc := bt.claim(t, nil)
		if st != 409 || vmErrCode(doc) != "pool_empty" {
			t.Fatalf("claim = %d %q, want 409 pool_empty", st, vmErrCode(doc))
		}
		rec := bt.rec(id)
		if rec.State != vmPoolReady || rec.Reason != "" {
			t.Fatalf("record = %+v, want ready", rec)
		}
		if len(bt.front.signed()) != 0 {
			t.Fatalf("signed count = %d, want 0", len(bt.front.signed()))
		}
		if len(hostCalls(bt.host, "assign", id)) != 0 {
			t.Fatalf("assign calls = %v, want none", hostCalls(bt.host, "assign", id))
		}
		st, _ = bt.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-9",
			"vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "req-cold"})
		if st != 201 {
			t.Fatalf("cold create status = %d, want 201", st)
		}
	})
	t.Run("malformed", func(t *testing.T) {
		bt := newBundleTest(t, 1, true, []string{sha("bundle a")})
		ids := bt.fill(t, 1)
		id := ids[0]
		bt.setSource(func() (vmPoolBundleSet, error) {
			return vmPoolBundleSet{IDs: []string{sha("bundle a"), "not-a-bundle"}, ValidUntil: bt.now.Unix() + 3600}, nil
		})
		st, doc := bt.claim(t, nil)
		if st != 409 || vmErrCode(doc) != "pool_empty" {
			t.Fatalf("claim = %d %q, want 409 pool_empty", st, vmErrCode(doc))
		}
		rec := bt.rec(id)
		if rec.State != vmPoolReady || rec.Reason != "" {
			t.Fatalf("record = %+v, want ready", rec)
		}
		if len(bt.front.signed()) != 0 {
			t.Fatalf("signed count = %d, want 0", len(bt.front.signed()))
		}
		if len(hostCalls(bt.host, "assign", id)) != 0 {
			t.Fatalf("assign calls = %v, want none", hostCalls(bt.host, "assign", id))
		}
		st, _ = bt.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-9",
			"vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "req-cold"})
		if st != 201 {
			t.Fatalf("cold create status = %d, want 201", st)
		}
	})
	t.Run("empty config list", func(t *testing.T) {
		bt := newBundleTest(t, 1, true, nil)
		ids := bt.fill(t, 1)
		id := ids[0]
		st, doc := bt.claim(t, nil)
		if st != 409 || vmErrCode(doc) != "pool_empty" {
			t.Fatalf("claim = %d %q, want 409 pool_empty", st, vmErrCode(doc))
		}
		rec := bt.rec(id)
		if rec.State != vmPoolReady || rec.Reason != "" {
			t.Fatalf("record = %+v, want ready", rec)
		}
		st, _ = bt.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-9",
			"vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "req-cold"})
		if st != 201 {
			t.Fatalf("cold create status = %d, want 201", st)
		}
	})
}

func TestVMPoolBundleCheckDropAfterPickIsNotHandedOver(t *testing.T) {
	t.Run("dropped", func(t *testing.T) {
		bt := newBundleTest(t, 1, true, []string{sha("bundle a")})
		ids := bt.fill(t, 1)
		id := ids[0]
		bt.assign = func(id string, n int) ([]byte, int, bool) {
			bt.setSource(func() (vmPoolBundleSet, error) {
				return vmPoolBundleSet{IDs: []string{sha("another bundle")}, ValidUntil: bt.now.Unix() + 3600}, nil
			})
			return nil, 0, false
		}
		st, doc := bt.claim(t, nil)
		if st != 409 || vmErrCode(doc) != "pool_empty" {
			t.Fatalf("claim = %d %q, want 409 pool_empty", st, vmErrCode(doc))
		}
		rec := bt.rec(id)
		if rec.State != vmPoolRetiring || rec.Reason != "bundle_not_listed" {
			t.Fatalf("record = %+v, want retiring bundle_not_listed", rec)
		}
		if len(hostCalls(bt.host, "assign", id)) < 1 {
			t.Fatalf("assign calls = %v, want at least 1", hostCalls(bt.host, "assign", id))
		}
		if got := bt.vm(id).Account; got != "pool:vmh-b" {
			t.Fatalf("vm account = %q, want pool:vmh-b", got)
		}
		for _, line := range poolLines(t, bt.dir, id) {
			if line["event"] == "claim" {
				t.Fatalf("claim event present")
			}
		}
		if got := diskPool(t, bt.dir)[id].State; got != vmPoolRetiring {
			t.Fatalf("disk state = %q, want retiring", got)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		bt := newBundleTest(t, 1, true, []string{sha("bundle a")})
		ids := bt.fill(t, 1)
		id := ids[0]
		bt.assign = func(id string, n int) ([]byte, int, bool) {
			bt.setSource(func() (vmPoolBundleSet, error) {
				return vmPoolBundleSet{}, errors.New("read failed")
			})
			return nil, 0, false
		}
		st, doc := bt.claim(t, nil)
		if st != 409 || vmErrCode(doc) != "pool_empty" {
			t.Fatalf("claim = %d %q, want 409 pool_empty", st, vmErrCode(doc))
		}
		rec := bt.rec(id)
		if rec.State != vmPoolRetiring || rec.Reason != "bundle_list_unreadable" {
			t.Fatalf("record = %+v, want retiring bundle_list_unreadable", rec)
		}
		if len(hostCalls(bt.host, "assign", id)) < 1 {
			t.Fatalf("assign calls = %v, want at least 1", hostCalls(bt.host, "assign", id))
		}
		if got := bt.vm(id).Account; got != "pool:vmh-b" {
			t.Fatalf("vm account = %q, want pool:vmh-b", got)
		}
		for _, line := range poolLines(t, bt.dir, id) {
			if line["event"] == "claim" {
				t.Fatalf("claim event present")
			}
		}
		if got := diskPool(t, bt.dir)[id].State; got != vmPoolRetiring {
			t.Fatalf("disk state = %q, want retiring", got)
		}
	})
}

func TestVMPoolBundleCheckConfig(t *testing.T) {
	c := poolConfig(t, t.TempDir(), 1)
	c.VMPoolBundleCheck = true
	mustNotLoad(t, c, "vm_pool_bundle_check needs vm_pool_claims")
	c.VMPoolClaims = true
	if _, err := loadBroker(writeConfig(t, c)); err != nil {
		t.Fatalf("load with claims on: %v", err)
	}
	if err := (vmPoolRec{VM: "vm-0123456789ab", Host: "vmh-b", State: vmPoolRetiring, Reason: "lapsed", SlotID: "slot-0123456789ab", CreatedAt: 1, Bundle: "xyz"}).check(); err == nil {
		t.Fatalf("check with malformed bundle returned nil error")
	}
	if err := (vmPoolRec{VM: "vm-0123456789ab", Host: "vmh-b", State: vmPoolRetiring, Reason: "lapsed", SlotID: "slot-0123456789ab", CreatedAt: 1, Bundle: sha("bundle a")}).check(); err != nil {
		t.Fatalf("check with valid bundle returned error: %v", err)
	}
}
