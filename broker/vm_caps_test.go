package main

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func setLedgerShare(tb *vmTestBroker, host string, okAt time.Time, memGiB float64) {
	tb.b.hostProbes.mu.Lock()
	defer tb.b.hostProbes.mu.Unlock()
	if tb.b.hostProbes.last == nil {
		tb.b.hostProbes.last = map[string]*hostProbe{}
	}
	tb.b.hostProbes.last[host] = &hostProbe{okAt: okAt, doc: map[string]any{"vm_share": map[string]any{"mem_gib": memGiB}}}
}

func ledgerVMTestBroker(t *testing.T) *vmTestBroker {
	t.Helper()
	c := vmConfig(t, true, t.TempDir())
	c.HostProbeSeconds = 30
	c.VMCapsFromLedger = true
	return loadVMTestBroker(t, writeConfig(t, c))
}

func placeLedgerVM(tb *vmTestBroker, t *testing.T, memGiB int, host string) (int, map[string]any) {
	t.Helper()
	body := map[string]any{
		"account":        "acct-1",
		"vcpus":          1,
		"mem_gib":        memGiB,
		"disk_gib":       10,
		"ssh_public_key": testED25519Key(),
	}
	if host != "" {
		body["host"] = host
	}
	return tb.call(t, "operator-key", "POST", "/v1/broker/vms", body)
}

func TestLedgerShareCapsVMPlacement(t *testing.T) {
	tb := ledgerVMTestBroker(t)
	setLedgerShare(tb, "vmh-a", tb.b.vms.now(), 21)
	if status, doc := placeLedgerVM(tb, t, 22, "vmh-a"); status != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("22 GiB on vmh-a: status %d, code %q, want 409 no_vm_capacity", status, vmErrCode(doc))
	}
	if status, _ := placeLedgerVM(tb, t, 21, "vmh-a"); status != 201 {
		t.Fatalf("21 GiB on vmh-a: status %d, want 201", status)
	}
	// A new VM starts stopped and holds no compute (hostUseLocked), so the
	// start is where the cap bites again: it reads the same memCapLocked.
	tb.b.vms.mu.Lock()
	got := tb.b.vms.memCapLocked("vmh-a", tb.b.vms.hosts["vmh-a"])
	tb.b.vms.mu.Unlock()
	if got != 21 {
		t.Fatalf("start cap on vmh-a: %d, want 21", got)
	}
	setLedgerShare(tb, "vmh-a", tb.b.vms.now().Add(-10*time.Minute), 21)
	tb.b.vms.mu.Lock()
	got = tb.b.vms.memCapLocked("vmh-a", tb.b.vms.hosts["vmh-a"])
	tb.b.vms.mu.Unlock()
	if got != 32 {
		t.Fatalf("start cap on vmh-a with a stale read: %d, want the static 32", got)
	}
}

func TestLedgerShareMovesAVMToAnotherHost(t *testing.T) {
	tb := ledgerVMTestBroker(t)
	setLedgerShare(tb, "vmh-a", tb.b.vms.now(), 21)
	status, doc := placeLedgerVM(tb, t, 22, "")
	if status != 201 {
		t.Fatalf("22 GiB without host: status %d, want 201", status)
	}
	if doc["host"] != "vmh-b" {
		t.Fatalf("host %v, want vmh-b", doc["host"])
	}
}

func TestStaleLedgerKeepsTheStaticCap(t *testing.T) {
	tb := ledgerVMTestBroker(t)
	setLedgerShare(tb, "vmh-a", tb.b.vms.now().Add(-10*time.Minute), 21)
	if status, _ := placeLedgerVM(tb, t, 22, "vmh-a"); status != 201 {
		t.Fatalf("22 GiB on vmh-a with a stale read: status %d, want 201", status)
	}
	fresh := ledgerVMTestBroker(t)
	if status, _ := placeLedgerVM(fresh, t, 30, "vmh-a"); status != 201 {
		t.Fatalf("30 GiB on vmh-a with no read: status %d, want 201", status)
	}
}

func TestLedgerShareAboveTheStaticCapKeepsTheStaticCap(t *testing.T) {
	tb := ledgerVMTestBroker(t)
	setLedgerShare(tb, "vmh-a", tb.b.vms.now(), 500)
	if status, doc := placeLedgerVM(tb, t, 33, "vmh-a"); status != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("33 GiB on vmh-a: status %d, code %q, want 409 no_vm_capacity", status, vmErrCode(doc))
	}
}

func TestLedgerCapsOffByDefault(t *testing.T) {
	c := vmConfig(t, true, t.TempDir())
	c.HostProbeSeconds = 30
	tb := loadVMTestBroker(t, writeConfig(t, c))
	setLedgerShare(tb, "vmh-a", tb.b.vms.now(), 21)
	if status, _ := placeLedgerVM(tb, t, 22, "vmh-a"); status != 201 {
		t.Fatalf("22 GiB on vmh-a with the cap off: status %d, want 201", status)
	}
}

func TestNegativeLedgerShareFitsNothing(t *testing.T) {
	tb := ledgerVMTestBroker(t)
	setLedgerShare(tb, "vmh-a", tb.b.vms.now(), -5)
	if status, doc := placeLedgerVM(tb, t, 1, "vmh-a"); status != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("1 GiB on vmh-a with share -5: status %d, code %q, want 409 no_vm_capacity", status, vmErrCode(doc))
	}
}

func TestVMCapsFromLedgerNeedsHostProbe(t *testing.T) {
	c := vmConfig(t, true, t.TempDir())
	c.HostProbeSeconds = 0
	c.VMCapsFromLedger = true
	_, err := loadBroker(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "vm_caps_from_ledger needs host_probe_seconds") {
		t.Fatalf("error %v, want vm_caps_from_ledger needs host_probe_seconds", err)
	}
}

func TestHostProbeSubsetKeepsVMShare(t *testing.T) {
	got := hostProbeSubset(map[string]any{"vm_share": map[string]any{"mem_gib": 21.0, "disk_gib": 58.0, "x": 1.0}})["vm_share"]
	want := map[string]any{"mem_gib": 21.0, "disk_gib": 58.0}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("vm_share %v, want %v", got, want)
	}
}

// Reviewbot HOLD at d15ef724: with the ledger share the binding limit, pool
// eviction must make room against that share, not the static max_mem_gib, or
// a customer create gets 409 while ready pool VMs sit on the host.
func TestPoolEvictionMakesRoomUnderTheLedgerShare(t *testing.T) {
	et := newEvictTest(t, 2, true)
	r := et.ready()
	s := et.b.vms
	s.mu.Lock()
	s.ledgerMemCap = func(host string) (int, bool) { return 10, host == "vmh-b" }
	s.mu.Unlock()
	st, doc := et.createOn(t, "req-cap", 2, 4)
	if st != 201 {
		t.Fatalf("4 GiB create under a 10 GiB ledger share with 2 ready 4 GiB pool VMs: %d %v, want 201", st, doc)
	}
	if et.calls("delete", r[0]) != 1 || et.calls("delete", r[1]) != 0 {
		t.Fatalf("deletes: %s %d, %s %d; want the oldest only", r[0], et.calls("delete", r[0]), r[1], et.calls("delete", r[1]))
	}
}
