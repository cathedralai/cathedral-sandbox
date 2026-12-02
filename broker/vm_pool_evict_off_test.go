package main

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVMPoolEvictNeedsVMPool(t *testing.T) {
	c := vmConfig(t, true, t.TempDir())
	c.VMPoolEvict = true
	mustNotLoad(t, c, "vm_pool_evict needs vm_pool")
}

// goldenPlaceLocked is placeLocked on main before 15b, verbatim. With
// vm_pool_evict off, placeLocked and the admission answer must not differ.
func goldenPlaceLocked(s *vmStore, want string, vcpus, mem, disk int) (vmHostConfig, int, bool) {
	for _, id := range s.order {
		if want != "" && id != want {
			continue
		}
		h := s.hosts[id]
		if !h.takesVMs() {
			continue
		}
		usedC, usedM, usedD, ports := s.hostUseLocked(id, "")
		if usedC+vcpus > h.MaxVCPUs || usedM+mem > h.MaxMemGiB || usedD+disk > h.MaxDiskGiB {
			continue
		}
		for p := h.PortMin; p <= h.PortMax; p++ {
			if !ports[p] {
				return h, p, true
			}
		}
	}
	return vmHostConfig{}, 0, false
}

// TestVMPoolEvictOffPlacementIsMain: over random record sets, with pool VMs
// that eviction could take and holds in memory, placement and the admission
// answer with vm_pool_evict off equal main's.
func TestVMPoolEvictOffPlacementIsMain(t *testing.T) {
	et := loadEvictTest(t, t.TempDir(), 1, false)
	s := et.b.vms
	key, err := normalizeSSHKey(testED25519Key())
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(15))
	hosts := []string{"vmh-a", "vmh-b"}
	var placed, refused, evictable, admEvictable, withHolds int
	for i := 0; i < 500; i++ {
		s.mu.Lock()
		s.recs = map[string]*vmRecord{}
		s.poolRecs = map[string]*vmPoolRec{}
		s.pool = map[string]vmPoolVM{}
		s.poolHolds = map[string]*vmPoolHold{}
		n := rng.Intn(13)
		for j := 0; j < n; j++ {
			id := fmt.Sprintf("vm-%012x", i*100+j)
			host := hosts[rng.Intn(2)]
			hc := s.hosts[host]
			rec := &vmRecord{ID: id, Account: "acct-1", Host: host, SSHPort: hc.PortMin + rng.Intn(hc.PortMax-hc.PortMin+1),
				VCPUs: 1 + rng.Intn(4), MemGiB: 1 + rng.Intn(8), DiskGiB: 10 + rng.Intn(40), DesiredState: vmStateRunning,
				Generation: 1, AuthorizedGeneration: 1, CreatedAt: int64(j + 1)}
			if rng.Intn(3) == 0 {
				rec.DesiredState = vmStateStopped
			}
			if rng.Intn(2) == 0 {
				rec.Account = vmPoolAccount(host)
				s.poolRecs[id] = &vmPoolRec{VM: id, Host: host, State: vmPoolReady, SlotID: "slot-" + id, CreatedAt: int64(j + 1)}
				s.pool[id] = vmPoolVM{create: &vmPoolLine{Event: "pool_create", VM: id, Host: host, Account: vmPoolAccount(host)}}
			}
			s.recs[id] = rec
		}
		nh := rng.Intn(4)
		for j := 0; j < nh; j++ {
			rid := fmt.Sprintf("req-%d-%d", i, j)
			s.poolHolds[rid] = &vmPoolHold{RequestID: rid, RequestHash: vmRequestHash("acct-1", 2, 4, 20, key, ""), Account: "acct-1",
				Host: hosts[rng.Intn(2)], VCPUs: 1 + rng.Intn(8), MemGiB: 1 + rng.Intn(16), DiskGiB: 10 + rng.Intn(60),
				Victims: []string{"vm-0000000fffff"}, CreatedAt: 1, ExpiresAt: 2}
		}
		if nh > 0 {
			withHolds++
		}
		for k := 0; k < 4; k++ {
			want := []string{"", "vmh-a", "vmh-b"}[rng.Intn(3)]
			v, m, d := 1+rng.Intn(8), 1+rng.Intn(16), 10+rng.Intn(60)
			gh, gp, gok := goldenPlaceLocked(s, want, v, m, d)
			h, p, ok := s.placeLocked(want, v, m, d)
			if gh.ID != h.ID || gp != p || gok != ok {
				s.mu.Unlock()
				t.Fatalf("state %d want %q %d/%d/%d: placeLocked %s:%d %v, main %s:%d %v", i, want, v, m, d, h.ID, p, ok, gh.ID, gp, gok)
			}
			pick := ""
			if gok {
				placed++
			} else {
				refused++
				if pick, _, _ = s.poolEvictPickLocked(want, v, m, d, "", nil); pick != "" {
					evictable++
				}
			}
			if want != "" {
				continue
			}
			s.mu.Unlock()
			st, doc := et.call(t, "operator-key", "GET", fmt.Sprintf("/v1/broker/vms/admission?vcpus=%d&mem_gib=%d&disk_gib=%d", v, m, d), nil)
			s.mu.Lock()
			if st != 200 || doc["admissible"] != gok {
				s.mu.Unlock()
				t.Fatalf("state %d admission %d/%d/%d: %d %v, main admissible %v", i, v, m, d, st, doc, gok)
			}
			if !gok && pick != "" {
				admEvictable++
			}
		}
		s.mu.Unlock()
	}
	t.Logf("placed %d refused %d evictable %d admission-evictable %d with holds %d", placed, refused, evictable, admEvictable, withHolds)
	if placed < 50 || refused < 50 || evictable < 10 || admEvictable < 3 || withHolds < 100 {
		t.Fatalf("the random states did not cover the cases: placed %d refused %d evictable %d admission-evictable %d with holds %d",
			placed, refused, evictable, admEvictable, withHolds)
	}
}

// With vm_reservation_journal off and on (production runs it on).
func TestVMPoolEvictOffFullHostRefusesAsToday(t *testing.T) {
	for _, journal := range []bool{false, true} {
		t.Run(fmt.Sprintf("journal %v", journal), func(t *testing.T) {
			et := newEvictTestJ(t, 8, false, journal)
			before := stateFiles(t, et.dir)
			calls := et.host.count()

			st, doc := et.createOn(t, "req-1", 2, 4)
			if st != 409 || vmErrCode(doc) != "no_vm_capacity" {
				t.Fatalf("createOn: st %d code %q, want 409 no_vm_capacity", st, vmErrCode(doc))
			}
			if et.host.count() != calls {
				t.Fatalf("host calls changed: got %d want %d", et.host.count(), calls)
			}
			sameFiles(t, "after the refused create", before, stateFiles(t, et.dir))

			raw := poolStateRaw(t, et.dir)
			if err := olderPoolStateDecode(raw); err != nil {
				t.Fatalf("olderPoolStateDecode: %v", err)
			}
			if bytes.Contains(raw, []byte("\"holds\"")) {
				t.Fatalf("pool state contains holds")
			}
			if len(et.holds()) != 0 {
				t.Fatalf("holds: got %d want 0", len(et.holds()))
			}
			if len(et.ready()) != 8 {
				t.Fatalf("ready: got %d want 8", len(et.ready()))
			}

			st, doc = et.call(t, "operator-key", "GET", "/v1/broker/vms/admission?vcpus=6&mem_gib=8&disk_gib=20", nil)
			if st != 200 || doc["admissible"] != false {
				t.Fatalf("admission: st %d admissible %v, want 200 false", st, doc["admissible"])
			}
			if et.host.count() != calls {
				t.Fatalf("host calls changed after admission: got %d want %d", et.host.count(), calls)
			}
			sameFiles(t, "after admission", before, stateFiles(t, et.dir))
		})
	}
}

func TestVMPoolEvictOffDropsHoldsAtStart(t *testing.T) {
	on := newEvictTest(t, 2, true)
	on.openHold(t, on.holdFor(t, "req-x", 2, 4, "vm-00000000abcd"))
	if _, ok := diskHolds(t, on.dir)["req-x"]; !ok {
		t.Fatalf("hold req-x not on disk")
	}

	off := loadEvictTest(t, on.dir, 2, false)
	if len(off.holds()) != 0 {
		t.Fatalf("off holds: got %d want 0", len(off.holds()))
	}
	if len(diskHolds(t, on.dir)) != 0 {
		t.Fatalf("disk holds: got %d want 0", len(diskHolds(t, on.dir)))
	}
	raw := poolStateRaw(t, on.dir)
	if err := olderPoolStateDecode(raw); err != nil {
		t.Fatalf("olderPoolStateDecode: %v", err)
	}
	if bytes.Contains(raw, []byte("\"holds\"")) {
		t.Fatalf("pool state contains holds")
	}
	if len(diskPool(t, on.dir)) != 2 {
		t.Fatalf("disk pool: got %d want 2", len(diskPool(t, on.dir)))
	}
	if len(off.ready()) != 2 {
		t.Fatalf("off ready: got %d want 2", len(off.ready()))
	}

	again := loadEvictTest(t, on.dir, 2, true)
	if len(again.holds()) != 0 {
		t.Fatalf("again holds: got %d want 0", len(again.holds()))
	}
}

func TestVMPoolEvictHoldsStayOutOfVMsFile(t *testing.T) {
	et := newEvictTest(t, 8, true)
	r := et.ready()
	et.refuse("cancel")

	st, doc := et.createOn(t, "req-1", 2, 4)
	if st != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("createOn: st %d code %q, want 409 no_vm_capacity", st, vmErrCode(doc))
	}
	dh := diskHolds(t, et.dir)
	if len(dh["req-1"].Victims) != 1 || dh["req-1"].Victims[0] != r[0] {
		t.Fatalf("victims: got %v want [%s]", dh["req-1"].Victims, r[0])
	}
	if err := vmsFileOldShape(et.dir); err != nil {
		t.Fatalf("vmsFileOldShape: %v", err)
	}
	vraw, err := os.ReadFile(filepath.Join(et.dir, "vms.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(vraw, []byte("req-1")) {
		t.Fatalf("vms.json contains req-1")
	}
	if bytes.Contains(vraw, []byte("holds")) {
		t.Fatalf("vms.json contains holds")
	}
	if err := olderPoolStateDecode(poolStateRaw(t, et.dir)); err == nil {
		t.Fatalf("olderPoolStateDecode succeeded, want error")
	}

	et.setOver(nil)
	et.now = et.now.Add(301 * time.Second)
	et.pass(t)

	if len(diskHolds(t, et.dir)) != 0 {
		t.Fatalf("disk holds: got %d want 0", len(diskHolds(t, et.dir)))
	}
	raw := poolStateRaw(t, et.dir)
	if bytes.Contains(raw, []byte("\"holds\"")) {
		t.Fatalf("pool state contains holds")
	}
	if err := olderPoolStateDecode(raw); err != nil {
		t.Fatalf("olderPoolStateDecode: %v", err)
	}
}
