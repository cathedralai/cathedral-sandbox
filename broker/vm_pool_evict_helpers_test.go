package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"
)

// evictTest is a pool test with vm_pool_evict as given. The pool entry is
// count VMs of 2 vCPU, 4 GiB, 20 GiB on vmh-b (16 vCPU, 32 GiB, 200 GiB,
// ports 23000-23009). The host answers capacity {"enforced":false} (a host
// that does not enforce its ledger: the broker's count is the only number)
// unless over answers first.
type evictTest struct {
	*poolTest
	mu     sync.Mutex
	alerts []string
	over   func(args []string) ([]byte, int, bool) // when set and ok: the host's answer to this call
}

func loadEvictTest(t *testing.T, dir string, count int, evict bool) *evictTest {
	t.Helper()
	return loadEvictTestJ(t, dir, count, evict, false)
}

// loadEvictTestJ is loadEvictTest with vm_reservation_journal as given.
func loadEvictTestJ(t *testing.T, dir string, count int, evict, journal bool) *evictTest {
	t.Helper()
	return loadEvictTestWith(t, dir, count, evict, journal, nil)
}

// loadEvictTestWith is loadEvictTestJ with edit run on the config before it is written.
func loadEvictTestWith(t *testing.T, dir string, count int, evict, journal bool, edit func(*config)) *evictTest {
	t.Helper()
	c := poolConfig(t, dir, count)
	c.VMPoolEvict = evict
	c.VMReservationJournal = journal
	if edit != nil {
		edit(&c)
	}
	et := &evictTest{poolTest: loadPoolTest(t, writeConfig(t, c), dir)}
	base := et.host.answer
	et.host.answer = func(args []string) ([]byte, int, error) {
		et.mu.Lock()
		over := et.over
		et.mu.Unlock()
		if over != nil {
			if out, code, ok := over(args); ok {
				return out, code, nil
			}
		}
		if args[0] == "capacity" {
			return []byte(`{"enforced":false}` + "\n"), 0, nil
		}
		return base(args)
	}
	s := et.b.vms
	s.mu.Lock()
	s.poolEvictWait = 2 * time.Second
	s.alert = func(text string) {
		et.mu.Lock()
		et.alerts = append(et.alerts, text)
		et.mu.Unlock()
	}
	s.mu.Unlock()
	return et
}

// newEvictTest is a fresh evictTest with count ready pool VMs.
func newEvictTest(t *testing.T, count int, evict bool) *evictTest {
	t.Helper()
	return newEvictTestJ(t, count, evict, false)
}

// newEvictTestJ is newEvictTest with vm_reservation_journal as given.
func newEvictTestJ(t *testing.T, count int, evict, journal bool) *evictTest {
	t.Helper()
	et := loadEvictTestJ(t, t.TempDir(), count, evict, journal)
	et.fill(t, count)
	return et
}

// fill runs one keeper pass per VM until n pool VMs are ready, the clock one
// second later after each pass, so created_at orders them.
func (et *evictTest) fill(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		et.pass(t)
		et.now = et.now.Add(time.Second)
	}
	if got := len(et.ready()); got != n {
		t.Fatalf("fill: %d ready pool VMs, want %d", got, n)
	}
}

// setOver sets the host's answer override (nil: none).
func (et *evictTest) setOver(f func(args []string) ([]byte, int, bool)) {
	et.mu.Lock()
	et.over = f
	et.mu.Unlock()
}

// refuse makes the host refuse every call of subcommand cmd, as vm-ctl refuses (exit 1).
func (et *evictTest) refuse(cmd string) {
	et.setOver(func(args []string) ([]byte, int, bool) {
		if args[0] == cmd {
			return []byte(`{"error":{"code":"host_down","message":"no"}}` + "\n"), 1, true
		}
		return nil, 0, false
	})
}

// answerCapacity makes the host answer capacity with doc.
func (et *evictTest) answerCapacity(doc map[string]any) {
	raw, _ := json.Marshal(doc)
	et.setOver(func(args []string) ([]byte, int, bool) {
		if args[0] == "capacity" {
			return append(raw, '\n'), 0, true
		}
		return nil, 0, false
	})
}

// alertsNow is a copy of the OPS-ALERTs raised so far.
func (et *evictTest) alertsNow() []string {
	et.mu.Lock()
	defer et.mu.Unlock()
	return append([]string(nil), et.alerts...)
}

// ready are the ids of the ready pool records, oldest first.
func (et *evictTest) ready() []string {
	s := et.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	var recs []*vmPoolRec
	for _, pr := range s.poolRecs {
		if pr.State == vmPoolReady {
			recs = append(recs, pr)
		}
	}
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].CreatedAt != recs[j].CreatedAt {
			return recs[i].CreatedAt < recs[j].CreatedAt
		}
		return recs[i].VM < recs[j].VM
	})
	ids := make([]string, len(recs))
	for i, r := range recs {
		ids[i] = r.VM
	}
	return ids
}

// holds is a copy of the open holds in memory, by request id.
func (et *evictTest) holds() map[string]vmPoolHold {
	s := et.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]vmPoolHold{}
	for rid, h := range s.poolHolds {
		out[rid] = *h
	}
	return out
}

// diskHolds are the holds in vm-pool-state.json on disk, by request id.
func diskHolds(t *testing.T, dir string) map[string]vmPoolHold {
	t.Helper()
	_, holds, err := readPoolStateDoc(filepath.Join(dir, vmPoolStateFile))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]vmPoolHold{}
	for rid, h := range holds {
		out[rid] = *h
	}
	return out
}

// holdFor is the hold createOn(rid, vcpus, mem) would open, with these victims, at the test clock.
func (et *evictTest) holdFor(t *testing.T, rid string, vcpus, mem int, victims ...string) *vmPoolHold {
	t.Helper()
	key, err := normalizeSSHKey(testED25519Key())
	if err != nil {
		t.Fatal(err)
	}
	now := et.now.Unix()
	return &vmPoolHold{RequestID: rid, RequestHash: vmRequestHash("acct-1", vcpus, mem, 20, key, "vmh-b"), Account: "acct-1",
		Host: "vmh-b", VCPUs: vcpus, MemGiB: mem, DiskGiB: 20, Victims: victims, CreatedAt: now, ExpiresAt: now + vmPoolHoldFor}
}

// openHold puts h in memory and saves vm-pool-state.json.
func (et *evictTest) openHold(t *testing.T, h *vmPoolHold) {
	t.Helper()
	s := et.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	s.poolHolds[h.RequestID] = h
	if err := s.savePoolStateLocked(); err != nil {
		t.Fatal(err)
	}
}

// createOn is a customer create of acct-1 on vmh-b, of this size with 20 GiB
// disk, with request id rid (none when "").
func (et *evictTest) createOn(t *testing.T, rid string, vcpus, mem int) (int, map[string]any) {
	t.Helper()
	body := vmCreateBody(map[string]any{"host": "vmh-b", "vcpus": vcpus, "mem_gib": mem})
	if rid != "" {
		body["request_id"] = rid
	}
	return et.call(t, "operator-key", "POST", "/v1/broker/vms", body)
}

// calls counts the host calls of subcommand cmd for VM id.
func (et *evictTest) calls(cmd, id string) int {
	return len(hostCalls(et.host, cmd, id))
}

// withRequest counts the vms.json records (in memory) that hold request id rid.
func (et *evictTest) withRequest(rid string) int {
	s := et.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.recs {
		if r.RequestID == rid {
			n++
		}
	}
	return n
}

// use is what vmh-b's records hold (hostUseLocked): vCPU, memory, disk and SSH ports.
func (et *evictTest) use() (vcpus, mem, disk, ports int) {
	s := et.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	c, m, d, p := s.hostUseLocked("vmh-b", "")
	for _, used := range p {
		if used {
			ports++
		}
	}
	return c, m, d, ports
}

// checkCap fails when vmh-b's records hold more than the host has, or, once
// every victim of every open hold left vms.json, when the records and the
// holds together do.
func (et *evictTest) checkCap(t *testing.T, label string) {
	t.Helper()
	s := et.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hosts["vmh-b"]
	c, m, d, ports := s.hostUseLocked("vmh-b", "")
	p := 0
	for _, used := range ports {
		if used {
			p++
		}
	}
	if c > h.MaxVCPUs || m > h.MaxMemGiB || d > h.MaxDiskGiB || p > h.PortMax-h.PortMin+1 {
		t.Fatalf("%s: vmh-b records hold vcpus %d mem %d disk %d ports %d: more than the host has", label, c, m, d, p)
	}
	for _, hold := range s.poolHolds {
		for _, v := range hold.Victims {
			if s.recs[v] != nil {
				return // a victim still counts, so records and holds may both count its room for now
			}
		}
	}
	hc, hm, hd, n := s.poolHeldLocked("vmh-b", "")
	if c+hc > h.MaxVCPUs || m+hm > h.MaxMemGiB || d+hd > h.MaxDiskGiB || p+n > h.PortMax-h.PortMin+1 {
		t.Fatalf("%s: vmh-b records plus holds: vcpus %d mem %d disk %d ports %d: more than the host has", label, c+hc, m+hm, d+hd, p+n)
	}
}

// checkOneVMPerRequest fails when two vms.json records hold one request id.
func (et *evictTest) checkOneVMPerRequest(t *testing.T, label string) {
	t.Helper()
	s := et.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]string{}
	for id, r := range s.recs {
		if r.RequestID == "" {
			continue
		}
		if other, dup := seen[r.RequestID]; dup {
			t.Fatalf("%s: request id %s is held by %s and %s", label, r.RequestID, other, id)
		}
		seen[r.RequestID] = id
	}
}

// stateFiles are the files of a state dir by relative path, with their bytes.
func stateFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		out[rel] = raw
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// sameFiles fails unless the state dir holds exactly the files of before, byte for byte.
func sameFiles(t *testing.T, label string, before, after map[string][]byte) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("%s: %d state files, were %d", label, len(after), len(before))
	}
	for name, raw := range before {
		if !bytes.Equal(raw, after[name]) {
			t.Fatalf("%s: %s changed", label, name)
		}
	}
}

// olderPoolStateDecode is how a broker before 15b (main, piece 15a) reads
// vm-pool-state.json: a strict decode of version and vms only.
func olderPoolStateDecode(raw []byte) error {
	var doc struct {
		Version int         `json:"version"`
		VMs     []vmPoolRec `json:"vms"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(&doc)
}

// poolStateRaw is vm-pool-state.json's bytes on disk.
func poolStateRaw(t *testing.T, dir string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, vmPoolStateFile))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ledgerAnswer is an enforced vm-ctl capacity answer for vmh-b with these
// numbers and these VMs, each of 2 vCPU, 4 GiB, 20 GiB and holding compute.
func ledgerAnswer(memTotalMiB, threads, asidCap, commitMemMiB, commitVCPUs, commitASIDs, diskShare int, vms []string) map[string]any {
	list := []any{}
	for _, id := range vms {
		list = append(list, map[string]any{"name": id, "vcpus": 2, "mem_gib": 4, "disk_gib": 20, "active": true, "enabled": true, "holds_compute": true})
	}
	return map[string]any{
		"enforced":          true,
		"host":              map[string]any{"mem_total_mib": memTotalMiB, "threads": threads, "asid_capacity": asidCap},
		"rules":             map[string]any{"guest_overhead_mib": 1024, "host_threads": 4, "mem_reserve_gib": 32},
		"commit":            map[string]any{"mem_mib": commitMemMiB, "vcpus": commitVCPUs, "asids": commitASIDs},
		"vm_share":          map[string]any{"disk_gib": diskShare},
		"vms":               list,
		"unaccounted":       []any{},
		"custom_guest_host": []any{},
	}
}
