package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// poolFront is a fake front for POST /room/vm-slot-key: one key per slot id.
type poolFront struct {
	mu     sync.Mutex
	slots  []string                          // slot ids asked, in order
	answer func(slotID string) (int, []byte) // nil: a good answer
	// POST /room/vm-assign (vm_pool_claim_test.go): requests in order, and an answer override.
	assigns      []map[string]string
	assignAnswer func(req map[string]string) (int, []byte)
}

func (f *poolFront) key(slotID string) string { return sha("slot key " + slotID) }

func (f *poolFront) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" && r.URL.Path == "/room/vm-assign" && r.Header.Get("Authorization") == "Bearer front-key" {
		f.serveAssign(w, r)
		return
	}
	var req struct {
		SlotID string `json:"slot_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if r.Method != "POST" || r.URL.Path != "/room/vm-slot-key" || r.Header.Get("Authorization") != "Bearer front-key" {
		w.WriteHeader(401)
		return
	}
	f.mu.Lock()
	f.slots = append(f.slots, req.SlotID)
	ans := f.answer
	f.mu.Unlock()
	if ans != nil {
		st, body := ans(req.SlotID)
		w.WriteHeader(st)
		_, _ = w.Write(body)
		return
	}
	k := f.key(req.SlotID)
	_ = json.NewEncoder(w).Encode(map[string]any{"public_key": k, "slot_key_statement": map[string]any{
		"assignment_public_key": k, "slot_id": req.SlotID, "hotel": "front", "signature_b64": "c2ln"}})
}

func (f *poolFront) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.slots...)
}

// poolWaiting is vm-ctl status of a pool VM that booted and waits for its assignment.
func poolWaiting(id string) map[string]any {
	return map[string]any{"name": id, "vm_id": id, "state": "running", "generation": 1, "vm_state": "waiting",
		"ssh": map[string]any{"banner": true, "launch_id": "launch-1", "checked_at": 1800000000, "max_age_s": 10}}
}

// poolHost answers status from status(id) and every other subcommand like vm-ctl (fakeVMHost defaults).
func poolHost(status func(id string) map[string]any) func(args []string) ([]byte, int, error) {
	return func(args []string) ([]byte, int, error) {
		if args[0] == "status" {
			raw, _ := json.Marshal(status(args[1]))
			return append(raw, '\n'), 0, nil
		}
		return (&fakeVMHost{}).Run(context.Background(), vmHostConfig{}, nil, args...)
	}
}

type poolTest struct {
	*vmTestBroker
	front *poolFront
	dir   string
}

// poolConfig is vmConfig with one vm_pool entry: count VMs of 2 vCPU, 4 GiB, 20 GiB on vmh-b.
func poolConfig(t *testing.T, dir string, count int) config {
	t.Helper()
	c := vmConfig(t, true, dir)
	c.VMPool = []vmPoolTarget{{Host: "vmh-b", VCPUs: 2, MemGiB: 4, DiskGiB: 20, Count: count}}
	c.VMPoolFront = "front"
	return c
}

func newPoolTest(t *testing.T, count int) *poolTest {
	t.Helper()
	dir := t.TempDir()
	return loadPoolTest(t, writeConfig(t, poolConfig(t, dir, count)), dir)
}

// loadPoolTest loads (or reloads, on the same state dir) a broker with the fake front and a host whose VMs boot to waiting.
func loadPoolTest(t *testing.T, cfg, dir string) *poolTest {
	t.Helper()
	tb := loadVMTestBroker(t, cfg)
	f := &poolFront{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	if err := tb.b.addHotel(newHotel(hotelConfig{ID: "front", Name: "front", API: srv.URL, Health: srv.URL, Concurrency: 4}, "front-key")); err != nil {
		t.Fatal(err)
	}
	tb.host.answer = poolHost(poolWaiting)
	tb.b.vms.poolPoll, tb.b.vms.poolPolls = time.Millisecond, 3
	return &poolTest{vmTestBroker: tb, front: f, dir: dir}
}

// pass runs one keeper pass and waits for every call it started.
func (pt *poolTest) pass(t *testing.T) {
	t.Helper()
	pt.b.vmPoolTick(context.Background()).Wait()
}

// rec is a copy of the pool record of id, or nil.
func (pt *poolTest) rec(id string) *vmPoolRec {
	s := pt.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.poolRecs[id]; r != nil {
		c := *r
		return &c
	}
	return nil
}

// only is the id of the one pool record; it fails unless there is exactly one.
func (pt *poolTest) only(t *testing.T) string {
	t.Helper()
	s := pt.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.poolRecs) != 1 {
		t.Fatalf("want one pool record, have %d", len(s.poolRecs))
	}
	for id := range s.poolRecs {
		return id
	}
	return ""
}

// vm is a copy of the vms.json record of id, or nil.
func (pt *poolTest) vm(id string) *vmRecord {
	s := pt.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.recs[id]; r != nil {
		c := *r
		return &c
	}
	return nil
}

// hostCalls are the calls of subcommand cmd for VM id, each without the host id.
func hostCalls(f *fakeVMHost, cmd, id string) [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]string
	for _, c := range f.calls {
		if len(c) > 2 && c[1] == cmd && c[2] == id {
			out = append(out, c[1:])
		}
	}
	return out
}

// poolLines are vm-pool.jsonl's lines for VM id (all VMs when id is ""), or nil when the file does not exist.
func poolLines(t *testing.T, dir, id string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "vm-pool.jsonl"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var l map[string]any
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			t.Fatalf("vm-pool.jsonl line %q: %v", line, err)
		}
		if id == "" || l["vm"] == id {
			out = append(out, l)
		}
	}
	return out
}

// diskPool is vm-pool-state.json as on disk, by VM id; nil when the file does not exist.
func diskPool(t *testing.T, dir string) map[string]vmPoolRec {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "vm-pool-state.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		VMs []vmPoolRec `json:"vms"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]vmPoolRec{}
	for _, r := range doc.VMs {
		out[r.VM] = r
	}
	return out
}

// diskVMs is vms.json as on disk, by VM id.
func diskVMs(t *testing.T, dir string) map[string]vmRecord {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "vms.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		VMs []vmRecord `json:"vms"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]vmRecord{}
	for _, r := range doc.VMs {
		out[r.ID] = r
	}
	return out
}

func TestVMPoolConfigValidation(t *testing.T) {
	dir := t.TempDir()
	good := poolConfig(t, dir, 2)
	if _, err := loadBroker(writeConfig(t, good)); err != nil {
		t.Fatalf("good config failed to load: %v", err)
	}

	cases := []struct {
		name string
		mod  func(*config)
		want string
	}{
		{"vms disabled", func(c *config) { c.VMsEnabled = false }, "vm_pool needs vms_enabled"},
		{"reservation journal", func(c *config) { c.VMReservationJournal = true }, "refused while vm_reservation_journal is on"},
		{"no front", func(c *config) { c.VMPoolFront = "" }, "vm_pool needs vm_pool_front"},
		{"bad front", func(c *config) { c.VMPoolFront = "a.b" }, "vm_pool needs vm_pool_front"},
		{"bad host", func(c *config) { c.VMPool[0].Host = "vmh-x" }, "is not a sealed VM host"},
		{"host not sealed", func(c *config) { c.VMHosts[1].SNPVMRuntime = false }, "is not a sealed VM host"},
		{"zero vcpus", func(c *config) { c.VMPool[0].VCPUs = 0 }, "need vcpus"},
		{"small disk", func(c *config) { c.VMPool[0].DiskGiB = 5 }, "need vcpus"},
		{"count too high", func(c *config) { c.VMPool[0].Count = 17 }, "count must be 0 to 16"},
		{"negative count", func(c *config) { c.VMPool[0].Count = -1 }, "count must be 0 to 16"},
		{"duplicate entry", func(c *config) {
			c.VMPool = append(c.VMPool, c.VMPool[0])
			c.VMPool[1].Count = 5
		}, "a second entry for the same host and shape"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := good
			c.VMPool = append([]vmPoolTarget(nil), good.VMPool...)
			c.VMHosts = append([]vmHostConfig(nil), good.VMHosts...)
			tc.mod(&c)
			mustNotLoad(t, c, tc.want)
		})
	}

	noPool := vmConfig(t, false, dir)
	if _, err := loadBroker(writeConfig(t, noPool)); err != nil {
		t.Fatalf("config with no pool and vms disabled failed to load: %v", err)
	}
}

func TestVMPoolOffChangesNothing(t *testing.T) {
	tb := newVMTestBroker(t, true)
	dir := tb.b.cfg.StateDir
	if tb.b.vms.poolOn() {
		t.Fatal("poolOn() is true when vm_pool is empty")
	}
	id := tb.create(t, nil)["id"].(string)
	if st, _ := tb.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/authorize", map[string]any{"paid_through": tb.now.Unix() + 3600, "generation": 1}); st != 200 {
		t.Fatalf("authorize status %d", st)
	}
	if st, _ := tb.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/start", map[string]any{}); st != 200 {
		t.Fatalf("start status %d", st)
	}
	if st, _ := tb.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/stop", map[string]any{"generation": 1}); st != 200 {
		t.Fatalf("stop status %d", st)
	}
	if st, _ := tb.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id}); st != 200 {
		t.Fatalf("delete status %d", st)
	}
	n := tb.host.count()
	tb.b.vmPoolTick(context.Background()).Wait()
	if got := tb.host.count(); got != n {
		t.Fatalf("host calls changed from %d to %d", n, got)
	}
	for _, name := range []string{"vm-pool-state.json", "vm-pool.jsonl"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s exists when pool is off", name)
		}
	}
}

func TestVMPoolStateFileUnreadableFencesPoolAccounts(t *testing.T) {
	dir := t.TempDir()
	tb := loadVMTestBroker(t, writeConfig(t, vmConfig(t, true, dir)))
	poolID := tb.create(t, map[string]any{"account": "pool:vmh-b"})["id"].(string)
	custID := tb.create(t, nil)["id"].(string)
	if err := os.WriteFile(filepath.Join(dir, "vm-pool-state.json"), []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	pt := loadPoolTest(t, writeConfig(t, poolConfig(t, dir, 1)), dir)
	if pt.b.vms.poolRecsErr == nil {
		t.Fatal("poolRecsErr is nil with unreadable state file")
	}
	n := pt.host.count()
	pt.pass(t)
	if got := pt.host.count(); got != n {
		t.Fatalf("host calls changed from %d to %d", n, got)
	}
	if len(pt.front.asked()) != 0 {
		t.Fatalf("front asked %d times", len(pt.front.asked()))
	}
	raw, err := os.ReadFile(filepath.Join(dir, "vm-pool-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "{bad" {
		t.Fatalf("state file changed to %q", raw)
	}
	if st, doc := pt.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+poolID, map[string]any{"confirm": poolID}); st != 409 || vmErrCode(doc) != "vm_in_pool" {
		t.Fatalf("pool VM delete status %d code %q", st, vmErrCode(doc))
	}
	if st, _ := pt.call(t, "operator-key", "GET", "/v1/broker/vms/"+poolID, nil); st != 200 {
		t.Fatalf("pool VM get status %d", st)
	}
	if st, _ := pt.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+custID, map[string]any{"confirm": custID}); st != 200 {
		t.Fatalf("customer VM delete status %d", st)
	}
}
