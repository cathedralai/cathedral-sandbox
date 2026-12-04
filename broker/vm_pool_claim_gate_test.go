package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// copyStateDir copies the state dir as a crash at this moment leaves it on disk.
func copyStateDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), raw, 0o600)
	})
}

// reloadClaimTest is a fresh broker on dir at clock now: a restart.
func reloadClaimTest(t *testing.T, now time.Time, dir string, count int, claims bool) *claimTest {
	t.Helper()
	c := poolConfig(t, dir, count)
	c.VMPoolClaims = claims
	re := loadClaimTest(t, writeConfig(t, c), dir)
	re.now = now
	return re
}

// vmRecordKeys are the keys of a vms.json record on main before the claim: what an older broker reads.
var vmRecordKeys = map[string]bool{
	"id":                    true,
	"account":               true,
	"host":                  true,
	"ssh_port":              true,
	"vcpus":                 true,
	"mem_gib":               true,
	"disk_gib":              true,
	"generation":            true,
	"authorized_generation": true,
	"paid_through":          true,
	"desired_state":         true,
	"created_at":            true,
	"stopped_at":            true,
	"legacy_stopped_at":     true,
	"ran":                   true,
	"last_error":            true,
	"request_id":            true,
	"request_hash":          true,
}

// vmsFileOldShape: no claim state reaches vms.json; an older broker's loader reads it unchanged.
func vmsFileOldShape(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "vms.json"))
	if err != nil {
		return err
	}
	var doc vmsFileDoc
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if derr := dec.Decode(&doc); derr != nil {
		return fmt.Errorf("vms.json does not decode as vmsFileDoc: %w", derr)
	}
	var shape struct {
		VMs []map[string]json.RawMessage `json:"vms"`
	}
	if uerr := json.Unmarshal(raw, &shape); uerr != nil {
		return uerr
	}
	for _, vm := range shape.VMs {
		for k := range vm {
			if !vmRecordKeys[k] {
				return fmt.Errorf("vms.json record carries key %q", k)
			}
		}
	}
	return nil
}

// createSameRequest is a plain create with the claim body's account, size, key and request id.
func (ct *claimTest) createSameRequest(t *testing.T) (int, map[string]any) {
	t.Helper()
	return ct.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{
		"account":        "acct-1",
		"vcpus":          2,
		"mem_gib":        4,
		"disk_gib":       20,
		"ssh_public_key": testED25519Key(),
		"request_id":     "req-1",
	})
}

// frontSigns makes the fake front sign as usual and call hook first (n counts sign requests from 1).
func (ct *claimTest) frontSigns(hook func(n int)) {
	n := 0
	ct.front.assignAnswer = func(req map[string]string) (int, []byte) {
		n++
		hook(n)
		proof := claimProof(req)
		raw, _ := json.Marshal(map[string]string{
			"proof_b64":    base64.StdEncoding.EncodeToString(proof),
			"proof_sha256": sha(string(proof)),
		})
		return 200, raw
	}
}

func TestVMPoolClaimOffLeavesClaimRecordsAlone(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)

	ct.failPoolSave(2)
	st, doc := ct.claim(t, nil)
	if st != 500 || vmErrCode(doc) != "state_not_saved" {
		t.Fatalf("claim with save fail 2: got %d %v", st, doc)
	}

	ct.failPoolSave(3)
	st, doc = ct.claim(t, map[string]any{"request_id": "req-2"})
	if st != 500 || vmErrCode(doc) != "state_not_saved" {
		t.Fatalf("claim with save fail 3: got %d %v", st, doc)
	}

	ct.failPoolSave(0)
	if ct.rec(ids[0]).State != vmPoolClaiming || ct.rec(ids[1]).State != vmPoolSigned || claimLines(t, ct.dir, ids[1]) != 1 {
		t.Fatalf("after failed claims: rec0=%v rec1=%v lines1=%d", ct.rec(ids[0]).State, ct.rec(ids[1]).State, claimLines(t, ct.dir, ids[1]))
	}

	poolRaw, err := os.ReadFile(filepath.Join(ct.dir, "vm-pool-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	vmsRaw, err := os.ReadFile(filepath.Join(ct.dir, "vms.json"))
	if err != nil {
		t.Fatal(err)
	}
	linesRaw, err := os.ReadFile(filepath.Join(ct.dir, "vm-pool.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	off := reloadClaimTest(t, ct.now.Add(5*time.Minute), ct.dir, 2, false)
	off.pass(t)
	off.pass(t)

	if r0, r1 := off.rec(ids[0]), off.rec(ids[1]); r0 == nil || r1 == nil || r0.State != vmPoolClaiming || r1.State != vmPoolSigned {
		t.Fatalf("after restart with claims off: rec0=%+v rec1=%+v", r0, r1)
	}

	poolRaw2, err := os.ReadFile(filepath.Join(off.dir, "vm-pool-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	vmsRaw2, err := os.ReadFile(filepath.Join(off.dir, "vms.json"))
	if err != nil {
		t.Fatal(err)
	}
	linesRaw2, err := os.ReadFile(filepath.Join(off.dir, "vm-pool.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(poolRaw, poolRaw2) {
		t.Fatal("vm-pool-state.json changed")
	}
	if !bytes.Equal(vmsRaw, vmsRaw2) {
		t.Fatal("vms.json changed")
	}
	if !bytes.Equal(linesRaw, linesRaw2) {
		t.Fatal("vm-pool.jsonl changed")
	}

	if len(off.front.signed()) != 0 {
		t.Fatalf("front signed %d requests", len(off.front.signed()))
	}
	if len(hostCalls(off.host, "assign", ids[0])) != 0 || len(hostCalls(off.host, "assign", ids[1])) != 0 {
		t.Fatal("assign calls happened")
	}
	if len(hostCalls(off.host, "delete", ids[0])) != 0 || len(hostCalls(off.host, "delete", ids[1])) != 0 {
		t.Fatal("delete calls happened")
	}

	st, doc = off.claim(t, nil)
	if st != 404 || vmErrCode(doc) != "vm_not_found" {
		t.Fatalf("claim with claims off: got %d %v", st, doc)
	}
	if off.rec(ids[0]).State != vmPoolClaiming {
		t.Fatalf("rec0 state changed to %v", off.rec(ids[0]).State)
	}
}

func TestVMPoolClaimKeepsVMsFileInTheOldShape(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)
	if err := vmsFileOldShape(ct.dir); err != nil {
		t.Fatalf("before claim: %v", err)
	}

	var atClaiming, atSigned error
	sawClaiming, sawSigned := false, false

	ct.frontSigns(func(n int) {
		if n == 1 {
			sawClaiming = true
			atClaiming = vmsFileOldShape(ct.dir)
		}
	})

	ct.assign = func(id string, n int) ([]byte, int, bool) {
		if id == ids[0] && n == 1 {
			sawSigned = true
			atSigned = vmsFileOldShape(ct.dir)
		}
		return nil, 0, false
	}

	st, doc := ct.claim(t, nil)
	if st != 201 || doc["id"] != ids[0] {
		t.Fatalf("claim: got %d %v", st, doc)
	}

	if !sawClaiming || !sawSigned {
		t.Fatalf("hooks not seen: claiming=%v signed=%v", sawClaiming, sawSigned)
	}
	if atClaiming != nil {
		t.Fatalf("at claiming: %v", atClaiming)
	}
	if atSigned != nil {
		t.Fatalf("at signed: %v", atSigned)
	}

	if err := vmsFileOldShape(ct.dir); err != nil {
		t.Fatalf("after claim: %v", err)
	}

	pool, perr := readPoolStateFile(filepath.Join(ct.dir, "vm-pool-state.json"))
	if perr != nil {
		t.Fatal(perr)
	}
	if pool[ids[0]] == nil || pool[ids[0]].State != vmPoolClaimed || pool[ids[0]].Claim == nil || pool[ids[0]].Claim.ProofB64 != doc["proof_b64"] {
		t.Fatalf("pool record wrong: %+v", pool[ids[0]])
	}

	ct.assign = func(id string, n int) ([]byte, int, bool) {
		return refusal("assignment_refused"), 3, true
	}
	st, doc = ct.claim(t, map[string]any{"request_id": "req-2"})
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("second claim: got %d %v", st, doc)
	}
	if ct.rec(ids[1]) == nil || ct.rec(ids[1]).State != vmPoolRetiring {
		t.Fatalf("rec1: %+v", ct.rec(ids[1]))
	}
	if err := vmsFileOldShape(ct.dir); err != nil {
		t.Fatalf("after retiring: %v", err)
	}
}

func TestVMPoolClaimRetiresARefusedVMBeforeTheNextPick(t *testing.T) {
	ct := newClaimTest(t, 3, true)
	ids := ct.fill(t, 3)

	ct.assign = func(id string, n int) ([]byte, int, bool) {
		if id == ids[0] {
			return refusal("assignment_refused"), 3, true
		}
		return nil, 0, false
	}

	seen := false
	var memState, diskState string
	var diskErr error
	readyAtPick := true

	s := ct.b.vms
	s.mu.Lock()
	s.poolSaveHook = func() error {
		if pr := s.poolRecs[ids[1]]; pr != nil && pr.State == vmPoolClaiming && !seen {
			seen = true
			memState = string(s.poolRecs[ids[0]].State)
			readyAtPick = s.poolRecs[ids[0]].State == vmPoolReady
			disk, rerr := readPoolStateFile(filepath.Join(ct.dir, "vm-pool-state.json"))
			diskErr = rerr
			if rerr == nil && disk[ids[0]] != nil {
				diskState = string(disk[ids[0]].State)
			}
		}
		return nil
	}
	s.mu.Unlock()

	st, doc := ct.claim(t, nil)
	if st != 201 || doc["id"] != ids[1] {
		t.Fatalf("claim: got %d %v", st, doc)
	}

	if !seen {
		t.Fatal("hook not seen")
	}
	if diskErr != nil {
		t.Fatalf("disk read: %v", diskErr)
	}
	if memState != vmPoolRetiring {
		t.Fatalf("mem state: %q", memState)
	}
	if diskState != vmPoolRetiring {
		t.Fatalf("disk state: %q", diskState)
	}
	if readyAtPick {
		t.Fatal("first VM still ready at pick")
	}

	if ct.rec(ids[0]).Reason != "assign_refused" {
		t.Fatalf("reason: %q", ct.rec(ids[0]).Reason)
	}
	if len(hostCalls(ct.host, "assign", ids[0])) != 1 {
		t.Fatalf("assign calls for ids[0]: %d", len(hostCalls(ct.host, "assign", ids[0])))
	}
	if ct.rec(ids[2]).State != vmPoolReady {
		t.Fatalf("third VM state: %v", ct.rec(ids[2]).State)
	}
}

func TestVMPoolClaimYieldsToACreateWithItsRequestID(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)

	ct.failPoolSave(2)
	st, doc := ct.claim(t, nil)
	if st != 500 || vmErrCode(doc) != "state_not_saved" {
		t.Fatalf("claim with save fail: got %d %v", st, doc)
	}
	ct.failPoolSave(0)
	if ct.rec(ids[0]).State != vmPoolClaiming {
		t.Fatalf("rec0: %v", ct.rec(ids[0]).State)
	}

	st, doc = ct.createSameRequest(t)
	if st != 201 {
		t.Fatalf("create: got %d %v", st, doc)
	}
	created, _ := doc["id"].(string)
	if created == "" || created == ids[0] || created == ids[1] {
		t.Fatalf("created id: %q", created)
	}

	// The VM that holds the request id wins: the repeat answers the create's VM.
	st, doc = ct.claim(t, nil)
	if st != 200 || doc["id"] != created {
		t.Fatalf("claim after create: got %d %v, want 200 %s", st, doc, created)
	}
	// The cut-short claim hands nothing over and spends nothing more.
	if pr := ct.rec(ids[0]); pr == nil || pr.State != vmPoolClaiming || pr.Claim == nil {
		t.Fatalf("rec0 after create: %+v", pr)
	}
	if len(ct.front.signed()) != 1 || len(hostCalls(ct.host, "assign", ids[0])) != 0 || claimLines(t, ct.dir, ids[0]) != 0 {
		t.Fatalf("rec0 spent more: signed %d assigns %d claim lines %d", len(ct.front.signed()),
			len(hostCalls(ct.host, "assign", ids[0])), claimLines(t, ct.dir, ids[0]))
	}
	if ct.vm(ids[0]).Account != "pool:vmh-b" || ct.rec(ids[1]).State != vmPoolReady {
		t.Fatalf("rec0 account %q, rec1 %v", ct.vm(ids[0]).Account, ct.rec(ids[1]).State)
	}
	// Then the keeper lets it go.
	ct.now = ct.now.Add(61 * time.Second)
	ct.pass(t)
	if pr := ct.rec(ids[0]); pr != nil && (pr.State != vmPoolRetiring || pr.Reason != "claim_abandoned") {
		t.Fatalf("rec0 after the stale window: %+v", pr)
	}

	ct.b.vms.mu.Lock()
	count := 0
	for _, r := range ct.b.vms.recs {
		if r.RequestID == "req-1" {
			count++
		}
	}
	ct.b.vms.mu.Unlock()
	if count != 1 {
		t.Fatalf("vms with req-1: %d", count)
	}

	st, doc = ct.claim(t, map[string]any{"account": "acct-2"})
	if st != 409 || vmErrCode(doc) != "idempotency_key_reused" {
		t.Fatalf("claim with acct-2: got %d %v", st, doc)
	}
}
