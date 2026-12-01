package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// failPoolSave makes the nth vm-pool-state.json save from now on fail (1 = the next one), and only that one.
func (ct *claimTest) failPoolSave(n int) {
	s := ct.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	calls := 0
	s.poolSaveHook = func() error {
		calls++
		if calls == n {
			return errors.New("disk full")
		}
		return nil
	}
}

// assigns is the number of host assign calls for any VM.
func (ct *claimTest) assigns() int {
	ct.host.mu.Lock()
	defer ct.host.mu.Unlock()
	n := 0
	for _, c := range ct.host.calls {
		if c[1] == "assign" {
			n++
		}
	}
	return n
}

func TestVMPoolClaimInFlightHoldsItsRequestID(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)
	ct.failPoolSave(2)

	st, doc := ct.claim(t, nil)
	if st != 500 || vmErrCode(doc) != "state_not_saved" {
		t.Fatalf("claim: st=%d doc=%v", st, doc)
	}
	if ct.rec(ids[0]).State != vmPoolClaiming {
		t.Fatalf("state=%s", ct.rec(ids[0]).State)
	}

	st, doc = ct.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{
		"account": "acct-1", "vcpus": 2, "mem_gib": 4, "disk_gib": 20,
		"ssh_public_key": testED25519Key(), "request_id": "req-1",
	})
	if st != 409 || vmErrCode(doc) != "vm_busy" {
		t.Fatalf("create same req: st=%d doc=%v", st, doc)
	}

	st, doc = ct.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{
		"account": "acct-2", "vcpus": 2, "mem_gib": 4, "disk_gib": 20,
		"ssh_public_key": testED25519Key(), "request_id": "req-1",
	})
	if st != 409 || vmErrCode(doc) != "idempotency_key_reused" {
		t.Fatalf("create other acct: st=%d doc=%v", st, doc)
	}

	st, doc = ct.call(t, "operator-key", "POST", "/v1/broker/vms/"+ids[0]+"/stop", map[string]any{"generation": 1})
	if st != 409 || vmErrCode(doc) != "vm_in_pool" {
		t.Fatalf("stop: st=%d doc=%v", st, doc)
	}

	st, doc = ct.claim(t, map[string]any{"account": "acct-2"})
	if st != 409 || vmErrCode(doc) != "idempotency_key_reused" {
		t.Fatalf("claim other acct: st=%d doc=%v", st, doc)
	}
}

func TestVMPoolClaimResumesFromClaimingWithTheSameRequest(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)
	ct.failPoolSave(2)

	st, doc := ct.claim(t, nil)
	if st != 500 || vmErrCode(doc) != "state_not_saved" {
		t.Fatalf("first claim: st=%d doc=%v", st, doc)
	}
	ct.failPoolSave(0)

	st, doc = ct.claim(t, nil)
	if st != 201 || doc["id"] != ids[0] {
		t.Fatalf("resume claim: st=%d doc=%v", st, doc)
	}

	signed := ct.front.signed()
	if len(signed) != 2 {
		t.Fatalf("signed count=%d", len(signed))
	}
	if len(signed[0]) != len(signed[1]) {
		t.Fatalf("signed maps differ in length")
	}
	for k, v := range signed[0] {
		if signed[1][k] != v {
			t.Fatalf("signed maps differ at %s", k)
		}
	}
	if ct.assigns() != 1 {
		t.Fatalf("assigns=%d", ct.assigns())
	}
	if ct.rec(ids[1]).State != vmPoolReady {
		t.Fatalf("second state=%s", ct.rec(ids[1]).State)
	}
}

func TestVMPoolClaimResumesAfterTheClaimLine(t *testing.T) {
	ct := newClaimTest(t, 1, true)
	id := ct.fill(t, 1)[0]
	ct.failPoolSave(3)

	st, first := ct.claim(t, nil)
	if st != 500 || vmErrCode(first) != "state_not_saved" {
		t.Fatalf("claim: st=%d doc=%v", st, first)
	}
	if claimLines(t, ct.dir, id) != 1 {
		t.Fatalf("claim lines=%d", claimLines(t, ct.dir, id))
	}
	if ct.rec(id).State != vmPoolSigned {
		t.Fatalf("state=%s", ct.rec(id).State)
	}
	if ct.vm(id).Account != "acct-1" {
		t.Fatalf("vm account=%s", ct.vm(id).Account)
	}

	st, doc := ct.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/stop", map[string]any{"generation": 1})
	if st != 409 || vmErrCode(doc) != "vm_in_pool" {
		t.Fatalf("stop: st=%d doc=%v", st, doc)
	}

	ct.failPoolSave(0)
	st, doc = ct.claim(t, nil)
	if st != 201 || doc["id"] != id {
		t.Fatalf("resume: st=%d doc=%v", st, doc)
	}
	if len(ct.front.signed()) != 1 {
		t.Fatalf("signed count=%d", len(ct.front.signed()))
	}
	if ct.assigns() != 1 {
		t.Fatalf("assigns=%d", ct.assigns())
	}
	if claimLines(t, ct.dir, id) != 1 {
		t.Fatalf("claim lines=%d", claimLines(t, ct.dir, id))
	}
	if ct.rec(id).State != vmPoolClaimed {
		t.Fatalf("state=%s", ct.rec(id).State)
	}
}

func TestVMPoolKeeperFinishesAHandOverCutShort(t *testing.T) {
	ct := newClaimTest(t, 1, true)
	id := ct.fill(t, 1)[0]
	ct.failPoolSave(3)

	st, first := ct.claim(t, nil)
	if st != 500 || vmErrCode(first) != "state_not_saved" {
		t.Fatalf("claim: st=%d doc=%v", st, first)
	}
	ct.failPoolSave(0)
	ct.pass(t)

	if ct.rec(id).State != vmPoolClaimed {
		t.Fatalf("state=%s", ct.rec(id).State)
	}
	if claimLines(t, ct.dir, id) != 1 {
		t.Fatalf("claim lines=%d", claimLines(t, ct.dir, id))
	}
	if ct.assigns() != 1 {
		t.Fatalf("assigns=%d", ct.assigns())
	}

	st, doc := ct.claim(t, nil)
	if st != 200 || doc["id"] != id {
		t.Fatalf("replay: st=%d doc=%v", st, doc)
	}
	if doc["proof_b64"] == "" {
		t.Fatalf("proof empty")
	}
}

func TestVMPoolKeeperAbandonsAStaleClaim(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)
	ct.failPoolSave(2)

	st, doc := ct.claim(t, nil)
	if st != 500 || vmErrCode(doc) != "state_not_saved" {
		t.Fatalf("claim: st=%d doc=%v", st, doc)
	}
	ct.failPoolSave(0)

	ct.now = ct.now.Add(30 * time.Second)
	ct.pass(t)
	if ct.rec(ids[0]).State != vmPoolClaiming {
		t.Fatalf("state=%s", ct.rec(ids[0]).State)
	}

	ct.now = ct.now.Add(31 * time.Second)
	ct.pass(t)
	rec := ct.rec(ids[0])
	if rec != nil && (rec.State != vmPoolRetiring || rec.Reason != "claim_abandoned") {
		t.Fatalf("rec=%+v", rec)
	}

	st, doc = ct.claim(t, map[string]any{"paid_through": ct.now.Unix() + 3600})
	if st != 201 || doc["id"] != ids[1] {
		t.Fatalf("fresh claim: st=%d doc=%v", st, doc)
	}
}

func TestVMPoolKeeperRefillsAndLetsGoOfAClaimedVM(t *testing.T) {
	ct := newClaimTest(t, 1, true)
	id := ct.fill(t, 1)[0]

	st, doc := ct.claim(t, nil)
	if st != 201 {
		t.Fatalf("claim: st=%d doc=%v", st, doc)
	}

	ready := false
	for i := 0; i < 4; i++ {
		ct.now = ct.now.Add(time.Second)
		ct.pass(t)
		if len(ct.ready()) == 1 {
			ready = true
			break
		}
	}
	if !ready {
		t.Fatalf("never refilled")
	}
	if ct.ready()[0] == id {
		t.Fatalf("refilled with same id")
	}
	if ct.rec(id).State != vmPoolClaimed {
		t.Fatalf("state=%s", ct.rec(id).State)
	}

	n := len(hostCalls(ct.host, "authorize", id))
	ct.now = time.Unix(ct.now.Unix()+3600-200, 0)
	ct.pass(t)
	if len(hostCalls(ct.host, "authorize", id)) != n {
		t.Fatalf("renewed claimed vm")
	}

	st, doc = ct.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id})
	if st != 200 {
		t.Fatalf("delete: st=%d doc=%v", st, doc)
	}
	ct.pass(t)
	if ct.rec(id) != nil {
		t.Fatalf("rec not nil")
	}
}

func TestVMPoolStateFileClaimRules(t *testing.T) {
	claim := vmPoolClaim{
		Account: "acct-1", RequestID: "req-1", RequestHash: strings.Repeat("a", 64),
		PaidThrough: 1800003600, AssignmentID: strings.Repeat("b", 32),
		AuthorizedKeys: "ssh-ed25519 AAAA\n", StartedAt: 1800000000,
	}
	signed := claim
	signed.ProofB64 = base64.StdEncoding.EncodeToString([]byte("{}"))
	signed.AssignmentSHA = strings.Repeat("c", 64)
	base := vmPoolRec{
		VM: "vm-0123456789ab", Host: "vmh-b", SlotID: "slot-0123456789ab",
		CreatedAt: 1800000000, ReadyAt: 1800000010, LaunchID: "launch-1",
	}

	writeAndLoad := func(r vmPoolRec) (map[string]*vmPoolRec, error) {
		dir := t.TempDir()
		path := filepath.Join(dir, "vm-pool-state.json")
		data, err := json.Marshal(vmPoolStateDoc{Version: 1, VMs: []vmPoolRec{r}})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if werr := os.WriteFile(path, data, 0644); werr != nil {
			t.Fatalf("write: %v", werr)
		}
		return readPoolStateFile(path)
	}

	mustLoad := func(r vmPoolRec) {
		recs, err := writeAndLoad(r)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if len(recs) != 1 {
			t.Fatalf("recs=%d", len(recs))
		}
	}

	mustRefuse := func(r vmPoolRec) {
		_, err := writeAndLoad(r)
		if err == nil {
			t.Fatalf("accepted invalid rec: %+v", r)
		}
	}

	claiming := base
	claiming.State = vmPoolClaiming
	claiming.Claim = &claim
	mustLoad(claiming)

	signedRec := base
	signedRec.State = vmPoolSigned
	signedRec.Claim = &signed
	mustLoad(signedRec)

	claimedRec := base
	claimedRec.State = vmPoolClaimed
	claimedRec.Claim = &signed
	mustLoad(claimedRec)

	retiring := base
	retiring.State = vmPoolRetiring
	retiring.Reason = "not_waiting"
	retiring.Claim = &claim
	mustLoad(retiring)

	readyWithClaim := base
	readyWithClaim.State = vmPoolReady
	readyWithClaim.Claim = &claim
	mustRefuse(readyWithClaim)

	claimingNil := base
	claimingNil.State = vmPoolClaiming
	mustRefuse(claimingNil)

	signedNoProof := base
	signedNoProof.State = vmPoolSigned
	signedNoProof.Claim = &claim
	mustRefuse(signedNoProof)

	claimedNoProof := base
	claimedNoProof.State = vmPoolClaimed
	claimedNoProof.Claim = &claim
	mustRefuse(claimedNoProof)

	poolAccount := base
	poolAccount.State = vmPoolClaiming
	badClaim := claim
	badClaim.Account = "pool:vmh-b"
	poolAccount.Claim = &badClaim
	mustRefuse(poolAccount)

	badAssign := base
	badAssign.State = vmPoolClaiming
	badClaim2 := claim
	badClaim2.AssignmentID = "xyz"
	badAssign.Claim = &badClaim2
	mustRefuse(badAssign)

	noReady := base
	noReady.State = vmPoolClaiming
	noReady.ReadyAt = 0
	noReady.Claim = &claim
	mustRefuse(noReady)
}
