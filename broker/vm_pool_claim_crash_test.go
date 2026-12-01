package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// failVMSSaveAfterClaimLine fails the first vms.json save made once a claim line is in vm-pool.jsonl:
// a crash between the history line and the ownership save.
func (ct *claimTest) failVMSSaveAfterClaimLine() {
	s := ct.b.vms
	path := filepath.Join(ct.dir, "vm-pool.jsonl")
	s.mu.Lock()
	defer s.mu.Unlock()
	failed := false
	s.saveHook = func() error {
		raw, err := os.ReadFile(path)
		if err == nil && !failed && bytes.Contains(raw, []byte(`"event":"claim"`)) {
			failed = true
			return errors.New("disk full")
		}
		return nil
	}
}

// recsWithRequest counts the VM records that hold reqID.
func (ct *claimTest) recsWithRequest(reqID string) int {
	ct.b.vms.mu.Lock()
	defer ct.b.vms.mu.Unlock()
	count := 0
	for _, rec := range ct.b.vms.recs {
		if rec.RequestID == reqID {
			count++
		}
	}
	return count
}

// assignStdin are the assign bodies the host got for id, in order.
func (ct *claimTest) assignStdin(id string) []string {
	ct.host.mu.Lock()
	defer ct.host.mu.Unlock()
	var bodies []string
	for i, c := range ct.host.calls {
		if len(c) > 2 && c[1] == "assign" && c[2] == id {
			bodies = append(bodies, ct.host.stdin[i])
		}
	}
	return bodies
}

func TestVMPoolClaimResumesFromSignedAfterACrash(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)

	crashDir := t.TempDir()
	var copyErr error
	copied := false
	ct.assign = func(id string, n int) ([]byte, int, bool) {
		if id == ids[0] && n == 1 && !copied {
			copied = true
			copyErr = copyStateDir(ct.dir, crashDir)
		}
		return nil, 0, false
	}

	st, doc := ct.claim(t, nil)
	if st != 201 {
		t.Fatalf("first claim status = %d, want 201", st)
	}
	if doc["id"] != ids[0] {
		t.Fatalf("first claim id = %v, want %s", doc["id"], ids[0])
	}
	if !copied {
		t.Fatalf("crash copy was not made")
	}
	if copyErr != nil {
		t.Fatalf("copyStateDir error = %v", copyErr)
	}
	first := ct.assignStdin(ids[0])
	if len(first) != 1 {
		t.Fatalf("assign bodies before crash = %d, want 1", len(first))
	}

	re := reloadClaimTest(t, ct.now, crashDir, 2, true)

	pr := re.rec(ids[0])
	if pr == nil {
		t.Fatalf("reloaded rec %s is nil", ids[0])
	}
	if pr.State != vmPoolSigned {
		t.Fatalf("reloaded state = %s, want %s", pr.State, vmPoolSigned)
	}
	if pr.Claim == nil {
		t.Fatalf("reloaded claim is nil")
	}
	if pr.Claim.ProofB64 == "" {
		t.Fatalf("reloaded proof is empty")
	}
	if re.rec(ids[1]).State != vmPoolReady {
		t.Fatalf("second VM state = %s, want %s", re.rec(ids[1]).State, vmPoolReady)
	}
	if claimLines(t, crashDir, ids[0]) != 0 {
		t.Fatalf("claim lines before repeat = %d, want 0", claimLines(t, crashDir, ids[0]))
	}

	st, doc = re.claim(t, nil)
	if st != 201 {
		t.Fatalf("repeat claim status = %d, want 201", st)
	}
	if doc["id"] != ids[0] {
		t.Fatalf("repeat claim id = %v, want %s", doc["id"], ids[0])
	}
	if doc["proof_b64"] != pr.Claim.ProofB64 {
		t.Fatalf("repeat proof = %v, want %s", doc["proof_b64"], pr.Claim.ProofB64)
	}
	if len(re.front.signed()) != 0 {
		t.Fatalf("signatures after repeat = %d, want 0", len(re.front.signed()))
	}
	got := re.assignStdin(ids[0])
	if len(got) != 1 {
		t.Fatalf("assign bodies after repeat = %d, want 1", len(got))
	}
	if got[0] != first[0] {
		t.Fatalf("assign body after repeat differs from before crash")
	}
	if re.rec(ids[0]).State != vmPoolClaimed {
		t.Fatalf("final state = %s, want %s", re.rec(ids[0]).State, vmPoolClaimed)
	}
	if re.vm(ids[0]).Account != "acct-1" {
		t.Fatalf("final account = %s, want acct-1", re.vm(ids[0]).Account)
	}
	if claimLines(t, crashDir, ids[0]) != 1 {
		t.Fatalf("claim lines after repeat = %d, want 1", claimLines(t, crashDir, ids[0]))
	}
	ready := re.ready()
	if len(ready) != 1 {
		t.Fatalf("ready VMs = %d, want 1", len(ready))
	}
	if ready[0] != ids[1] {
		t.Fatalf("ready VM = %s, want %s", ready[0], ids[1])
	}
}

func TestVMPoolClaimCrashBetweenClaimLineAndOwner(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)
	ct.failVMSSaveAfterClaimLine()

	st, doc := ct.claim(t, nil)
	if st != 500 {
		t.Fatalf("claim status = %d, want 500", st)
	}
	if vmErrCode(doc) != "state_not_saved" {
		t.Fatalf("claim error = %s, want state_not_saved", vmErrCode(doc))
	}
	if claimLines(t, ct.dir, ids[0]) != 1 {
		t.Fatalf("claim lines = %d, want 1", claimLines(t, ct.dir, ids[0]))
	}
	if ct.rec(ids[0]).State != vmPoolSigned {
		t.Fatalf("state = %s, want %s", ct.rec(ids[0]).State, vmPoolSigned)
	}
	if ct.vm(ids[0]).Account != "pool:vmh-b" {
		t.Fatalf("account = %s, want pool:vmh-b", ct.vm(ids[0]).Account)
	}
	d := diskVMs(t, ct.dir)[ids[0]]
	if d.Account != "pool:vmh-b" {
		t.Fatalf("disk account = %s, want pool:vmh-b", d.Account)
	}
	if d.RequestID != "" {
		t.Fatalf("disk request id = %s, want empty", d.RequestID)
	}

	st, doc = ct.call(t, "operator-key", "POST", "/v1/broker/vms/"+ids[0]+"/stop", map[string]any{"generation": 1})
	if st != 409 {
		t.Fatalf("stop status = %d, want 409", st)
	}
	if vmErrCode(doc) != "vm_in_pool" {
		t.Fatalf("stop error = %s, want vm_in_pool", vmErrCode(doc))
	}

	crashDir := t.TempDir()
	if err := copyStateDir(ct.dir, crashDir); err != nil {
		t.Fatalf("copyStateDir error = %v", err)
	}
	re := reloadClaimTest(t, ct.now, crashDir, 2, true)

	st, doc = re.claim(t, nil)
	if st != 201 {
		t.Fatalf("repeat claim status = %d, want 201", st)
	}
	if doc["id"] != ids[0] {
		t.Fatalf("repeat claim id = %v, want %s", doc["id"], ids[0])
	}
	if len(re.front.signed()) != 0 {
		t.Fatalf("signatures after repeat = %d, want 0", len(re.front.signed()))
	}
	if len(re.assignStdin(ids[0])) != 0 {
		t.Fatalf("assign bodies after repeat = %d, want 0", len(re.assignStdin(ids[0])))
	}
	if claimLines(t, crashDir, ids[0]) != 1 {
		t.Fatalf("claim lines after repeat = %d, want 1", claimLines(t, crashDir, ids[0]))
	}
	if re.rec(ids[0]).State != vmPoolClaimed {
		t.Fatalf("final state = %s, want %s", re.rec(ids[0]).State, vmPoolClaimed)
	}
	if re.vm(ids[0]).Account != "acct-1" {
		t.Fatalf("final account = %s, want acct-1", re.vm(ids[0]).Account)
	}
	d2 := diskVMs(t, crashDir)[ids[0]]
	if d2.Account != "acct-1" {
		t.Fatalf("final disk account = %s, want acct-1", d2.Account)
	}
	if d2.RequestID != "req-1" {
		t.Fatalf("final disk request id = %s, want req-1", d2.RequestID)
	}
	if re.rec(ids[1]).State != vmPoolReady {
		t.Fatalf("second VM state = %s, want %s", re.rec(ids[1]).State, vmPoolReady)
	}
}

func TestVMPoolClaimSameRequestTwiceTakesOneVM(t *testing.T) {
	ct := newClaimTest(t, 3, true)
	ids := ct.fill(t, 3)

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	defer free() // a failed check must not leave the front handler blocked (the server close would wait for it)
	ct.frontSigns(func(n int) {
		if n == 1 {
			close(entered)
			<-release
		}
	})

	type result struct {
		st  int
		doc map[string]any
	}
	done := make(chan result, 1)
	go func() {
		st, doc := ct.claim(t, nil)
		done <- result{st, doc}
	}()

	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatalf("first claim never reached the front")
	}

	st, doc := ct.claim(t, nil)
	if st != 409 {
		t.Fatalf("second claim status = %d, want 409", st)
	}
	if vmErrCode(doc) != "vm_busy" {
		t.Fatalf("second claim error = %s, want vm_busy", vmErrCode(doc))
	}
	during := ct.ready()
	if len(during) != 2 {
		t.Fatalf("ready during = %d, want 2", len(during))
	}
	if during[0] != ids[1] {
		t.Fatalf("ready[0] during = %s, want %s", during[0], ids[1])
	}
	if during[1] != ids[2] {
		t.Fatalf("ready[1] during = %s, want %s", during[1], ids[2])
	}

	free()
	var first result
	select {
	case first = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("first claim did not end")
	}
	if first.st != 201 {
		t.Fatalf("first claim status = %d, want 201", first.st)
	}
	if first.doc["id"] != ids[0] {
		t.Fatalf("first claim id = %v, want %s", first.doc["id"], ids[0])
	}

	st, doc = ct.claim(t, nil)
	if st != 200 {
		t.Fatalf("third claim status = %d, want 200", st)
	}
	if doc["id"] != ids[0] {
		t.Fatalf("third claim id = %v, want %s", doc["id"], ids[0])
	}
	if doc["proof_b64"] != first.doc["proof_b64"] {
		t.Fatalf("third proof differs from first")
	}
	if doc["proof_sha256"] != first.doc["proof_sha256"] {
		t.Fatalf("third proof sha differs from first")
	}

	after := ct.ready()
	if len(after) != 2 {
		t.Fatalf("ready after = %d, want 2", len(after))
	}
	if after[0] != ids[1] {
		t.Fatalf("ready[0] after = %s, want %s", after[0], ids[1])
	}
	if after[1] != ids[2] {
		t.Fatalf("ready[1] after = %s, want %s", after[1], ids[2])
	}
	if len(ct.front.signed()) != 1 {
		t.Fatalf("signatures = %d, want 1", len(ct.front.signed()))
	}
	if ct.assigns() != 1 {
		t.Fatalf("assigns = %d, want 1", ct.assigns())
	}
	if claimLines(t, ct.dir, ids[0]) != 1 {
		t.Fatalf("claim lines = %d, want 1", claimLines(t, ct.dir, ids[0]))
	}
	if ct.rec(ids[1]).Claim != nil {
		t.Fatalf("second VM has a claim")
	}
	if ct.rec(ids[2]).Claim != nil {
		t.Fatalf("third VM has a claim")
	}
	if ct.recsWithRequest("req-1") != 1 {
		t.Fatalf("records with req-1 = %d, want 1", ct.recsWithRequest("req-1"))
	}
}

func TestVMPoolClaimSignedYieldsToACreate(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)

	var createSt int
	var createDoc map[string]any
	ct.frontSigns(func(n int) {
		if n == 1 {
			createSt, createDoc = ct.createSameRequest(t)
		}
	})

	st, doc := ct.claim(t, nil)
	if st != 409 {
		t.Fatalf("claim status = %d, want 409", st)
	}
	if vmErrCode(doc) != "request_id_in_use" {
		t.Fatalf("claim error = %s, want request_id_in_use", vmErrCode(doc))
	}
	if createSt != 201 {
		t.Fatalf("create status = %d, want 201", createSt)
	}
	created, _ := createDoc["id"].(string)
	if created == "" {
		t.Fatalf("created id is empty")
	}
	if created == ids[0] || created == ids[1] {
		t.Fatalf("created id %s collides with pool VMs", created)
	}

	if ct.rec(ids[0]) == nil {
		t.Fatalf("first VM record is nil")
	}
	if ct.rec(ids[0]).State != vmPoolRetiring {
		t.Fatalf("first VM state = %s, want %s", ct.rec(ids[0]).State, vmPoolRetiring)
	}
	if ct.rec(ids[0]).Reason != "request_taken" {
		t.Fatalf("first VM reason = %s, want request_taken", ct.rec(ids[0]).Reason)
	}
	if claimLines(t, ct.dir, ids[0]) != 0 {
		t.Fatalf("claim lines = %d, want 0", claimLines(t, ct.dir, ids[0]))
	}
	if ct.vm(ids[0]).Account != "pool:vmh-b" {
		t.Fatalf("first VM account = %s, want pool:vmh-b", ct.vm(ids[0]).Account)
	}
	if len(ct.front.signed()) != 1 {
		t.Fatalf("signatures = %d, want 1", len(ct.front.signed()))
	}
	if ct.rec(ids[1]).State != vmPoolReady {
		t.Fatalf("second VM state = %s, want %s", ct.rec(ids[1]).State, vmPoolReady)
	}
	if ct.rec(ids[1]).Claim != nil {
		t.Fatalf("second VM has a claim")
	}

	st, doc = ct.claim(t, nil)
	if st != 200 {
		t.Fatalf("second claim status = %d, want 200", st)
	}
	if doc["id"] != created {
		t.Fatalf("second claim id = %v, want %s", doc["id"], created)
	}
	if ct.recsWithRequest("req-1") != 1 {
		t.Fatalf("records with req-1 = %d, want 1", ct.recsWithRequest("req-1"))
	}

	ct.pass(t)
	ct.pass(t)
	if ct.rec(ids[0]) != nil {
		t.Fatalf("first VM still present after passes")
	}
	if ct.vm(ids[0]) != nil {
		t.Fatalf("first VM record still present after passes")
	}
}

func TestVMPoolKeeperLeavesADisputedHandOverFenced(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)
	ct.failVMSSaveAfterClaimLine()

	st, doc := ct.claim(t, nil)
	if st != 500 {
		t.Fatalf("claim status = %d, want 500", st)
	}
	if vmErrCode(doc) != "state_not_saved" {
		t.Fatalf("claim error = %s, want state_not_saved", vmErrCode(doc))
	}
	if claimLines(t, ct.dir, ids[0]) != 1 {
		t.Fatalf("claim lines = %d, want 1", claimLines(t, ct.dir, ids[0]))
	}
	if ct.rec(ids[0]).State != vmPoolSigned {
		t.Fatalf("state = %s, want %s", ct.rec(ids[0]).State, vmPoolSigned)
	}

	st, doc = ct.createSameRequest(t)
	if st != 201 {
		t.Fatalf("create status = %d, want 201", st)
	}
	created, _ := doc["id"].(string)
	if created == "" {
		t.Fatalf("created id is empty")
	}
	if created == ids[0] {
		t.Fatalf("created id collides with first pool VM")
	}

	ct.pass(t)
	ct.pass(t)

	if ct.rec(ids[0]).State != vmPoolSigned {
		t.Fatalf("first VM state = %s, want %s", ct.rec(ids[0]).State, vmPoolSigned)
	}
	if ct.vm(ids[0]).Account != "pool:vmh-b" {
		t.Fatalf("first VM account = %s, want pool:vmh-b", ct.vm(ids[0]).Account)
	}
	if ct.vm(ids[0]).RequestID != "" {
		t.Fatalf("first VM request id = %s, want empty", ct.vm(ids[0]).RequestID)
	}
	if diskVMs(t, ct.dir)[ids[0]].Account != "pool:vmh-b" {
		t.Fatalf("disk account = %s, want pool:vmh-b", diskVMs(t, ct.dir)[ids[0]].Account)
	}
	if claimLines(t, ct.dir, ids[0]) != 1 {
		t.Fatalf("claim lines = %d, want 1", claimLines(t, ct.dir, ids[0]))
	}
	if len(hostCalls(ct.host, "delete", ids[0])) != 0 {
		t.Fatalf("delete calls = %d, want 0", len(hostCalls(ct.host, "delete", ids[0])))
	}

	st, doc = ct.claim(t, nil)
	if st != 200 {
		t.Fatalf("claim status = %d, want 200", st)
	}
	if doc["id"] != created {
		t.Fatalf("claim id = %v, want %s", doc["id"], created)
	}
	if ct.recsWithRequest("req-1") != 1 {
		t.Fatalf("records with req-1 = %d, want 1", ct.recsWithRequest("req-1"))
	}

	st, doc = ct.call(t, "operator-key", "POST", "/v1/broker/vms/"+ids[0]+"/stop", map[string]any{"generation": 1})
	if st != 409 {
		t.Fatalf("stop status = %d, want 409", st)
	}
	if vmErrCode(doc) != "vm_in_pool" {
		t.Fatalf("stop error = %s, want vm_in_pool", vmErrCode(doc))
	}
}
