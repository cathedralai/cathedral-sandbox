package main

import (
	"encoding/base64"
	"encoding/json"
	"strconv"
	"testing"
)

// claimLines are the claim lines of id in vm-pool.jsonl.
func claimLines(t *testing.T, dir, id string) int {
	t.Helper()
	n := 0
	for _, l := range poolLines(t, dir, id) {
		if l["event"] == "claim" {
			n++
		}
	}
	return n
}

// refusal is a vm-ctl refusal line.
func refusal(code string) []byte { return []byte(`{"error":"` + code + `","detail":"test"}` + "\n") }

func TestVMPoolClaimNotWaitingSpendsNoSignature(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)
	ct.status = func(id string) map[string]any {
		d := claimWaiting(id)
		if id == ids[0] {
			d["vm_state"] = "running"
		}
		return d
	}
	st, doc := ct.claim(t, nil)
	if st != 201 {
		t.Fatalf("claim status = %d, want 201", st)
	}
	if doc["id"] != ids[1] {
		t.Fatalf("claim id = %v, want %s", doc["id"], ids[1])
	}
	rec := ct.rec(ids[0])
	if rec == nil || rec.State != vmPoolRetiring || rec.Reason != "not_waiting" {
		t.Fatalf("rec[0] = %+v, want retiring not_waiting", rec)
	}
	signed := ct.front.signed()
	if len(signed) != 1 {
		t.Fatalf("signed count = %d, want 1", len(signed))
	}
	dec, err := base64.StdEncoding.DecodeString(signed[0]["identity_b64"])
	if err != nil || string(dec) != claimIdentity(ids[1]) {
		t.Fatalf("signed identity = %q, err %v; want %q", dec, err, claimIdentity(ids[1]))
	}
	if len(hostCalls(ct.host, "assign", ids[0])) != 0 {
		t.Fatalf("assign calls for ids[0] = %d, want 0", len(hostCalls(ct.host, "assign", ids[0])))
	}
}

func TestVMPoolClaimSlowAckRetriesTheSameVMOnce(t *testing.T) {
	ct := newClaimTest(t, 1, true)
	id := ct.fill(t, 1)[0]
	ct.assign = func(vm string, n int) ([]byte, int, bool) {
		if n == 1 {
			return refusal("ack_timeout"), 1, true
		}
		return nil, 0, false
	}
	st, doc := ct.claim(t, nil)
	if st != 201 {
		t.Fatalf("claim status = %d, want 201", st)
	}
	if doc["id"] != id {
		t.Fatalf("claim id = %v, want %s", doc["id"], id)
	}
	ct.host.mu.Lock()
	var stdins []string
	assignCount := 0
	for i, c := range ct.host.calls {
		if len(c) > 1 && c[1] == "assign" && c[2] == id {
			assignCount++
			stdins = append(stdins, ct.host.stdin[i])
		}
	}
	ct.host.mu.Unlock()
	if assignCount != 2 {
		t.Fatalf("assign count = %d, want 2", assignCount)
	}
	if stdins[0] != stdins[1] {
		t.Fatalf("stdin differs between retries: %q vs %q", stdins[0], stdins[1])
	}
	if len(ct.front.signed()) != 1 {
		t.Fatalf("signed count = %d, want 1", len(ct.front.signed()))
	}
}

func TestVMPoolClaimRefusedAckRetiresAndTriesOneMore(t *testing.T) {
	ct := newClaimTest(t, 3, true)
	ids := ct.fill(t, 3)
	ct.assign = func(vm string, n int) ([]byte, int, bool) {
		return refusal("assignment_refused"), 3, true
	}
	st, doc := ct.claim(t, nil)
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("claim = %d %v, want 409 pool_empty", st, doc)
	}
	for _, i := range []int{0, 1} {
		rec := ct.rec(ids[i])
		if rec == nil || rec.State != vmPoolRetiring || rec.Reason != "assign_refused" {
			t.Fatalf("rec[%d] = %+v, want retiring assign_refused", i, rec)
		}
	}
	rec2 := ct.rec(ids[2])
	if rec2 == nil || rec2.State != vmPoolReady || rec2.Claim != nil {
		t.Fatalf("rec[2] = %+v, want ready with nil claim", rec2)
	}
	for _, i := range []int{0, 1} {
		if n := len(hostCalls(ct.host, "assign", ids[i])); n != 1 {
			t.Fatalf("assign calls for ids[%d] = %d, want 1", i, n)
		}
	}
	if n := len(hostCalls(ct.host, "assign", ids[2])); n != 0 {
		t.Fatalf("assign calls for ids[2] = %d, want 0", n)
	}
	if n := len(ct.front.signed()); n != 2 {
		t.Fatalf("signed count = %d, want 2", n)
	}
	for _, i := range []int{0, 1} {
		if n := claimLines(t, ct.dir, ids[i]); n != 0 {
			t.Fatalf("claim lines for ids[%d] = %d, want 0", i, n)
		}
	}
	if ct.vm(ids[0]).Account != "pool:vmh-b" {
		t.Fatalf("vm[0] account = %q, want pool:vmh-b", ct.vm(ids[0]).Account)
	}
	ct.pass(t)
	ct.pass(t)
	if ct.rec(ids[0]) != nil || ct.vm(ids[0]) != nil {
		t.Fatalf("keeper did not delete ids[0] after two passes")
	}
}

func TestVMPoolClaimSlotUnknownTriesTheNext(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)
	ct.front.mu.Lock()
	ct.front.assignAnswer = func(req map[string]string) (int, []byte) {
		if req["identity_b64"] == base64.StdEncoding.EncodeToString([]byte(claimIdentity(ids[0]))) {
			return 404, []byte(`{"error":{"code":"slot_unknown","message":"x"}}`)
		}
		proof := claimProof(req)
		raw, _ := json.Marshal(map[string]string{"proof_b64": base64.StdEncoding.EncodeToString(proof), "proof_sha256": sha(string(proof))})
		return 200, raw
	}
	ct.front.mu.Unlock()
	st, doc := ct.claim(t, nil)
	if st != 201 {
		t.Fatalf("claim status = %d, want 201", st)
	}
	if doc["id"] != ids[1] {
		t.Fatalf("claim id = %v, want %s", doc["id"], ids[1])
	}
	rec := ct.rec(ids[0])
	if rec == nil || rec.State != vmPoolRetiring || rec.Reason != "slot_unknown" {
		t.Fatalf("rec[0] = %+v, want retiring slot_unknown", rec)
	}
	if n := len(hostCalls(ct.host, "assign", ids[0])); n != 0 {
		t.Fatalf("assign calls for ids[0] = %d, want 0", n)
	}
}

func TestVMPoolClaimFrontDownStopsAtOneVM(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ids := ct.fill(t, 2)
	ct.front.mu.Lock()
	ct.front.assignAnswer = func(req map[string]string) (int, []byte) {
		return 500, []byte(`{"error":{"code":"vm_sign_failed","message":"x"}}`)
	}
	ct.front.mu.Unlock()
	st, doc := ct.claim(t, nil)
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("claim = %d %v, want 409 pool_empty", st, doc)
	}
	rec0 := ct.rec(ids[0])
	if rec0 == nil || rec0.State != vmPoolRetiring || rec0.Reason != "front_failed" {
		t.Fatalf("rec[0] = %+v, want retiring front_failed", rec0)
	}
	rec1 := ct.rec(ids[1])
	if rec1 == nil || rec1.State != vmPoolReady || rec1.Claim != nil {
		t.Fatalf("rec[1] = %+v, want ready with nil claim", rec1)
	}
	if n := len(ct.front.signed()); n != 1 {
		t.Fatalf("front asked %d times, want 1", n)
	}
	if n := len(hostCalls(ct.host, "assign", ids[0])); n != 0 {
		t.Fatalf("assign calls = %d, want 0", n)
	}
}

func TestVMPoolClaimProofForOtherKeysIsNeverInstalled(t *testing.T) {
	ct := newClaimTest(t, 1, true)
	id := ct.fill(t, 1)[0]
	ct.front.mu.Lock()
	ct.front.assignAnswer = func(req map[string]string) (int, []byte) {
		other := map[string]string{}
		for k, v := range req {
			other[k] = v
		}
		other["authorized_keys_b64"] = base64.StdEncoding.EncodeToString([]byte("ssh-ed25519 AAAAother\n"))
		proof := claimProof(other)
		raw, _ := json.Marshal(map[string]string{"proof_b64": base64.StdEncoding.EncodeToString(proof), "proof_sha256": sha(string(proof))})
		return 200, raw
	}
	ct.front.mu.Unlock()
	st, doc := ct.claim(t, nil)
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("claim = %d %v, want 409 pool_empty", st, doc)
	}
	rec := ct.rec(id)
	if rec == nil || rec.State != vmPoolRetiring || rec.Reason != "bad_proof" {
		t.Fatalf("rec = %+v, want retiring bad_proof", rec)
	}
	if n := len(hostCalls(ct.host, "assign", id)); n != 0 {
		t.Fatalf("assign calls = %d, want 0", n)
	}
}

func TestVMPoolClaimAuthorizeRefusedHandsNothingOver(t *testing.T) {
	ct := newClaimTest(t, 1, true)
	id := ct.fill(t, 1)[0]
	ct.host.mu.Lock()
	prev := ct.host.answer
	ct.host.answer = func(args []string) ([]byte, int, error) {
		if args[0] == "authorize" && args[2] == strconv.FormatInt(ct.now.Unix()+3600, 10) {
			return refusal("stale_authorization"), 3, nil
		}
		return prev(args)
	}
	ct.host.mu.Unlock()
	st, doc := ct.claim(t, nil)
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("claim = %d %v, want 409 pool_empty", st, doc)
	}
	rec := ct.rec(id)
	if rec == nil || rec.State != vmPoolRetiring || rec.Reason != "authorize_refused" {
		t.Fatalf("rec = %+v, want retiring authorize_refused", rec)
	}
	if n := claimLines(t, ct.dir, id); n != 0 {
		t.Fatalf("claim lines = %d, want 0", n)
	}
	if ct.vm(id).Account != "pool:vmh-b" {
		t.Fatalf("vm account = %q, want pool:vmh-b", ct.vm(id).Account)
	}
}

func TestVMPoolClaimPicksTheOldestLiveVM(t *testing.T) {
	ct := newClaimTest(t, 3, true)
	ids := ct.fill(t, 3)

	ct.b.vms.mu.Lock()
	ct.b.vms.recs[ids[0]].PaidThrough = ct.now.Unix() + 100
	ct.b.vms.mu.Unlock()

	code, doc := ct.claim(t, map[string]any{"request_id": "req-1"})
	if code != 201 {
		t.Fatalf("first claim code = %d, want 201", code)
	}
	if doc["id"] != ids[1] {
		t.Fatalf("first claim id = %v, want %s", doc["id"], ids[1])
	}

	code, doc = ct.claim(t, map[string]any{"request_id": "req-2"})
	if code != 201 {
		t.Fatalf("second claim code = %d, want 201", code)
	}
	if doc["id"] != ids[2] {
		t.Fatalf("second claim id = %v, want %s", doc["id"], ids[2])
	}

	code, doc = ct.claim(t, map[string]any{"request_id": "req-3"})
	if code != 409 {
		t.Fatalf("third claim code = %d, want 409", code)
	}
	if vmErrCode(doc) != "pool_empty" {
		t.Fatalf("third claim error code = %q, want pool_empty", vmErrCode(doc))
	}
	if ct.rec(ids[0]).State != vmPoolReady {
		t.Fatalf("vm state = %v, want vmPoolReady", ct.rec(ids[0]).State)
	}
}
