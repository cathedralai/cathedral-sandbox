package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// serveAssign is the fake front's POST /room/vm-assign: it signs what it is asked (claimProof), or answers assignAnswer.
func (f *poolFront) serveAssign(w http.ResponseWriter, r *http.Request) {
	var req map[string]string
	_ = json.NewDecoder(r.Body).Decode(&req)
	f.mu.Lock()
	f.assigns = append(f.assigns, req)
	ans := f.assignAnswer
	f.mu.Unlock()
	if ans != nil {
		st, body := ans(req)
		w.WriteHeader(st)
		_, _ = w.Write(body)
		return
	}
	proof := claimProof(req)
	raw, _ := json.Marshal(map[string]string{"proof_b64": base64.StdEncoding.EncodeToString(proof), "proof_sha256": sha(string(proof))})
	_, _ = w.Write(raw)
}

// signed are the vm-assign requests the fake front got.
func (f *poolFront) signed() []map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]string(nil), f.assigns...)
}

// claimProof is the slot proof the fake front makes for req: the same request gives the same bytes, as the front does.
func claimProof(req map[string]string) []byte {
	identity, _ := base64.StdEncoding.DecodeString(req["identity_b64"])
	var id struct {
		VMID string `json:"vm_id"`
	}
	_ = json.Unmarshal(identity, &id)
	assignment, _ := json.Marshal(map[string]string{"assignment_id": req["assignment_id"], "authorized_keys_b64": req["authorized_keys_b64"],
		"identity_sha256": sha(string(identity)), "schema": "cathedral.vm.assignment/v1", "vm_id": id.VMID})
	proof, _ := json.Marshal(map[string]string{"assignment_b64": base64.StdEncoding.EncodeToString(assignment),
		"assignment_signature_b64": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("s"), 64)),
		"schema":                   "cathedral.vm.slot-proof/v1", "slot_id": req["slot_id"]})
	return proof
}

// claimIdentity is the identity document a pool VM's status shows.
func claimIdentity(id string) string { return `{"v":2,"vm_id":"` + id + `"}` }

// claimWaiting is vm-ctl status of a ready pool VM, with its identity document.
func claimWaiting(id string) map[string]any {
	doc := poolWaiting(id)
	doc["identity_document"], doc["identity_sha256"] = claimIdentity(id), sha(claimIdentity(id))
	return doc
}

type claimTest struct {
	*poolTest
	status func(id string) map[string]any             // nil: claimWaiting
	assign func(id string, n int) ([]byte, int, bool) // n counts this VM's assign calls from 1; false: the installed ack
}

// newClaimTest is a pool of count VMs on vmh-b with vm_pool_claims set to claims.
func newClaimTest(t *testing.T, count int, claims bool) *claimTest {
	t.Helper()
	dir := t.TempDir()
	c := poolConfig(t, dir, count)
	c.VMPoolClaims = claims
	return loadClaimTest(t, writeConfig(t, c), dir)
}

// loadClaimTest loads (or reloads) a claim test on a state dir.
func loadClaimTest(t *testing.T, cfg, dir string) *claimTest {
	t.Helper()
	ct := &claimTest{poolTest: loadPoolTest(t, cfg, dir)}
	ct.host.answer = ct.hostAnswer
	return ct
}

// hostAnswer is vm-ctl: status from ct.status, assign acks the record it got on stdin, the rest as fakeVMHost.
func (ct *claimTest) hostAnswer(args []string) ([]byte, int, error) {
	switch args[0] {
	case "status":
		st := claimWaiting
		if ct.status != nil {
			st = ct.status
		}
		raw, _ := json.Marshal(st(args[1]))
		return append(raw, '\n'), 0, nil
	case "assign":
		n := len(hostCalls(ct.host, "assign", args[1]))
		if ct.assign != nil {
			if out, code, ok := ct.assign(args[1], n); ok {
				return out, code, nil
			}
		}
		ct.host.mu.Lock()
		body := ct.host.stdin[len(ct.host.stdin)-1]
		ct.host.mu.Unlock()
		var rec struct {
			AssignmentB64 string `json:"assignment_b64"`
		}
		_ = json.Unmarshal([]byte(body), &rec)
		assignment, _ := base64.StdEncoding.DecodeString(rec.AssignmentB64)
		raw, _ := json.Marshal(map[string]any{"name": args[1], "assignment_sha256": sha(string(assignment)), "written": true,
			"launch_id": "launch-1", "host_key_sha256": sha("host key"), "ack_b64": "YWNr"})
		return append(raw, '\n'), 0, nil
	}
	return (&fakeVMHost{}).Run(context.Background(), vmHostConfig{}, nil, args...)
}

// fill runs keeper passes until n pool VMs are ready (one prep per pass), one second apart so the first is the oldest.
func (ct *claimTest) fill(t *testing.T, n int) []string {
	t.Helper()
	for i := 0; i < 3*n+3; i++ {
		if ids := ct.ready(); len(ids) >= n {
			return ids
		}
		ct.pass(t)
		ct.now = ct.now.Add(time.Second)
	}
	t.Fatalf("pool did not fill to %d: ready %v", n, ct.ready())
	return nil
}

// ready are the ready pool VMs, oldest first.
func (ct *claimTest) ready() []string {
	s := ct.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*vmPoolRec
	for _, pr := range s.poolRecs {
		if pr.State == vmPoolReady {
			out = append(out, pr)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].VM < out[j].VM
	})
	ids := make([]string, len(out))
	for i, pr := range out {
		ids[i] = pr.VM
	}
	return ids
}

// claimBody is a good claim body; over replaces or adds fields.
func (ct *claimTest) claimBody(over map[string]any) map[string]any {
	body := map[string]any{"account": "acct-1", "vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(),
		"request_id": "req-1", "paid_through": ct.now.Unix() + 3600}
	for k, v := range over {
		body[k] = v
	}
	return body
}

// claim posts a claim.
func (ct *claimTest) claim(t *testing.T, over map[string]any) (int, map[string]any) {
	t.Helper()
	return ct.call(t, "operator-key", "POST", "/v1/broker/vms/claim", ct.claimBody(over))
}

// keysFile is the key file the guest must get for testED25519Key(): no comment, newline ended.
func keysFile() string {
	f := strings.Fields(testED25519Key())
	return f[0] + " " + f[1] + "\n"
}

// rsaKeyNoncanonical is an ssh-rsa key whose base64 has nonzero padding bits: Go decodes it, the guest refuses it.
func rsaKeyNoncanonical() string {
	blob := []byte{0, 0, 0, 7}
	blob = append(blob, "ssh-rsa"...)
	blob = append(blob, 0, 0, 0, 3, 1, 0, 1, 0, 0, 1, 2)
	blob = append(blob, bytes.Repeat([]byte{1}, 258)...)
	enc := base64.StdEncoding.EncodeToString(blob) // 280 bytes: ends "AQ=="
	return "ssh-rsa " + enc[:len(enc)-3] + "R=="
}

func TestVMPoolClaimOffIsUnreachable(t *testing.T) {
	ct := newClaimTest(t, 1, false)
	id := ct.fill(t, 1)[0]
	statePath := filepath.Join(ct.dir, "vm-pool-state.json")
	vmsPath := filepath.Join(ct.dir, "vms.json")
	poolPath := filepath.Join(ct.dir, "vm-pool.jsonl")
	stateBefore, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	vmsBefore, err := os.ReadFile(vmsPath)
	if err != nil {
		t.Fatalf("read vms: %v", err)
	}
	poolBefore, err := os.ReadFile(poolPath)
	if err != nil {
		t.Fatalf("read pool: %v", err)
	}
	n := ct.host.count()

	st, doc := ct.claim(t, nil)
	if st != 404 || vmErrCode(doc) != "vm_not_found" {
		t.Fatalf("claim: got %d %v, want 404 vm_not_found", st, doc)
	}
	st, doc = ct.call(t, "operator-key", "GET", "/v1/broker/vms/claim", nil)
	if st != 404 || vmErrCode(doc) != "vm_not_found" {
		t.Fatalf("get claim: got %d %v, want 404 vm_not_found", st, doc)
	}
	if len(ct.front.signed()) != 0 {
		t.Fatalf("front got %d assign requests, want 0", len(ct.front.signed()))
	}
	if got := ct.host.count(); got != n {
		t.Fatalf("host calls: got %d, want %d", got, n)
	}
	stateAfter, _ := os.ReadFile(statePath)
	vmsAfter, _ := os.ReadFile(vmsPath)
	poolAfter, _ := os.ReadFile(poolPath)
	if !bytes.Equal(stateAfter, stateBefore) || !bytes.Equal(vmsAfter, vmsBefore) || !bytes.Equal(poolAfter, poolBefore) {
		t.Fatalf("state files changed")
	}
	if rec := ct.rec(id); rec.State != vmPoolReady || rec.Claim != nil {
		t.Fatalf("rec: state %v claim %v, want ready nil", rec.State, rec.Claim)
	}
}

func TestVMPoolClaimConfig(t *testing.T) {
	c := poolConfig(t, t.TempDir(), 1)
	c.VMPoolClaims = true
	c.VMPool = nil
	mustNotLoad(t, c, "vm_pool_claims needs vm_pool")

	c = poolConfig(t, t.TempDir(), 1)
	c.VMPoolClaims = true
	c.VMReservationJournal = true
	mustNotLoad(t, c, "needs vm_pool_claim_birth")

	c = poolConfig(t, t.TempDir(), 1)
	c.VMPoolClaims = true
	if _, err := loadBroker(writeConfig(t, c)); err != nil {
		t.Fatalf("load: %v", err)
	}
}

func TestVMPoolClaimHandsOverARunningVM(t *testing.T) {
	ct := newClaimTest(t, 1, true)
	id := ct.fill(t, 1)[0]
	slot := ct.rec(id).SlotID
	pt := ct.now.Unix() + 3600

	st, doc := ct.claim(t, nil)
	if st != 201 {
		t.Fatalf("claim: got %d %v, want 201", st, doc)
	}
	if doc["id"] != id || doc["account"] != "acct-1" || doc["desired_state"] != "running" ||
		doc["generation"] != float64(1) || doc["paid_through"] != float64(pt) || doc["request_id"] != "req-1" {
		t.Fatalf("claim doc: %v", doc)
	}
	proofB64, _ := doc["proof_b64"].(string)
	proof, err := base64.StdEncoding.DecodeString(proofB64)
	if err != nil || proofB64 == "" {
		t.Fatalf("proof_b64: %q err %v", proofB64, err)
	}
	if doc["proof_sha256"] != sha(string(proof)) {
		t.Fatalf("proof_sha256: got %v want %s", doc["proof_sha256"], sha(string(proof)))
	}

	reqs := ct.front.signed()
	if len(reqs) != 1 {
		t.Fatalf("front got %d requests, want 1", len(reqs))
	}
	if reqs[0]["slot_id"] != slot {
		t.Fatalf("slot_id: got %q want %q", reqs[0]["slot_id"], slot)
	}
	if ok, _ := regexp.MatchString(`^[0-9a-f]{32}$`, reqs[0]["assignment_id"]); !ok {
		t.Fatalf("assignment_id: %q", reqs[0]["assignment_id"])
	}
	auth, _ := base64.StdEncoding.DecodeString(reqs[0]["authorized_keys_b64"])
	if string(auth) != keysFile() {
		t.Fatalf("authorized_keys: got %q want %q", auth, keysFile())
	}
	ident, _ := base64.StdEncoding.DecodeString(reqs[0]["identity_b64"])
	if string(ident) != claimIdentity(id) {
		t.Fatalf("identity: got %q want %q", ident, claimIdentity(id))
	}

	calls := hostCalls(ct.host, "assign", id)
	if len(calls) != 1 || !equalStrings(calls[0], []string{"assign", id, "--generation", "1"}) {
		t.Fatalf("assign calls: %v", calls)
	}
	ct.host.mu.Lock()
	var stdin string
	for i, c := range ct.host.calls {
		if len(c) > 1 && c[1] == "assign" {
			stdin = ct.host.stdin[i]
			break
		}
	}
	ct.host.mu.Unlock()
	var p map[string]string
	if perr := json.Unmarshal(proof, &p); perr != nil {
		t.Fatalf("proof json: %v", perr)
	}
	wantStdin, _ := json.Marshal(map[string]string{"assignment_b64": p["assignment_b64"],
		"schema": "cathedral.vm.assign/v1", "signature_b64": p["assignment_signature_b64"]})
	if stdin != string(wantStdin) {
		t.Fatalf("stdin: got %q want %q", stdin, wantStdin)
	}

	authCalls := hostCalls(ct.host, "authorize", id)
	if len(authCalls) == 0 || !equalStrings(authCalls[len(authCalls)-1], []string{"authorize", id, strconv.FormatInt(pt, 10), "1"}) {
		t.Fatalf("authorize calls: %v", authCalls)
	}

	ct.host.mu.Lock()
	var statusIdx, assignIdx, authIdx int
	for i, c := range ct.host.calls {
		if len(c) > 2 && c[2] == id {
			switch c[1] {
			case "status":
				statusIdx = i
			case "assign":
				assignIdx = i
			case "authorize":
				authIdx = i
			}
		}
	}
	ct.host.mu.Unlock()
	if !(statusIdx < assignIdx && assignIdx < authIdx) {
		t.Fatalf("order: status %d assign %d authorize %d", statusIdx, assignIdx, authIdx)
	}

	lines := poolLines(t, ct.dir, id)
	var claimLines int
	for _, l := range lines {
		if l["event"] == "claim" {
			claimLines++
			if l["account"] != "acct-1" || l["from"] != "pool:vmh-b" || l["generation"] != float64(1) ||
				l["assignment_sha256"] != doc["assignment_sha256"] {
				t.Fatalf("claim line: %v", l)
			}
		}
	}
	if claimLines != 1 {
		t.Fatalf("claim lines: %d, want 1", claimLines)
	}

	dp := diskPool(t, ct.dir)
	if dp[id].State != vmPoolClaimed || dp[id].Claim == nil || dp[id].Claim.ProofB64 != proofB64 {
		t.Fatalf("disk pool rec: %+v", dp[id])
	}
	dv := diskVMs(t, ct.dir)
	if dv[id].Account != "acct-1" || dv[id].RequestID != "req-1" {
		t.Fatalf("disk vm rec: %+v", dv[id])
	}

	st, doc = ct.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/authorize", map[string]any{"paid_through": pt + 600, "generation": 1})
	if st != 200 {
		t.Fatalf("authorize after claim: got %d %v, want 200", st, doc)
	}
}

func TestVMPoolClaimReplaysOneVM(t *testing.T) {
	ct := newClaimTest(t, 2, true)
	ct.fill(t, 2)
	st, first := ct.claim(t, nil)
	if st != 201 {
		t.Fatalf("first claim: got %d %v, want 201", st, first)
	}
	id := first["id"].(string)
	proof := first["proof_b64"].(string)

	st, second := ct.claim(t, nil)
	if st != 200 || second["id"] != id || second["proof_b64"] != proof {
		t.Fatalf("second claim: got %d %v, want 200 same id/proof", st, second)
	}
	if len(ct.front.signed()) != 1 {
		t.Fatalf("front got %d requests, want 1", len(ct.front.signed()))
	}
	ct.host.mu.Lock()
	assigns := 0
	for _, c := range ct.host.calls {
		if len(c) > 1 && c[1] == "assign" {
			assigns++
		}
	}
	ct.host.mu.Unlock()
	if assigns != 1 {
		t.Fatalf("assign calls: %d, want 1", assigns)
	}

	st, doc := ct.claim(t, map[string]any{"account": "acct-2"})
	if st != 409 || vmErrCode(doc) != "idempotency_key_reused" {
		t.Fatalf("conflict claim: got %d %v, want 409 idempotency_key_reused", st, doc)
	}

	st, doc = ct.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-1",
		"vcpus": 2, "mem_gib": 4, "disk_gib": 20, "ssh_public_key": testED25519Key(), "request_id": "req-1"})
	if st != 200 || doc["id"] != id {
		t.Fatalf("create replay: got %d %v, want 200 same id", st, doc)
	}

	ct2 := loadClaimTest(t, ct.cfg, ct.dir)
	st, doc = ct2.claim(t, nil)
	if st != 200 || doc["id"] != id || doc["proof_b64"] != proof {
		t.Fatalf("restart claim: got %d %v, want 200 same id/proof", st, doc)
	}
	if len(ct2.front.signed()) != 0 {
		t.Fatalf("front after restart got %d requests, want 0", len(ct2.front.signed()))
	}
}

func TestVMPoolClaimRefusesBadRequestsAndAnswersEmpty(t *testing.T) {
	ct := newClaimTest(t, 1, true)
	st, doc := ct.claim(t, nil)
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("empty pool claim: got %d %v, want 409 pool_empty", st, doc)
	}
	if len(ct.front.signed()) != 0 || ct.host.count() != 0 {
		t.Fatalf("empty pool touched front or host")
	}

	ct.fill(t, 1)
	st, doc = ct.claim(t, map[string]any{"vcpus": 4})
	if st != 409 || vmErrCode(doc) != "pool_empty" {
		t.Fatalf("oversized claim: got %d %v, want 409 pool_empty", st, doc)
	}
	if rec := ct.ready(); len(rec) != 1 || ct.rec(rec[0]).Claim != nil {
		t.Fatalf("ready after oversized: %v", ct.ready())
	}

	if _, err := normalizeSSHKey(rsaKeyNoncanonical()); err != nil {
		t.Fatalf("normalizeSSHKey on noncanonical: %v", err)
	}
	cases := []struct {
		over map[string]any
		want string
	}{
		{map[string]any{"request_id": ""}, "invalid_request_id"},
		{map[string]any{"account": "pool:vmh-b"}, "invalid_account"},
		{map[string]any{"paid_through": ct.now.Unix() + 60}, "invalid_paid_through"},
		{map[string]any{"ssh_public_key": rsaKeyNoncanonical()}, "invalid_ssh_public_key"},
	}
	for _, tc := range cases {
		cst, cdoc := ct.claim(t, tc.over)
		if cst != 400 || vmErrCode(cdoc) != tc.want {
			t.Fatalf("claim %v: got %d %v, want 400 %s", tc.over, cst, cdoc, tc.want)
		}
	}
	if rec := ct.ready(); len(rec) != 1 || ct.rec(rec[0]).Claim != nil {
		t.Fatalf("ready after bad claims: %v", ct.ready())
	}
	if len(ct.front.signed()) != 0 {
		t.Fatalf("front got %d requests, want 0", len(ct.front.signed()))
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
