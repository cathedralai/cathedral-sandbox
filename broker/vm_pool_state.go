package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Premade VM pool, record and fence (AB 1033, VM GA spec r6 2.1 and r5 4.0,
// piece 14 sbx-10a). The keeper is vm_pool_keeper.go and vm_pool_prep.go; the
// claim is piece 15. The pool record lives in its own file, vm-pool-
// state.json, not in vms.json: an older broker decodes vms.json with
// DisallowUnknownFields and would not start on a new vmRecord field. A pool
// VM's vmRecord is an ordinary record under the account pool:<host>.

const (
	vmPoolStateFile = "vm-pool-state.json"
	vmPoolMaxCount  = 16 // per vm_pool entry
	vmPoolPrepping  = "prepping"
	vmPoolReady     = "ready"
	vmPoolRetiring  = "retiring" // the durable delete fence: never claimable, resumed after a restart
	// Claim states (piece 15, vm_pool_claim.go). claiming: the signing request is
	// saved, the front has not answered. signed: the proof is saved. claimed: the
	// VM is the customer's; the record keeps the proof until the VM is deleted.
	vmPoolClaiming = "claiming"
	vmPoolSigned   = "signed"
	vmPoolClaimed  = "claimed"
)

// vmSlotIDRE is the front's VM_SLOT_ID_RE (room-kit/room_receipts.py).
var vmSlotIDRE = regexp.MustCompile(`^slot-[0-9a-f]{12}$`)

// vmPoolTarget is one vm_pool entry: keep Count pool VMs of this shape on Host.
type vmPoolTarget struct {
	Host    string `json:"host"`
	VCPUs   int    `json:"vcpus"`
	MemGiB  int    `json:"mem_gib"`
	DiskGiB int    `json:"disk_gib"`
	Count   int    `json:"count"`
}

// vmPoolRec is one pool VM in vm-pool-state.json. Times are unix seconds.
type vmPoolRec struct {
	VM        string `json:"vm"`
	Host      string `json:"host"`
	State     string `json:"state"`
	SlotID    string `json:"slot_id"`
	CreatedAt int64  `json:"created_at"`
	ReadyAt   int64  `json:"ready_at,omitempty"`
	LaunchID  string `json:"launch_id,omitempty"` // the launch the ready check saw (sbx-6 probe)
	Reason    string `json:"reason,omitempty"`    // why it is retiring (vm-pool.jsonl pool_retire reason)
	// Claim is the immutable signing request of a claim (r5 4.2 step 1), set
	// at ready -> claiming; the proof is added at signed.
	Claim *vmPoolClaim `json:"claim,omitempty"`
}

// vmPoolClaim is one claim's request, saved before the front is asked.
type vmPoolClaim struct {
	Account        string `json:"account"`
	RequestID      string `json:"request_id"`
	RequestHash    string `json:"request_hash"`    // vmRequestHash of the claim body (shared with create)
	PaidThrough    int64  `json:"paid_through"`    // the customer's window, authorized before the answer (R1)
	AssignmentID   string `json:"assignment_id"`   // 32 hex, made once
	AuthorizedKeys string `json:"authorized_keys"` // the canonical key file the guest installs
	StartedAt      int64  `json:"started_at"`
	ProofB64       string `json:"proof_b64,omitempty"`         // the front's slot proof, from signed on
	AssignmentSHA  string `json:"assignment_sha256,omitempty"` // sha256 of the signed assignment, from signed on
}

var vmAssignmentIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// check validates a saved claim; signed: the proof must be there.
func (c *vmPoolClaim) check(signed bool) error {
	if !vmAccountRE.MatchString(c.Account) || strings.HasPrefix(c.Account, "pool:") {
		return fmt.Errorf("claim: bad account")
	}
	if !vmRequestIDRE.MatchString(c.RequestID) || !vmSHA256HexRE.MatchString(c.RequestHash) {
		return fmt.Errorf("claim: bad request id or hash")
	}
	if c.PaidThrough <= 0 || c.StartedAt <= 0 || !vmAssignmentIDRE.MatchString(c.AssignmentID) {
		return fmt.Errorf("claim: bad paid_through, started_at or assignment_id")
	}
	if len(c.AuthorizedKeys) == 0 || len(c.AuthorizedKeys) > 8192 || !strings.HasSuffix(c.AuthorizedKeys, "\n") {
		return fmt.Errorf("claim: bad authorized_keys")
	}
	if signed || c.ProofB64 != "" || c.AssignmentSHA != "" {
		proof, err := base64.StdEncoding.DecodeString(c.ProofB64)
		if err != nil || len(proof) == 0 || len(proof) > vmPoolProofMax || !vmSHA256HexRE.MatchString(c.AssignmentSHA) {
			return fmt.Errorf("claim: bad proof or assignment_sha256")
		}
	}
	return nil
}

type vmPoolStateDoc struct {
	Version int         `json:"version"`
	VMs     []vmPoolRec `json:"vms"`
}

// validateVMPoolConfig checks vm_pool. Empty: nothing to check, nothing runs.
func validateVMPoolConfig(c config) error {
	if c.VMPoolClaims && len(c.VMPool) == 0 {
		return fmt.Errorf("config: vm_pool_claims needs vm_pool")
	}
	if c.VMPoolAccountCap < 0 {
		return fmt.Errorf("config: vm_pool_account_cap must be 0 (off) or a positive whole number")
	}
	if c.VMPoolAccountCap > 0 && !c.VMPoolClaims {
		return fmt.Errorf("config: vm_pool_account_cap needs vm_pool_claims")
	}
	if len(c.VMPool) == 0 {
		return nil
	}
	if !c.VMsEnabled {
		return fmt.Errorf("config: vm_pool needs vms_enabled")
	}
	if c.VMReservationJournal {
		return fmt.Errorf("config: vm_pool is refused while vm_reservation_journal is on: pool VMs write no birth and the journal does not know them yet (piece 13)")
	}
	if c.VMPoolFront == "" || strings.Contains(c.VMPoolFront, ".") {
		return fmt.Errorf("config: vm_pool needs vm_pool_front, the id of the hotel whose front makes slot keys")
	}
	hosts := map[string]vmHostConfig{}
	for _, h := range c.VMHosts {
		hosts[h.ID] = h
	}
	seen := map[vmPoolTarget]bool{}
	for i, t := range c.VMPool {
		where := fmt.Sprintf("config: vm_pool[%d]", i)
		h, ok := hosts[t.Host]
		if !ok || !h.takesVMs() {
			return fmt.Errorf("%s: host %q is not a sealed VM host in vm_hosts", where, t.Host)
		}
		if t.VCPUs < 1 || t.VCPUs > vmMaxVCPUs || t.MemGiB < 1 || t.MemGiB > vmMaxMemGiB || t.DiskGiB < vmMinDiskGiB || t.DiskGiB > vmMaxDiskGiB {
			return fmt.Errorf("%s: need vcpus 1-%d, mem_gib 1-%d, disk_gib %d-%d", where, vmMaxVCPUs, vmMaxMemGiB, vmMinDiskGiB, vmMaxDiskGiB)
		}
		if t.Count < 0 || t.Count > vmPoolMaxCount {
			return fmt.Errorf("%s: count must be 0 to %d", where, vmPoolMaxCount)
		}
		shape := t
		shape.Count = 0
		if seen[shape] {
			return fmt.Errorf("%s: a second entry for the same host and shape", where)
		}
		seen[shape] = true
	}
	return nil
}

func (r vmPoolRec) check() error {
	if !vmIDRE.MatchString(r.VM) {
		return fmt.Errorf("vm %q: bad vm id", r.VM)
	}
	if !vmHostIDRE.MatchString(r.Host) {
		return fmt.Errorf("vm %q: bad host id", r.VM)
	}
	switch r.State {
	case vmPoolPrepping, vmPoolReady:
		if r.Claim != nil {
			return fmt.Errorf("vm %q: %s has no claim", r.VM, r.State)
		}
	case vmPoolClaiming, vmPoolSigned, vmPoolClaimed:
		if r.Claim == nil {
			return fmt.Errorf("vm %q: %s needs its claim", r.VM, r.State)
		}
		if err := r.Claim.check(r.State != vmPoolClaiming); err != nil {
			return fmt.Errorf("vm %q: %w", r.VM, err)
		}
		if r.ReadyAt <= 0 || r.LaunchID == "" || len(r.LaunchID) > 128 {
			return fmt.Errorf("vm %q: a claimed pool VM was ready first", r.VM)
		}
	case vmPoolRetiring:
		if r.Claim != nil {
			if err := r.Claim.check(false); err != nil {
				return fmt.Errorf("vm %q: %w", r.VM, err)
			}
		}
	default:
		return fmt.Errorf("vm %q: bad state", r.VM)
	}
	if !vmSlotIDRE.MatchString(r.SlotID) {
		return fmt.Errorf("vm %q: bad slot id", r.VM)
	}
	if r.CreatedAt <= 0 {
		return fmt.Errorf("vm %q: bad created_at", r.VM)
	}
	if r.State == vmPoolReady && (r.ReadyAt <= 0 || r.LaunchID == "" || len(r.LaunchID) > 128) {
		return fmt.Errorf("vm %q: ready needs ready_at and launch_id", r.VM)
	}
	if r.Reason != "" && !vmPoolReasonRE.MatchString(r.Reason) {
		return fmt.Errorf("vm %q: bad reason", r.VM)
	}
	if r.State == vmPoolRetiring && r.Reason == "" {
		return fmt.Errorf("vm %q: retiring needs a reason", r.VM)
	}
	return nil
}

func readPoolStateFile(path string) (map[string]*vmPoolRec, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]*vmPoolRec{}, nil
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc vmPoolStateDoc
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("trailing data")
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf("bad version")
	}
	recs := map[string]*vmPoolRec{}
	for _, r := range doc.VMs {
		rec := r
		if err := rec.check(); err != nil {
			return nil, err
		}
		if _, dup := recs[rec.VM]; dup {
			return nil, fmt.Errorf("vm %q: duplicate", rec.VM)
		}
		recs[rec.VM] = &rec
	}
	return recs, nil
}

// loadPoolStateAtStart reads vm-pool-state.json once at start. A missing file
// is an empty pool. An unreadable one does not stop the start: it is an
// OPS-ALERT, the keeper does nothing, every VM under a pool: account is fenced,
// and the file is never overwritten.
func (s *vmStore) loadPoolStateAtStart() {
	s.poolRecs = map[string]*vmPoolRec{}
	s.poolActive = map[string]bool{}
	s.poolFilling = map[int]bool{}
	s.poolPrepAfter = map[int]int64{}
	s.poolInflight = map[string]int{}
	if s.poolClaimWin == nil {
		s.poolClaimWin = map[string][]int64{}
	} else {
		clear(s.poolClaimWin) // a reload re-seeds below
	}
	recs, err := readPoolStateFile(filepath.Join(s.dir, vmPoolStateFile))
	if err != nil {
		s.poolRecsErr = err
		msg := fmt.Sprintf("POOL STATE NOT LOADED: %s: %v; the pool keeper does nothing and every VM under a pool: account answers 409 until the file is fixed and the broker restarts. Sandboxes and other VMs are not affected.", vmPoolStateFile, err)
		if s.alert != nil {
			s.alert(msg)
		} else {
			log.Printf("[OPS-ALERT] %s", msg)
		}
		return
	}
	s.poolRecs = recs
	for _, r := range recs {
		// An account's granted claims count from when each was granted, so
		// a restart does not reset its per-account pool cap (AB#1142); the
		// window prunes the old ones at the next check.
		if r.State == vmPoolClaimed && r.Claim != nil {
			s.poolClaimWin[r.Claim.Account] = append(s.poolClaimWin[r.Claim.Account], r.Claim.StartedAt)
		}
	}
}

// savePoolStateLocked writes vm-pool-state.json durably. Caller holds s.mu.
// Refused while the file did not read at start: never overwrite what was not
// understood.
func (s *vmStore) savePoolStateLocked() error {
	if s.poolRecsErr != nil {
		return fmt.Errorf("%s did not read at start: %w", vmPoolStateFile, s.poolRecsErr)
	}
	if s.poolSaveHook != nil {
		if err := s.poolSaveHook(); err != nil {
			return err
		}
	}
	doc := vmPoolStateDoc{Version: 1, VMs: []vmPoolRec{}}
	for _, r := range s.poolRecs {
		doc.VMs = append(doc.VMs, *r)
	}
	sort.Slice(doc.VMs, func(i, j int) bool { return doc.VMs[i].VM < doc.VMs[j].VM })
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	return writeFileDurable(filepath.Join(s.dir, vmPoolStateFile), raw)
}

// poolCASLocked the compare-and-set check of r5 4.0: the record of id, only
// while it still has this slot id and state. Caller holds s.mu.
func (s *vmStore) poolCASLocked(id, slot, state string) *vmPoolRec {
	r := s.poolRecs[id]
	if r != nil && r.SlotID == slot && r.State == state {
		return r
	}
	return nil
}

// poolFencedLocked the operator routes may not change this VM: a pool VM
// leaves the pool only by a claim (piece 15) or a retire (the keeper). While
// vm-pool-state.json is unreadable every VM under a pool: account is held.
// Caller holds s.mu.
func (s *vmStore) poolFencedLocked(id string) bool {
	if pr := s.poolRecs[id]; pr != nil {
		return pr.State != vmPoolClaimed // a claimed VM is the customer's
	}
	rec := s.recs[id]
	return s.poolRecsErr != nil && rec != nil && strings.HasPrefix(rec.Account, "pool:")
}

// poolOn the keeper runs: vm_pool is set, or pool VMs are on record. Off:
// nothing of the pool runs.
func (s *vmStore) poolOn() bool {
	return len(s.poolTargets) > 0 || len(s.poolRecs) > 0
}

// poolRelease ends a worker's hold on id (poolActive).
func (s *vmStore) poolRelease(id string) {
	s.mu.Lock()
	delete(s.poolActive, id)
	s.mu.Unlock()
}
