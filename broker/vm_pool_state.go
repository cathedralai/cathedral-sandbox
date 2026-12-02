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
	// Bundle is the bundle id host status named at ready. Written only with
	// vm_pool_bundle_check on, so with it off the file is as an older broker wrote it.
	Bundle string `json:"bundle,omitempty"`
	Reason string `json:"reason,omitempty"` // why it is retiring (vm-pool.jsonl pool_retire reason)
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
	// Holds (piece 15b). omitempty: with no hold open the file is the older
	// shape, byte for byte, so an older broker reads it.
	Holds []vmPoolHold `json:"holds,omitempty"`
}

// vmPoolHold is the room a cold create evicted ready pool VMs for
// (vm_pool_evict.go). While open it counts on its host for every other
// admission. Times are unix seconds.
type vmPoolHold struct {
	RequestID   string   `json:"request_id"`
	RequestHash string   `json:"request_hash"` // the create's request hash (createVM)
	Account     string   `json:"account"`
	Host        string   `json:"host"`
	VCPUs       int      `json:"vcpus"`
	MemGiB      int      `json:"mem_gib"`
	DiskGiB     int      `json:"disk_gib"`
	Victims     []string `json:"victims"` // the pool VMs moved ready -> retiring for it, in the same save
	CreatedAt   int64    `json:"created_at"`
	ExpiresAt   int64    `json:"expires_at"`
}

// check validates a saved hold.
func (h vmPoolHold) check() error {
	if !vmRequestIDRE.MatchString(h.RequestID) || !vmSHA256HexRE.MatchString(h.RequestHash) {
		return fmt.Errorf("hold: bad request id or hash")
	}
	if !vmAccountRE.MatchString(h.Account) || strings.HasPrefix(h.Account, "pool:") {
		return fmt.Errorf("hold %q: bad account", h.RequestID)
	}
	if !vmHostIDRE.MatchString(h.Host) {
		return fmt.Errorf("hold %q: bad host id", h.RequestID)
	}
	if h.VCPUs < 1 || h.VCPUs > vmMaxVCPUs || h.MemGiB < 1 || h.MemGiB > vmMaxMemGiB || h.DiskGiB < vmMinDiskGiB || h.DiskGiB > vmMaxDiskGiB {
		return fmt.Errorf("hold %q: bad size", h.RequestID)
	}
	if len(h.Victims) < 1 || len(h.Victims) > vmPoolEvictMax {
		return fmt.Errorf("hold %q: needs 1 to %d victims", h.RequestID, vmPoolEvictMax)
	}
	seen := map[string]bool{}
	for _, v := range h.Victims {
		if !vmIDRE.MatchString(v) || seen[v] {
			return fmt.Errorf("hold %q: bad or repeated victim", h.RequestID)
		}
		seen[v] = true
	}
	if h.CreatedAt <= 0 || h.ExpiresAt <= h.CreatedAt {
		return fmt.Errorf("hold %q: bad created_at or expires_at", h.RequestID)
	}
	return nil
}

// validateVMPoolConfig checks vm_pool. Empty: nothing to check, nothing runs.
func validateVMPoolConfig(c config) error {
	if c.VMPoolClaims && len(c.VMPool) == 0 {
		return fmt.Errorf("config: vm_pool_claims needs vm_pool")
	}
	if c.VMPoolEvict && len(c.VMPool) == 0 {
		return fmt.Errorf("config: vm_pool_evict needs vm_pool")
	}
	if c.VMPoolClaimBirth && !c.VMPoolClaims {
		return fmt.Errorf("config: vm_pool_claim_birth needs vm_pool_claims")
	}
	if c.VMPoolClaimBirth && !c.VMReservationJournal {
		return fmt.Errorf("config: vm_pool_claim_birth needs vm_reservation_journal")
	}
	if c.VMPoolBundleCheck && !c.VMPoolClaims {
		return fmt.Errorf("config: vm_pool_bundle_check needs vm_pool_claims")
	}
	if len(c.VMPool) == 0 {
		return nil
	}
	if !c.VMsEnabled {
		return fmt.Errorf("config: vm_pool needs vms_enabled")
	}
	if c.VMPoolClaims && c.VMReservationJournal && !c.VMPoolClaimBirth {
		return fmt.Errorf("config: vm_pool_claims with vm_reservation_journal on needs vm_pool_claim_birth: a claimed VM must get its journal birth (piece 15c)")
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
	if r.Bundle != "" && !vmBundleIDRE.MatchString(r.Bundle) {
		return fmt.Errorf("vm %q: bad bundle", r.VM)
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

// readPoolStateFile is readPoolStateDoc without the holds.
func readPoolStateFile(path string) (map[string]*vmPoolRec, error) {
	recs, _, err := readPoolStateDoc(path)
	return recs, err
}

// readPoolStateDoc reads vm-pool-state.json: the pool records by VM id and the
// open holds by request id (piece 15b). A missing file is empty.
func readPoolStateDoc(path string) (map[string]*vmPoolRec, map[string]*vmPoolHold, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]*vmPoolRec{}, map[string]*vmPoolHold{}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var doc vmPoolStateDoc
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, err
	}
	if dec.More() {
		return nil, nil, fmt.Errorf("trailing data")
	}
	if doc.Version != 1 {
		return nil, nil, fmt.Errorf("bad version")
	}
	recs := map[string]*vmPoolRec{}
	for _, r := range doc.VMs {
		rec := r
		if err := rec.check(); err != nil {
			return nil, nil, err
		}
		if _, dup := recs[rec.VM]; dup {
			return nil, nil, fmt.Errorf("vm %q: duplicate", rec.VM)
		}
		recs[rec.VM] = &rec
	}
	holds := map[string]*vmPoolHold{}
	victims := map[string]bool{}
	for _, h := range doc.Holds {
		hold := h
		if err := hold.check(); err != nil {
			return nil, nil, err
		}
		if _, dup := holds[hold.RequestID]; dup {
			return nil, nil, fmt.Errorf("hold %q: duplicate", hold.RequestID)
		}
		for _, v := range hold.Victims {
			if victims[v] {
				return nil, nil, fmt.Errorf("hold %q: victim %q is in another hold", hold.RequestID, v)
			}
			victims[v] = true
		}
		holds[hold.RequestID] = &hold
	}
	return recs, holds, nil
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
	s.poolHolds = map[string]*vmPoolHold{}
	s.poolHoldWait = map[string]bool{}
	s.poolEvictPause = map[string]int64{}
	recs, holds, err := readPoolStateDoc(filepath.Join(s.dir, vmPoolStateFile))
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
	// Holds (piece 15b, vm_pool_evict.go). Off: every hold is dropped, so none
	// counts and the file goes back to the older shape. On: a hold whose
	// request id a vms.json record holds is dropped (its create was placed and
	// the broker stopped before the hold was released). Saved once if any was
	// dropped; a failed save is logged, and the dropped holds stay dropped in
	// memory.
	dropped := 0
	for rid, h := range holds {
		if !s.poolEvict || s.requestHeldLocked(rid) {
			dropped++
			continue
		}
		s.poolHolds[rid] = h
	}
	if dropped > 0 {
		if err := s.savePoolStateLocked(); err != nil {
			log.Printf("vms: %s not saved after %d hold(s) were dropped at start: %v", vmPoolStateFile, dropped, err)
		} else {
			log.Printf("vms: %d hold(s) dropped at start (vm_pool_evict %v)", dropped, s.poolEvict)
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
	for _, h := range s.poolHolds { // empty while vm_pool_evict is off: no "holds" key
		doc.Holds = append(doc.Holds, *h)
	}
	sort.Slice(doc.Holds, func(i, j int) bool { return doc.Holds[i].RequestID < doc.Holds[j].RequestID })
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
