package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

// vmPoolClaimTaken ends a claim whose request id another VM holds; a repeat answers that VM.
var vmPoolClaimTaken = vmPoolClaimEnd{status: 409, code: "request_id_in_use", msg: "another VM already holds this request id; repeat the request to get it"}

const (
	vmPoolFrontCoolMin int64 = 60   // seconds without a pick after the front fails a signature
	vmPoolFrontCoolMax int64 = 3600 // each failure in a row doubles it, up to this
)

// poolFrontGateLocked: may this claim pick a fresh VM now? Closed: yes.
// Open: no until the cool-down ends; then one claim at a time is the trial
// (trial true; held: the caller already holds it). Caller holds s.mu.
func (s *vmStore) poolFrontGateLocked(held bool) (ok, trial bool) {
	if s.poolFrontCool == 0 {
		return true, false
	}
	if s.now().Unix() < s.poolFrontOpenUntil || (s.poolFrontTrial && !held) {
		return false, false
	}
	s.poolFrontTrial = true
	return true, true
}

// poolFrontResult records how the front answered a signature: up (it
// answered for this slot, signed or not) closes the breaker; down opens it
// for the next cool-down.
func (s *vmStore) poolFrontResult(up bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if up {
		s.poolFrontCool, s.poolFrontOpenUntil = 0, 0
		return
	}
	first := s.poolFrontCool == 0
	if first {
		s.poolFrontCool = vmPoolFrontCoolMin
	} else if s.poolFrontCool < vmPoolFrontCoolMax {
		s.poolFrontCool *= 2
		if s.poolFrontCool > vmPoolFrontCoolMax {
			s.poolFrontCool = vmPoolFrontCoolMax
		}
	}
	s.poolFrontOpenUntil = s.now().Unix() + s.poolFrontCool
	msg := fmt.Sprintf("vms: the pool front %s failed a claim signature; claims pick no VM for %d s", s.poolFront, s.poolFrontCool)
	if first && s.alert != nil {
		s.alert(msg)
	} else {
		log.Printf("%s", msg)
	}
}

// vmPoolClaimEnd is how one VM's claim ended.
type vmPoolClaimEnd struct {
	next      bool // this VM is out of the claim (retired or taken): try the next ready VM
	status    int  // otherwise the answer: 201 with view, or an error
	code, msg string
	view      map[string]any
}

// vmPoolClaimRetire is poolClaimRetireLocked under s.mu.
func (b *broker) vmPoolClaimRetire(id, slot, from, reason string) {
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	s.poolClaimRetireLocked(id, slot, from, reason)
}

// poolClaimPickLocked: the oldest ready VM of this shape (r6 2.2 step 7) moves to claiming with the complete signing request,
// saved before any call (r5 4.2 step 1); its worker owns it (poolActive). "" when none fits or the save failed. Caller holds s.mu.
func (s *vmStore) poolClaimPickLocked(c vmPoolClaim, vcpus, mem, disk int) (id, slot string) {
	return s.poolClaimPickThenLocked(c, vcpus, mem, disk, nil)
}

// poolClaimPickThenLocked is poolClaimPickLocked with first: run on the chosen VM before its claim is saved, and
// false refuses the pick with nothing changed. The storage fallback saves the VM's folder entry there, so the
// claim line is never on record without it (storage spec 2.3). Caller holds s.mu.
func (s *vmStore) poolClaimPickThenLocked(c vmPoolClaim, vcpus, mem, disk int, first func(id string) bool) (id, slot string) {
	if err := s.poolReadyLocked(); err != nil {
		log.Printf("vms: claim not started: %v", err)
		return "", ""
	}
	now := s.now().Unix()
	// R6: with vm_pool_bundle_check on, only a VM whose bundle is on the allowed set. A set that
	// cannot be trusted refuses the claim and retires nothing.
	var allowed map[string]bool
	if s.poolBundleCheck {
		var err error
		if allowed, err = s.poolAllowedBundlesLocked(); err != nil {
			log.Printf("vms: claim not started: %v", err)
			return "", ""
		}
	}
	var best *vmPoolRec
	var unlisted []*vmPoolRec
	for vid, pr := range s.poolRecs {
		rec := s.recs[vid]
		if _, ok := s.hosts[pr.Host]; !ok || !(pr.State == vmPoolReady && !s.poolActive[vid] && !s.busy[vid] && rec != nil) {
			continue
		}
		if !(rec.VCPUs == vcpus && rec.MemGiB == mem && rec.DiskGiB == disk) {
			continue
		}
		if !(rec.Account == vmPoolAccount(pr.Host) && rec.DesiredState == vmStateRunning && rec.Generation == 1 && rec.AuthorizedGeneration == 1) {
			continue
		}
		if !(rec.PaidThrough > now+vmPoolClaimMinPaid) {
			continue
		}
		p := s.pool[vid]
		if !(p.create != nil && p.claim == nil && p.retire == nil) {
			continue
		}
		if s.poolBundleCheck && !allowed[pr.Bundle] {
			unlisted = append(unlisted, pr)
			continue
		}
		if best == nil || pr.CreatedAt < best.CreatedAt || (pr.CreatedAt == best.CreatedAt && pr.VM < best.VM) {
			best = pr
		}
	}
	if len(unlisted) > 0 {
		// Never left ready: retiring is the durable fence, the keeper deletes them.
		prevs := make([]vmPoolRec, len(unlisted))
		for i, pr := range unlisted {
			prevs[i] = *pr
			pr.State, pr.Reason = vmPoolRetiring, "bundle_not_listed"
		}
		if err := s.savePoolStateLocked(); err != nil {
			for i, pr := range unlisted {
				*pr = prevs[i]
			}
			log.Printf("vms: claim not started: unlisted pool VMs not marked retiring: %v", err)
			return "", ""
		}
		log.Printf("vms: claim: retiring %d pool VM(s) whose bundle is not listed", len(unlisted))
	}
	if best == nil {
		return "", ""
	}
	if first != nil && !first(best.VM) {
		return "", ""
	}
	prev := *best
	cl := c
	cl.AssignmentID, cl.StartedAt, cl.ProofB64, cl.AssignmentSHA = newVMAssignmentID(), now, "", ""
	best.State, best.Claim = vmPoolClaiming, &cl
	if err := s.savePoolStateLocked(); err != nil {
		*best = prev
		log.Printf("vms: claim of %s not started: %v", best.VM, err)
		return "", ""
	}
	s.poolActive[best.VM] = true
	return best.VM, best.SlotID
}

// vmPoolClaimRun drives one VM's claim from where its record stands: claiming (live status, then the front signs) and signed
// (host assign, the customer's authorize, then the hand-over). The caller set poolActive[id]; this ends it.
func (b *broker) vmPoolClaimRun(ctx context.Context, id, slot string) vmPoolClaimEnd {
	s := b.vms
	defer s.poolRelease(id)
	next := vmPoolClaimEnd{next: true}
	s.mu.Lock()
	pr, rec := s.poolRecs[id], s.recs[id]
	if pr == nil || pr.SlotID != slot || pr.Claim == nil || rec == nil || (pr.State != vmPoolClaiming && pr.State != vmPoolSigned) {
		s.mu.Unlock()
		return next
	}
	h, c, state, launchID := s.hosts[pr.Host], *pr.Claim, pr.State, pr.LaunchID
	s.mu.Unlock()

	if state == vmPoolClaiming {
		// R3: the guest's live status right before the front signs. Not waiting: retire, no signature spent.
		doc, cerr := s.call(ctx, h, 10*time.Second, nil, "status", id)
		launch, waiting := vmPoolReadyLaunch(doc, id)
		identity, _ := doc["identity_document"].(string)
		if cerr != nil || !waiting || launch != launchID || identity == "" || doc["identity_sha256"] != sha(identity) {
			b.vmPoolClaimRetire(id, slot, vmPoolClaiming, "not_waiting")
			return next
		}
		proof, assignmentSHA, code := b.vmPoolAssignSign(ctx, id, slot, []byte(identity), c)
		switch code {
		case "":
			s.poolFrontResult(true)
		case "slot_unknown", "already_assigned": // this slot is lost (front restarted, or other inputs): the next VM may do
			s.poolFrontResult(true)
			b.vmPoolClaimRetire(id, slot, vmPoolClaiming, code)
			return next
		default: // the front itself failed: every VM needs it, so stop here
			s.poolFrontResult(false)
			b.vmPoolClaimRetire(id, slot, vmPoolClaiming, code)
			return vmPoolClaimEnd{status: 409, code: "pool_empty", msg: "the front did not sign; create the VM instead"}
		}
		s.mu.Lock()
		cur := s.poolCASLocked(id, slot, vmPoolClaiming)
		if cur == nil {
			s.mu.Unlock()
			return next
		}
		prev := *cur
		cl := *cur.Claim
		cl.ProofB64, cl.AssignmentSHA = base64.StdEncoding.EncodeToString(proof), assignmentSHA
		cur.State, cur.Claim = vmPoolSigned, &cl
		if err := s.savePoolStateLocked(); err != nil {
			*cur = prev // still claiming: a repeat gets the same proof from the front
			s.mu.Unlock()
			log.Printf("vms: claim of %s: proof not saved: %v", id, err)
			return vmPoolClaimEnd{status: 500, code: "state_not_saved", msg: "the claim could not be recorded; repeat it with the same request_id"}
		}
		c = cl
		s.mu.Unlock()
	}

	// From signed on the front is never asked again. A claim line on record means the
	// host ack and the authorize are done: only the hand-over is left.
	s.mu.Lock()
	lined := s.pool[id].claim != nil
	s.mu.Unlock()
	if !lined {
		raw, _ := base64.StdEncoding.DecodeString(c.ProofB64)
		p, err := parseVMPoolProof(raw)
		if err != nil {
			b.vmPoolClaimRetire(id, slot, vmPoolSigned, "bad_proof")
			return next
		}
		body := vmPoolAssignBody(p)
		ack, code := s.vmPoolHostAssign(ctx, h, id, body)
		if code == "ack_timeout" || code == "unknown" {
			ack, code = s.vmPoolHostAssign(ctx, h, id, body) // R9: the same VM once more, the same bytes
		}
		if code != "" || ack != c.AssignmentSHA {
			reason := "assign_refused"
			if code == "ack_timeout" || code == "unknown" {
				reason = "ack_timeout"
			}
			b.vmPoolClaimRetire(id, slot, vmPoolSigned, reason) // the slot is spent: never offered again
			return next
		}
		// R1: the customer's window on the running generation, before the answer.
		s.mu.Lock()
		var paid int64
		if r := s.recs[id]; r != nil {
			paid = r.PaidThrough
		}
		s.mu.Unlock()
		if c.PaidThrough > paid {
			if st, doc := b.vmPoolCall(ctx, b.authorizeVM, "POST", id, map[string]any{"paid_through": c.PaidThrough, "generation": 1}); st != 200 {
				log.Printf("vms: claim of %s: authorize refused: %d %s", id, st, vmPoolErrCode(doc))
				b.vmPoolClaimRetire(id, slot, vmPoolSigned, "authorize_refused")
				return next
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poolCASLocked(id, slot, vmPoolSigned) == nil {
		return next
	}
	if err := s.poolClaimCommitLocked(id); errors.Is(err, errPoolRequestTaken) {
		if s.pool[id].claim == nil {
			s.poolClaimRetireLocked(id, slot, vmPoolSigned, "request_taken")
		}
		return vmPoolClaimTaken
	} else if errors.Is(err, errPoolBundleNotListed) {
		s.poolClaimRetireLocked(id, slot, vmPoolSigned, "bundle_not_listed")
		return next
	} else if errors.Is(err, errPoolBundleListUnreadable) {
		log.Printf("vms: claim of %s: not handed over: %v", id, err)
		s.poolClaimRetireLocked(id, slot, vmPoolSigned, "bundle_list_unreadable")
		return next
	} else if err != nil {
		log.Printf("vms: claim of %s: not handed over: %v", id, err)
		return vmPoolClaimEnd{status: 500, code: "state_not_saved", msg: "the claim could not be recorded; repeat it with the same request_id"}
	}
	return vmPoolClaimEnd{status: 201, view: s.claimViewLocked(s.recs[id], s.poolRecs[id])}
}

// claimVM: POST /v1/broker/vms/claim {account, vcpus, mem_gib, disk_gib, ssh_public_key, request_id, paid_through}:
// hand a running pool VM to a customer (r6 2.2). request_id is required; one request id maps to one VM across claim and create (r5 4.2).
// 201 with the view and the proof; a replay 200 with the same; 409 pool_empty when no VM could be handed out (the caller then creates one).
func (b *broker) claimVM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Account      string `json:"account"`
		VCPUs        int    `json:"vcpus"`
		MemGiB       int    `json:"mem_gib"`
		DiskGiB      int    `json:"disk_gib"`
		SSHPublicKey string `json:"ssh_public_key"`
		RequestID    string `json:"request_id"`
		PaidThrough  int64  `json:"paid_through"`
	}
	if !readVMBody(w, r, &req, false) {
		return
	}
	if !vmRequestIDRE.MatchString(req.RequestID) {
		writeErr(w, 400, "invalid_request_id", "a claim needs request_id: 1 to 128 of letters, digits and _.:-")
		return
	}
	if !vmAccountRE.MatchString(req.Account) || strings.HasPrefix(req.Account, "pool:") {
		writeErr(w, 400, "invalid_account", "account must be 1 to 128 of letters, digits and _.:- and not a pool account")
		return
	}
	if req.VCPUs < 1 || req.VCPUs > vmMaxVCPUs || req.MemGiB < 1 || req.MemGiB > vmMaxMemGiB || req.DiskGiB < vmMinDiskGiB || req.DiskGiB > vmMaxDiskGiB {
		writeErr(w, 400, "invalid_size", "need a size create takes")
		return
	}
	key, err := normalizeSSHKey(req.SSHPublicKey)
	if err != nil {
		writeErr(w, 400, "invalid_ssh_public_key", err.Error())
		return
	}
	keys, err := vmAuthorizedKeysFile(key)
	if err != nil {
		writeErr(w, 400, "invalid_ssh_public_key", err.Error())
		return
	}
	s := b.vms
	now := s.now().Unix()
	if req.PaidThrough <= now+vmPoolClaimMinPaid || req.PaidThrough > now+366*24*3600 {
		writeErr(w, 400, "invalid_paid_through", "paid_through must be unix seconds at least two minutes ahead and within a year")
		return
	}
	reqHash := vmRequestHash(req.Account, req.VCPUs, req.MemGiB, req.DiskGiB, key, "")
	if s.poolClaimBirth {
		// The claim needs the journal for its birth: refuse before any VM is spent.
		if status, code, msg := s.resvCreateGate(); status != 0 || s.resv == nil {
			if status == 0 {
				status, code, msg = http.StatusServiceUnavailable, "reservation_journal_unavailable", "the VM was not claimed"
			}
			writeErr(w, status, code, msg)
			return
		}
	}
	ctx := context.WithoutCancel(r.Context()) // a claim that started finishes even if the caller goes away; its replay answers

	claim := vmPoolClaim{Account: req.Account, RequestID: req.RequestID, RequestHash: reqHash, PaidThrough: req.PaidThrough, AuthorizedKeys: keys}
	trial := false // this claim holds the breaker's one trial (poolFrontGateLocked)
	defer func() {
		if trial {
			s.mu.Lock()
			s.poolFrontTrial = false
			s.mu.Unlock()
		}
	}()
	for tries := 0; tries < vmPoolClaimTries; tries++ {
		s.mu.Lock()
		if s.poolRecsErr != nil {
			s.mu.Unlock()
			writeErr(w, 409, "pool_empty", "the pool state did not read at start; create the VM instead")
			return
		}
		id, slot := "", ""
		// A VM this request id already has: a finished claim, or a create's VM (one mapping, r5 4.2).
		// It wins over a stale claim record of the same request id.
		for _, old := range s.recs {
			if old.RequestID != req.RequestID {
				continue
			}
			pr := s.poolRecs[old.ID]
			if pr != nil && (pr.State == vmPoolClaiming || pr.State == vmPoolSigned) {
				continue // a hand-over cut short after vms.json: resumed below
			}
			var v map[string]any
			switch {
			case old.RequestHash != reqHash:
				s.mu.Unlock()
				writeErr(w, 409, "idempotency_key_reused", "this request id was used for a different claim")
				return
			case pr != nil && pr.State == vmPoolClaimed && pr.Claim != nil:
				v = s.claimViewLocked(old, pr)
			case old.DesiredState == vmStateCreating && s.busy[old.ID]:
				s.mu.Unlock()
				writeErr(w, 409, "vm_busy", "the create for this request id is still in flight")
				return
			default:
				v = s.view(old)
			}
			s.mu.Unlock()
			writeJSON(w, 200, v)
			return
		}
		// An in-flight claim with this request id (R4: retiring records are skipped).
		for vid, pr := range s.poolRecs {
			if pr.Claim == nil || pr.Claim.RequestID != req.RequestID || (pr.State != vmPoolClaiming && pr.State != vmPoolSigned) {
				continue
			}
			if pr.Claim.RequestHash != reqHash {
				s.mu.Unlock()
				writeErr(w, 409, "idempotency_key_reused", "this request id was used for a different claim")
				return
			}
			if s.poolActive[vid] {
				s.mu.Unlock()
				writeErr(w, 409, "vm_busy", "the claim for this request id is in flight")
				return
			}
			// A repeat of a claim that stopped: the same VM and the same stored request.
			id, slot = vid, pr.SlotID
		}
		if id != "" {
			s.poolActive[id] = true
		} else if pass, isTrial := s.poolFrontGateLocked(trial); pass {
			// A resume above is not gated: its VM is this claim's already.
			trial = trial || isTrial
			id, slot = s.poolClaimPickLocked(claim, req.VCPUs, req.MemGiB, req.DiskGiB)
			if id == "" {
				id, slot = s.poolClaimStoragePickLocked(claim, req.Account, req.VCPUs, req.MemGiB, req.DiskGiB)
			}
		}
		s.mu.Unlock()
		if id == "" {
			break
		}
		end := b.vmPoolClaimRun(ctx, id, slot)
		if end.next {
			continue
		}
		if end.status == 201 {
			writeJSON(w, 201, end.view)
			// After the 201 (storage spec 4.2): the hand-over never waits on Hippius.
			s.mu.Lock()
			rec := s.recs[id]
			hippius := rec != nil && rec.Storage != nil
			if hippius {
				// The day's first fallback, create or claim, is posted (spec 7).
				s.storageFirstPostLocked(id, rec.DiskGiB, s.fullHostsLocked(vmCreateReq{}))
			}
			s.mu.Unlock()
			if hippius {
				go s.storageEnsure(context.Background(), id, vmStorageByClaim)
			}
		} else {
			writeErr(w, end.status, end.code, end.msg)
		}
		return
	}
	writeErr(w, 409, "pool_empty", "no pool VM of this shape could be handed out; create the VM instead")
}
