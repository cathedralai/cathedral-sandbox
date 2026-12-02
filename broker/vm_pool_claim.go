package main

// Premade VM claim (AB 1033, VM GA spec r6 2.2 with review rules R1, R3, R4,
// R9; r5 4.2; piece 15a). Off unless vm_pool_claims is set: without it the
// route does not exist and nothing here runs. The route is
// vm_pool_claim_route.go; these are its steps.
//
// Standing gate: the reservation journal birth of a claim is written only with
// vm_pool_claim_birth (piece 15c), off by default. Without it nothing here
// writes a journal line.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	vmPoolClaimStale       int64 = 60  // a claiming or signed record no worker holds is abandoned after this (r6 2.2 step 6)
	vmPoolClaimMinPaid     int64 = 120 // pick only VMs paid this far ahead: nothing renews a VM while it is being claimed
	vmPoolClaimTries             = 2   // VMs one claim may spend: the first and one retry (r6 2.2 step 5)
	vmPoolAssignTimeout          = 15 * time.Second
	vmPoolProofMax               = 32768                        // room_receipts.py VM_SLOT_PROOF_MAX
	vmPoolAssignSchema           = "cathedral.vm.assign/v1"     // vm_mailbox.py ASSIGN_SCHEMA
	vmPoolAssignmentSchema       = "cathedral.vm.assignment/v1" // vm_mailbox.py ASSIGNMENT_SCHEMA
)

var vmHostErrRE = regexp.MustCompile(`^[a-z][a-z_]{0,63}$`)

// errPoolRequestTaken: another VM record holds the claim's request id (a
// create made it meanwhile). The claim refuses: one request id, one owner.
var errPoolRequestTaken = errors.New("another VM holds this request id")

// vmRequestHash is createVM's request hash recipe (vms.go), with host "" for
// a claim, so one request id maps to one VM across both routes (r5 4.2). It
// must stay equal to createVM's; TestVMPoolClaimReplaysOneVM pins it.
func vmRequestHash(account string, vcpus, mem, disk int, key, host string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{account, strconv.Itoa(vcpus), strconv.Itoa(mem),
		strconv.Itoa(disk), key, host}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// poolClaimTakenLocked reports whether a VM other than id holds reqID.
// Caller holds s.mu.
func (s *vmStore) poolClaimTakenLocked(id, reqID string) bool {
	for _, r := range s.recs {
		if r.ID != id && r.RequestID == reqID {
			return true
		}
	}
	return false
}

// vmAuthorizedKeysFile is the one key file the guest takes for this key
// (vm_mailbox.check_authorized_keys): "type base64", no comment, newline
// ended. Base64 that is not canonical is refused here, not at the front.
func vmAuthorizedKeysFile(key string) (string, error) {
	parts := strings.Fields(key)
	if len(parts) < 2 {
		return "", fmt.Errorf("ssh_public_key has no base64 part")
	}
	blob, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil || base64.StdEncoding.EncodeToString(blob) != parts[1] {
		return "", fmt.Errorf("ssh_public_key base64 is not canonical")
	}
	return parts[0] + " " + parts[1] + "\n", nil
}

// newVMAssignmentID is a fresh assignment id, 32 hex (made once per claim).
func newVMAssignmentID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// vmPoolProof is what the broker reads of a slot proof: the assignment and
// its signature. The guest checks the signature; the customer checks the rest.
type vmPoolProof struct {
	assignmentB64, signatureB64 string
	assignment                  []byte
}

// parseVMPoolProof reads the assignment and its 64-byte signature out of a slot proof.
func parseVMPoolProof(proof []byte) (vmPoolProof, error) {
	if len(proof) == 0 || len(proof) > vmPoolProofMax {
		return vmPoolProof{}, fmt.Errorf("proof length %d out of range", len(proof))
	}
	var doc struct {
		AssignmentB64 string `json:"assignment_b64"`
		SignatureB64  string `json:"assignment_signature_b64"`
	}
	if err := json.Unmarshal(proof, &doc); err != nil {
		return vmPoolProof{}, err
	}
	assignment, err := base64.StdEncoding.DecodeString(doc.AssignmentB64)
	if err != nil || len(assignment) == 0 {
		return vmPoolProof{}, fmt.Errorf("bad assignment_b64")
	}
	sig, err := base64.StdEncoding.DecodeString(doc.SignatureB64)
	if err != nil || len(sig) != 64 {
		return vmPoolProof{}, fmt.Errorf("bad signature_b64")
	}
	return vmPoolProof{doc.AssignmentB64, doc.SignatureB64, assignment}, nil
}

// vmPoolAssignBody is the slot 4 record vm-ctl assign takes on stdin
// (vm_mailbox.parse_assign_body).
func vmPoolAssignBody(p vmPoolProof) []byte {
	// Fields in sorted order and only base64 and schema text: json.Marshal gives the canonical bytes.
	raw, _ := json.Marshal(struct {
		AssignmentB64 string `json:"assignment_b64"`
		Schema        string `json:"schema"`
		SignatureB64  string `json:"signature_b64"`
	}{p.assignmentB64, vmPoolAssignSchema, p.signatureB64})
	return raw
}

// vmPoolAssignSign: the front signs the assignment with the slot key (POST
// /room/vm-assign, r5 4.2 step 2). code "" on success; "slot_unknown" and
// "already_assigned" are this slot's answers (try the next VM); "front_failed"
// and "bad_proof" are the front's (stop the claim).
func (b *broker) vmPoolAssignSign(ctx context.Context, id, slot string, identity []byte, c vmPoolClaim) (proof []byte, assignmentSHA, code string) {
	h := b.hotelByID(b.vms.poolFront)
	if h == nil {
		return nil, "", "front_failed"
	}
	// The same four inputs get the same bytes from the front, so a resume sends exactly these.
	body, _ := json.Marshal(map[string]string{
		"slot_id":             slot,
		"identity_b64":        base64.StdEncoding.EncodeToString(identity),
		"assignment_id":       c.AssignmentID,
		"authorized_keys_b64": base64.StdEncoding.EncodeToString([]byte(c.AuthorizedKeys)),
	})
	status, _, raw, err := h.doBase(ctx, h.cfg.Health, "POST", "/room/vm-assign", nil, body, 10*time.Second)
	if err != nil {
		log.Printf("vms: claim of %s: front: %v", id, err)
		return nil, "", "front_failed"
	}
	if status != 200 {
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		ec := vmPoolErrCode(doc)
		if (status == 404 && ec == "slot_unknown") || (status == 409 && ec == "already_assigned") {
			return nil, "", ec
		}
		log.Printf("vms: claim of %s: front answered %d %s", id, status, ec)
		return nil, "", "front_failed"
	}
	var ans struct {
		ProofB64    string `json:"proof_b64"`
		ProofSHA256 string `json:"proof_sha256"`
	}
	if json.Unmarshal(raw, &ans) != nil {
		return nil, "", "bad_proof"
	}
	proof, err = base64.StdEncoding.DecodeString(ans.ProofB64)
	if err != nil {
		return nil, "", "bad_proof"
	}
	p, perr := parseVMPoolProof(proof)
	if perr != nil || sha(string(proof)) != ans.ProofSHA256 {
		return nil, "", "bad_proof"
	}
	// A front that signs other keys must never get them installed.
	var a struct {
		AssignmentID      string `json:"assignment_id"`
		AuthorizedKeysB64 string `json:"authorized_keys_b64"`
		IdentitySHA256    string `json:"identity_sha256"`
		Schema            string `json:"schema"`
		VMID              string `json:"vm_id"`
	}
	if json.Unmarshal(p.assignment, &a) != nil ||
		a.AssignmentID != c.AssignmentID ||
		a.AuthorizedKeysB64 != base64.StdEncoding.EncodeToString([]byte(c.AuthorizedKeys)) ||
		a.IdentitySHA256 != sha(string(identity)) ||
		a.Schema != vmPoolAssignmentSchema ||
		a.VMID != id {
		log.Printf("vms: claim of %s: the front's proof names another assignment", id)
		return nil, "", "bad_proof"
	}
	return proof, sha(string(p.assignment)), ""
}

// vmPoolHostAssign: host vm-ctl assign of a running pool VM: slot 4 gets the
// record, then the host waits for the guest's ack (r6 2.2 step 3). code ""
// with the ack's assignment sha; "unknown" when the outcome is not known;
// otherwise the host's refusal code (ack_timeout among them).
func (s *vmStore) vmPoolHostAssign(ctx context.Context, h vmHostConfig, id string, body []byte) (ackSHA, code string) {
	ctx, cancel := context.WithTimeout(ctx, vmPoolAssignTimeout)
	defer cancel()
	out, exit, err := s.exec.Run(ctx, h, body, "assign", id, "--generation", "1")
	if err != nil {
		log.Printf("vms: host %s: assign %s: %v", h.ID, id, err)
		return "", "unknown"
	}
	if exit == 0 {
		doc, cerr := vmHostDoc(h, "assign", out)
		if cerr != nil {
			return "", "unknown"
		}
		ack, _ := doc["assignment_sha256"].(string)
		if !vmSHA256HexRE.MatchString(ack) {
			return "", "unknown"
		}
		return ack, ""
	}
	// vm-ctl ends its answer with a newline: trim first, then take the last line.
	last := strings.TrimSpace(string(out))
	if i := strings.LastIndex(last, "\n"); i >= 0 {
		last = last[i+1:]
	}
	var doc map[string]any
	_ = json.Unmarshal([]byte(last), &doc)
	e, _ := doc["error"].(string)
	if !vmHostErrRE.MatchString(e) {
		e = "vm_host_refused"
	}
	log.Printf("vms: host %s: assign %s: exit %d %s", h.ID, id, exit, e)
	return "", e
}

// poolClaimRetireLocked moves a claim's VM from state from to retiring, saved;
// the keeper deletes it. False when the record moved on or the save failed
// (it then stays as it is, and the keeper's abandon rule retires it). Caller
// holds s.mu.
func (s *vmStore) poolClaimRetireLocked(id, slot, from, reason string) bool {
	pr := s.poolCASLocked(id, slot, from)
	if pr == nil {
		return false
	}
	prev := *pr
	pr.State, pr.Reason = vmPoolRetiring, reason
	if err := s.savePoolStateLocked(); err != nil {
		*pr = prev
		log.Printf("vms: claim of %s: not marked retiring (%s): %v", id, reason, err)
		return false
	}
	log.Printf("vms: claim of %s: retiring (%s)", id, reason)
	// A Hippius claim that moves on: nothing was minted before the 201; the
	// storage loop drops the folder and its entry (storage spec 4.2).
	s.markStorageDeletingLocked(id)
	return true
}

// poolClaimCommitLocked hands a signed pool VM to its customer, in this order,
// each durable before the next (R5, PR 881): the claim line in vm-pool.jsonl,
// then with vm_pool_claim_birth the reservation journal birth, then vms.json
// with the customer's account and request id, then the pool record as claimed.
// A repeat after a failure appends nothing twice: the birth is built only from
// what is already durable, so the journal takes the same bytes as a repeat.
// Caller holds s.mu and the VM's poolActive mark. With vm_pool_claim_birth the
// lock is released around the journal append (journal I/O never runs under
// s.mu) and taken again before this returns.
func (s *vmStore) poolClaimCommitLocked(id string) error {
	pr, rec := s.poolRecs[id], s.recs[id]
	if pr == nil || pr.State != vmPoolSigned || pr.Claim == nil || rec == nil {
		return fmt.Errorf("%s is not a signed claim", id)
	}
	c := pr.Claim
	if s.poolClaimTakenLocked(id, c.RequestID) {
		return errPoolRequestTaken // before the claim line: this VM can still be retired
	}
	// A boot-disk pool VM may be a Hippius claim whose entry did not read: its
	// ordered size is unknown, so it is not handed over (500, repeat; storage
	// spec 2.3).
	if s.st != nil && s.st.err != nil && rec.DiskGiB == s.st.cfg.BootDiskGiB {
		s.alertOncePerDayLocked("storage-fenced-claim", fmt.Sprintf("vms: claims of boot-disk pool VMs answer 500 until the storage state reads (%v): a Hippius claim's ordered size is unknown", s.st.err))
		return errors.New("vm-storage.json did not read: a boot-disk pool VM is not handed over")
	}
	// The ordered size: a Hippius claim's entry holds it (storage spec 2.3, B2).
	// The record and the journal birth carry it, so the API's checks and the
	// journal's see one size; the host keeps the boot disk.
	ordered := rec.DiskGiB
	if s.st != nil && s.st.err == nil {
		if e := s.st.entries[id]; e != nil && e.State != vmStorageDeleting {
			ordered = e.OrderedDiskGiB
		}
	}
	// R6 again, under the same lock as the claim line: a bundle dropped from the allowed set after
	// the pick is not handed over. Once the claim line is on record the hand-over only finishes,
	// so a repeat after a failed journal birth or owner save is never stopped here.
	if s.poolBundleCheck && s.pool[id].claim == nil {
		allowed, err := s.poolAllowedBundlesLocked()
		if err != nil {
			return err
		}
		if !allowed[pr.Bundle] {
			return errPoolBundleNotListed
		}
	}
	line, err := s.appendPoolLineLocked(vmPoolLine{Event: "claim", VM: id, Host: pr.Host, Account: c.Account,
		From: vmPoolAccount(pr.Host), Generation: 1, AssignmentSHA256: c.AssignmentSHA})
	if err != nil {
		return fmt.Errorf("claim line: %w", err)
	}
	if s.poolClaimBirth {
		birth := vmPoolClaimBirth(rec, c, line.At)
		birth.DiskGiB = ordered
		s.mu.Unlock()
		berr := s.resvAppendClaimBirth(birth)
		s.mu.Lock()
		if berr != nil {
			return fmt.Errorf("journal birth: %w", berr)
		}
		if s.poolRecs[id] != pr || s.recs[id] != rec || pr.State != vmPoolSigned || pr.Claim != c {
			return fmt.Errorf("%s changed during the journal birth", id)
		}
		if s.poolClaimTakenLocked(id, c.RequestID) {
			// A create took the request id while the lock was released. The birth is
			// on the journal, so this VM is never retired: it stays signed and fenced
			// and the keeper raises the OPS-ALERT (PR 885 L1).
			return errPoolRequestTaken
		}
	}
	prev := *rec
	rec.Account, rec.RequestID, rec.RequestHash, rec.DiskGiB = c.Account, c.RequestID, c.RequestHash, ordered
	if err := s.saveLocked(); err != nil {
		*rec = prev
		return fmt.Errorf("vms.json: %w", err)
	}
	pr.State = vmPoolClaimed
	if err := s.savePoolStateLocked(); err != nil {
		// vms.json already names the customer; a repeat saves this again.
		pr.State = vmPoolSigned
		return fmt.Errorf("%s: %w", vmPoolStateFile, err)
	}
	return nil
}

// vmPoolClaimBirth is the journal birth of a claim: the customer's reservation
// starts at the claim line's time. Every field comes from durable state (the
// record, the saved claim, the claim line), so a repeat builds the same bytes.
// created_at stays the record's, which is the pool's create time.
func vmPoolClaimBirth(rec *vmRecord, c *vmPoolClaim, claimAt int64) resvReserved {
	return resvReserved{
		resvEnvelope: resvEnvelope{VM: rec.ID, Account: c.Account, AccountSource: "reserved", EffectiveAt: claimAt},
		Host:         rec.Host, VCPUs: rec.VCPUs, MemGiB: rec.MemGiB, DiskGiB: rec.DiskGiB, CreatedAt: rec.CreatedAt,
		RequestIDSHA256: resvSHA(c.RequestID), Source: "claim",
	}
}

// resvAppendClaimBirth writes a claim's birth; the same birth again appends
// nothing. Caller does not hold s.mu.
func (s *vmStore) resvAppendClaimBirth(birth resvReserved) error {
	if s.resv == nil {
		return errors.New("the reservation journal is not open")
	}
	_, _, err := s.resv.Append(birth)
	return err
}

// claimViewLocked is the claim answer: the VM's view plus the proof, the same
// bytes on every replay. Caller holds s.mu.
func (s *vmStore) claimViewLocked(rec *vmRecord, pr *vmPoolRec) map[string]any {
	v := s.view(rec)
	proof, _ := base64.StdEncoding.DecodeString(pr.Claim.ProofB64)
	v["proof_b64"], v["proof_sha256"], v["assignment_sha256"] = pr.Claim.ProofB64, sha(string(proof)), pr.Claim.AssignmentSHA
	return v
}
