// Reservation journal and the premade pool (AB 1033, piece 13b).
//
// A pool VM has no customer, so it has no birth in the reservation journal, and
// the journal must not hold it as birth_missing (startup rows D, D2 and G). A
// VM is exempt only by all three parts of this key, read from three stores:
//
//	vm-pool-state.json  a pool record for the id, not claimed, on the record's host
//	vms.json            the record's account is the pool account of that host
//	vm-pool.jsonl       a pool_create line for the id on that host, and no claim line
//
// A retired pool VM leaves a tombstone and no pool record; its key is the
// tombstone's pool account and host, a pool_create and a pool_retire line on
// that host, and no claim line.
//
// There is no marker on the VM record. A VM that fails any part is an ordinary
// VM to the journal. An exempt VM that the journal already has a line for is
// not skipped either (resvPoolSkip): the normal table then decides.
//
// With vm_pool_claim_birth (piece 15c) a claim writes the customer's birth
// after the claim line and before vms.json names the customer. Between those
// two writes the record is still the pool's while the journal may hold the
// customer's birth; resvPoolSkip leaves that hand-over to the claim. The live
// sweep is not changed: it writes nothing for such a VM and logs it once as
// held (row A) until the hand-over finishes.
package main

// poolRecExemptLocked: the vms.json record of id is a pool VM by the whole key. Caller holds s.mu.
func (s *vmStore) poolRecExemptLocked(id string) bool {
	rec := s.recs[id]
	if rec == nil {
		return false
	}
	pr := s.poolRecs[id]
	if pr == nil {
		return false
	}
	if pr.State == vmPoolClaimed {
		return false
	}
	if pr.Host != rec.Host {
		return false
	}
	if rec.Account != vmPoolAccount(pr.Host) {
		return false
	}
	p := s.pool[id]
	if p.create == nil {
		return false
	}
	if p.create.Host != rec.Host {
		return false
	}
	if p.claim != nil {
		return false
	}
	return true
}

// poolTombExemptLocked: the tombstone of id is a retired pool VM's. Caller holds s.mu.
func (s *vmStore) poolTombExemptLocked(id string) bool {
	t, ok := s.tombs[id]
	if !ok {
		return false
	}
	if t.Account != vmPoolAccount(t.Host) {
		return false
	}
	p := s.pool[id]
	if p.create == nil {
		return false
	}
	if p.create.Host != t.Host {
		return false
	}
	if p.retire == nil {
		return false
	}
	if p.claim != nil {
		return false
	}
	return true
}

// resvPoolExemptLocked: everything the store holds for id (record, tombstone or both) is a pool VM's. Caller holds s.mu.
func (s *vmStore) resvPoolExemptLocked(id string) bool {
	rec := s.recs[id]
	_, tomb := s.tombs[id]
	if rec == nil && !tomb {
		return false
	}
	if rec != nil && !s.poolRecExemptLocked(id) {
		return false
	}
	if tomb && !s.poolTombExemptLocked(id) {
		return false
	}
	return true
}

// resvPoolSkip: startup recovery leaves id alone. Either a pool VM by the key
// that the journal has no line for, or (vm_pool_claim_birth) a hand-over in
// flight: the claim line is on record and the journal has nothing for the VM
// or exactly this claim's birth. The claim or the keeper finishes a hand-over.
// Journal I/O outside s.mu.
func (s *vmStore) resvPoolSkip(id string) bool {
	s.mu.Lock()
	exempt := s.resvPoolExemptLocked(id)
	pending, c := s.poolHandOverPendingLocked(id)
	s.mu.Unlock()
	if !exempt && !pending {
		return false
	}
	v, seen, err := s.resv.VM(id)
	if err != nil {
		return false
	}
	if !seen {
		return true
	}
	b := v.Reserved
	return pending && b != nil && !v.ReservedConflict && v.Released == nil && b.Source == "claim" &&
		b.Account == c.Account && b.RequestIDSHA256 == resvSHA(c.RequestID)
}

// poolHandOverPendingLocked: with vm_pool_claim_birth, id is a signed pool VM
// whose claim line is on record and whose vms.json record is still the pool's:
// the hand-over stopped between the claim line and the owner save. The key:
// the pool record is signed with its claim, on the record's host; the record's
// account is that host's pool account and it has no tombstone; vm-pool.jsonl
// has the pool_create line on that host and this claim's line (same account,
// same assignment). Answers a copy of the saved claim. Caller holds s.mu.
func (s *vmStore) poolHandOverPendingLocked(id string) (bool, vmPoolClaim) {
	rec, pr, p := s.recs[id], s.poolRecs[id], s.pool[id]
	if !s.poolClaimBirth || rec == nil || pr == nil || pr.State != vmPoolSigned || pr.Claim == nil {
		return false, vmPoolClaim{}
	}
	if _, tomb := s.tombs[id]; tomb {
		return false, vmPoolClaim{}
	}
	if pr.Host != rec.Host || rec.Account != vmPoolAccount(pr.Host) {
		return false, vmPoolClaim{}
	}
	if p.create == nil || p.create.Host != rec.Host || p.claim == nil {
		return false, vmPoolClaim{}
	}
	if p.claim.Account != pr.Claim.Account || p.claim.AssignmentSHA256 != pr.Claim.AssignmentSHA {
		return false, vmPoolClaim{}
	}
	return true, *pr.Claim
}

// resvPoolClaimedLocked: vm-pool.jsonl has a claim line for id. Such a VM is a customer's from that line on; its record's created_at is the pool's, so it never gets a migration birth. Caller holds s.mu.
func (s *vmStore) resvPoolClaimedLocked(id string) bool {
	return s.pool[id].claim != nil
}

// resvPoolClaimed is resvPoolClaimedLocked under s.mu.
func (s *vmStore) resvPoolClaimed(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resvPoolClaimedLocked(id)
}
