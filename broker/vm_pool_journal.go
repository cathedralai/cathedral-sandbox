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

// resvPoolSkip: startup recovery leaves id alone: a pool VM by the key that the journal has no line for. Journal I/O outside s.mu.
func (s *vmStore) resvPoolSkip(id string) bool {
	s.mu.Lock()
	exempt := s.resvPoolExemptLocked(id)
	s.mu.Unlock()
	if !exempt {
		return false
	}
	_, seen, err := s.resv.VM(id)
	return err == nil && !seen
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
