package main

import (
	"context"
	"errors"
	"log"
	"sort"
	"sync"
	"time"
)

const (
	vmPoolTickEvery         = 15 * time.Second
	vmPoolPaidWindow  int64 = 600 // seconds of paid_through per authorize: first boot plus margin (r5 4.1)
	vmPoolRenewBefore int64 = 300 // renew once this little is left; host enforce stops at paid_through
	vmPoolPrepBackoff int64 = 300 // after a failed prep, its vm_pool entry waits this long before the next
)

// runVMPoolKeeper runs a keeper pass now and every vmPoolTickEvery until ctx
// ends. Started only when poolOn.
func (b *broker) runVMPoolKeeper(ctx context.Context) {
	if trialSkips("VM pool keeper") {
		return
	}
	t := time.NewTicker(vmPoolTickEvery)
	defer t.Stop()
	for {
		b.vmPoolTick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// poolTargetOfLocked returns the vm_pool entry a pool VM counts for, or -1. Caller holds s.mu.
func (s *vmStore) poolTargetOfLocked(id string) int {
	pr, rec := s.poolRecs[id], s.recs[id]
	if pr == nil || rec == nil {
		return -1
	}
	for i, t := range s.poolTargets {
		if t.Host == pr.Host && t.VCPUs == rec.VCPUs && t.MemGiB == rec.MemGiB && t.DiskGiB == rec.DiskGiB {
			return i
		}
	}
	return -1
}

// vmPoolTick runs one keeper pass. It decides under s.mu and saves every state
// change before it starts any host or front call; the calls then run in
// goroutines, one owner per VM (poolActive) and per vm_pool entry (poolFilling).
// The answer lets a test wait for them.
func (b *broker) vmPoolTick(ctx context.Context) *sync.WaitGroup {
	s := b.vms
	var wg sync.WaitGroup
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.poolRecsErr != nil {
		return &wg // nothing of the pool runs on a state file that did not read
	}
	now := s.now().Unix()
	prev := map[string]vmPoolRec{} // copy of every record, to undo the pass if its save fails
	for id, pr := range s.poolRecs {
		prev[id] = *pr
	}
	prevHolds := map[string]vmPoolHold{} // and of every hold (vm_pool_evict.go)
	for rid, h := range s.poolHolds {
		prevHolds[rid] = *h
	}
	changed := false
	retire := func(pr *vmPoolRec, reason string) {
		pr.State, pr.Reason = vmPoolRetiring, reason
		changed = true
	}
	// Step 1: every record whose id is NOT in s.poolActive (skip active ones entirely).
	for id, pr := range s.poolRecs {
		if s.poolActive[id] {
			continue
		}
		rec := s.recs[id]
		if rec == nil {
			delete(s.poolRecs, id)
			changed = true
		} else if pr.State == vmPoolPrepping {
			retire(pr, "prep_interrupted")
		} else if pr.State == vmPoolReady && (rec.DesiredState != vmStateRunning || rec.PaidThrough <= now) {
			retire(pr, "lapsed")
		} else if s.poolClaims && (pr.State == vmPoolClaiming || pr.State == vmPoolSigned) && s.pool[id].claim == nil &&
			now-pr.Claim.StartedAt >= vmPoolClaimStale {
			// Only with vm_pool_claims on: off, no claim code runs and claim records stay as they are.
			// No worker and no hand-over on record: nobody waits for it any more.
			// A repeat of the claim gets a fresh VM.
			retire(pr, "claim_abandoned")
		}
	}
	// Holds (vm_pool_evict.go; none while vm_pool_evict is off): released at
	// expires_at, or once a vms.json record holds the request id. Never while
	// its create waits on it.
	for rid, h := range s.poolHolds {
		if !s.poolHoldWait[rid] && (h.ExpiresAt <= now || s.requestHeldLocked(rid)) {
			delete(s.poolHolds, rid)
			changed = true
		}
	}
	// Step 2: per vm_pool entry.
	members := make([][]*vmPoolRec, len(s.poolTargets))
	for id, pr := range s.poolRecs {
		if pr.State != vmPoolPrepping && pr.State != vmPoolReady {
			continue // retiring, or leaving the pool by a claim
		}
		i := s.poolTargetOfLocked(id)
		if i < 0 {
			if pr.State == vmPoolReady && !s.poolActive[id] {
				retire(pr, "no_target")
			}
			continue
		}
		members[i] = append(members[i], pr)
	}
	for i, t := range s.poolTargets {
		m := members[i]
		sort.Slice(m, func(x, y int) bool {
			if m[x].CreatedAt != m[y].CreatedAt {
				return m[x].CreatedAt < m[y].CreatedAt
			}
			return m[x].VM < m[y].VM
		})
		extra := len(members[i]) - t.Count
		for _, pr := range members[i] {
			if extra <= 0 {
				break
			}
			if pr.State == vmPoolReady && !s.poolActive[pr.VM] {
				retire(pr, "over_target")
				extra--
			}
		}
	}
	// Every pool VM of an entry counts toward its count until it is gone,
	// retiring ones too: a host that refuses deletes must not let the pool grow
	// past its size.
	held := make([]int, len(s.poolTargets))
	for id, pr := range s.poolRecs {
		if pr.State == vmPoolClaimed {
			continue // the customer's VM: the pool refills
		}
		if i := s.poolTargetOfLocked(id); i >= 0 {
			held[i]++
		}
	}
	// Step 3: save before any call.
	if changed {
		if err := s.savePoolStateLocked(); err != nil {
			s.poolRecs = map[string]*vmPoolRec{}
			for id, r := range prev {
				r := r
				s.poolRecs[id] = &r
			}
			s.poolHolds = map[string]*vmPoolHold{}
			for rid, h := range prevHolds {
				h := h
				s.poolHolds[rid] = &h
			}
			log.Printf("vms: pool pass not saved, nothing started: %v", err)
			return &wg
		}
	}
	// Step 4: start the calls. Each worker owns its VM (poolActive) or entry
	// (poolFilling) until it ends.
	for id, pr := range s.poolRecs {
		if s.poolActive[id] {
			continue
		}
		if pr.State == vmPoolRetiring {
			s.poolActive[id] = true
			wg.Add(1)
			go func() {
				defer wg.Done()
				b.vmPoolRetire(ctx, id)
			}()
		} else if pr.State == vmPoolReady && s.recs[id] != nil && s.recs[id].PaidThrough-now <= vmPoolRenewBefore {
			s.poolActive[id] = true
			wg.Add(1)
			go func() {
				defer wg.Done()
				b.vmPoolRenew(ctx, id)
			}()
		} else if s.poolClaims && pr.State == vmPoolSigned && s.pool[id].claim != nil {
			// The claim line is on record, so the ack and the authorize were done:
			// only the saves are left, and they make no call.
			s.poolActive[id] = true // the commit may release s.mu for the journal birth
			err := s.poolClaimCommitLocked(id)
			delete(s.poolActive, id)
			if errors.Is(err, errPoolRequestTaken) {
				// Claimed on record but another VM holds the request id: neither handed
				// over nor deleted (a claimed VM never returns to the pool). An operator decides.
				log.Printf("[OPS-ALERT] vms: claim of %s: another VM holds request id %s; left fenced", id, pr.Claim.RequestID)
			} else if err != nil {
				log.Printf("vms: claim of %s: hand-over not finished: %v", id, err)
			}
		}
	}
	for i, t := range s.poolTargets {
		if held[i] < t.Count && !s.poolFilling[i] && now >= s.poolPrepAfter[i] {
			s.poolFilling[i] = true
			wg.Add(1)
			go func() {
				defer wg.Done()
				b.vmPoolPrep(ctx, i)
			}()
		}
	}
	return &wg
}

// vmPoolRenew raises paid_through of a ready pool VM on its own generation (r6
// 2.1 step 4; a same-generation authorize only raises it). A refusal is logged;
// a VM whose window runs out is retired by a later pass (lapsed).
func (b *broker) vmPoolRenew(ctx context.Context, id string) {
	s := b.vms
	defer s.poolRelease(id)
	s.mu.Lock()
	pr, rec := s.poolRecs[id], s.recs[id]
	if pr == nil || pr.State != vmPoolReady || rec == nil {
		s.mu.Unlock()
		return
	}
	gen := rec.Generation
	s.mu.Unlock()
	pt := s.now().Unix() + vmPoolPaidWindow
	if st, doc := b.vmPoolCall(ctx, b.authorizeVM, "POST", id, map[string]any{"paid_through": pt, "generation": gen}); st != 200 {
		log.Printf("vms: pool renew of %s refused: %d %s", id, st, vmPoolErrCode(doc))
	}
}

// vmPoolRetire ends a retiring pool VM: the pool_retire line first (R10, when
// the VM has a pool_create line), then the operator delete (it closes a running
// generation with its receipt before the host delete, and tombstones), and the
// pool record leaves last, once the VM left vms.json. Any failure leaves it
// retiring for the next pass.
func (b *broker) vmPoolRetire(ctx context.Context, id string) {
	s := b.vms
	defer s.poolRelease(id)
	s.mu.Lock()
	pr := s.poolRecs[id]
	if pr == nil || pr.State != vmPoolRetiring {
		s.mu.Unlock()
		return
	}
	if err := s.poolReadyLocked(); err != nil {
		s.mu.Unlock()
		log.Printf("vms: pool retire of %s waits: %v", id, err)
		return
	}
	if s.pool[id].create != nil {
		if _, err := s.appendPoolLineLocked(vmPoolLine{Event: "pool_retire", VM: id, Host: pr.Host, Reason: pr.Reason}); err != nil {
			s.mu.Unlock()
			log.Printf("vms: pool retire of %s waits: pool_retire not written: %v", id, err)
			return
		}
	}
	exists := s.recs[id] != nil
	s.mu.Unlock()
	if exists {
		if st, doc := b.vmPoolCall(ctx, b.deleteVM, "DELETE", id, map[string]any{"confirm": id}); st != 200 {
			log.Printf("vms: pool retire of %s: delete refused: %d %s", id, st, vmPoolErrCode(doc))
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recs[id] != nil || s.poolRecs[id] != pr {
		return
	}
	delete(s.poolRecs, id)
	if err := s.savePoolStateLocked(); err != nil {
		// Its VM is gone from vms.json, so a pass after a restart drops the record again.
		log.Printf("vms: %s not saved after the retire of %s: %v", vmPoolStateFile, id, err)
	}
}
