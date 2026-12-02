package main

import (
	"context"
	"log"
	"strconv"
	"time"
)

// vmPoolPrep makes one pool VM for vm_pool entry i (r6 2.1): the pool record,
// the vms.json record and the pool_create line, each durable before the next
// step; then the front's slot key, host create --pool, authorize and start of
// generation 1 under pool:<host>, and ready checks. Every call runs only while
// the record is still prepping with its slot id. A failure moves it to retiring,
// which the next pass deletes; it is never resumed.
func (b *broker) vmPoolPrep(ctx context.Context, i int) {
	s := b.vms
	t := s.poolTargets[i]
	ready := false
	defer func() {
		s.mu.Lock()
		delete(s.poolFilling, i)
		if !ready {
			// A front or host that keeps refusing costs one record every few
			// minutes, not one every pass.
			s.poolPrepAfter[i] = s.now().Unix() + vmPoolPrepBackoff
		}
		s.mu.Unlock()
	}()

	// 1. Place and record, under s.mu.
	s.mu.Lock()
	if err := s.poolReadyLocked(); err != nil {
		s.mu.Unlock()
		log.Printf("vms: pool prep on %s not started: %v", t.Host, err)
		return
	}
	h, port, ok := s.placeLocked(t.Host, t.VCPUs, t.MemGiB, t.DiskGiB)
	if !ok {
		s.mu.Unlock()
		log.Printf("vms: pool prep on %s not started: no capacity or SSH port", t.Host)
		return
	}
	id := s.newID()
	for s.recs[id] != nil || s.idUsedLocked(id) || s.poolRecs[id] != nil || s.poolSeenLocked(id) {
		id = s.newID()
	}
	now := s.now().Unix()
	slot := newVMSlotID()
	s.poolRecs[id] = &vmPoolRec{VM: id, Host: h.ID, State: vmPoolPrepping, SlotID: slot, CreatedAt: now}
	if err := s.savePoolStateLocked(); err != nil {
		delete(s.poolRecs, id)
		s.mu.Unlock()
		log.Printf("vms: pool prep on %s not started: %v", t.Host, err)
		return
	}
	s.poolActive[id] = true
	defer s.poolRelease(id)
	rec := &vmRecord{ID: id, Account: vmPoolAccount(h.ID), Host: h.ID, SSHPort: port, VCPUs: t.VCPUs, MemGiB: t.MemGiB, DiskGiB: t.DiskGiB,
		DesiredState: vmStateCreating, CreatedAt: now}
	s.recs[id] = rec // holds the port and the capacity while the host works
	if err := s.saveLocked(); err != nil {
		delete(s.recs, id)
		s.mu.Unlock()
		// The pool record without its VM is dropped by the next pass.
		log.Printf("vms: pool prep of %s stopped: vms.json not saved: %v", id, err)
		return
	}
	if _, err := s.appendPoolLineLocked(vmPoolLine{Event: "pool_create", VM: id, Host: h.ID, Account: vmPoolAccount(h.ID)}); err != nil {
		s.mu.Unlock()
		log.Printf("vms: pool prep of %s stopped: pool_create not written: %v", id, err)
		b.vmPoolPrepFail(id, slot, "history_unavailable")
		return
	}
	s.mu.Unlock()

	// 2. The front's slot key: the key the VM's v2 identity names (r6 2.1 step 1).
	key, err := b.vmPoolSlotKey(ctx, slot)
	if err != nil {
		log.Printf("vms: pool prep of %s stopped: %v", id, err)
		b.vmPoolPrepFail(id, slot, "slot_key_refused")
		return
	}

	// 3. Host create --pool: no SSH key on stdin, the identity names the slot key.
	s.mu.Lock()
	if s.poolCASLocked(id, slot, vmPoolPrepping) == nil || s.busy[id] {
		s.mu.Unlock()
		return
	}
	s.busy[id] = true
	s.mu.Unlock()
	_, cerr := s.call(ctx, h, 3*time.Minute, nil, "create", id,
		"--vcpus", strconv.Itoa(t.VCPUs), "--mem-gib", strconv.Itoa(t.MemGiB),
		"--disk-gib", strconv.Itoa(t.DiskGiB), "--ssh-port", strconv.Itoa(port),
		"--pool", "--assignment-key", key)
	s.mu.Lock()
	delete(s.busy, id)
	if cerr != nil {
		// Refused or unknown: the retire's delete clears whatever the host has.
		rec.LastError = "create: " + cerr.code
		_ = s.saveLocked()
		s.mu.Unlock()
		log.Printf("vms: pool prep of %s stopped: host create: %s", id, cerr.code)
		b.vmPoolPrepFail(id, slot, "create_failed")
		return
	}
	rec.DesiredState, rec.LastError = vmStateStopped, ""
	if err := s.saveLocked(); err != nil {
		s.mu.Unlock()
		log.Printf("vms: pool prep of %s stopped: vms.json not saved after create: %v", id, err)
		b.vmPoolPrepFail(id, slot, "state_not_saved")
		return
	}
	s.mu.Unlock()

	// 4. Authorize and start generation 1 under the pool account (r6 2.1 step 2), through the
	// operator handlers: the same intent, receipt and capacity fences as any run.
	if !b.vmPoolStillPrepping(id, slot) {
		return
	}
	if st, doc := b.vmPoolCall(ctx, b.authorizeVM, "POST", id, map[string]any{"paid_through": s.now().Unix() + vmPoolPaidWindow, "generation": 1}); st != 200 {
		log.Printf("vms: pool prep of %s stopped: authorize: %d %s", id, st, vmPoolErrCode(doc))
		b.vmPoolPrepFail(id, slot, "authorize_refused")
		return
	}
	if !b.vmPoolStillPrepping(id, slot) {
		return
	}
	if st, doc := b.vmPoolCall(ctx, b.startVM, "POST", id, map[string]any{"generation": 1}); st != 200 {
		log.Printf("vms: pool prep of %s stopped: start: %d %s", id, st, vmPoolErrCode(doc))
		b.vmPoolPrepFail(id, slot, "start_refused")
		return
	}

	// 5. Ready: a live SSH banner of the current launch and the guest waiting for its
	// assignment (r6 2.1 step 3). The VM is not stopped.
	for n := 0; n < s.poolPolls; n++ {
		select {
		case <-ctx.Done():
			return // left prepping: the first pass after a restart retires it
		case <-time.After(s.poolPoll):
		}
		if !b.vmPoolStillPrepping(id, slot) {
			return
		}
		doc, cerr := s.call(ctx, h, 15*time.Second, nil, "status", id)
		if cerr != nil {
			continue
		}
		launch, isReady := vmPoolReadyLaunch(doc, id)
		if !isReady {
			continue
		}
		s.mu.Lock()
		if pr := s.poolCASLocked(id, slot, vmPoolPrepping); pr != nil {
			prev := *pr
			pr.State, pr.ReadyAt, pr.LaunchID = vmPoolReady, s.now().Unix(), launch
			if s.poolBundleCheck {
				pr.Bundle = vmPoolStatusBundle(doc) // "" when the host named none: such a VM is never handed over
			}
			if err := s.savePoolStateLocked(); err != nil {
				*pr = prev // stays prepping: the next pass retires it
				log.Printf("vms: pool VM %s ready but not saved: %v", id, err)
			} else {
				ready = true
			}
		}
		s.mu.Unlock()
		return
	}
	log.Printf("vms: pool prep of %s stopped: not ready after %d checks", id, s.poolPolls)
	b.vmPoolPrepFail(id, slot, "not_ready")
}

// poolSeenLocked reports whether vm-pool.jsonl names this id: never reuse it. Caller holds s.mu.
func (s *vmStore) poolSeenLocked(id string) bool {
	_, ok := s.pool[id]
	return ok
}

// vmPoolStillPrepping reports whether the pool record is still prepping with this slot id.
func (b *broker) vmPoolStillPrepping(id, slot string) bool {
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.poolCASLocked(id, slot, vmPoolPrepping) != nil
}

// vmPoolPrepFail moves a prep that failed to retiring, saved; the next pass deletes it.
func (b *broker) vmPoolPrepFail(id, slot, reason string) {
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	pr := s.poolCASLocked(id, slot, vmPoolPrepping)
	if pr == nil {
		return
	}
	prev := *pr
	pr.State, pr.Reason = vmPoolRetiring, reason
	if err := s.savePoolStateLocked(); err != nil {
		*pr = prev // stays prepping: once its worker ends, the next pass retires it
		log.Printf("vms: pool VM %s not marked retiring (%s): %v", id, reason, err)
	}
}
