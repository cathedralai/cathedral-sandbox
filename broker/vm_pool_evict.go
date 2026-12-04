package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"
)

// Holds and eviction (AB 1033, piece 15b; vm_pool_evict, off by default).
//
// A cold create with a request id that finds no room may evict ready pool VMs.
// In one save of vm-pool-state.json it writes a hold for its request id and
// moves each victim ready -> retiring (reason evicted). Each victim then takes
// the keeper's retire path (vmPoolRetire, R8): the pool_retire line, then the
// operator delete, which closes the running generation with its receipt before
// the host delete, then out of vms.json and out of the pool state. A victim's
// compute is free only after its receipt and its disk and port only after it
// left vms.json (hostUseLocked), so the create finds room only after the stop
// proof. Victims are sized by the broker's count and by the host's own ledger
// (vm-ctl capacity): the stricter of the two numbers.
//
// While open, a hold counts on its host for every other admission, and one
// free SSH port per hold stays back (placeForLocked). It is released when the
// create's own record holds the room (createVM), at expires_at (the keeper),
// or at a start that finds a record holding its request id. A host ledger that
// refuses a create placed under its hold pauses eviction on that host.
//
// Off: no hold is read, counted or written, and holds read at start are
// dropped (vm_pool_state.go).

const (
	vmPoolEvictMax         = 4                // victims per hold at most
	vmPoolHoldFor    int64 = 300              // seconds a hold stays open
	vmPoolEvictWait        = 15 * time.Second // how long a create waits for its victims (poolEvictWait)
	vmPoolEvictPause int64 = 600              // seconds without eviction on a host after its ledger refused a create under a hold
	vmPoolLedgerAsk        = 30 * time.Second // timeout of the host ledger read
)

// opsAlert raises an OPS-ALERT: the ops chat and the log, or the log alone in a bare store.
func (s *vmStore) opsAlert(msg string) {
	if s.alert != nil {
		s.alert(msg)
		return
	}
	log.Printf("[OPS-ALERT] %s", msg)
}

// requestHeldLocked: a vms.json record holds this request id. Caller holds s.mu.
func (s *vmStore) requestHeldLocked(reqID string) bool {
	for _, r := range s.recs {
		if r.RequestID == reqID {
			return true
		}
	}
	return false
}

// poolHeldLocked sums the open holds on host, leaving out the hold of request
// id except ("" for none): the room placeForLocked counts for them, and how
// many free SSH ports it keeps back (one per hold). Caller holds s.mu.
func (s *vmStore) poolHeldLocked(host, except string) (vcpus, mem, disk, n int) {
	for rid, h := range s.poolHolds {
		if h.Host != host || rid == except {
			continue
		}
		vcpus, mem, disk, n = vcpus+h.VCPUs, mem+h.MemGiB, disk+h.DiskGiB, n+1
	}
	return vcpus, mem, disk, n
}

// poolEvictableLocked: may pool VM id be evicted for a create on host? Only a
// ready pool record on host that no worker holds, whose vms.json record is the
// pool's own (account pool:<host>, no request id, running generation 1) and
// whose pool_create line is on record. A customer VM is never a victim: it has
// no pool record, or its vms.json record is under its own account or carries
// its request id, or it has no pool_create line. mismatch: a ready pool record
// on host whose vms.json record or line disagrees; never evicted, and the
// create raises an OPS-ALERT. Caller holds s.mu.
func (s *vmStore) poolEvictableLocked(id, host string) (ok, mismatch bool) {
	pr := s.poolRecs[id]
	if pr == nil || pr.State != vmPoolReady || pr.Claim != nil || pr.Host != host || s.poolActive[id] || s.busy[id] {
		return false, false
	}
	rec := s.recs[id]
	if rec == nil || rec.Account != vmPoolAccount(host) || rec.Host != host || rec.RequestID != "" || rec.RequestHash != "" ||
		rec.DesiredState != vmStateRunning || rec.Generation != 1 || rec.AuthorizedGeneration != 1 || s.pool[id].create == nil {
		return false, true
	}
	return true, false
}

// vmLedgerVM is one VM in the host ledger's answer.
type vmLedgerVM struct {
	Name         string `json:"name"`
	VCPUs        int64  `json:"vcpus"`
	MemGiB       int64  `json:"mem_gib"`
	DiskGiB      int64  `json:"disk_gib"`
	HoldsCompute bool   `json:"holds_compute"`
}

// vmLedgerDoc is what eviction reads of vm-ctl capacity (room-kit/vm/vm_capacity.py report).
type vmLedgerDoc struct {
	Enforced *bool `json:"enforced"` // required: an answer without it is not a ledger
	Host     struct {
		MemTotalMiB  *int64 `json:"mem_total_mib"`
		Threads      *int64 `json:"threads"`
		ASIDCapacity *int64 `json:"asid_capacity"`
	} `json:"host"`
	Rules struct {
		GuestOverheadMiB *int64 `json:"guest_overhead_mib"`
		HostThreads      *int64 `json:"host_threads"`
	} `json:"rules"`
	Commit struct {
		MemMiB *int64 `json:"mem_mib"`
		VCPUs  *int64 `json:"vcpus"`
		ASIDs  *int64 `json:"asids"`
	} `json:"commit"`
	VMShare struct {
		DiskGiB *int64 `json:"disk_gib"`
	} `json:"vm_share"`
	VMs             []vmLedgerVM      `json:"vms"`
	Unaccounted     []json.RawMessage `json:"unaccounted"`
	CustomGuestHost []json.RawMessage `json:"custom_guest_host"`
}

// vmLedgerLack is what the host ledger lacks for one more VM, per resource
// (positive: missing), counted as the host's own admission counts it
// (vm_capacity.py refuse_compute and check_create: memory with the guest
// overhead and the reserve in the commit, vCPUs less the host's threads,
// one ASID, disk at full size), and the ledger's VMs by name, to know what
// each gives back when it goes. A ledger that is not enforced checks
// nothing, so it lacks nothing.
type vmLedgerLack struct {
	memMiB, vcpus, asids, diskGiB int64
	overheadMiB                   int64
	vms                           map[string]vmLedgerVM
}

// ledgerLack reads a capacity answer for one VM of this size. ok false: the
// answer is not usable, or this ledger refuses every create (unaccounted
// items, a custom guest host): evict nothing.
func ledgerLack(doc map[string]any, vcpus, mem, disk int) (vmLedgerLack, bool) {
	var l vmLedgerDoc
	raw, err := json.Marshal(doc)
	if err != nil || json.Unmarshal(raw, &l) != nil {
		return vmLedgerLack{}, false
	}
	if l.Enforced == nil {
		return vmLedgerLack{}, false
	}
	if !*l.Enforced {
		return vmLedgerLack{}, true
	}
	if l.Host.MemTotalMiB == nil || l.Host.Threads == nil || l.Host.ASIDCapacity == nil ||
		l.Rules.GuestOverheadMiB == nil || l.Rules.HostThreads == nil ||
		l.Commit.MemMiB == nil || l.Commit.VCPUs == nil || l.Commit.ASIDs == nil || l.VMShare.DiskGiB == nil ||
		l.Unaccounted == nil || l.CustomGuestHost == nil || len(l.Unaccounted) > 0 || len(l.CustomGuestHost) > 0 {
		return vmLedgerLack{}, false
	}
	lack := vmLedgerLack{overheadMiB: *l.Rules.GuestOverheadMiB, vms: map[string]vmLedgerVM{}}
	var disks int64
	for _, v := range l.VMs {
		disks += v.DiskGiB
		lack.vms[v.Name] = v
	}
	// +1: the report floors KiB to MiB for both the commit and MemTotal, so a
	// lack of 0 here can still be a refusal by under 1 MiB on the host.
	lack.memMiB = *l.Commit.MemMiB + int64(mem)*1024 + lack.overheadMiB - *l.Host.MemTotalMiB + 1
	lack.vcpus = *l.Commit.VCPUs + int64(vcpus) - (*l.Host.Threads - *l.Rules.HostThreads)
	lack.asids = *l.Commit.ASIDs + 1 - *l.Host.ASIDCapacity
	lack.diskGiB = disks + int64(disk) - *l.VMShare.DiskGiB
	return lack, true
}

// poolEvictPickLocked chooses the ready pool VMs a create of this size needs
// evicted: on the first host in config order (or want) whose evictable VMs,
// oldest first and at most vmPoolEvictMax, cover every resource the create
// lacks there. Lacks by the broker's count: the records (hostUseLocked), the
// open holds but the holder's own, and one free SSH port for each of those
// holds plus this create. With ledger (that host's capacity answer; want must
// name the host) the victims must also cover what the host ledger lacks: the
// stricter of the two numbers. An unusable ledger evicts nothing. mismatches:
// ready pool records seen whose vms.json record or pool_create line
// disagrees (never evicted). Caller holds s.mu.
func (s *vmStore) poolEvictPickLocked(want string, vcpus, mem, disk int, holder string, ledger map[string]any) (host string, victims, mismatches []string) {
	if s.poolRecsErr != nil || s.poolErr != nil {
		return "", nil, nil
	}
	var lack vmLedgerLack
	if ledger != nil {
		var ok bool
		if lack, ok = ledgerLack(ledger, vcpus, mem, disk); !ok || want == "" {
			return "", nil, nil
		}
	}
	now := s.now().Unix()
	for _, hid := range s.order {
		if want != "" && hid != want {
			continue
		}
		h := s.hosts[hid]
		if !h.takesVMs() || s.poolEvictPause[hid] > now {
			continue
		}
		usedC, usedM, usedD, ports := s.hostUseLocked(hid, "")
		heldC, heldM, heldD, holds := s.poolHeldLocked(hid, holder)
		free := 0
		for p := h.PortMin; p <= h.PortMax; p++ {
			if !ports[p] {
				free++
			}
		}
		needC, needM, needD, needP := usedC+heldC+vcpus-h.MaxVCPUs, usedM+heldM+mem-s.memCapLocked(hid, h), usedD+heldD+disk-h.MaxDiskGiB, holds+1-free
		l := lack
		var cands []*vmPoolRec
		for id, pr := range s.poolRecs {
			ok, mismatch := s.poolEvictableLocked(id, hid)
			if ok {
				cands = append(cands, pr)
			} else if mismatch {
				mismatches = append(mismatches, id)
			}
		}
		sort.Slice(cands, func(i, j int) bool {
			if cands[i].CreatedAt != cands[j].CreatedAt {
				return cands[i].CreatedAt < cands[j].CreatedAt
			}
			return cands[i].VM < cands[j].VM
		})
		covered := func() bool {
			return needC <= 0 && needM <= 0 && needD <= 0 && needP <= 0 && l.memMiB <= 0 && l.vcpus <= 0 && l.asids <= 0 && l.diskGiB <= 0
		}
		var picked []string
		for _, pr := range cands {
			if covered() || len(picked) == vmPoolEvictMax {
				break
			}
			rec := s.recs[pr.VM]
			picked = append(picked, pr.VM)
			needC, needM, needD, needP = needC-rec.VCPUs, needM-rec.MemGiB, needD-rec.DiskGiB, needP-1
			if v, ok := l.vms[pr.VM]; ok {
				l.diskGiB -= v.DiskGiB
				if v.HoldsCompute {
					l.memMiB, l.vcpus, l.asids = l.memMiB-(v.MemGiB*1024+l.overheadMiB), l.vcpus-v.VCPUs, l.asids-1
				}
			}
		}
		if len(picked) > 0 && covered() {
			return hid, picked, mismatches
		}
	}
	return "", nil, mismatches
}

// vmPoolPlaceUnderHoldLocked places a cold create that found no room by
// evicting ready pool VMs. Called and returns with s.mu held. unlocked: s.mu
// was released meanwhile, so the caller looks for its request id again before
// it records anything. refuse: the create's answer when it is not today's 409
// no_vm_capacity. ok: h and port are the place, under this request's hold.
//
// Order: 1. pick a host by the broker's count; 2. read that host's ledger
// without s.mu; 3. pick the victims again by both numbers; 4. W1, the hold
// and every victim's ready -> retiring in one save, before any call; 5. start
// the retire of each victim no worker holds; 6. wait for them, at most
// poolEvictWait (a slower retire goes on, and a repeat with the same request
// id places under the same hold until it expires); 7. place under the hold.
func (b *broker) vmPoolPlaceUnderHoldLocked(ctx context.Context, reqID, reqHash, account, want string, vcpus, mem, disk int) (h vmHostConfig, port int, ok, unlocked bool, refuse *vmCallErr) {
	s := b.vms
	if s.poolHolds[reqID] == nil {
		host, _, _ := s.poolEvictPickLocked(want, vcpus, mem, disk, reqID, nil)
		if host == "" {
			return h, 0, false, false, nil
		}
		s.mu.Unlock()
		doc, cerr := s.call(context.WithoutCancel(ctx), s.hosts[host], vmPoolLedgerAsk, nil, "capacity")
		s.mu.Lock()
		unlocked = true
		if cerr != nil {
			log.Printf("vms: create %s: no eviction on %s: the host ledger did not answer (%s)", reqID, host, cerr.code)
			return h, 0, false, true, nil
		}
		if s.requestHeldLocked(reqID) {
			return h, 0, false, true, nil // a create with this request id was recorded meanwhile: the caller replays it
		}
		if s.poolHolds[reqID] == nil {
			_, victims, mismatches := s.poolEvictPickLocked(host, vcpus, mem, disk, reqID, doc)
			for _, id := range mismatches {
				s.opsAlert(fmt.Sprintf("vms: pool VM %s is ready in %s but its vms.json record or pool_create line disagrees; it is never evicted", id, vmPoolStateFile))
			}
			if len(victims) == 0 {
				return h, 0, false, true, nil
			}
			now := s.now().Unix()
			hold := &vmPoolHold{RequestID: reqID, RequestHash: reqHash, Account: account, Host: host, VCPUs: vcpus, MemGiB: mem, DiskGiB: disk,
				Victims: victims, CreatedAt: now, ExpiresAt: now + vmPoolHoldFor}
			if err := hold.check(); err != nil {
				// A hold the next start could not read would fence the whole pool: evict nothing.
				log.Printf("vms: create %s: no eviction: %v", reqID, err)
				return h, 0, false, true, nil
			}
			prev := map[string]vmPoolRec{}
			for _, id := range victims {
				pr := s.poolRecs[id]
				prev[id] = *pr
				pr.State, pr.Reason = vmPoolRetiring, "evicted"
			}
			s.poolHolds[reqID] = hold
			if err := s.savePoolStateLocked(); err != nil {
				for id, r := range prev {
					*s.poolRecs[id] = r
				}
				delete(s.poolHolds, reqID)
				log.Printf("vms: create %s: hold not saved, nothing evicted: %v", reqID, err)
				return h, 0, false, true, &vmCallErr{500, "state_not_saved", "the eviction could not be recorded; nothing was evicted", false}
			}
			log.Printf("vms: create %s holds room on %s and evicts %v", reqID, host, victims)
		}
	}
	hold := s.poolHolds[reqID]
	if hold.RequestHash != reqHash {
		return h, 0, false, unlocked, &vmCallErr{409, "idempotency_key_reused", "this request id was used for a different create", false}
	}
	if s.poolHoldWait[reqID] {
		return h, 0, false, unlocked, &vmCallErr{409, "vm_busy", "the create for this request id is still in flight", false}
	}
	s.poolHoldWait[reqID] = true
	var wg sync.WaitGroup
	for _, id := range hold.Victims {
		if pr := s.poolRecs[id]; pr == nil || pr.State != vmPoolRetiring || s.poolActive[id] {
			continue // gone, or a worker runs it already
		}
		s.poolActive[id] = true
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			b.vmPoolRetire(context.WithoutCancel(ctx), id)
		}(id)
	}
	wait := s.poolEvictWait
	s.mu.Unlock()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(wait)
	select {
	case <-done:
	case <-timer.C:
	}
	timer.Stop()
	s.mu.Lock()
	delete(s.poolHoldWait, reqID)
	cur := s.poolHolds[reqID]
	if cur == nil || s.requestHeldLocked(reqID) {
		return h, 0, false, true, nil
	}
	h, port, ok = s.placeForLocked(cur.Host, vcpus, mem, disk, reqID, nil)
	return h, port, ok, true, nil
}
