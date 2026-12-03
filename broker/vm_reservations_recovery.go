// Live failure handling and recovery for the reservation journal (PR 3a).
// Everything here is a no-op unless vmStore.resv is set (config
// vm_reservation_journal). It does not call the host.
//
// What this adds to create and delete (approved spec 3.2 and 3.3):
//   - abort_pending: a failed "reserved" append is remembered and, once the
//     journal settles, released as create_aborted when its birth survived.
//   - terminal_pending: a refusal or an unknown create outcome whose line could
//     not be written is queued and retried at every tick; meanwhile the record
//     stays and replays answer 409.
//   - a reconcile loop (every 30 s and on a kick after each create or delete):
//     settle the journal, retry the pending decisions, then for every idle VM
//     apply rows B2, E, F and I2 and run the issue pass.
//
// Startup recovery (rows A, C, D, D2, G, G2, H and migration) is in
// vm_reservations_startup.go; classifyResv names every row so both share one table.
//
// Issue ids are the first 32 hex of sha256 over vm, why and a fixed tuple:
//
//	create_outcome_unknown  created_at, sha256(request id)
//	birth_missing           created_at (record) or deleted_at (tombstone)
//	delete_incomplete       seq of the delete_observed line
//	endpoint_uncertain      seq of the released line
//	clock_anomaly           seq of the flagged line
//	no_terminal_evidence    seq of the reserved line
//	identity_conflict       created_at of the record (else of the birth), then the sorted names of the differing fields
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"
)

// resvPending is a decision whose journal line is not written yet. Guarded by
// vmStore.mu; it is memory only, so a restart loses it (rows C and D2 then hold).
type resvPending struct {
	kind       string // "refused", "unknown" or "abort"
	account    string
	at         int64 // when the broker observed the fact
	createdAt  int64
	requestID  string
	keepRecord bool // abort: the record could not be removed
}

type resvLive struct {
	pend map[string]*resvPending
	// seen: every id the journal may name, so idUsedLocked never asks the journal
	// under s.mu. Seeded from the journal once (resvSeed, before the first create),
	// then each new create's id is added when it is placed. Guarded by s.mu.
	seen   map[string]bool
	seeded bool
	// unsaved: the host confirmed a create but vms.json could not be saved. Memory
	// already says stopped (replays answer 200); each pass saves again. Guarded by s.mu.
	unsaved bool
	// recovered: startup recovery has run to the end (resvRecover); creates wait
	// for it. Guarded by s.mu.
	recovered bool
	heldA     map[string]bool // row A VMs already logged by the sweep; only under run
	run       sync.Mutex      // one reconcile at a time
	every     time.Duration
	kick      chan struct{}
}

// resvSeed fills rl.seen from the journal once. Journal I/O outside s.mu. False
// while the journal cannot be read; creates are refused until then (resvCreateGate).
func (s *vmStore) resvSeed() bool {
	s.mu.Lock()
	done := s.rl.seeded
	s.mu.Unlock()
	if done {
		return true
	}
	ids, err := s.resv.VMIDs()
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		s.rl.seen[id] = true
	}
	s.rl.seeded = true
	return true
}

func (s *vmStore) resvKick() {
	if s.resv == nil {
		return
	}
	select {
	case s.rl.kick <- struct{}{}:
	default:
	}
}

// resvLoop settles, retries and reconciles every s.rl.every and on a kick.
func (s *vmStore) resvLoop(ctx context.Context) {
	if trialSkips("VM reservation loop") {
		return
	}
	t := time.NewTicker(s.rl.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.rl.kick:
		}
		s.resvReconcile()
	}
}

// resvCreateState is the customer-visible state of a record the journal holds
// back: "refused_pending", "unresolved" (an idle creating record), or "".
// Caller holds s.mu.
func (s *vmStore) resvCreateState(r *vmRecord) string {
	if s.resv == nil || r.DesiredState != vmStateCreating {
		return ""
	}
	if p := s.rl.pend[r.ID]; p != nil && p.kind == "refused" {
		return "refused_pending"
	}
	if s.busy[r.ID] {
		return ""
	}
	return "unresolved"
}

// ---------------------------------------------------------------- the table

type resvRecFacts struct {
	Account, Host          string
	VCPUs, MemGiB, DiskGiB int
	CreatedAt              int64
	RequestID              string
}

type resvFacts struct {
	HasRec, RecCreating bool
	Rec                 resvRecFacts
	HasTomb             bool
	TombAccount         string
	TombHost            string
	Seen                bool
	View                resvVMView
}

func resvSHA(s string) string { sum := sha256.Sum256([]byte(s)); return hex.EncodeToString(sum[:]) }

func (f resvFacts) recMatches() bool {
	b := f.View.Reserved
	r := f.Rec
	return b != nil && b.Host == r.Host && b.VCPUs == r.VCPUs && b.MemGiB == r.MemGiB && b.DiskGiB == r.DiskGiB &&
		b.CreatedAt == r.CreatedAt && b.RequestIDSHA256 == resvSHA(r.RequestID) && b.Account == r.Account
}

// classifyResv names the row of the approved spec 3.3 table that the facts
// match, first match wins; "" is a normal terminal state or nothing to do.
func classifyResv(f resvFacts) string {
	v := f.View
	birth := f.Seen && v.Reserved != nil
	released := f.Seen && v.Released != nil
	observed := f.Seen && v.DeleteObservedSeq != 0
	tombOK := !f.HasTomb || (f.TombAccount == f.Rec.Account && f.TombHost == f.Rec.Host)
	switch {
	case birth && (v.ReservedConflict || (f.HasRec && !f.recMatches()) ||
		(f.HasTomb && (f.TombAccount != v.Reserved.Account || f.TombHost != v.Reserved.Host))):
		return "A"
	case f.HasRec && f.HasTomb && !birth && !tombOK:
		return "A"
	case f.HasRec && birth && !released && !f.HasTomb && observed:
		return "B2"
	case f.HasRec && !f.RecCreating && birth && !released && !f.HasTomb:
		return "B"
	case f.HasRec && f.RecCreating && birth && !released && !f.HasTomb:
		return "C"
	case f.HasRec && !birth && !released && !f.HasTomb && !f.RecCreating:
		return "D"
	case f.HasRec && !birth && !released && !f.HasTomb && f.RecCreating:
		return "D2"
	case f.HasRec && birth && released:
		return "E"
	case birth && !released && f.HasTomb:
		return "F"
	case !birth && !released && f.HasTomb:
		return "G" // G2 (the missing release) is written in the same step
	case !f.HasRec && !birth && released && f.HasTomb:
		return "I"
	case f.HasRec && !birth && released && f.HasTomb && v.Released.Account != f.Rec.Account:
		return "A" // I2 needs vm, account and host to agree; the host is the tombstone's (tombOK)
	case f.HasRec && !birth && released && f.HasTomb:
		return "I2"
	case !f.HasRec && birth && !released && !f.HasTomb:
		return "H"
	}
	return ""
}

// ---------------------------------------------------------------- issues

func resvIssueID(parts ...string) string { return resvSHA(strings.Join(parts, "\x00"))[:32] }

// resvRaise writes one unresolved issue once. An id already on record (open or
// closed) is not written again.
func (s *vmStore) resvRaise(vm, account, source, why string, detail map[string]any, fp ...string) error {
	id := resvIssueID(append([]string{vm, why}, fp...)...)
	if _, ok, err := s.resv.Issue(id); err != nil || ok {
		return err
	}
	raw, _ := json.Marshal(detail)
	_, _, err := s.resv.Append(resvUnresolved{
		resvEnvelope: resvEnvelope{VM: vm, Account: account, AccountSource: source, EffectiveAt: s.now().Unix()},
		IssueID:      id, Why: why, Detail: raw,
	})
	if errors.Is(err, errResvConflict) {
		return nil
	}
	return err
}

func (s *vmStore) resvRaiseUnknownCreate(id, account string, createdAt int64, requestID string) error {
	return s.resvRaise(id, account, "reserved", "create_outcome_unknown", map[string]any{"op": "create"}, strconv.FormatInt(createdAt, 10), resvSHA(requestID))
}

// resvDeletedEnd: a birth and a release by delete are on record, the only
// evidence that closes an issue as "deleted". A refused or aborted create is
// not a delete, so its issues stay open for an operator.
func resvDeletedEnd(v resvVMView) bool {
	return v.Reserved != nil && v.Released != nil && v.Released.Reason == "deleted"
}

// resvEnsureIssues writes the issues a VM's journal state calls for (an
// uncertain endpoint, flagged clock lines) and the issue pass: a
// create_outcome_unknown or delete_incomplete issue closes as "deleted" once
// a birth and a release by delete are on record. Nothing else is closed here.
func (s *vmStore) resvEnsureIssues(id, account string) {
	v, seen, err := s.resv.VM(id)
	if err != nil || !seen {
		return
	}
	acct, src := resvOwner(v, seen, account, "record")
	if v.Released != nil && v.Released.EndpointUncertain {
		seq := strconv.FormatInt(v.ReleasedSeq, 10)
		_ = s.resvRaise(id, acct, src, "endpoint_uncertain", map[string]any{"release_seq": v.ReleasedSeq}, seq)
	}
	for _, q := range v.AnomalySeqs {
		_ = s.resvRaise(id, acct, src, "clock_anomaly", map[string]any{"seq": q}, strconv.FormatInt(q, 10))
	}
	if !resvDeletedEnd(v) {
		return
	}
	for _, iid := range v.OpenIssueIDs {
		st, ok, err := s.resv.Issue(iid)
		if err != nil || !ok || (st.Why != "create_outcome_unknown" && st.Why != "delete_incomplete") {
			continue
		}
		if _, _, err := s.resv.Append(resvResolved{
			resvEnvelope: resvEnvelope{VM: id, Account: acct, AccountSource: src, EffectiveAt: s.now().Unix()},
			IssueID:      iid, Outcome: "deleted",
		}); err != nil {
			log.Printf("vms: resolved for %s not written: %v", iid, err)
		}
	}
}

// resvIssueMissing: the issue of this vm, why and seq is not on record yet.
func (s *vmStore) resvIssueMissing(id, why string, seq int64) bool {
	_, ok, err := s.resv.Issue(resvIssueID(id, why, strconv.FormatInt(seq, 10)))
	return err == nil && !ok
}

// resvIssueWork says whether resvEnsureIssues would write anything.
func (s *vmStore) resvIssueWork(id string, v resvVMView) bool {
	if v.Released != nil && v.Released.EndpointUncertain && s.resvIssueMissing(id, "endpoint_uncertain", v.ReleasedSeq) {
		return true
	}
	for _, q := range v.AnomalySeqs {
		if s.resvIssueMissing(id, "clock_anomaly", q) {
			return true
		}
	}
	if resvDeletedEnd(v) {
		for _, iid := range v.OpenIssueIDs {
			if st, ok, err := s.resv.Issue(iid); err == nil && ok && (st.Why == "create_outcome_unknown" || st.Why == "delete_incomplete") {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------- reconcile

type resvSnap struct {
	rec    *vmRecord
	facts  resvFacts
	tombAt int64
}

// resvReconcile is one pass: settle, retry the pending decisions, then the
// rows that are safe while the process is up (B2, E, F, I2) and the issue pass.
// It never classifies a busy VM and never applies C, D, D2, G or H.
func (s *vmStore) resvReconcile() {
	if s.resv == nil {
		return
	}
	s.rl.run.Lock()
	defer s.rl.run.Unlock()
	s.resvSaveConfirmed()
	if err := s.resv.Settle(); err != nil {
		log.Printf("vms: reservation journal not settled: %v", err)
		return
	}
	if !s.resvRecovered() {
		s.resvRecover() // the journal was unreadable at load, or the startup pass did not finish
	}
	s.resvRetryPending()
	s.resvSweep()
}

// resvSaveConfirmed saves vms.json again after a confirmed create whose final
// save failed, so a restart does not find it creating (row C). Every other
// mutation's save writes it too; this covers a broker with no other mutation.
func (s *vmStore) resvSaveConfirmed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.rl.unsaved {
		return
	}
	if err := s.saveLocked(); err != nil {
		log.Printf("vms: %s still not saved after a confirmed create: %v", vmsFile, err)
		return
	}
	s.rl.unsaved = false
}

func (s *vmStore) resvSnapshot() map[string]resvSnap {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]resvSnap{}
	skip := func(id string) bool { return s.busy[id] || s.rl.pend[id] != nil }
	for id, r := range s.recs {
		if skip(id) {
			continue
		}
		out[id] = resvSnap{rec: r, facts: resvFacts{HasRec: true, RecCreating: r.DesiredState == vmStateCreating,
			Rec: resvRecFacts{Account: r.Account, Host: r.Host, VCPUs: r.VCPUs, MemGiB: r.MemGiB, DiskGiB: r.DiskGiB, CreatedAt: r.CreatedAt, RequestID: r.RequestID}}}
	}
	for id, t := range s.tombs {
		if skip(id) {
			continue
		}
		sn := out[id]
		sn.facts.HasTomb, sn.facts.TombAccount, sn.facts.TombHost, sn.tombAt = true, t.Account, t.Host, t.DeletedAt
		out[id] = sn
	}
	return out
}

func (s *vmStore) resvSweep() {
	for id, sn := range s.resvSnapshot() {
		v, seen, err := s.resv.VM(id)
		if err != nil {
			return
		}
		sn.facts.Seen, sn.facts.View = seen, v
		row := classifyResv(sn.facts)
		switch row {
		case "B2", "E", "F", "I2":
		case "A":
			s.resvLogHeld(id, sn.facts)
			row = ""
		default:
			row = "" // C, D, D2, G and H only at startup, when nothing can be in flight
		}
		if !s.resvSweepWork(id, row, v) {
			continue
		}
		s.resvApply(id, sn, row)
	}
}

// resvSweepWork says whether resvApply would write or remove anything, so a VM
// with nothing to do is never marked busy. B2 writes only its issue, once.
func (s *vmStore) resvSweepWork(id, row string, v resvVMView) bool {
	switch row {
	case "E", "F", "I2":
		return true
	case "B2":
		if s.resvIssueMissing(id, "delete_incomplete", v.DeleteObservedSeq) {
			return true
		}
	}
	return s.resvIssueWork(id, v)
}

// resvLogHeld says once per process that the sweep holds a VM as row A; the
// startup pass raises its identity_conflict issue. Caller holds s.rl.run.
func (s *vmStore) resvLogHeld(id string, f resvFacts) {
	if s.rl.heldA == nil {
		s.rl.heldA = map[string]bool{}
	}
	if !s.rl.heldA[id] {
		s.rl.heldA[id] = true
		log.Printf("vms: %s held for review: identity conflict (%s); nothing is cleaned up", id, strings.Join(resvConflictFields(f), ","))
	}
}

// resvApply takes the VM's busy mark (so no operation runs meanwhile), checks
// that nothing changed since the snapshot, then writes. Journal I/O is outside
// s.mu. applied is false when it skipped the VM; ok is false when the row's own
// write failed.
func (s *vmStore) resvApply(id string, sn resvSnap, row string) (applied, ok bool) {
	s.mu.Lock()
	t, hasTomb := s.tombs[id]
	if s.busy[id] || s.rl.pend[id] != nil || s.recs[id] != sn.rec || hasTomb != sn.facts.HasTomb || (hasTomb && t.DeletedAt != sn.tombAt) {
		s.mu.Unlock()
		return false, false
	}
	s.busy[id] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.busy, id)
		s.mu.Unlock()
	}()
	f := sn.facts
	account := f.Rec.Account
	if account == "" {
		account = f.TombAccount
	}
	remove, ok := false, true
	switch row {
	case "B2":
		ok = s.resvRaise(id, account, "reserved", "delete_incomplete", map[string]any{"observed_seq": f.View.DeleteObservedSeq}, strconv.FormatInt(f.View.DeleteObservedSeq, 10)) == nil
	case "F":
		err := s.resvAppendReleased(id, account, sn.tombAt, "repair")
		ok, remove = err == nil, err == nil && f.HasRec
	case "E", "I2":
		remove = true
	default:
		remove, ok = s.resvApplyStartup(id, sn, row, account) // rows only startup applies
	}
	if remove {
		s.resvRemoveRecord(id, sn.rec)
	}
	s.resvEnsureIssues(id, account)
	return true, ok
}

// resvRemoveRecord drops a record whose reservation has ended (row E, F, I2, or a
// retried refusal). A failed save puts it back, so memory equals disk. Caller
// holds the VM's busy mark.
func (s *vmStore) resvRemoveRecord(id string, rec *vmRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.recs[id]
	if cur == nil || (rec != nil && cur != rec) {
		return
	}
	delete(s.recs, id)
	if err := s.saveLocked(); err != nil {
		s.recs[id] = cur
		log.Printf("vms: %s not saved after the release of %s: %v", vmsFile, id, err)
		return
	}
	// A Hippius folder goes with it now, not at the next start (storage spec 4.5).
	s.markStorageDeletingLocked(id)
}

// resvRetryPending retries every queued decision; a published one is dropped.
// Like resvApply it skips a busy VM (a delete may be writing its own release)
// and holds the busy mark while it acts.
func (s *vmStore) resvRetryPending() {
	type item struct {
		id string
		p  *resvPending
	}
	s.mu.Lock()
	var items []item
	for id, p := range s.rl.pend {
		items = append(items, item{id, p})
	}
	s.mu.Unlock()
	for _, it := range items {
		p, id := it.p, it.id
		s.mu.Lock()
		if s.busy[id] || s.rl.pend[id] != p {
			s.mu.Unlock()
			continue // the next pass retries
		}
		s.busy[id] = true
		s.mu.Unlock()
		done := s.resvRetryOne(id, p)
		s.mu.Lock()
		delete(s.busy, id)
		if done && s.rl.pend[id] == p {
			delete(s.rl.pend, id)
		}
		s.mu.Unlock()
	}
}

// resvRetryOne publishes one queued decision. Caller holds the VM's busy mark.
func (s *vmStore) resvRetryOne(id string, p *resvPending) bool {
	switch p.kind {
	case "refused":
		v, seen, err := s.resv.VM(id)
		if err != nil {
			return false
		}
		if seen && v.Released != nil {
			return true // already ended (a delete got there first): never a second release; row E clears the record
		}
		if s.resvAppendCreateRefused(id, p.account, p.at) != nil {
			return false
		}
		s.resvRemoveRecord(id, nil)
		return true
	case "unknown":
		return s.resvRaiseUnknownCreate(id, p.account, p.createdAt, p.requestID) == nil
	case "abort":
		return s.resvSettleAbort(id, p)
	}
	return false
}

// resvSettleAbort decides an aborted create from what reached the disk: a birth
// survives, so it is released as create_aborted at the time of the failure; no
// birth, and the record could not be removed, so it is held as birth_missing.
func (s *vmStore) resvSettleAbort(id string, p *resvPending) bool {
	v, seen, err := s.resv.VM(id)
	if err != nil {
		return false
	}
	switch {
	case seen && v.Reserved != nil && v.Released == nil:
		_, _, err := s.resv.Append(resvReleased{
			resvEnvelope: resvEnvelope{VM: id, Account: p.account, AccountSource: "reserved", EffectiveAt: p.at},
			Reason:       "create_aborted", Source: "live",
		})
		return err == nil
	case seen && v.Reserved != nil:
		return true
	case p.keepRecord:
		return s.resvRaise(id, p.account, "record", "birth_missing", map[string]any{"created_at": p.createdAt}, strconv.FormatInt(p.createdAt, 10)) == nil
	}
	return true
}
