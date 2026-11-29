// Journal wiring (PR 2 of the reservation record work): VM create and delete
// write reservation events to the journal of vm_reservations.go. Everything
// here returns at once when vmStore.resv is nil, which is the case unless
// config vm_reservation_journal is on. With it off the journal file is never
// opened or created and create and delete behave exactly as before.
//
// What is written, in order (approved spec 3.2):
//
//	create:  vms.json saved, then "reserved", then the host call;
//	         a host refusal then writes "released/create_refused".
//	delete:  host delete answered, then "delete_observed" (certain unless the
//	         host said the VM was already absent), then the tombstone, then
//	         "released/deleted", then the record leaves vms.json.
//
// An unknown create outcome writes no release: only evidence ends a
// reservation. Journal I/O never runs under vmStore.mu.
//
// NOT here (journal PR 3): abort_pending, terminal_pending, the 30 s retry,
// live reconcile rows B2, E and F, startup recovery. Until they land, a failed
// append on the delete path (or after a refused create) can leave a "reserved"
// line with no "released" line. Keep the setting off in production until then.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"net/http"
)

// resvCreateGate refuses a create before anything is placed when the journal
// cannot take a line, its ids are not known yet (resvSeed), or startup recovery
// has not run to the end (resvRecover). Status 0 means go on. Caller does not
// hold s.mu.
func (s *vmStore) resvCreateGate() (status int, code, msg string) {
	if s.resv == nil {
		return 0, "", ""
	}
	if _, err := s.resv.HighWater(); err != nil || s.resv.Dirty() || !s.resvSeed() || !s.resvRecovered() {
		return http.StatusServiceUnavailable, "reservation_journal_unavailable", "the VM was not created"
	}
	return 0, "", ""
}

func (s *vmStore) resvAppendReserved(id, account, host string, vcpus, memGiB, diskGiB int, createdAt int64, requestID string) error {
	if s.resv == nil {
		return nil
	}
	sum := sha256.Sum256([]byte(requestID)) // an empty request id hashes the empty string
	_, _, err := s.resv.Append(resvReserved{
		resvEnvelope: resvEnvelope{VM: id, Account: account, AccountSource: "reserved", EffectiveAt: createdAt},
		Host:         host, VCPUs: vcpus, MemGiB: memGiB, DiskGiB: diskGiB, CreatedAt: createdAt,
		RequestIDSHA256: hex.EncodeToString(sum[:]), Source: "create",
	})
	return err
}

// resvAppendCreateRefused ends a reservation the host refused. On an error the
// caller keeps the record and queues the decision (vm_reservations_recovery.go).
func (s *vmStore) resvAppendCreateRefused(id, account string, at int64) error {
	if s.resv == nil {
		return nil
	}
	_, _, err := s.resv.Append(resvReleased{
		resvEnvelope: resvEnvelope{VM: id, Account: account, AccountSource: "reserved", EffectiveAt: at},
		Reason:       "create_refused", Source: "live",
	})
	if err != nil {
		log.Printf("vms: released/create_refused for %s not written: %v", id, err)
	}
	return err
}

// resvOwner is the account a line is filed under: the one fixed when the VM was
// first seen, else the caller's.
func resvOwner(v resvVMView, seen bool, account, source string) (string, string) {
	if seen && v.Account != "" {
		return v.Account, v.AccountSource
	}
	return account, source
}

// resvObserveDelete records the host's answer to a delete. At most one
// observation stands: a later one is written only when it upgrades an
// uncertain one to certain. Failures are logged only and never stop a delete.
func (s *vmStore) resvObserveDelete(id, account string, certain bool, at int64) {
	if s.resv == nil {
		return
	}
	v, seen, err := s.resv.VM(id)
	if err != nil {
		log.Printf("vms: delete_observed for %s not written: %v", id, err)
		return
	}
	if seen && v.DeleteObservedSeq != 0 && (v.DeleteObservedCertain || !certain) {
		return
	}
	acct, src := resvOwner(v, seen, account, "record")
	if _, _, err := s.resv.Append(resvDeleteObserved{
		resvEnvelope: resvEnvelope{VM: id, Account: acct, AccountSource: src, EffectiveAt: at},
		Certain:      certain,
	}); err != nil {
		log.Printf("vms: delete_observed for %s not written: %v", id, err)
	}
}

// resvAppendReleased ends the reservation of a deleted VM, once the tombstone
// is durable. The end is the first published observation; without one it is the
// tombstone time and the endpoint is marked uncertain. Failures are logged only.
func (s *vmStore) resvAppendReleased(id, account string, deletedAt int64, source string) error {
	if s.resv == nil {
		return nil
	}
	v, seen, err := s.resv.VM(id)
	if err != nil {
		log.Printf("vms: released for %s not written: %v", id, err)
		return err
	}
	if seen && v.Released != nil {
		return nil // a replayed delete
	}
	end, uncertain := deletedAt, true
	if seen && v.DeleteObservedSeq != 0 {
		end, uncertain = v.DeleteObservedAt, !v.DeleteObservedCertain
	}
	acct, src := resvOwner(v, seen, account, "tombstone")
	if _, _, err := s.resv.Append(resvReleased{
		resvEnvelope: resvEnvelope{VM: id, Account: acct, AccountSource: src, EffectiveAt: end},
		Reason:       "deleted", Source: source, EndpointUncertain: uncertain,
	}); err != nil {
		log.Printf("vms: released for %s not written: %v", id, err)
		return err
	}
	s.resvEnsureIssues(id, account) // an uncertain endpoint always comes with its issue
	return nil
}
