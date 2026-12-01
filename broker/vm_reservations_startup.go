// Startup recovery for the reservation journal (PR 3b): the full table of the
// approved spec 3.3 at load, the rows the live sweep never applies (A, C, D,
// D2, G, G2, H) included, then the issue pass and migration_done. A no-op
// unless vmStore.resv is set (config vm_reservation_journal). It never calls
// the host, and a state already handled writes nothing, so a second load writes
// no line.
//
// It runs in loadVMs before replay and before the listeners, so nothing is in
// flight. When the journal is unreadable at load it runs once from the reconcile
// loop after the first good settle instead; creates are refused until it has run
// to the end (resvCreateGate), and busy VMs are skipped and retried.
//
// Spec amendment, pre-journal tombstones: a tombstone whose vm has no line of
// any kind in the journal, written before migration_done (no marker yet, or
// deleted_at not after the marker's effective_at), is history from before the
// journal. Nothing is written for it (a matching leftover record is removed).
// Otherwise the first switch-on, or any load after it, would raise a held issue
// for every VM ever deleted. Rows G and G2 apply to tombstones after the marker.
package main

import (
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
)

func (s *vmStore) resvRecovered() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rl.recovered
}

// resvRecover runs startup recovery once over every vm the records, the
// tombstones or the journal name. It sets rl.recovered when it reached the end:
// no VM skipped as busy and the journal clean (a failed write leaves it dirty,
// so the loop runs the pass again). A line the journal refuses as invalid is
// logged and does not hold creates; a refused migration birth only keeps
// migration_done unwritten.
func (s *vmStore) resvRecover() {
	before, err := s.resv.Stats()
	if err != nil {
		log.Printf("vms: reservation startup recovery not run: %v", err)
		return
	}
	ids, err := s.resv.VMIDs()
	if err != nil {
		log.Printf("vms: reservation startup recovery not run: %v", err)
		return
	}
	snaps := s.resvSnapshot() // leaves out busy VMs
	var skipped []string
	s.mu.Lock()
	recsBefore := len(s.recs)
	known := map[string]bool{}
	for id := range s.recs {
		known[id] = true
	}
	for id := range s.tombs {
		known[id] = true
	}
	// Piece 13 (AB#1033): snapshot which VMs are pool VMs waiting for their
	// claim (a pool_create line, no claim yet). A pending pool VM legitimately
	// has no journal birth, so rows D/D2 must not raise birth_missing for it.
	poolPending := map[string]bool{}
	for id, p := range s.pool {
		if p.create != nil && p.claim == nil {
			poolPending[id] = true
		}
	}
	s.mu.Unlock()
	for _, id := range ids {
		known[id] = true
	}
	order := make([]string, 0, len(known))
	for id := range known {
		order = append(order, id)
	}
	sort.Strings(order)

	migrated, readable := true, true
	for _, id := range order {
		sn, ok := snaps[id]
		if !ok && s.resvHasRecOrTomb(id) {
			skipped = append(skipped, id)
			continue
		}
		v, seen, err := s.resv.VM(id)
		if err != nil {
			readable = false
			break
		}
		sn.facts.Seen, sn.facts.View = seen, v
		row := classifyResv(sn.facts)
		switch {
		case row == "D" && before.MigrationDone:
			row = "D2" // after the marker a birthless record is held, never given a birth
		case row == "G" && !seen && (!before.MigrationDone || sn.tombAt <= before.MigrationDoneAt):
			row = "G:pre" // spec amendment: a tombstone from before the journal
		}
		// Piece 13 (AB#1033): a pool VM whose vm-pool.jsonl has a pool_create but
		// no claim yet is waiting for its hand-over, so it legitimately has no
		// journal birth. Rows D/D2 (birth_missing) must not fire for it before
		// the claim writes the birth. A pool VM is retired, not deleted, so G
		// (a birthless tombstone) is not expected on this path.
		if (row == "D" || row == "D2") && poolPending[id] {
			row = ""
		}
		applied, ok := s.resvApply(id, sn, row)
		if !applied {
			skipped = append(skipped, id)
			continue
		}
		if row == "D" && !ok {
			migrated = false
		}
		if row == "I" || row == "I2" {
			s.resvGIssue(id, sn)
		}
	}
	marker := "already present"
	if !before.MigrationDone {
		marker = "not written"
		if migrated && len(skipped) == 0 && readable {
			if _, _, err := s.resv.Append(resvControl{resvEnvelope: resvEnvelope{EffectiveAt: s.now().Unix()}, Kind: "migration_done"}); err == nil {
				marker = "written"
			} else {
				log.Printf("vms: migration_done not written: %v", err)
			}
		}
	}
	complete := readable && len(skipped) == 0 && !s.resv.Dirty()

	s.mu.Lock()
	removed := recsBefore - len(s.recs)
	s.rl.recovered = complete
	s.mu.Unlock()
	held := strings.Join(skipped[:min(len(skipped), 10)], ",") // what holds the create gate
	counts := "line counts unknown"
	if after, err := s.resv.Stats(); err != nil {
		log.Printf("vms: reservation journal stats after startup recovery: %v", err)
	} else {
		d := func(kind string) int64 { return after.Kinds[kind] - before.Kinds[kind] }
		counts = fmt.Sprintf("%d migration birth(s), %d release(s) repaired, %d issue(s) raised, %d issue(s) closed",
			d("reserved"), d("released"), d("unresolved"), d("resolved"))
	}
	log.Printf("vms: reservation startup recovery: %d vm(s), %s, %d record(s) removed, migration_done %s, %d busy vm(s) skipped [%s], complete %v",
		len(order), counts, removed, marker, len(skipped), held, complete)
}

func (s *vmStore) resvHasRecOrTomb(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, tomb := s.tombs[id]
	return s.recs[id] != nil || tomb
}

// resvApplyStartup writes what a row only startup applies calls for and says
// whether the record goes (remove) and whether the row's own write succeeded
// (ok). Rows B, I and "" write nothing. Called by resvApply, which holds the
// VM's busy mark.
func (s *vmStore) resvApplyStartup(id string, sn resvSnap, row, account string) (remove, ok bool) {
	f, v := sn.facts, sn.facts.View
	held := func(why, src string, detail map[string]any, fp ...string) bool {
		acct, asrc := resvOwner(v, f.Seen, account, src)
		return s.resvRaise(id, acct, asrc, why, detail, fp...) == nil
	}
	recSrc := "record"
	if !f.HasRec {
		recSrc = "tombstone"
	}
	switch row {
	case "A": // identity conflict: held for review, nothing cleaned up
		fields := resvConflictFields(f)
		at := f.Rec.CreatedAt
		if !f.HasRec && v.Reserved != nil {
			at = v.Reserved.CreatedAt
		}
		return false, held("identity_conflict", recSrc, map[string]any{"fields": fields}, strconv.FormatInt(at, 10), strings.Join(fields, ","))
	case "C": // a birth and no answer on record: the same issue the live path raises
		return false, s.resvRaiseUnknownCreate(id, account, f.Rec.CreatedAt, f.Rec.RequestID) == nil
	case "D": // a record from before the journal: its birth, at its created_at
		r := f.Rec
		_, _, err := s.resv.Append(resvReserved{
			resvEnvelope: resvEnvelope{VM: id, Account: r.Account, AccountSource: "reserved", EffectiveAt: r.CreatedAt},
			Host:         r.Host, VCPUs: r.VCPUs, MemGiB: r.MemGiB, DiskGiB: r.DiskGiB, CreatedAt: r.CreatedAt,
			RequestIDSHA256: resvSHA(r.RequestID), Source: "migration",
		})
		if err != nil {
			log.Printf("vms: migration birth for %s not written: %v", id, err)
		}
		if errors.Is(err, errResvBadEvent) || errors.Is(err, errResvLineTooLong) {
			// Refused as invalid, so it never will be written: hold the vm for an
			// operator. Still not migrated, so migration_done stays unwritten.
			why := err.Error()
			if len(why) > 200 {
				why = why[:200]
			}
			held("birth_missing", "record", map[string]any{"created_at": r.CreatedAt, "migration_refused": why}, strconv.FormatInt(r.CreatedAt, 10))
		}
		return false, err == nil
	case "D2": // creating without a birth, or any birthless record after the marker
		return false, held("birth_missing", "record", map[string]any{"created_at": f.Rec.CreatedAt}, strconv.FormatInt(f.Rec.CreatedAt, 10))
	case "G": // G2 first: the missing endpoint, then the issue with the tombstone's facts, then as I2
		err := s.resvAppendReleased(id, account, sn.tombAt, "repair")
		ok := err == nil && held("birth_missing", "tombstone", map[string]any{"deleted_at": sn.tombAt}, strconv.FormatInt(sn.tombAt, 10))
		return err == nil && f.HasRec, ok
	case "G:pre": // spec amendment, pre-journal tombstone: history, nothing written
		return f.HasRec, true
	case "H": // a birth with no record, no release, no tombstone
		return false, held("no_terminal_evidence", "reserved", map[string]any{"reserved_seq": v.ReservedSeq}, strconv.FormatInt(v.ReservedSeq, 10))
	}
	return false, true
}

// resvGIssue finishes a G step whose release landed but whose issue did not:
// a birthless release with source repair is only ever written by G2.
// A failed write leaves the journal dirty, so the pass is run again.
func (s *vmStore) resvGIssue(id string, sn resvSnap) {
	v := sn.facts.View
	if v.Reserved != nil || v.Released == nil || v.Released.Source != "repair" {
		return
	}
	acct, src := resvOwner(v, true, sn.facts.TombAccount, "tombstone")
	if err := s.resvRaise(id, acct, src, "birth_missing", map[string]any{"deleted_at": sn.tombAt}, strconv.FormatInt(sn.tombAt, 10)); err != nil {
		log.Printf("vms: birth_missing for %s not written: %v", id, err)
	}
}

// resvConflictFields names what disagrees in a row A, sorted: the fingerprint
// of its identity_conflict issue and the line the sweep logs.
func resvConflictFields(f resvFacts) []string {
	var out []string
	add := func(bad bool, name string) {
		if bad {
			out = append(out, name)
		}
	}
	v, r := f.View, f.Rec
	if b := v.Reserved; f.Seen && b != nil {
		add(v.ReservedConflict, "reserved")
		if f.HasRec {
			add(b.Account != r.Account, "account")
			add(b.Host != r.Host, "host")
			add(b.VCPUs != r.VCPUs, "vcpus")
			add(b.MemGiB != r.MemGiB, "mem_gib")
			add(b.DiskGiB != r.DiskGiB, "disk_gib")
			add(b.CreatedAt != r.CreatedAt, "created_at")
			add(b.RequestIDSHA256 != resvSHA(r.RequestID), "request_id")
		}
		if f.HasTomb {
			add(f.TombAccount != b.Account, "tombstone_account")
			add(f.TombHost != b.Host, "tombstone_host")
		}
	} else if f.HasRec && f.HasTomb {
		add(f.TombAccount != r.Account, "tombstone_account")
		add(f.TombHost != r.Host, "tombstone_host")
		add(f.Seen && v.Released != nil && v.Released.Account != r.Account, "released_account")
	}
	sort.Strings(out)
	return out
}
