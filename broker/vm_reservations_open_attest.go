// Open-reservation host pass writer (contract v2 §2.2). Off unless config
// vm_reservation_open_attest is on. It lists each VM host on a 15-minute cadence
// and journals open_attest or open_skip. It does not run SNP measurement on the
// host. §2.3 feed_hold and feed_release are not written here yet.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"strconv"
	"sync"
	"time"
)

const (
	resvOpenAttestHostEvery   = 15 * time.Minute
	resvOpenAttestTick        = time.Minute
	resvOpenAttestCadence     = int64(3600) // seconds between usable attests
	resvOpenAttestSkipCadence = int64(3600)
	resvOpenAttestStaleList   = int64(120)
)

type resvOpenAttestLive struct {
	readerRelease string
	lastPass      map[string]time.Time // host id -> time of last pass start
	mu            sync.Mutex
}

type resvOACapture struct {
	id, account, accountSource, host string
	reservedSeq, prefixHW, heldFrom  int64
	// This VM's own journal state at capture. A pass writes for a VM only while these still hold, so another
	// VM's append (or this pass's own attest for a neighbour) never marks it changed.
	releasedSeq, observedSeq int64
	openIssues               int
	eligible                 bool
	skipWhy                  string
}

// resvOpenAttestLoop ticks and runs a host pass when its interval has elapsed.
func (s *vmStore) resvOpenAttestLoop(ctx context.Context) {
	if trialSkips("VM reservation open attest") {
		return
	}
	if s.resv == nil || s.oa == nil {
		return
	}
	log.Printf("vms: open attest pass writer on (reader release %q)", s.oa.readerRelease)
	t := time.NewTicker(resvOpenAttestTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.resvOpenAttestTick(ctx)
	}
}

func (s *vmStore) resvOpenAttestTick(ctx context.Context) {
	now := s.now()
	for _, hostID := range s.order {
		h, ok := s.hosts[hostID]
		if !ok || !h.takesVMs() {
			continue
		}
		s.oa.mu.Lock()
		last := s.oa.lastPass[hostID]
		if !last.IsZero() && now.Sub(last) < resvOpenAttestHostEvery {
			s.oa.mu.Unlock()
			continue
		}
		s.oa.lastPass[hostID] = now
		s.oa.mu.Unlock()
		s.resvOpenAttestHostPass(ctx, hostID, h)
	}
}

func (s *vmStore) resvOpenAttestHostPass(ctx context.Context, hostID string, h vmHostConfig) {
	if s.resv == nil || s.oa == nil {
		return
	}
	if s.resv.Dirty() {
		_ = s.resv.Settle()
	}
	cap, err := s.resvOpenAttestCapture(hostID)
	if err != nil {
		log.Printf("vms: open attest pass %s: capture: %v", hostID, err)
		return
	}
	if len(cap) == 0 {
		return
	}
	doc, callErr := s.call(ctx, h, 2*time.Minute, nil, "list")
	passAt := s.now()
	asOf := passAt.Unix()
	passID := resvOpenPassID(hostID, passAt)
	if callErr != nil {
		log.Printf("vms: open attest pass %s: listing: %s", hostID, callErr.code)
		s.resvOpenAttestListingFailed(cap, hostID, passID, asOf)
		return
	}
	// A listing without a vms array is no listing: an empty byName would read as every VM being absent.
	vms, ok := doc["vms"].([]any)
	if !ok {
		log.Printf("vms: open attest pass %s: listing has no vms array", hostID)
		s.resvOpenAttestListingFailed(cap, hostID, passID, asOf)
		return
	}
	byName := map[string]bool{}
	for _, x := range vms {
		if m, ok := x.(map[string]any); ok {
			if name, ok := m["name"].(string); ok {
				byName[name] = true
			}
		}
	}
	s.resvOpenAttestPublish(cap, byName, hostID, passID, asOf, passAt)
}

func (s *vmStore) resvOpenAttestCapture(hostID string) ([]resvOACapture, error) {
	hw, err := s.resv.HighWater()
	if err != nil {
		return nil, err
	}
	prefix := hw
	ids, err := s.resv.VMIDs()
	if err != nil {
		return nil, err
	}
	type recSnap struct {
		id  string
		rec *vmRecord
	}
	s.mu.Lock()
	var recs []recSnap
	for _, r := range s.recs {
		if r.Host == hostID {
			cp := *r
			recs = append(recs, recSnap{id: r.ID, rec: &cp})
		}
	}
	recovered := s.rl.recovered
	s.mu.Unlock()
	if !recovered {
		return nil, nil
	}
	seen := map[string]bool{}
	var out []resvOACapture
	add := func(id string, rec *vmRecord, v resvVMView, journalSeen bool) {
		if v.Reserved == nil || v.Released != nil {
			return
		}
		host := hostID
		if v.Reserved != nil && v.Reserved.Host != "" {
			host = v.Reserved.Host
		}
		if rec != nil && rec.Host != "" {
			host = rec.Host
		}
		if host != hostID {
			return
		}
		seen[id] = true
		acct, asrc := resvOwner(v, journalSeen, "", "reserved")
		if rec != nil {
			acct, asrc = resvOwner(v, journalSeen, rec.Account, "record")
		}
		eligible, why := resvOpenAttestEligibility(s, id, rec, v)
		held := resvStartAtLocked(s, id, v, prefix)
		out = append(out, resvOACapture{
			id: id, account: acct, accountSource: asrc, host: hostID,
			reservedSeq: v.ReservedSeq, prefixHW: prefix, heldFrom: held,
			releasedSeq: v.ReleasedSeq, observedSeq: v.DeleteObservedSeq, openIssues: len(v.OpenIssueIDs),
			eligible: eligible, skipWhy: why,
		})
	}
	for _, snap := range recs {
		v, journalSeen, err := s.resv.VM(snap.id)
		if err != nil {
			return nil, err
		}
		add(snap.id, snap.rec, v, journalSeen)
	}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		v, journalSeen, err := s.resv.VM(id)
		if err != nil || !journalSeen {
			continue
		}
		add(id, nil, v, journalSeen)
	}
	return out, nil
}

func resvOpenAttestEligibility(s *vmStore, id string, rec *vmRecord, v resvVMView) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.rl.recovered {
		return false, "outcome_unknown"
	}
	if v.ReservedConflict || v.Reserved == nil {
		return false, "issue_open"
	}
	if v.Released != nil {
		return false, "issue_open"
	}
	if len(v.OpenIssueIDs) > 0 {
		return false, "issue_open"
	}
	if rec != nil && rec.DesiredState == vmStateCreating {
		return false, "creating"
	}
	if s.busy[id] {
		return false, "op_in_flight"
	}
	if p := s.rl.pend[id]; p != nil {
		return false, "outcome_unknown"
	}
	return true, ""
}

func resvStartAtLocked(s *vmStore, id string, v resvVMView, prefixSeq int64) int64 {
	if v.Reserved == nil {
		return 0
	}
	start := v.Reserved.EffectiveAt
	iss, err := s.resv.VMIssues(id)
	if err != nil {
		return start
	}
	var best int64
	for _, st := range iss {
		if st.ClosedSeq == 0 || st.ClosedSeq > prefixSeq {
			continue
		}
		if st.Outcome != "birth_corrected" || st.EffectiveFrom <= 0 {
			continue
		}
		if st.ClosedSeq > best {
			best, start = st.ClosedSeq, st.EffectiveFrom
		}
	}
	return start
}

func (s *vmStore) resvOpenAttestPublish(cap []resvOACapture, onHost map[string]bool, hostID, passID string, asOf int64, passAt time.Time) {
	now := passAt.Unix()
	if now-asOf > resvOpenAttestStaleList {
		asOf = now
	}
	clockOK := resvOpenAttestClockOK(s.resv, now)
	for _, c := range cap {
		v, seen, err := s.resv.VM(c.id)
		if err != nil || !seen {
			continue
		}
		if v.ReservedSeq != c.reservedSeq || v.ReleasedSeq != c.releasedSeq || v.DeleteObservedSeq != c.observedSeq ||
			len(v.OpenIssueIDs) != c.openIssues {
			s.resvOpenAttestWriteSkip(c, hostID, passID, asOf, "changed_during_pass")
			continue
		}
		if !clockOK {
			s.resvOpenAttestWriteSkip(c, hostID, passID, asOf, "clock_unhealthy")
			continue
		}
		if now-asOf > resvOpenAttestStaleList {
			s.resvOpenAttestWriteSkip(c, hostID, passID, asOf, "stale_listing")
			continue
		}
		s.mu.Lock()
		pend := s.rl.pend[c.id]
		busy := s.busy[c.id]
		var rec *vmRecord
		if r := s.recs[c.id]; r != nil {
			rec = r
		}
		s.mu.Unlock()
		eligible, why := resvOpenAttestEligibility(s, c.id, rec, v)
		if pend != nil {
			s.resvOpenAttestWriteSkip(c, hostID, passID, asOf, "op_in_flight")
			continue
		}
		if busy {
			s.resvOpenAttestWriteSkip(c, hostID, passID, asOf, "op_in_flight")
			continue
		}
		present := onHost[c.id]
		if eligible && !present {
			acct, asrc := resvOwner(v, true, c.account, c.accountSource)
			_ = s.resvRaise(c.id, acct, asrc, "no_terminal_evidence",
				map[string]any{"reserved_seq": c.reservedSeq}, strconv.FormatInt(c.reservedSeq, 10))
			continue
		}
		if !eligible {
			if why == "" {
				why = c.skipWhy
			}
			s.resvOpenAttestWriteSkip(c, hostID, passID, asOf, why)
			continue
		}
		if !present {
			continue
		}
		if !resvOpenAttestShouldWrite(v, asOf) {
			continue
		}
		s.resvOpenAttestWriteAttest(c, hostID, passID, asOf)
	}
}

func resvOpenAttestClockOK(j *vmResvJournal, now int64) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.idx == nil || j.idx.lastSeq == 0 {
		return true
	}
	return now >= j.idx.lastAppendedAt
}

// resvOpenAttestUsable is contract §1.2 with feed_hold, void ranges and
// attest_void omitted until feed_release is implemented here.
func resvOpenAttestUsable(v *resvVM, p resvOpenAttest, _ *resvIndex) bool {
	if v == nil || v.Reserved == nil {
		return false
	}
	return p.ReservedSeq == v.ReservedSeq
}

func resvOpenAttestShouldWrite(v resvVMView, asOf int64) bool {
	if v.UsableAttestAsOf == 0 {
		return true
	}
	return asOf-v.UsableAttestAsOf >= resvOpenAttestCadence
}

func resvOpenSkipShouldWrite(v resvVMView, why string, passAt int64) (bool, int64) {
	if why == "" {
		return false, 0
	}
	if v.LastOpenSkipWhy == why {
		if v.LastOpenSkipAt > 0 && passAt-v.LastOpenSkipAt < resvOpenAttestSkipCadence {
			return false, 0
		}
		since := v.LastOpenSkipSince
		if since <= 0 {
			since = passAt
		}
		return true, since
	}
	return true, passAt
}

func (s *vmStore) resvOpenAttestWriteAttest(c resvOACapture, hostID, passID string, asOf int64) {
	if s.resv == nil {
		return
	}
	_, _, err := s.resv.Append(resvOpenAttest{
		resvEnvelope: resvEnvelope{
			VM: c.id, Account: c.account, AccountSource: c.accountSource,
			EffectiveAt: asOf,
		},
		AsOf: asOf, Host: hostID, PassID: passID,
		ReservedSeq: c.reservedSeq, HeldFrom: c.heldFrom, PrefixSeq: c.prefixHW,
	})
	if err != nil {
		log.Printf("vms: open attest for %s not written: %v", c.id, err)
	}
}

func (s *vmStore) resvOpenAttestWriteSkip(c resvOACapture, hostID, passID string, asOf int64, why string) {
	if s.resv == nil || why == "" {
		return
	}
	v, seen, err := s.resv.VM(c.id)
	if err != nil || !seen {
		return
	}
	ok, since := resvOpenSkipShouldWrite(v, why, asOf)
	if !ok {
		return
	}
	_, _, err = s.resv.Append(resvOpenSkip{
		resvEnvelope: resvEnvelope{
			VM: c.id, Account: c.account, AccountSource: c.accountSource,
			EffectiveAt: asOf,
		},
		Host: hostID, PassID: passID, Why: why, Since: since,
	})
	if err != nil {
		log.Printf("vms: open skip for %s not written: %v", c.id, err)
	}
}

func (s *vmStore) resvOpenAttestListingFailed(cap []resvOACapture, hostID, passID string, asOf int64) {
	for _, c := range cap {
		s.resvOpenAttestWriteSkip(c, hostID, passID, asOf, "listing_failed")
	}
}

func resvOpenPassID(hostID string, t time.Time) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d", hostID, t.UnixNano())))
	return hex.EncodeToString(sum[:8])
}
