// Operator surface of the reservation journal (piece 4 of AB 1041; approved
// spec sections 3 and 5): an operator closes a held issue with a decision, and
// the billing reader pages the published events.
//
//	POST /v1/broker/vm-reservation-issues/<issue_id>/resolve
//	GET  /v1/broker/vm-reservation-events?after=<seq>&limit=<1..500>[&account=<id>]
//
// Both take the operator key only, and both exist only with config
// vm_reservation_journal on. With it off, ServeHTTP never routes them here and
// they answer exactly as any path the broker does not have.
//
// Choices narrower than the approved spec, each because the merged API reader
// (polariscomputer polaris/services/vm_reservation_feed.py and
// vm_reservation_projection.py) would otherwise hold a VM for good or stop:
//   - an issue of a VM whose record still exists is not closed (409): both
//     approved outcomes are final, so closing it would end the billing of a VM
//     that still runs;
//   - a second operator decision for one VM that differs from the first is
//     refused (409): the reader holds such a VM with no way out;
//   - the account filter needs the line's own account AND the VM's owner;
//   - the feed answers 503 while a decision is queued (spec 3.2: published
//     before the feed is restored) and 409 when the cursor is ahead of the
//     journal.
//
// Journal I/O never runs under vmStore.mu.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	resvEventsPath = "/v1/broker/vm-reservation-events"
	resvIssuesPath = "/v1/broker/vm-reservation-issues/"
)

// resvRoute: the path is one of the journal's operator routes and the journal
// is on. Everything else keeps today's routing.
func (b *broker) resvRoute(p string) bool {
	return b.vms != nil && b.vms.resv != nil && (p == resvEventsPath || strings.HasPrefix(p, resvIssuesPath))
}

func (b *broker) handleResvOperator(w http.ResponseWriter, r *http.Request, p string) {
	if !b.isOperator(r) {
		writeErr(w, 401, "unauthorized", "operator key required")
		return
	}
	if p == resvEventsPath {
		if r.Method != "GET" {
			writeErr(w, 405, "method_not_allowed", "GET")
			return
		}
		b.vms.resvFeed(w, r)
		return
	}
	id, ok := strings.CutSuffix(strings.TrimPrefix(p, resvIssuesPath), "/resolve")
	if !ok {
		writeErr(w, 404, "route_not_found", "no such reservation route")
		return
	}
	if r.Method != "POST" {
		writeErr(w, 405, "method_not_allowed", "POST")
		return
	}
	if strings.Contains(id, "/") || !resvIssueIDOK(id) {
		writeErr(w, 404, "vm_reservation_issue_not_found", "no issue with this id")
		return
	}
	b.vms.resvResolve(w, r, id)
}

// resvReady: the journal was read, is settled, and startup recovery ran to the
// end. The feed also waits for every queued decision to be published.
//
// A resolve does not wait for queued decisions (rl.pend): none can be for a VM
// with an open issue. A decision is queued only by a create, for a fresh id it
// holds busy (vms.go create), and the issue pass skips busy and queued VMs
// (resvSnapshot, resvApply). The one exception, a queued create_outcome_unknown
// whose append failed but landed, keeps its record, so the resolve answers
// vm_reservation_vm_present; a delete clears the queue entry only after the
// release (deleteSteps). Lines of other VMs may land in any order: the reader
// projects per VM.
func (s *vmStore) resvReady(feed bool) bool {
	if _, err := s.resv.HighWater(); err != nil || s.resv.Dirty() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rl.recovered && (!feed || len(s.rl.pend) == 0)
}

// resvUnavailable answers 503. A journal error is logged first: a journal that
// is not ready yet is expected state, an error from a ready one is not.
func resvUnavailable(w http.ResponseWriter, what string, err error) {
	if err != nil {
		log.Printf("vms: reservation %s: %v", what, err)
	}
	writeErr(w, 503, "reservation_journal_unavailable", "the reservation journal is not settled; retry")
}

// ---------------------------------------------------------------- feed

// resvFeedPage is the feed's answer (contract v1).
type resvFeedPage struct {
	Events    []json.RawMessage `json:"events"`
	NextAfter int64             `json:"next_after"`
	HighWater int64             `json:"high_water"`
}

func (s *vmStore) resvFeed(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	after, limit := int64(0), vmResvMaxPage
	if v := q.Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeErr(w, 400, "invalid_after", "after must be a non-negative integer")
			return
		}
		after = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > vmResvMaxPage {
			writeErr(w, 400, "invalid_limit", "limit must be an integer from 1 to 500")
			return
		}
		limit = n
	}
	account := q.Get("account") // empty: the unfiltered feed
	if account != "" && (len(account) > vmResvMaxAccount || !vmAccountRE.MatchString(account)) {
		writeErr(w, 400, "invalid_account", "account is not a valid account id")
		return
	}
	if !s.resvReady(true) {
		resvUnavailable(w, "feed", nil)
		return
	}
	// high_water is the page's own snapshot, so next_after never passes it.
	lines, next, hw, err := s.resv.PageHW(after, limit)
	if err != nil {
		resvUnavailable(w, "feed: page", err)
		return
	}
	if after > hw {
		writeErr(w, 409, "vm_reservation_cursor_ahead", "after is beyond the journal's last event; the journal is not the one this cursor read")
		return
	}
	keep, err := s.resvFilter(lines, account)
	if err != nil {
		resvUnavailable(w, "feed: filter", err)
		return
	}
	page := resvFeedPage{Events: []json.RawMessage{}, NextAfter: next, HighWater: hw}
	for i, l := range lines {
		if keep[i] {
			page.Events = append(page.Events, json.RawMessage(l.Raw)) // the stored bytes, so a replayed page is identical
		}
	}
	writeJSON(w, 200, page)
}

// resvFilter says which lines an account-filtered page returns: a line with no
// vm (control, or a feed-wide kind a newer writer adds) always; a VM's line when
// its own account and the VM's owner are both the filter, so the reader never
// sees another account on its feed.
func (s *vmStore) resvFilter(lines []resvLine, account string) ([]bool, error) {
	keep := make([]bool, len(lines))
	if account == "" {
		for i := range keep {
			keep[i] = true
		}
		return keep, nil
	}
	type head struct {
		VM      string `json:"vm"`
		Account string `json:"account"`
	}
	heads := make([]head, len(lines))
	var vms []string
	for i, l := range lines {
		// A line the filter cannot read would pass as feed-wide (no vm); refuse
		// the page instead of serving it to every account.
		if err := json.Unmarshal(l.Raw, &heads[i]); err != nil {
			return nil, fmt.Errorf("line %d: %w", l.Seq, err)
		}
		if heads[i].VM != "" {
			vms = append(vms, heads[i].VM)
		}
	}
	owners, err := s.resv.Owners(vms)
	if err != nil {
		return nil, err
	}
	for i, h := range heads {
		keep[i] = h.VM == "" || (h.Account == account && owners[h.VM] == account)
	}
	return keep, nil
}

// ---------------------------------------------------------------- resolve

type resvResolveReq struct {
	Outcome       string `json:"outcome"`
	EffectiveFrom *int64 `json:"effective_from"`
	EffectiveTo   *int64 `json:"effective_to"`
	Note          string `json:"note"`
}

// check is "" for a decision an operator may journal at now. Only the two
// operator outcomes: "deleted" is the issue pass's, and the reader refuses any
// other outcome for the whole page.
func (q resvResolveReq) check(now int64) string {
	switch q.Outcome {
	case resvBillable:
		if q.EffectiveFrom == nil || q.EffectiveTo == nil {
			return "operator_closed_billable needs effective_from and effective_to"
		}
		// 0 would be dropped from the line (omitempty) and the reader needs both.
		if f, t := *q.EffectiveFrom, *q.EffectiveTo; f <= 0 || f > t || t > now {
			return "need 0 < effective_from <= effective_to <= now, in unix seconds"
		}
	case resvNotBilled:
		if q.EffectiveFrom != nil || q.EffectiveTo != nil {
			return "operator_closed_not_billable takes no effective_from or effective_to"
		}
	default:
		return "outcome must be operator_closed_not_billable or operator_closed_billable"
	}
	if q.Note == "" || len(q.Note) > vmResvMaxNote || !utf8.ValidString(q.Note) || strings.ContainsFunc(q.Note, unicode.IsControl) {
		return "note must be 1 to 120 bytes of text"
	}
	return ""
}

func (q resvResolveReq) line(st resvIssueState, id string, now int64) resvResolved {
	p := resvResolved{
		// Ownership is the issue's, so an account-filtered reader receives it.
		resvEnvelope: resvEnvelope{VM: st.VM, Account: st.Account, AccountSource: st.AccountSource, EffectiveAt: now},
		IssueID:      id, Outcome: q.Outcome, Note: q.Note,
	}
	if q.Outcome == resvBillable {
		p.EffectiveFrom, p.EffectiveTo = *q.EffectiveFrom, *q.EffectiveTo
	}
	return p
}

func (s *vmStore) resvResolve(w http.ResponseWriter, r *http.Request, id string) {
	var req resvResolveReq
	if !readVMBody(w, r, &req, false) {
		return
	}
	now := s.now().Unix()
	if msg := req.check(now); msg != "" {
		writeErr(w, 400, "invalid_resolution", msg)
		return
	}
	if !s.resvReady(false) {
		resvUnavailable(w, "resolve", nil)
		return
	}
	st, ok, err := s.resv.Issue(id)
	if err != nil {
		resvUnavailable(w, "resolve: issue", err)
		return
	}
	if !ok || st.OpenSeq == 0 {
		writeErr(w, 404, "vm_reservation_issue_not_found", "no issue with this id")
		return
	}
	p := req.line(st, id, now)
	if st.ClosedSeq != 0 {
		s.resvResolvedAnswer(w, st, p)
		return
	}
	switch block, err := s.resvVMBlock(st.VM); {
	case err != nil:
		resvUnavailable(w, "resolve: vm", err)
		return
	case block == "vm_reservation_vm_present":
		writeErr(w, 409, block, "the VM still exists; a resolution ends its billing, so delete the VM first")
		return
	case block != "":
		writeErr(w, 409, block, "the VM is deleted but its release is not on the journal yet; retry once it is (if the delete could not write it, the broker writes it at its next start)")
		return
	}
	if s.resolveHook != nil {
		s.resolveHook()
	}
	line, existed, err := s.resv.Append(p) // existed: the same line is already stored
	switch {
	case errors.Is(err, errResvConflict):
		// The journal checks both under its lock (repeatLocked), so two
		// operators can never both land: this issue is closed already (by the
		// issue pass or another operator), or another issue of the VM is
		// closed with another decision.
		st, ok, rerr := s.resv.Issue(id)
		switch {
		case rerr != nil:
			resvUnavailable(w, "resolve: issue", rerr)
			return
		case ok && st.ClosedSeq != 0:
			s.resvResolvedAnswer(w, st, p)
			return
		}
		if s.resvDecisionConflict(w, p) {
			return
		}
		resvUnavailable(w, "resolve: append", err)
		return
	case errors.Is(err, errResvBadEvent), errors.Is(err, errResvLineTooLong):
		writeErr(w, 400, "invalid_resolution", err.Error())
		return
	case err != nil:
		s.resvKick() // the loop settles and recovers; a retry then succeeds
		resvUnavailable(w, "resolve: append", err)
		return
	}
	writeJSON(w, 200, map[string]any{"existed": existed, "event": json.RawMessage(line.Raw)})
}

// resvDecisionConflict answers 409 (and says so) when another issue of the
// VM is closed with a different operator decision: the reader holds a VM with
// two for good. Called after the journal refused the append for that reason.
func (s *vmStore) resvDecisionConflict(w http.ResponseWriter, p resvResolved) bool {
	issues, err := s.resv.VMIssues(p.VM)
	if err != nil {
		resvUnavailable(w, "resolve: vm issues", err)
		return true
	}
	for other, o := range issues {
		if other != p.IssueID && o.ClosedSeq != 0 && resvOperatorOutcome(o.Outcome) && !resvSameDecision(o, p) {
			writeJSON(w, 409, map[string]any{
				"error":      map[string]string{"code": "vm_reservation_decision_conflict", "message": "another issue of this VM was closed with a different decision"},
				"resolution": resvResolutionView(other, o),
			})
			return true
		}
	}
	return false
}

// resvResolvedAnswer answers a resolve of an issue that is already closed: the
// same decision and note is a replay (200, nothing written), anything else 409.
func (s *vmStore) resvResolvedAnswer(w http.ResponseWriter, st resvIssueState, p resvResolved) {
	if !resvSameDecision(st, p) || st.Note != p.Note {
		writeJSON(w, 409, map[string]any{
			"error":      map[string]string{"code": "vm_reservation_issue_resolved", "message": "the issue is already resolved with another decision"},
			"resolution": resvResolutionView(p.IssueID, st),
		})
		return
	}
	// Seqs are gapless and published lines are never rewritten, so this is the
	// closing line; check it anyway rather than answer with another one.
	lines, _, err := s.resv.Page(st.ClosedSeq-1, 1)
	if err == nil {
		var head struct {
			Event   string `json:"event"`
			IssueID string `json:"issue_id"`
		}
		if len(lines) != 1 || json.Unmarshal(lines[0].Raw, &head) != nil || head.Event != "resolved" || head.IssueID != p.IssueID {
			err = fmt.Errorf("line %d is not the resolution of %s", st.ClosedSeq, p.IssueID)
		}
	}
	if err != nil {
		resvUnavailable(w, "resolve: stored line", err)
		return
	}
	writeJSON(w, 200, map[string]any{"existed": true, "event": json.RawMessage(lines[0].Raw)})
}

func resvResolutionView(id string, st resvIssueState) map[string]any {
	v := map[string]any{"issue_id": id, "seq": st.ClosedSeq, "outcome": st.Outcome}
	if st.Outcome == resvBillable {
		v["effective_from"], v["effective_to"] = st.EffectiveFrom, st.EffectiveTo
	}
	if st.Note != "" {
		v["note"] = st.Note
	}
	return v
}

// resvVMBlock names why a decision for the VM must wait, or is "".
//   - vm_reservation_vm_present: the record is in vms.json and no matching
//     tombstone says it was deleted (Q1).
//   - vm_reservation_release_pending: a tombstone is on record but the VM's
//     release is not on the journal yet. The reader clears a release hold only
//     with a decision that comes after the release (vm_reservation_projection.py),
//     so an earlier decision would hold the VM for good. The delete writes the
//     release right after the tombstone; if that append failed, startup
//     recovery writes it (row G2). Once on the journal it stays, so the check
//     cannot go stale before the append.
func (s *vmStore) resvVMBlock(vm string) (string, error) {
	s.mu.Lock()
	r := s.recs[vm]
	_, tomb := s.tombs[vm]
	present := r != nil && !s.tombstonedLocked(r)
	s.mu.Unlock()
	if present {
		return "vm_reservation_vm_present", nil
	}
	if !tomb {
		return "", nil
	}
	v, seen, err := s.resv.VM(vm) // outside s.mu: journal reads never run under it
	if err != nil {
		return "", err
	}
	if !seen || v.Released == nil {
		return "vm_reservation_release_pending", nil
	}
	return "", nil
}

// ---------------------------------------------------------------- VM view

// resvAddReservedAt adds reserved_at, the effective_at of the VM's first
// accepted birth, to GET and list views. Journal on only; never under s.mu;
// left out when the journal cannot be read, so reads keep working (spec 4).
func (s *vmStore) resvAddReservedAt(views ...map[string]any) {
	if s.resv == nil || len(views) == 0 {
		return
	}
	ids := make([]string, len(views))
	for i, v := range views {
		ids[i], _ = v["id"].(string)
	}
	at, err := s.resv.ReservedAt(ids)
	if err != nil {
		return
	}
	for i, v := range views {
		if t, ok := at[ids[i]]; ok {
			v["reserved_at"] = t
		}
	}
}
