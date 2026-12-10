package main

// Ready-room creates: the claim path (AB#894 phase 2 PR 6; design 1, 2.2
// steps 3 to 8, 2.4, 3, 5, 8.3). Off unless the guest has ready_rooms on.
//
// A compat create on the phase 2 path (claim_record.go) whose request is a
// ready-room create (readyKeyOf) is served by claiming a ready pool room
// through its hotel's receipts front: POST /v1/sandboxes/<room>/claim with
// the claim's id (claimSandboxIDOf) and the clamped lifetime, proven by the
// front's signed claim receipt. At most two attempts, each on another
// hotel; before the second, and before the hand-off after any attempt, the
// allowance of that moment is checked again (retryRefusalLocked). When the
// claim path gives up, the request goes on to today's createMany with the
// reservation it holds, unchanged, and nothing is written to the claim
// journal for it.
//
// One reservation owner (design 2.2). The one admitCreate of the request
// reserves one room in g.pending; claimReservation owns it until it is
// released exactly once or transferred to createMany, which releases it as
// today. Its state is guarded by b.mu, so a release, a locked release and a
// transfer are each one step against the others: the first wins, the later
// ones do nothing.
//
// A claimed room that does not win (superseded, refused, unproven, or
// abandoned when the client went away or a delete by label caught the create
// before its won) is never the customer's: it has no mapping, stays set
// aside in the pool (never handed out again) and is deleted through the
// front in the background. A delete the front refuses (409 room_busy while
// the claim still runs there) makes the room stale, and the pool manager
// deletes it once the front lets it.
//
// Placement (design 6.6): the hotels the create could use cold (scope,
// limitsAllow, admissibleFreeIn) that hold a ready room of the key, the one
// with the most ready rooms minus its claims in flight first. At most 40
// claims in flight per hotel; more wait in that hotel's FIFO queue holding
// their admission and their reserved room, at most 5 s, then take their
// next attempt. A front answering pool_bulk_delete_busy is skipped for 1 s.
//
// The share (design 6.2): while a key's ready rooms are at or below the
// reserve (25% of its regional target), a guest claims only while its own
// claims of that key in the last 30 s are under 25% of the target; otherwise
// its create goes cold, never refused.
//
// Network (spec 2a 3.3 item 7, Fred 3 Dec: "On, unless they say off"). A pool
// room is deny_all until its claim. A deny_all create claims as before. An
// internet create claims only a key with claim_internet: after the claim is
// proven and before the win, the room's network is switched to internet
// through the front (PUT .../network, signed network_set), within what is
// left of the attempt's deadline. A switch that fails or times out loses the
// attempt: the room is abandoned and deleted, never handed out or billed, and
// is not read first (the API records a policy only once the egress daemon
// answers, so a read cannot settle a timed-out switch). That hotel then takes
// no internet claim for claimInternetBrake; deny_all claims go on. The
// customer changes the network of a claimed room as of any room; expose stays
// refused with 409 ready_room_network_fixed (design 5).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Bounds of the claim path (design 2.2 steps 4 and 7); vars for tests.
var (
	claimAttemptDeadline = 2 * time.Second // one claim attempt, from its send
	claimMaxAttempts     = 2
	claimInFlightMax     = 40              // claims in flight per hotel (design 6.6)
	claimQueueWait       = 5 * time.Second // the longest a queued claim waits for a slot
	claimBusySkip        = time.Second     // a front with a bulk delete waiting is skipped this long
	claimShareWindow     = 30 * time.Second
	// claimInternetBrake: after a failed network switch at a claim, that
	// hotel takes no internet claim this long (spec 2a 3.3 item 7). A storm
	// of slow switches (#298) then costs one ready room per hotel per brake.
	claimInternetBrake = 30 * time.Second
)

// Test hooks of the claim path. Production leaves them empty.
var (
	claimBeforeWon        = func(ctx context.Context) {} // a claim is proven; the cancel and tombstone check is next
	claimBeforeHandOff    = func(ctx context.Context) {} // the claim path gave up; the hand-off decision is next
	claimAfterHandOff     = func(ctx context.Context) {} // the reservation went to createMany; createMany is next
	claimReservationEvent = func(event string) {}        // "release" or "transfer", under b.mu
)

// readyCreateFields is every field a ready-room create may carry (design 1):
// any other field sends the create cold, so a field added later goes cold
// until it is listed here.
var readyCreateFields = map[string]bool{
	"template": true, "image": true, "resources": true, "shape": true, "network": true, "network_allow": true,
	"lifetime_seconds": true, "labels": true, "sealed": true, "create_timeout_seconds": true, "count": true,
	// spec 2a: a start key's create carries its template's start.
	"start": true,
}

// readyKeyOf is the pool key a create on the phase 2 path claims from, or nil
// when the create goes cold (design 1). req is the create after template
// expansion; native is the hotel body after the S2 clamps. A create matches a
// key when its image, resources and start are the key's, its allow list is
// empty, and its network is deny_all, or internet on a key with
// claim_internet (spec 2a): today a key without it takes deny_all only.
func (b *broker) readyKeyOf(req, native map[string]any) *poolKey {
	for f := range req {
		if !readyCreateFields[f] {
			return nil
		}
	}
	if c, ok := req["count"]; ok && c != nil && c != 1.0 {
		return nil
	}
	if s, _ := req["sealed"].(bool); !s {
		return nil
	}
	if a, ok := req["network_allow"]; ok && a != nil {
		if l, _ := a.([]any); len(l) != 0 {
			return nil
		}
	}
	nw, _ := native["network"].(map[string]any)
	mode, _ := nw["mode"].(string)
	if (mode != "deny_all" && mode != "internet") || len(nw) != 2 {
		return nil
	}
	if l, _ := nw["allow"].([]any); len(l) != 0 {
		return nil
	}
	// A start that is there must be a start; absent is none.
	start := ""
	if v, ok := native["start"]; ok {
		s, isStr := v.(string)
		if !isStr || s == "" {
			return nil
		}
		start = s
	}
	image, _ := native["image"].(string)
	res, _ := native["resources"].(map[string]any)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pool == nil || image == "" {
		return nil
	}
	for _, k := range b.pool.keys {
		if k.image == image && sameResources(res, k.resources) && k.start == start && (mode == "deny_all" || k.claimInternet) {
			return &k
		}
	}
	return nil
}

// claimWantsInternet reports whether a ready-room create's hotel body asks
// for internet: its claim switches the room's network before the win.
func claimWantsInternet(native map[string]any) bool {
	nw, _ := native["network"].(map[string]any)
	mode, _ := nw["mode"].(string)
	return mode == "internet"
}

// sameResources reports whether a create's resources are exactly a key's.
func sameResources(got, want map[string]any) bool {
	if len(got) != len(want) {
		return false
	}
	for k, w := range want {
		g, ok1 := numberOf(got[k])
		v, ok2 := numberOf(w)
		if !ok1 || !ok2 || g != v {
			return false
		}
	}
	return true
}

// claimReservation is the one owner of a request's reservation (design 2.2).
type claimReservation struct {
	b     *broker
	g     *guestState
	state int // claimHeld, claimReleased or claimTransferred; guarded by b.mu
}

const (
	claimHeld = iota
	claimReleased
	claimTransferred
)

// releaseLocked is the locked release: the caller holds b.mu.
func (o *claimReservation) releaseLocked() bool {
	if o.state != claimHeld {
		return false
	}
	o.state = claimReleased
	o.g.pending--
	claimReservationEvent("release")
	return true
}

// release is the ordinary release: it takes b.mu, as unreserve does.
func (o *claimReservation) release() bool {
	o.b.mu.Lock()
	defer o.b.mu.Unlock()
	return o.releaseLocked()
}

// transferLocked hands the reservation to today's createMany, which
// releases it. Caller holds b.mu.
func (o *claimReservation) transferLocked() bool {
	if o.state != claimHeld {
		return false
	}
	o.state = claimTransferred
	claimReservationEvent("transfer")
	return true
}

// claimTake is a ready room taken for one claim attempt.
type claimTake struct {
	h          *hotel
	hid        string
	att        poolAttest
	pooledFrom string // its receipt 1's sha256
	rc1        []byte
}

// takeReadyRoom moves the oldest ready room of key k, on the hotel with the
// most ready rooms of it among those guest g's create could use and not in
// tried, from ready to claiming (design 2.2 step 3, 6.6). A claiming room is
// set aside: never handed out again, never deleted by the pool manager. nil:
// no ready room fits, or the share sends the create cold (design 6.2). An
// internet claim skips a hotel under its internet brake (spec 2a).
func (b *broker) takeReadyRoom(g *guestState, k *poolKey, pl placement, tried map[*hotel]bool, internet bool) *claimTake {
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	fs := b.fairShareNow()
	useFairShare := fs.mode == placementWeightModeFreeShare
	var best *hotel
	most := 0
	var cands []readyCandidate
	target, readyTotal := 0, 0
	journalOK := b.pool.journalOK()
	perHotel := b.pool.settings.target(k.name)
	for _, h := range b.hotelList() {
		ph := b.pool.hotels[h.cfg.ID]
		if ph == nil || h.cfg.MinerHotkey != "" || !g.allowsHotel(h) {
			continue
		}
		free := b.admissibleFreeIn(h, now, nil)
		if free <= 0 || !b.poolAttestFieldsOKLocked(h, ph) {
			continue
		}
		ready := b.pool.readyOfLocked(h, ph, k.name)
		readyTotal += ready
		target += b.claimShareTargetLocked(h, ph, k, journalOK, perHotel)
		if ready <= 0 || tried[h] || now.Before(ph.busyUntil) || !pl.allows(h) || (internet && now.Before(ph.internetBrake)) {
			continue
		}
		avail := ready - ph.claims - len(ph.claimQueue)
		if useFairShare {
			cands = append(cands, readyCandidate{h: h, free: free, avail: avail})
		} else if best == nil || avail > most {
			best, most = h, avail
		}
	}
	if useFairShare {
		best = pickReadyCandidateFairShare(cands, fs)
	}
	if best == nil || !b.claimShareCountsAllowLocked(g, k, now, target, readyTotal) {
		return nil
	}
	ph := b.pool.hotels[best.cfg.ID]
	var pick *poolRoom
	for _, pr := range ph.rooms {
		// The same test as the count above: a room whose container ended since
		// the last plan step is never taken (spec 2a, bug 2).
		if pr.key == k.name && liveReadyLocked(best, pr) && (pick == nil || pr.since.Before(pick.since)) {
			pick = pr
		}
	}
	if pick == nil {
		// Not reached while the count and the pick share liveReadyLocked under
		// b.mu; kept so a later change cannot panic here. The create goes cold.
		return nil
	}
	pick.state, pick.why = poolQuarantined, "claiming"
	gk := g.cfg.ID + "|" + k.name
	b.pool.recentClaims[gk] = append(b.recentClaimsLocked(gk, now), now)
	return &claimTake{h: best, hid: pick.hid, att: pick.att, pooledFrom: pick.receipt1, rc1: pick.rc1}
}

// claimShareTargetLocked is the target hotel h contributes for key k to the
// reserve share, or 0 when h is not eligible to supply ready rooms for k.
// Matches poolCreateRefusalLocked plus per-key supply checks (poolStartOK,
// warm image, quarantine bound, target > 0) without allocating or mutating
// ph.diskStop. Caller holds b.mu and has already verified ph != nil,
// h.cfg.MinerHotkey == "", g.allowsHotel(h), poolAttestOKLocked(h, ph, now),
// and admissibleFreeIn(h, now, nil) > 0.
func (b *broker) claimShareTargetLocked(h *hotel, ph *poolHotel, k *poolKey, journalOK bool, perHotel int) int {
	if perHotel <= 0 || !journalOK || !ph.listed || ph.full || !poolStartOK(h, k) || !h.warm[k.image] {
		return 0
	}
	t := poolTargetWithBase(h, k.name, perHotel)
	if t <= 0 || float64(poolFreeSlots(h)) < poolMinFreeShare*float64(h.slots) || poolDiskStoppedNow(h, ph) || h.reservedFor() != "" {
		return 0
	}
	if b.pool.settings.SpilloverStoppedHotels && isSharedPoolHotel(h) {
		if ready := b.pool.readyOfLocked(h, ph, k.name); ready > t {
			return ready
		}
	}
	return t
}

// claimShareAllowsLocked is the share (design 6.2): above the reserve every
// guest claims; at or below it, only a guest whose own claims of k in the
// last claimShareWindow are under the reserve share of the target.
//
// target sums poolTargetLocked only over hotels eligible to supply ready rooms
// of key k to guest g; ready sums live ready rooms of k over hotels g can
// currently claim from. Caller holds b.mu.
func (b *broker) claimShareAllowsLocked(g *guestState, k *poolKey, now time.Time) bool {
	target, ready := 0, 0
	journalOK := b.pool.journalOK()
	perHotel := b.pool.settings.target(k.name)
	for _, h := range b.hotelList() {
		ph := b.pool.hotels[h.cfg.ID]
		if ph == nil || h.cfg.MinerHotkey != "" || !g.allowsHotel(h) {
			continue
		}
		if b.admissibleFreeIn(h, now, nil) <= 0 || !b.poolAttestFieldsOKLocked(h, ph) {
			continue
		}
		ready += b.pool.readyOfLocked(h, ph, k.name)
		target += b.claimShareTargetLocked(h, ph, k, journalOK, perHotel)
	}
	return b.claimShareCountsAllowLocked(g, k, now, target, ready)
}

func (b *broker) claimShareCountsAllowLocked(g *guestState, k *poolKey, now time.Time, target, ready int) bool {
	share := b.pool.settings.ReserveShare
	if float64(ready) > share*float64(target) {
		return true
	}
	if target == 0 {
		return false
	}
	return float64(len(b.recentClaimsLocked(g.cfg.ID+"|"+k.name, now))) < share*float64(target)
}

// recentClaimsLocked is guest|key gk's claims of the last claimShareWindow;
// older ones are dropped. Caller holds b.mu.
func (b *broker) recentClaimsLocked(gk string, now time.Time) []time.Time {
	kept := b.pool.recentClaims[gk][:0]
	for _, t := range b.pool.recentClaims[gk] {
		if now.Sub(t) < claimShareWindow {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(b.pool.recentClaims, gk)
		return nil
	}
	b.pool.recentClaims[gk] = kept
	return kept
}

// claimSlot waits for one of h's claim slots (design 6.6): at once when fewer
// than claimInFlightMax are in flight and none waits, else in the hotel's
// FIFO queue at most claimQueueWait, and never past the create's deadline
// (create_timeout_seconds, AB#862; zero: none). As in waitSlot, a free slot
// wins over a deadline that has passed. false: no slot (timed out, the
// deadline passed, or the client went away). poolClaimEnd gives the slot back.
func (b *broker) claimSlot(ctx context.Context, h *hotel, deadline time.Time) bool {
	b.mu.Lock()
	ph := b.pool.hotel(h.cfg.ID)
	if ph.claims < claimInFlightMax && len(ph.claimQueue) == 0 {
		ph.claims++
		b.mu.Unlock()
		return true
	}
	wait := claimQueueWait
	if !deadline.IsZero() {
		wait = min(wait, time.Until(deadline))
	}
	if wait <= 0 {
		b.mu.Unlock()
		return false
	}
	ch := make(chan struct{})
	ph.claimQueue = append(ph.claimQueue, ch)
	b.mu.Unlock()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ch:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	select {
	case <-ch: // granted meanwhile: the slot is this claim's
		return true
	default:
	}
	for i, c := range ph.claimQueue {
		if c == ch {
			ph.claimQueue = append(ph.claimQueue[:i:i], ph.claimQueue[i+1:]...)
			break
		}
	}
	return false
}

// grantClaimSlotsLocked hands free claim slots to the queue, oldest first.
// Caller holds b.mu.
func (ph *poolHotel) grantClaimSlotsLocked() {
	for len(ph.claimQueue) > 0 && ph.claims < claimInFlightMax {
		ch := ph.claimQueue[0]
		ph.claimQueue = ph.claimQueue[1:]
		ph.claims++
		close(ch)
	}
}

// untakeReadyRoom puts a taken room back in the ready set: no claim of it
// was sent, or the front refused it untouched (pool_bulk_delete_busy).
func (b *broker) untakeReadyRoom(t *claimTake) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ph := b.pool.hotels[t.h.cfg.ID]; ph != nil {
		if pr := ph.rooms[t.hid]; pr != nil && pr.state == poolQuarantined && pr.why == "claiming" {
			pr.state, pr.why = poolReady, ""
		}
	}
}

// networkFixedRefusal answers 409 ready_room_network_fixed to an expose of a
// claimed room (design 5) and reports whether it did. Network changes pass
// since spec 2a: the customer turns a claimed room's egress on or off as on
// any room (Fred, 3 Dec); expose stays refused (Toby).
func (b *broker) networkFixedRefusal(w http.ResponseWriter, rm *room, gate, method string) bool {
	if gate != "expose" || method == "GET" || method == "HEAD" {
		return false
	}
	b.mu.Lock()
	claimed := rm.mapping != nil
	b.mu.Unlock()
	if claimed {
		writeErr(w, 409, "ready_room_network_fixed", "this room was handed over from ready rooms and cannot expose a port")
	}
	return claimed
}

// claimOutcomeOf is a claim attempt's answer.
type claimAttemptResult struct {
	doc     map[string]any // the front's claim answer
	hdr     http.Header
	receipt []byte // the verified claim receipt
	code    string // a refusal's error code
	err     error  // nil: proven
	// network is the network switch's answer for an internet claim (spec
	// 2a), shown in the 201; nil for a deny_all claim.
	network any
}

// switchClaimNetwork turns a proven claim's room to internet through the
// front before its win (spec 2a 3.3 item 7): PUT .../network, the call the
// compat route makes, signed network_set by the front. It gets what is left
// of the attempt's deadline and is sent once: a switch that fails or times out
// is not resent and not read back. It returns the room's network as the
// hotel applied it.
func (b *broker) switchClaimNetwork(ctx context.Context, t *claimTake, deadline time.Time) (any, error) {
	left := time.Until(deadline)
	if left <= 0 {
		return nil, errors.New("no time left in the attempt for the network switch")
	}
	sctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	body, _ := json.Marshal(map[string]any{"mode": "internet", "allow": []any{}})
	status, _, out, err := t.h.do(sctx, "PUT", "/v1/sandboxes/"+url.PathEscape(t.hid)+"/network", nil, body, left)
	if err != nil {
		return nil, fmt.Errorf("network switch: no answer: %w", err)
	}
	var doc struct {
		Network map[string]any `json:"network"`
	}
	if status != 200 || json.Unmarshal(out, &doc) != nil {
		return nil, fmt.Errorf("network switch: status %d", status)
	}
	if mode, _ := doc.Network["mode"].(string); mode != "internet" {
		return nil, fmt.Errorf("network switch: the hotel answered mode %q", mode)
	}
	return doc.Network, nil
}

// brakeInternetClaims stops internet claims on h for claimInternetBrake
// after a failed network switch there (spec 2a 3.3 item 7).
func (b *broker) brakeInternetClaims(h *hotel) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ph := b.pool.hotels[h.cfg.ID]; ph != nil {
		ph.internetBrake = time.Now().Add(claimInternetBrake)
	}
}

// claimOnce sends one claim attempt (design 2.2 steps 4 and 5): exactly
// {"cathedral_sandbox_id": named, "lifetime_seconds"}, a 2 s deadline from
// the send, one resend of the same body on a transport error inside it (the
// same front process replays its stored answer), and the proof of a 200
// whose receipt names named: the attempt id, or on the native door the
// create's sandbox id (claimSandboxIDOf).
func (b *broker) claimOnce(ctx context.Context, t *claimTake, named string, ttl int) claimAttemptResult {
	body, _ := json.Marshal(map[string]any{"cathedral_sandbox_id": named, "lifetime_seconds": ttl})
	cctx, cancel := context.WithTimeout(ctx, claimAttemptDeadline)
	defer cancel()
	path := "/v1/sandboxes/" + url.PathEscape(t.hid) + "/claim"
	status, hdr, out, err := t.h.do(cctx, "POST", path, nil, body, claimAttemptDeadline)
	if err != nil && cctx.Err() == nil {
		status, hdr, out, err = t.h.do(cctx, "POST", path, nil, body, claimAttemptDeadline)
	}
	if err != nil {
		return claimAttemptResult{err: fmt.Errorf("no answer: %w", err)}
	}
	if status != 200 {
		var e struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(out, &e)
		return claimAttemptResult{code: e.Error.Code, err: fmt.Errorf("refused: %d %s", status, e.Error.Code)}
	}
	raw, err := decodeReceiptHeader(hdr.Get("X-Room-Receipt"))
	if err == nil {
		err = verifyClaimReceipt(raw, t.att, t.hid, named, ttl, t.pooledFrom)
	}
	if err != nil {
		return claimAttemptResult{err: fmt.Errorf("not proven: %w", err)}
	}
	var doc map[string]any
	_ = json.Unmarshal(out, &doc)
	return claimAttemptResult{doc: doc, hdr: hdr, receipt: raw}
}

// claimStatement is the part of a claim receipt's statement the broker checks.
type claimStatement struct {
	Schema          string  `json:"schema"`
	Action          string  `json:"action"`
	SandboxID       *string `json:"sandbox_id"`
	CathedralID     *string `json:"cathedral_sandbox_id"`
	LifetimeSeconds *int    `json:"lifetime_seconds"`
	PooledFrom      *string `json:"pooled_from"`
	Status          *int    `json:"status"`
}

// verifyClaimReceipt checks a claim's receipt (design 2.2 step 5): signed
// under the hotel's attested key and binding, action claim, the room, the id
// the claim sent (named), the lifetime sent, pooled_from the room's receipt
// 1, a 2xx.
func verifyClaimReceipt(raw []byte, att poolAttest, hid, named string, ttl int, pooledFrom string) error {
	var st claimStatement
	if _, err := openReceipt(raw, att, &st); err != nil {
		return err
	}
	switch {
	case st.Schema != att.schema:
		return fmt.Errorf("schema %q, want %q", st.Schema, att.schema)
	case st.Action != "claim":
		return fmt.Errorf("action %q, not claim", st.Action)
	case st.SandboxID == nil || *st.SandboxID != hid:
		return fmt.Errorf("the receipt names another room")
	case st.CathedralID == nil || *st.CathedralID != named:
		return fmt.Errorf("the receipt names another sandbox than the claim sent")
	case st.LifetimeSeconds == nil || *st.LifetimeSeconds != ttl:
		return fmt.Errorf("the receipt names another lifetime")
	case pooledFrom == "" || st.PooledFrom == nil || !strings.EqualFold(*st.PooledFrom, pooledFrom):
		return fmt.Errorf("pooled_from is not the room's receipt 1")
	case st.Status == nil || *st.Status < 200 || *st.Status > 299:
		return fmt.Errorf("not a successful claim")
	}
	return nil
}

// sandboxLinkRE is the front's grammar of a claim's cathedral_sandbox_id, a
// lower-case UUID (room-kit/room_receipts.py SANDBOX_LINK_RE). The front
// refuses any other value with 400 claim_request_invalid.
var sandboxLinkRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// claimSandboxIDOf is the id a claim names in place of its attempt id: on
// the native door of a guest with claim_names_sandbox on (trusted), the
// create's cathedral_sandbox_id label when it is in the front's grammar; ""
// otherwise, and always on the compat door.
//
// trusted: the broker checks the label against no account, and any guest
// may send any label, so only the guest that owns the sandbox ids it sends
// (the Polaris API's) may have its claims name one. Another guest's claim
// keeps the attempt id.
//
// Why (AB#894): the console and ctcli seal a command to a sandbox only once
// the claim receipt of its room names that sandbox (cathedral-pool
// cli/sealed_secrets.py check_room_link), as a cold create's receipt does
// through the same label. The run id stays the attempt id: the journal, the
// meter and recovery key on it, and a rebooked sandbox sends the same label
// again. The front binds claims per room, so two attempts of one create on
// two hotels may both name the sandbox; the losing room is deleted as before
// (loseClaim, abandonClaim).
func claimSandboxIDOf(native, trusted bool, labels map[string]string) string {
	if !native || !trusted {
		return ""
	}
	if id := labels["cathedral_sandbox_id"]; sandboxLinkRE.MatchString(id) {
		return id
	}
	return ""
}

// claimReady runs the claim path of ready-room create req (design 2.2 steps
// 3 to 8) under reservation own. true: the request is answered. false: the
// claim path gave up and the reservation went to createMany, which the
// caller runs as today.
func (b *broker) claimReady(ctx context.Context, w http.ResponseWriter, g *guestState, rq *claimRequest, req, native map[string]any, k *poolKey, pl placement, tRecv time.Time, own *claimReservation) bool {
	ttl := 0
	if v, ok := numberOf(native["ttl_seconds"]); ok {
		ttl = int(v)
	}
	labels := map[string]string{}
	if l, ok := req["labels"].(map[string]any); ok {
		for kk, v := range l {
			labels[kk] = fmt.Sprint(v)
		}
	}
	b.mu.Lock()
	trusted := g.limits.ClaimNamesSandbox
	b.mu.Unlock()
	claimID := claimSandboxIDOf(rq.native, trusted, labels)
	sent, _ := json.Marshal(native)
	size := createSizeOf(sent)
	internet := claimWantsInternet(native)
	tried := map[*hotel]bool{}
	var attempts []claimAttempt
	for n := 0; n < claimMaxAttempts; n++ {
		if b.claimDeadlinePassed(w, rq, pl, tried, own) {
			return true
		}
		if n > 0 && b.claimRetryRefused(w, g, rq, size, own) {
			return true
		}
		t := b.takeReadyRoom(g, k, pl, tried, internet)
		if t == nil {
			break
		}
		tried[t.h] = true
		if !b.claimSlot(ctx, t.h, pl.deadline) { // queued past claimQueueWait or the deadline: no claim was sent
			b.untakeReadyRoom(t)
			if ctx.Err() != nil {
				own.release()
				rq.writeEnd(w, clientGone())
				return true
			}
			continue
		}
		if !b.claimHotelStillFits(t.h) {
			// #898 P1: the hotel's checks ran at the take, and a queued
			// claim may have waited claimQueueWait since. A hotel whose
			// attestation lapsed, or that takes no room now, gets no claim:
			// the slot goes back, the room is ready again (no claim was
			// sent), and the next hotel or the hand-off follows (t.h is in
			// tried).
			b.poolClaimEnd(t.h)
			b.untakeReadyRoom(t)
			continue
		}
		// attempt is the run id (journal, meter, recovery); the claim
		// names the create's sandbox when claimSandboxIDOf found one.
		attempt := newUUID()
		named := attempt
		if claimID != "" {
			named = claimID
		}
		sentAt := time.Now()
		res := b.claimOnce(ctx, t, named, ttl)
		var switchErr error
		if res.err == nil && internet {
			// Before the win, inside the attempt's deadline (spec 2a): the
			// room is the customer's only with its egress on.
			res.network, switchErr = b.switchClaimNetwork(ctx, t, sentAt.Add(claimAttemptDeadline))
		}
		b.poolClaimEnd(t.h)
		if switchErr != nil {
			// A lost attempt: the proven claim is abandoned and its room
			// deleted, never handed out or billed. No read first.
			log.Printf("ready rooms: claim attempt %s on hotel %s room %s: %v", attempt, t.h.cfg.ID, t.hid, switchErr)
			if ctx.Err() == nil {
				// The hotel's failure, not a client that went away.
				b.brakeInternetClaims(t.h)
			}
			attempts = append(attempts, claimAttempt{AttemptID: attempt, Hotel: t.h.cfg.ID, Room: t.hid, Outcome: "abandoned"})
			b.abandonClaim(t, attempt, switchErr.Error())
			if ctx.Err() != nil { // the client went away: the request ends as today's would
				own.release()
				writeCreateEnd(w, clientGone())
				return true
			}
			continue
		}
		if res.code == "pool_bulk_delete_busy" { // refused untouched: the room is ready again
			b.mu.Lock()
			if ph := b.pool.hotels[t.h.cfg.ID]; ph != nil {
				ph.busyUntil = time.Now().Add(claimBusySkip)
			}
			b.mu.Unlock()
			b.untakeReadyRoom(t)
			continue
		}
		if res.err != nil {
			outcome := "superseded"
			if res.code == "pool_room_stale" {
				outcome = "abandoned"
			}
			attempts = append(attempts, claimAttempt{AttemptID: attempt, Hotel: t.h.cfg.ID, Room: t.hid, Outcome: outcome})
			b.loseClaim(t, attempt, res)
			if ctx.Err() != nil { // the client went away: the request ends as today's would
				own.release()
				rq.writeEnd(w, clientGone())
				return true
			}
			continue
		}
		attempts = append(attempts, claimAttempt{AttemptID: attempt, Hotel: t.h.cfg.ID, Room: t.hid, Outcome: "won"})
		c := b.claimWinOf(t, attempt, attempts, res, k, labels, ttl, pl)
		claimBeforeWon(ctx)
		// Design 2.4: a cancel or a matching delete by label before the won
		// is enqueued abandons the claim; the request ends as today's would.
		b.mu.Lock()
		end := createResult{}
		if ctx.Err() != nil {
			end = clientGone()
		} else if b.tombstoned(g.cfg.ID, labelsAny(labels), tRecv) {
			end = deletedDuringCreate()
		}
		if end.status != 0 {
			own.releaseLocked()
			b.mu.Unlock()
			b.abandonClaim(t, attempt, "the create ended before its won: "+fmt.Sprint(end.status))
			rq.writeEnd(w, end)
			return true
		}
		b.mu.Unlock()
		b.answerClaimWin(w, g, rq, c, own, tRecv)
		return true
	}
	// The hand-off (design 2.2 step 8): today's createMany with the
	// reservation this request holds. Nothing is written for it.
	if b.claimDeadlinePassed(w, rq, pl, tried, own) {
		return true
	}
	claimBeforeHandOff(ctx)
	b.mu.Lock()
	if ctx.Err() != nil {
		own.releaseLocked()
		b.mu.Unlock()
		rq.writeEnd(w, clientGone())
		return true
	}
	if len(attempts) > 0 {
		if e, retry := b.retryRefusalLocked(g, size); e != nil {
			own.releaseLocked()
			b.mu.Unlock()
			rq.errOut(w, e.status, e.code, e.msg, retry)
			return true
		}
	}
	own.transferLocked()
	b.mu.Unlock()
	claimAfterHandOff(ctx)
	return false
}

// claimDeadlinePassed answers create_timeout, and reports true, when the
// create's deadline (create_timeout_seconds) is over and the claim path has
// already taken a room (tried): a queue wait or a lost claim used the time,
// so no further claim is sent and no cold create follows. This is the cold
// path's rule for a retry (createMany: a free slot wins over a passed
// deadline only on the first try); without it the claim slot's free branch,
// which never reads the deadline, would start a room on the next hotel after
// the deadline. Nothing was started, so the reservation is released.
func (b *broker) claimDeadlinePassed(w http.ResponseWriter, rq *claimRequest, pl placement, tried map[*hotel]bool, own *claimReservation) bool {
	if len(tried) == 0 || !createDeadlinePassed(pl) {
		return false
	}
	own.release()
	rq.writeEnd(w, createTimedOut())
	return true
}

// claimRetryRefused checks the allowance of this moment before a next claim
// attempt (design 8.3). A refusal ends the request with it, in the envelope
// of its door, and releases the reservation.
func (b *broker) claimRetryRefused(w http.ResponseWriter, g *guestState, rq *claimRequest, size createSize, own *claimReservation) bool {
	b.mu.Lock()
	e, retry := b.retryRefusalLocked(g, size)
	if e != nil {
		own.releaseLocked()
	}
	b.mu.Unlock()
	if e != nil {
		rq.errOut(w, e.status, e.code, e.msg, retry)
	}
	return e != nil
}

// claimHotelStillFits re-runs, after a claim's slot wait, the hotel checks
// takeReadyRoom ran at the take (#898 P1): a verified attestation the pool
// may use, and room for a create now (admissibleFreeIn, with the miner caps
// as the cold placer reads them).
func (b *broker) claimHotelStillFits(h *hotel) bool {
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	ph := b.pool.hotels[h.cfg.ID]
	if ph == nil {
		return false
	}
	if !b.poolAttestOKLocked(h, ph, now) {
		return false
	}
	return b.admissibleFreeIn(h, now, b.minerBudgetNow()) > 0
}

// writeCreateEnd answers a create the way compatCreate answers createMany's
// failure, Retry-After included (create_timeout has one).
func writeCreateEnd(w http.ResponseWriter, out createResult) {
	code, msg := compatCreateErr(out)
	ra, _ := strconv.Atoi(out.header.Get("Retry-After"))
	compatErr(w, out.status, code, msg, ra)
}

func labelsAny(l map[string]string) map[string]any {
	out := make(map[string]any, len(l))
	for k, v := range l {
		out[k] = v
	}
	return out
}

// claimWinOf is the win of proven attempt on t: the 201's room document in
// the cold create's shape and everything the won carries.
func (b *broker) claimWinOf(t *claimTake, attempt string, attempts []claimAttempt, res claimAttemptResult, k *poolKey, labels map[string]string, ttl int, pl placement) *claimWin {
	vcpu, mem := usageSizeOf(k.resources)
	doc := map[string]any{"id": t.hid, "state": "running", "image": k.image, "resources": k.resources,
		"labels": labels, "ttl_seconds": ttl, "hotel": t.h.cfg.ID}
	if e, ok := res.doc["expires_at"].(string); ok && e != "" {
		doc["expires_at"] = e
	}
	if res.network != nil {
		doc["network"] = res.network // the switch's answer (spec 2a)
	}
	tier := ""
	if pl.policy != nil {
		tier = pl.policy.tier(t.h)
	}
	doc["isolation"] = isolationDoc(t.h, doc)
	return &claimWin{h: t.h, hid: t.hid, attemptID: attempt, attempts: attempts, doc: doc, hdr: res.hdr, tier: tier,
		labels: labels, vcpu: vcpu, memGiB: mem, lifetime: ttl, receipt1: t.rc1, receipt2: res.receipt}
}

// loseClaim ends a claim attempt that did not win (design 2.2 step 7): the
// room stays set aside. It is deleted through the front in the background
// only when this attempt may have claimed it or the front says the room is
// done: no answer, an answer not proven, room_busy, pool_room_stale (a
// restarted front, design 3) or pool_claim_failed. room_busy is the resend's
// answer when the first send still runs at the front after its connection
// broke: that claim holds the room's token and ends for this attempt. Any
// other refusal (pool_room_claimed: another sandbox's room) leaves it set
// aside, untouched. A restarted front, or a receipt under another binding,
// makes every ready room of the hotel stale and the hotel is attested again.
func (b *broker) loseClaim(t *claimTake, attempt string, res claimAttemptResult) {
	del := res.code == "" || res.code == "room_busy" || res.code == "pool_room_stale" || res.code == "pool_claim_failed"
	log.Printf("ready rooms: claim attempt %s on hotel %s room %s lost: %v; deleted: %v", attempt, t.h.cfg.ID, t.hid, res.err, del)
	b.mu.Lock()
	if ph := b.pool.hotels[t.h.cfg.ID]; ph != nil {
		if pr := ph.rooms[t.hid]; pr != nil {
			pr.why = "lost claim attempt " + attempt
		}
		if res.code == "pool_room_stale" || errors.Is(res.err, errPoolReceiptBinding) {
			b.poolBindingMovedLocked(t.h, ph)
		}
	}
	b.mu.Unlock()
	if del {
		b.deleteClaimRoomLater(t.h, t.hid)
	}
}

// abandonClaim gives up a proven claim before its won (design 2.4): an
// abandoned record, not awaited, and the room deleted in the background.
func (b *broker) abandonClaim(t *claimTake, attempt, why string) {
	body, _ := json.Marshal(claimAbandonedRecord{AttemptID: attempt, Hotel: t.h.cfg.ID, Room: t.hid, Why: why})
	_ = b.appendClaimRecord("abandoned", body)
	b.mu.Lock()
	if ph := b.pool.hotels[t.h.cfg.ID]; ph != nil {
		if pr := ph.rooms[t.hid]; pr != nil {
			pr.why = "abandoned claim attempt " + attempt
		}
	}
	b.mu.Unlock()
	b.deleteClaimRoomLater(t.h, t.hid)
}

// deleteClaimRoomLater deletes a claim room through the front in the
// background (design 2.2 step 9). A delete the front refuses, such as 409
// room_busy while the claim still runs there, goes to the pool manager,
// which tries again (deleteCancelledClaim).
func (b *broker) deleteClaimRoomLater(h *hotel, hid string) {
	b.claimDeletes.Add(1)
	go func() {
		defer b.claimDeletes.Done()
		b.deleteCancelledClaim(h, hid)
	}()
}
