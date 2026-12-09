// Hotels that join and leave at runtime (ctcli "hotel join").
//
// The config file lists the first hotels. An operator adds, changes and
// removes hotels with the operator key (config "operator_key_sha256"):
//
//	GET    /v1/broker/hotels/<id>   the hotel document with its admission state
//	POST   /v1/broker/hotels        {id, name, api, health, key, concurrency, labels, threads, ram_gib, sealed, max_slots, reserved_for, miner_hotkey, require_attestation, commitment}
//	PATCH  /v1/broker/hotels/<id>   {drain, drain_notice, labels, reserved_for, reservation_ref, expect_generation, max_slots, lend, autopilot_pause}  (reserved_for null: back to the pool; lend and reclaim: lend.go; drain_notice: drain_notice.go; max_slots on config hotels: hotel-max-slots.json; autopilot_pause: autopilot_remediate.go)
//	                                (reservation_ref: only with reserved_for; expect_generation: 409 reservation_conflict unless it is the hotel's reservation_generation; reservations.go)

//	DELETE /v1/broker/hotels/<id>   (only a hotel with no rooms; drain it first)
//	GET    /v1/broker/hotels/<id>/restart-check   200 only when a restart or roll may go (restart_guard.go)
//	GET    /v1/broker/hotels/<id>/snapshots       every guest's snapshots on the hotel (hotel_snapshots.go)
//
// A hotel added at runtime is kept in state_dir/hotels.json, and its key in
// state_dir/hotel-keys/<id>.key (mode 0600). A hotel from the config file
// cannot be removed at runtime; change the config file instead.
//
// A joined hotel takes rooms only after it passes admission (admission.go):
// health, and for a sealed hotel the SEV-SNP, pinned measurement and AMD
// chain check. A join with verify (the default) checks the attestation of a
// sealed hotel at once and refuses the hotel (422 attestation_failed) when
// the check fails. A sealed join with "verify": false is refused (400
// verify_required; a miner: 409 guest_tls_required), and so is a join with
// "sealed_admission": "off": a joined hotel is always gated.
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// hotelSet is an immutable list of hotels. A join or a leave replaces it.
type hotelSet struct {
	list []*hotel
	byID map[string]*hotel
}

var (
	errMinerNotApproved      = errors.New("miner hotkey is not approved for broker hotels")
	errMinerCapReached       = errors.New("miner hotkey hotel cap reached")
	errMinerGlobalCapUnset   = errors.New("miner global hotel cap is not configured")
	errMinerGlobalCapReached = errors.New("miner global hotel cap reached")
)

func (b *broker) hotelList() []*hotel {
	if s := b.hset.Load(); s != nil {
		return s.list
	}
	return nil
}

func (b *broker) hotelByID(id string) *hotel {
	if s := b.hset.Load(); s != nil {
		return s.byID[id]
	}
	return nil
}

func newHotel(hc hotelConfig, key string) *hotel {
	if hc.Concurrency <= 0 {
		hc.Concurrency = 16
	}
	hc.Labels = fixedLabels(hc, hc.Labels)
	// The data pool is capped by h.conns (hotelconns.go), which logs, counts and
	// bounds the wait for a free connection; the transport cap is a backstop.
	conns := dataConns(hc)
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	// +16: Go frees a closed connection's count a moment after the call ends,
	// and /room/ calls on a shared port are not gated.
	tr := &http.Transport{
		DialContext:           dialer.DialContext,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   conns,
		MaxConnsPerHost:       conns + 16,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	// The sync loop (health, quota, list) uses its own small pool: when one
	// guest's long execs hold every data connection, the hotel must not look down.
	ctl := &http.Transport{
		DialContext:           dialer.DialContext,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   8,
		MaxConnsPerHost:       8,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	h := &hotel{cfg: hc, key: key, client: &http.Client{Transport: tr}, ctl: &http.Client{Transport: ctl}, conns: newConnGate(hc), sem: make(chan struct{}, hc.Concurrency), rooms: map[string]*room{}}
	// A POST a proxy kept from before this broker started is not in memory:
	// until one create deadline has passed, a drain records no anchor (lend.go).
	h.noteLostCreate(time.Now().Add(restartCreateWindow()))
	h.tlsPinErr = pinMinerHotel(h)
	return h
}

// fixedLabels is labels plus the labels a hotel always carries: sealed=true
// for a sealed hotel (guests select it by that label), miner=true and
// miner_hotkey for a miner hotel (guests deny it by that label). It returns a
// new map when it adds any.
func fixedLabels(hc hotelConfig, labels map[string]string) map[string]string {
	if !hc.Sealed && hc.MinerHotkey == "" {
		return labels
	}
	out := map[string]string{}
	for k, v := range labels {
		out[k] = v
	}
	if hc.Sealed {
		out["sealed"] = "true"
	}
	if hc.MinerHotkey != "" {
		out["miner"] = "true"
		out["miner_hotkey"] = hc.MinerHotkey
	}
	return out
}

// labels and drain read the fields an operator PATCH may change at any time.
// A miner hotel also carries the computed label graduated=true once it is off
// probation (probation.go; with probation off, at once), so a shared-pool
// policy can select graduated miners by label. A stored "graduated" label is
// dropped while the hotel is on probation: the label cannot be set by hand.
func (h *hotel) labels() map[string]string {
	h.cfgMu.RLock()
	l := h.cfg.Labels
	h.cfgMu.RUnlock()
	if h.cfg.MinerHotkey == "" {
		return l
	}
	on := h.inProbation()
	if (on && l["graduated"] == "") || (!on && l["graduated"] == "true") {
		return l
	}
	out := make(map[string]string, len(l)+1)
	for k, v := range l {
		out[k] = v
	}
	if on {
		delete(out, "graduated")
	} else {
		out["graduated"] = "true"
	}
	return out
}

// reservedFor is the guest the hotel is reserved for, or "" for a pool hotel.
func (h *hotel) reservedFor() string {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	return h.cfg.ReservedFor
}

// drain is true while the hotel takes no new rooms: drained by the config
// file or a PATCH, or held by a custom guest (custom_guest_hold.go), which no
// reload can undo.
func (h *hotel) drain() bool {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	return h.cfg.Drain || h.cfg.CustomGuestHold != nil
}

// addHotel adds h to the hotel set. The caller starts its sync loop.
func (b *broker) addHotel(h *hotel) error {
	return b.addHotelWithCapCheck(h, true)
}

// addHotelRestored retains an existing runtime hotel even if admission caps
// have since tightened. Caps govern new joins, not recovery of live hotels.
func (b *broker) addHotelRestored(h *hotel) error {
	return b.addHotelWithCapCheck(h, false)
}

func (b *broker) addHotelWithCapCheck(h *hotel, checkCaps bool) error {
	if strings.Contains(h.cfg.ID, ".") || h.cfg.ID == "" {
		return fmt.Errorf("hotel id %q: must be non-empty and have no dot", h.cfg.ID)
	}
	b.mu.Lock()
	if h.caps == nil && b.capsOnDisk[h.cfg.ID] != nil { // a runtime hotel keeps its probe results
		h.caps = b.capsOnDisk[h.cfg.ID]
	}
	b.initProbation(h)
	b.mu.Unlock()
	b.hotelsMu.Lock()
	defer b.hotelsMu.Unlock()
	old := b.hset.Load()
	if hotkey := h.cfg.MinerHotkey; checkCaps && hotkey != "" {
		cap := b.minerHotkeyCaps()[hotkey]
		if cap < 1 {
			return errMinerNotApproved
		}
		if b.minerMaxHotels() < 1 {
			return errMinerGlobalCapUnset
		}
		used, total := 0, 0
		if old != nil {
			for _, existing := range old.list {
				if existing.cfg.MinerHotkey != "" {
					total++
				}
				if existing.cfg.MinerHotkey == hotkey {
					used++
				}
			}
		}
		if used >= cap {
			return fmt.Errorf("%w (%d)", errMinerCapReached, cap)
		}
		if total >= b.minerMaxHotels() {
			return fmt.Errorf("%w (%d)", errMinerGlobalCapReached, b.minerMaxHotels())
		}
	}
	next := &hotelSet{byID: map[string]*hotel{}}
	if old != nil {
		if old.byID[h.cfg.ID] != nil {
			return fmt.Errorf("hotel %s exists", h.cfg.ID)
		}
		next.list = append(next.list, old.list...)
		for k, v := range old.byID {
			next.byID[k] = v
		}
	}
	next.list = append(next.list, h)
	next.byID[h.cfg.ID] = h
	b.hset.Store(next)
	return nil
}

// minerOverCap reports whether an existing miner hotel falls outside today's
// caps, in stable hotel order. A drained hotel still consumes a cap slot.
func (b *broker) minerOverCap(h *hotel) bool {
	hotkey := h.cfg.MinerHotkey
	if hotkey == "" {
		return false
	}
	cap := b.minerHotkeyCaps()[hotkey]
	if cap < 1 || b.minerMaxHotels() < 1 {
		return true
	}
	used, total := 0, 0
	for _, existing := range b.hotelList() {
		if existing == h {
			return used >= cap || total >= b.minerMaxHotels()
		}
		if existing.cfg.MinerHotkey != "" {
			total++
		}
		if existing.cfg.MinerHotkey == hotkey {
			used++
		}
	}
	return true
}

func (b *broker) dropHotel(id string) {
	b.hotelsMu.Lock()
	defer b.hotelsMu.Unlock()
	old := b.hset.Load()
	next := &hotelSet{byID: map[string]*hotel{}}
	for _, h := range old.list {
		if h.cfg.ID != id {
			next.list = append(next.list, h)
			next.byID[h.cfg.ID] = h
		}
	}
	b.hset.Store(next)
}

// dropHotelIf avoids removing a replacement that joined under the same id
// while an earlier leave was waiting for room state to settle.
func (b *broker) dropHotelIf(id string, expected *hotel) bool {
	b.hotelsMu.Lock()
	defer b.hotelsMu.Unlock()
	old := b.hset.Load()
	if old == nil || old.byID[id] != expected {
		return false
	}
	next := &hotelSet{byID: map[string]*hotel{}}
	for _, h := range old.list {
		if h != expected {
			next.list = append(next.list, h)
			next.byID[h.cfg.ID] = h
		}
	}
	b.hset.Store(next)
	return true
}

// loopsContext is the context main cancels at SIGTERM, or Background before
// main set it (tests).
func (b *broker) loopsContext() context.Context {
	if p := b.loopsCtx.Load(); p != nil {
		return *p
	}
	return context.Background()
}

// startSync runs the sync loop of h until the hotel leaves.
func (b *broker) startSync(ctx context.Context, h *hotel) {
	ctx, cancel := context.WithCancel(ctx)
	h.stop, h.syncDone = cancel, make(chan struct{})
	go b.syncLoop(ctx, h)
}

// ---------------------------------------------------------------- operator routes

func (b *broker) isOperator(r *http.Request) bool {
	want := strings.ToLower(b.cfg.OperatorKeySHA256)
	a := r.Header.Get("Authorization")
	if want == "" || len(a) < 8 || !strings.EqualFold(a[:7], "bearer ") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sha(strings.TrimSpace(a[7:]))), []byte(want)) == 1
}

func (b *broker) isMinerEnroller(r *http.Request) bool {
	want := strings.ToLower(b.cfg.MinerEnrollKeySHA256)
	a := r.Header.Get("Authorization")
	if want == "" || len(a) < 8 || !strings.EqualFold(a[:7], "bearer ") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sha(strings.TrimSpace(a[7:]))), []byte(want)) == 1
}

// isOperatorReader is true for the read-only operator key. ServeHTTP checks
// it on two read routes only (GET /v1/broker/capacity and GET
// /v1/broker/miner-exits); every other route ignores it.
func (b *broker) isOperatorReader(r *http.Request) bool {
	want := strings.ToLower(b.cfg.OperatorReadKeySHA256)
	a := r.Header.Get("Authorization")
	if want == "" || len(a) < 8 || !strings.EqualFold(a[:7], "bearer ") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sha(strings.TrimSpace(a[7:]))), []byte(want)) == 1
}

var (
	hotelKeyRE = regexp.MustCompile(`^[A-Za-z0-9_-]{32,}$`)
	ss58RE     = regexp.MustCompile(`^[1-9A-HJ-NP-Za-km-z]{46,48}$`)
)

type joinRequest struct {
	hotelConfig
	Key    string `json:"key"`
	Verify *bool  `json:"verify"` // default true: the broker calls the hotel before it adds it
}

func validURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil
}

// isHotelGuardKey is true when the Bearer matches this hotel's guard_key_sha256.
// That key may only call GET restart-check for its own hotel (restart_guard.go).
func (b *broker) isHotelGuardKey(r *http.Request, hotelID string) bool {
	h := b.hotelByID(hotelID)
	if h == nil {
		return false
	}
	h.cfgMu.Lock()
	want := strings.ToLower(strings.TrimSpace(h.cfg.GuardKeySHA256))
	h.cfgMu.Unlock()
	a := r.Header.Get("Authorization")
	if want == "" || len(a) < 8 || !strings.EqualFold(a[:7], "bearer ") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sha(strings.TrimSpace(a[7:]))), []byte(want)) == 1
}

func (b *broker) handleHotelAdmin(w http.ResponseWriter, r *http.Request, id string) {
	// The fresh slot's host pulls retires and confirms stops with the slot's
	// own hotel key, not an administration key (escape_destroy.go).
	if hotelID, action, ok := strings.Cut(id, "/"); ok && action == "escape-retire" && hotelID != "" {
		b.handleEscapeRetire(w, r, hotelID)
		return
	}
	hotelID, action, hadAction := strings.Cut(id, "/")
	if hadAction && action == "restart-check" && hotelID != "" && r.Method == "GET" {
		operator := b.isOperator(r)
		if !operator && !b.isHotelGuardKey(r, hotelID) {
			if b.isMinerEnroller(r) {
				writeErr(w, 403, "enroller_scope", "miner enrollment cannot check a hotel restart")
				return
			}
			writeErr(w, 401, "unauthorized", "a hotel administration key is required")
			return
		}
		b.handleRestartCheck(w, r, hotelID)
		return
	}
	operator := b.isOperator(r)
	enroller := !operator && b.isMinerEnroller(r)
	if !operator && !enroller {
		writeErr(w, 401, "unauthorized", "a hotel administration key is required")
		return
	}
	if hadAction && action == "snapshots" && hotelID != "" && r.Method == "GET" {
		if !operator {
			writeErr(w, 403, "enroller_scope", "miner enrollment cannot list a hotel's snapshots")
			return
		}
		b.handleHotelSnapshots(w, r, hotelID)
		return
	}
	if hadAction && action == "workspaces" && hotelID != "" && r.Method == "GET" {
		if !operator {
			writeErr(w, 403, "enroller_scope", "miner enrollment cannot list a hotel's workspaces")
			return
		}
		b.handleHotelWorkspaces(w, r, hotelID)
		return
	}
	if hadAction && action == "escape-destroy" && hotelID != "" && r.Method == "POST" {
		if !operator {
			writeErr(w, 403, "enroller_scope", "miner enrollment cannot destroy Escape launches")
			return
		}
		b.handleEscapeDestroy(w, r, hotelID)
		return
	}
	if hadAction && action == "escape-nonce" && hotelID != "" && r.Method == "POST" {
		if !operator {
			writeErr(w, 403, "enroller_scope", "miner enrollment cannot plant Escape nonces")
			return
		}
		b.handleEscapeNoncePlant(w, r, hotelID)
		return
	}
	switch {
	case id != "" && r.Method == "GET":
		h := b.hotelByID(id)
		if h == nil {
			writeErr(w, 404, "hotel_not_found", "no hotel "+id)
			return
		}
		if enroller && h.cfg.MinerHotkey == "" {
			writeErr(w, 403, "enroller_scope", "miner enrollment can read only miner hotels")
			return
		}
		writeJSON(w, 200, b.hotelDoc(h))
	case id == "" && r.Method == "POST":
		b.joinHotel(w, r, enroller)
	case id != "" && r.Method == "PATCH":
		b.patchHotel(w, r, id, enroller)
	case id != "" && r.Method == "DELETE":
		b.leaveHotel(w, id, enroller, r.URL.Query().Get("forget_rooms") == "true")
	default:
		writeErr(w, 404, "route_not_found", "central booking does not route "+r.Method+" "+r.URL.Path)
	}
}

func (b *broker) joinHotel(w http.ResponseWriter, r *http.Request, enroller bool) {
	admGen := b.admGen.Load() // admission lists this join is checked against (reload.go)
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var req joinRequest
	if json.Unmarshal(raw, &req) != nil {
		writeErr(w, 400, "invalid_json", "request body is not JSON")
		return
	}
	hc := req.hotelConfig
	if hc.CustomGuestHold != nil {
		writeErr(w, 400, "invalid_hotel", "custom_guest_hold is set by PATCH on a config file hotel, never by a join")
		return
	}
	// Set by PATCH only (reservations.go, AB#982), never by the join.
	hc.ReservationGeneration, hc.ReservationRef = 0, ""
	if enroller {
		if hc.MinerHotkey == "" || !hc.Sealed || (req.Verify != nil && !*req.Verify) ||
			hc.ReservedFor != "" || hc.PinOnly || hc.Labels != nil || hc.DataConns != 0 || hc.DataConnWaitSeconds != 0 || hc.DataConnShortReserve != 0 || hc.MemFullPct != nil || hc.PullOutsideSlot ||
			hc.RefillImages != 0 || hc.RefillStopUsedPct != nil || hc.MemQuotaAdmit || hc.MemLimitReserveGiB != nil || hc.DiskDeclaredAdmit || hc.AutoSlots != nil ||
			!strings.HasPrefix(hc.API, "https://") || (hc.Health != "" && !strings.HasPrefix(hc.Health, "https://")) {
			writeErr(w, 403, "enroller_scope", "miner enrollment requires a verified HTTPS sealed miner hotel without custom labels or reservation")
			return
		}
	}
	switch {
	case hc.ID == "" || strings.Contains(hc.ID, ".") || len(hc.ID) > 64:
		writeErr(w, 400, "invalid_hotel", "id must be 1 to 64 characters with no dot")
		return
	case !validURL(hc.API):
		writeErr(w, 400, "invalid_hotel", "api must be an http or https URL")
		return
	case hc.Health != "" && !validURL(hc.Health):
		writeErr(w, 400, "invalid_hotel", "health must be an http or https URL")
		return
	case !hotelKeyRE.MatchString(req.Key):
		writeErr(w, 400, "invalid_hotel", "key must be 32 or more characters [A-Za-z0-9_-]")
		return
	case hc.MinerHotkey != "" && !ss58RE.MatchString(hc.MinerHotkey):
		writeErr(w, 400, "invalid_hotel", "miner_hotkey must be an SS58 address")
		return
	case !hc.Sealed:
		// AB#776: every Cathedral room is sealed; there is no unsealed class
		// for a hotel to join.
		writeErr(w, 400, "invalid_hotel", `every hotel must join with "sealed": true (there is no unsealed hotel class)`)
		return
	case hc.SealedAdmission == sealedAdmissionOff:
		writeErr(w, 400, "invalid_hotel", `sealed_admission "off" is only for an operator hotel in the config file; a joined hotel is always gated`)
		return
	case hc.SealedAdmission != "" && hc.SealedAdmission != sealedAdmissionGate:
		writeErr(w, 400, "invalid_hotel", `sealed_admission must be "gate" or absent`)
		return
	case hc.Sealed && hc.MinerHotkey == "" && req.Verify != nil && !*req.Verify:
		// A miner gets 409 guest_tls_required below. An operator sealed hotel
		// joined unverified would sit pending with its key kept (AB#596).
		writeErr(w, 400, "verify_required", "a sealed hotel joins only with verify: the broker checks its SEV-SNP attestation before it adds the hotel")
		return
	case hc.MaxSlots < 0:
		writeErr(w, 400, "invalid_hotel", "max_slots must be 0 (no cap) or more")
		return
	case checkDataConnConfig(hc) != nil:
		writeErr(w, 400, "invalid_hotel", checkDataConnConfig(hc).Error())
		return
	case checkAutoSlotsConfig(hc) != nil:
		writeErr(w, 400, "invalid_hotel", checkAutoSlotsConfig(hc).Error())
		return
	case checkDiskConfig(hc) != nil:
		writeErr(w, 400, "invalid_hotel", checkDiskConfig(hc).Error())
		return
	case checkMemFullPct(hc.MemFullPct) != nil:
		writeErr(w, 400, "invalid_hotel", checkMemFullPct(hc.MemFullPct).Error())
		return
	case !validAlertChat(hc.AlertChatID):
		writeErr(w, 400, "invalid_hotel", "alert_chat_id must be a Telegram chat id (digits) or @channel")
		return
	case hc.LentFrom != "" || hc.LentReportID != "" || hc.DrainLaunchID != "":
		writeErr(w, 400, "invalid_hotel", `lent_from and lent_report_id are set by PATCH {"lend": true}, not at join`)
		return
	case hc.DrainNotice != nil:
		writeErr(w, 400, "invalid_hotel", `drain_notice is set by PATCH {"drain": true, "drain_notice": ...}, not at join`)
		return
	case hc.RefillImages != 0 || hc.RefillStopUsedPct != nil:
		// Its saved lists are read at start, before joined hotels (refill.go).
		writeErr(w, 400, "invalid_hotel", "refill_images and refill_stop_used_pct are set in the config file, not at join")
		return
	case hc.PoolStopUsedPct != nil || hc.PoolReleaseUsedPct != nil || hc.DiskWarnUsedPct != nil || hc.ReadyRoomsCap != nil || hc.DiskTierAlerts:
		// Disk tiers (disk_tiers.go, AB#1182): config file hotels only.
		writeErr(w, 400, "invalid_hotel", "pool_stop_used_pct, pool_release_used_pct, disk_warn_used_pct, ready_rooms_cap and disk_tier_alerts are set in the config file, not at join")
		return
	}
	if err := b.checkJoinCommitment(hc); err != nil {
		var ce errCommitment
		errors.As(err, &ce)
		writeErr(w, ce.status, ce.code, ce.msg)
		return
	}
	if b.cfg.StateDir == "" {
		writeErr(w, 409, "no_state_dir", "set state_dir in the config to add hotels at runtime")
		return
	}
	if hc.Health == "" {
		hc.Health = hc.API
	}
	hc.SealedAdmission = "" // "gate" is the default; hotels.json never carries the field
	if hc.RequireAttestation {
		b.noteRequireAttestation(hc.ID)
	}
	// A miner hotel, a "guest_tls" hotel and, with require_sealed_guest_tls,
	// every sealed hotel join over the guest's attested TLS key (AB#378).
	var joinChip string // CHIP_ID of the verified join binding; a later re-pin must stay on it
	if hc.MinerHotkey != "" || (hc.Sealed && (hc.GuestTLS || b.cfg.RequireSealedGuestTLS)) {
		if hc.TLSSPKISHA256 != "" || (req.Verify != nil && !*req.Verify) ||
			!strings.HasPrefix(hc.API, "https://") || !strings.HasPrefix(hc.Health, "https://") {
			writeErr(w, 409, "guest_tls_required", "this join needs verified guest HTTPS; the broker derives its TLS pin from attestation")
			return
		}
		hc.GuestTLS = hc.GuestTLS || hc.MinerHotkey == ""
		// This request has no bearer key. Verify that the observed TLS key is
		// committed by the AMD-verified SNP report before constructing a hotel
		// client that holds the key supplied in the join body.
		rawAtt, peerSPKI, err := fetchMinerAttestation(r.Context(), hc.Health)
		if err != nil {
			writeErr(w, 422, "attestation_failed", "the miner guest did not answer keyless HTTPS attestation")
			return
		}
		if err := b.verifyMinerBootstrap(r.Context(), rawAtt, peerSPKI); err != nil {
			writeErr(w, 422, "attestation_failed", "the miner guest TLS attestation did not pass: "+err.Error())
			return
		}
		var bd snpBinding
		_ = json.Unmarshal(attestationBinding(rawAtt), &bd)
		// A non-miner guest must be this hotel's: a re-pin after a reboot requires the
		// same name, so a mismatch accepted here would strand the hotel later.
		if hc.MinerHotkey == "" && bd.Hotel != hc.ID {
			writeErr(w, 422, "attestation_failed", "the attested guest is hotel \""+bd.Hotel+"\", not \""+hc.ID+"\"")
			return
		}
		hc.TLSSPKISHA256 = peerSPKI
		joinChip = bd.ChipID
	}
	if hc.Name == "" {
		hc.Name = hc.ID
	}
	if b.hotelByID(hc.ID) != nil {
		writeErr(w, 409, "hotel_exists", "hotel "+hc.ID+" exists")
		return
	}
	if hc.ReservedFor != "" && !b.guestExists(hc.ReservedFor) {
		writeErr(w, 409, "unknown_guest", "reserved_for names no guest "+hc.ReservedFor)
		return
	}
	if err := pinOnlyConfigError(hc, b.cfg.StateDir); err != nil {
		writeErr(w, 400, "invalid_hotel", err.Error())
		return
	}
	h := newHotel(hc, req.Key)
	h.runtime = true
	h.pinChip = joinChip
	b.markUnlisted(h) // metered admission waits for its first room list (allowance.go)
	published := false
	defer func() {
		if !published {
			b.unmarkUnlisted(h) // the join failed: nothing stays behind
		}
	}()
	if req.Verify == nil || *req.Verify {
		var st map[string]any
		if err := h.getJSON(r.Context(), hc.API, "/v1/status", nil, &st); err != nil {
			writeErr(w, 502, "hotel_unreachable", "the hotel did not answer GET /v1/status with this key")
			return
		}
		// A sealed hotel shows its attestation before it joins, so a bad
		// one is refused here and not left pending.
		b.mu.Lock()
		need := b.needsAttestation(h)
		b.mu.Unlock()
		if need {
			admGen = b.admGen.Load()
			res, err := b.checkAttestation(r.Context(), h)
			if err != nil {
				writeErr(w, 422, "attestation_failed", "the hotel's SEV-SNP attestation did not pass: "+err.Error())
				return
			}
			b.mu.Lock()
			err = b.noteAttestation(h, res, nil, time.Now())
			b.mu.Unlock()
			b.saveEscapeSlotsIfDirty()
			if err != nil {
				writeErr(w, 409, "chip_in_use", err.Error())
				return
			}
		}
	}
	keyDir := filepath.Join(b.cfg.StateDir, "hotel-keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		writeErr(w, 500, "state_write_failed", "cannot keep the hotel key")
		return
	}
	h.cfg.KeyFile = filepath.Join(keyDir, hc.ID+".key")
	b.hotelsMutationMu.Lock()
	defer b.hotelsMutationMu.Unlock()
	if b.admGen.Load() != admGen {
		// A reload changed the admission lists after this join's check: the
		// pass is from the old lists. The hotel joins pending and the sync
		// loop checks it under the new ones (AB#946).
		b.mu.Lock()
		h.adm.attestedAt, h.adm.checkedAt = time.Time{}, time.Time{}
		b.mu.Unlock()
	}
	// The stop function is set before the hotel is in the set, so a leave
	// that races this join reads it set.
	ctx, cancel := context.WithCancel(context.Background())
	h.stop, h.syncDone = cancel, make(chan struct{})
	// Add first, then write the key: of two joins with one id, only the
	// one that is added writes the key file. The hotel joins "leaving" (no
	// rooms) until the chip check below, made once it is in the set: of two
	// joins with one chip at once, the second to take b.mu sees the first.
	h.leaving = true
	if err := b.addHotel(h); err != nil {
		cancel()
		if errors.Is(err, errMinerNotApproved) {
			writeErr(w, 403, "miner_not_approved", err.Error())
			return
		}
		if errors.Is(err, errMinerCapReached) {
			writeErr(w, 409, "miner_cap_reached", err.Error())
			return
		}
		if errors.Is(err, errMinerGlobalCapUnset) {
			writeErr(w, 403, "miner_global_cap_unset", err.Error())
			return
		}
		if errors.Is(err, errMinerGlobalCapReached) {
			writeErr(w, 409, "miner_global_cap_reached", err.Error())
			return
		}
		writeErr(w, 409, "hotel_exists", err.Error())
		return
	}
	b.mu.Lock()
	var holder *hotel
	if h.adm.chipFull != "" && !h.adm.attestedAt.IsZero() {
		holder = b.chipHolder(h, h.adm.chipFull, time.Now())
	}
	if holder != nil {
		h.adm.attestedAt = time.Time{}
	}
	b.mu.Unlock()
	if holder != nil {
		b.dropHotel(h.cfg.ID)
		cancel()
		writeErr(w, 409, "chip_in_use", errChipInUse{other: holder.cfg.ID, chip: h.adm.chipID}.Error())
		return
	}
	if err := os.WriteFile(h.cfg.KeyFile, []byte(req.Key+"\n"), 0o600); err != nil {
		b.dropHotel(h.cfg.ID)
		cancel()
		writeErr(w, 500, "state_write_failed", "cannot keep the hotel key")
		return
	}
	b.mu.Lock()
	rtSnap := b.snapshotRuntimeHotelsLocked()
	b.mu.Unlock()
	err := b.writeRuntimeHotels(rtSnap)
	if err == nil {
		b.mu.Lock()
		h.leaving = false
		// Only now that the join stands and before its sync loop starts: a
		// revoked claimed room of this hotel, replayed while the hotel was
		// away, is held revoked and its cleanup starts (claims_state.go).
		b.installRevocationsLocked()
		b.mu.Unlock()
	}
	if err != nil {
		log.Printf("runtime hotels not saved: %v", err)
		b.dropHotel(h.cfg.ID)
		cancel()
		_ = os.Remove(h.cfg.KeyFile)
		writeErr(w, 500, "state_write_failed", "cannot keep the runtime hotel list")
		return
	}
	b.saveProbationLogged() // a rejoin under an old id must not inherit its saved probation
	published = true
	go b.syncLoop(ctx, h)
	writeJSON(w, 201, b.hotelDoc(h))
}

func (b *broker) patchHotel(w http.ResponseWriter, r *http.Request, id string, enroller bool) {
	b.hotelsMutationMu.Lock()
	defer b.hotelsMutationMu.Unlock()
	h := b.hotelByID(id)
	if h == nil {
		writeErr(w, 404, "hotel_not_found", "no hotel "+id)
		return
	}
	if enroller && h.cfg.MinerHotkey == "" {
		writeErr(w, 403, "enroller_scope", "miner enrollment can drain only miner hotels")
		return
	}
	var req struct {
		Drain       *bool             `json:"drain"`
		MaxSlots    *int              `json:"max_slots"` // per-hotel room cap; 0: the hotel's own slots
		Labels      map[string]string `json:"labels"`
		ReservedFor json.RawMessage   `json:"reserved_for"`  // a guest id, or null to release; on a lent hotel, the reclaim (lend.go)
		Lend        *bool             `json:"lend"`          // true: lend the reserved hotel to the pool (lend.go)
		DrainNotice json.RawMessage   `json:"drain_notice"`  // a signed planned-maintenance notice; needs drain=true (drain_notice.go)
		AlertChatID *string           `json:"alert_chat_id"` // the miner operator's alert chat; "" clears (alerts.go)
		MemFullPct  json.RawMessage   `json:"mem_full_pct"`  // this hotel's memory limit, 1 to 100; null: the broker-wide value (AB#855)
		// AB#982 (reservations.go): the caller's name for the reservation,
		// and the reservation_generation the caller read; a PATCH against a
		// newer one changes nothing.
		ReservationRef   *string `json:"reservation_ref"`
		ExpectGeneration *uint64 `json:"expect_generation"`
		// pin_only (pin_only.go): the hotel takes only creates its owner marks
		// for it. Operator only.
		PinOnly *bool `json:"pin_only"`
		// custom_guest_hold.go (AB#1008): set and cleared by the API's fence
		// route only. Operator only.
		CustomGuestHold json.RawMessage `json:"custom_guest_hold"`
		// autopilot_pause (autopilot_remediate.go): freeze set-and-forget
		// remediation on this hotel. Operator only. Does not drain or touch rooms.
		AutopilotPause *bool `json:"autopilot_pause"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if json.Unmarshal(raw, &req) != nil {
		writeErr(w, 400, "invalid_json", "request body is not JSON")
		return
	}
	if enroller && (req.Drain == nil || !*req.Drain || req.MaxSlots != nil || req.Labels != nil || len(req.ReservedFor) != 0 || req.Lend != nil || req.AlertChatID != nil || len(req.MemFullPct) != 0 ||
		req.ReservationRef != nil || req.ExpectGeneration != nil || req.PinOnly != nil || len(req.CustomGuestHold) != 0 || req.AutopilotPause != nil) {
		writeErr(w, 403, "enroller_scope", "miner enrollment may only set drain=true, with or without a drain_notice")
		return
	}
	// Pause-only PATCH: no drain/slots/lend path; never touches running rooms.
	if req.AutopilotPause != nil {
		if req.Drain != nil || req.MaxSlots != nil || req.Labels != nil ||
			len(req.ReservedFor) != 0 || req.Lend != nil || len(req.DrainNotice) != 0 ||
			req.AlertChatID != nil || len(req.MemFullPct) != 0 || req.ReservationRef != nil ||
			req.ExpectGeneration != nil || req.PinOnly != nil || len(req.CustomGuestHold) != 0 {
			writeErr(w, 400, "invalid_patch", "autopilot_pause must be sent on its own")
			return
		}
		found, err := b.setAutopilotPause(id, *req.AutopilotPause)
		if !found {
			writeErr(w, 404, "hotel_not_found", "no hotel "+id)
			return
		}
		if err != nil {
			writeErr(w, 500, "state_write_failed", "could not write "+remediateFile+"; nothing changed in memory")
			return
		}
		writeJSON(w, 200, map[string]any{"id": id, "autopilot_pause": *req.AutopilotPause})
		return
	}
	hr, herr := parseHoldRequest(req.CustomGuestHold)
	switch {
	case herr != nil:
		writeErr(w, 400, "invalid_json", herr.Error())
		return
	case hr.present && h.runtime:
		writeErr(w, 409, "custom_guest_hold_unsupported", "hotel "+id+" joined at runtime and keeps its state in "+runtimeHotelsFile+"; a custom guest hold needs a config file hotel")
		return
	case hr.present && b.cfg.StateDir == "":
		writeErr(w, 409, "no_state_dir", "set state_dir in the config: custom_guest_hold must be saved")
		return
	case hr.present && req.ExpectGeneration == nil:
		writeErr(w, 400, "invalid_json", "custom_guest_hold needs expect_generation in the same request")
		return
	}
	var notice *drainNotice
	if len(req.DrainNotice) > 0 && string(req.DrainNotice) != "null" {
		if h.cfg.MinerHotkey == "" {
			writeErr(w, 400, "invalid_drain_notice", "a drain_notice is only for a miner hotel")
			return
		}
		if req.Drain == nil || !*req.Drain {
			writeErr(w, 400, "invalid_drain_notice", "a drain_notice needs drain=true in the same request")
			return
		}
		n, err := parseDrainNotice(req.DrainNotice)
		if err == nil {
			err = checkDrainNotice(n, h, time.Now())
		}
		if err != nil {
			writeErr(w, 400, "invalid_drain_notice", err.Error())
			return
		}
		notice = &n
	}
	if req.Drain != nil && !*req.Drain && b.minerOverCap(h) {
		writeErr(w, 409, "miner_cap_reached", "hotel is outside the current miner admission caps")
		return
	}
	if req.MaxSlots != nil && *req.MaxSlots < 0 {
		writeErr(w, 400, "invalid_hotel", "max_slots must be 0 (no cap) or more")
		return
	}
	var memFull **float64 // nil: not in the request; *memFull nil: clear
	if len(req.MemFullPct) > 0 {
		var p *float64
		if string(req.MemFullPct) != "null" {
			var v float64
			if json.Unmarshal(req.MemFullPct, &v) != nil {
				writeErr(w, 400, "invalid_json", "mem_full_pct must be a number or null")
				return
			}
			p = &v
		}
		if err := checkMemFullPct(p); err != nil {
			writeErr(w, 400, "invalid_hotel", err.Error())
			return
		}
		memFull = &p
	}
	if req.AlertChatID != nil && !validAlertChat(*req.AlertChatID) {
		writeErr(w, 400, "invalid_hotel", "alert_chat_id must be a Telegram chat id (digits) or @channel")
		return
	}
	if req.AlertChatID != nil && !h.runtime {
		// A config file hotel's PATCH is not saved: the chat would be lost on restart.
		writeErr(w, 409, "hotel_in_config", "hotel "+id+" is in the config file; set alert_chat_id there")
		return
	}
	var reserve *string
	if len(req.ReservedFor) > 0 {
		v := ""
		if string(req.ReservedFor) != "null" {
			if json.Unmarshal(req.ReservedFor, &v) != nil || v == "" {
				writeErr(w, 400, "invalid_json", "reserved_for must be a guest id or null")
				return
			}
			if !b.guestExists(v) {
				writeErr(w, 409, "unknown_guest", "reserved_for names no guest "+v)
				return
			}
		}
		reserve = &v
	}
	ref := "" // null releases the reservation and its ref
	if req.ReservationRef != nil {
		switch {
		case reserve == nil:
			writeErr(w, 400, "invalid_json", "reservation_ref needs reserved_for in the same request")
			return
		case len(*req.ReservationRef) > maxReservationRef:
			writeErr(w, 400, "invalid_json", fmt.Sprintf("reservation_ref is longer than %d bytes", maxReservationRef))
			return
		case *reserve != "":
			ref = *req.ReservationRef
		}
	}
	if b.cfg.StateDir == "" && ((req.PinOnly != nil && *req.PinOnly) || (h.pinOnly() && reserve != nil)) {
		// Never acknowledge a fence that a restart would lose (pin_only.go).
		writeErr(w, 409, "no_state_dir", "set state_dir in the config: pin_only and its reservation changes must be saved")
		return
	}
	if req.PinOnly != nil && *req.PinOnly {
		switch {
		case hotelClass(h) != classSealed:
			writeErr(w, 400, "invalid_hotel", "pin_only needs a sealed hotel")
			return
		case req.Lend != nil:
			writeErr(w, 400, "invalid_hotel", "pin_only cannot be set while lending the hotel")
			return
		case (reserve != nil && *reserve == "") || (reserve == nil && h.reservedFor() == ""):
			writeErr(w, 400, "invalid_hotel", "pin_only needs a reserved hotel")
			return
		}
	}
	if req.Lend != nil && (!*req.Lend || reserve != nil) {
		writeErr(w, 400, "invalid_lend", "lend takes true and no reserved_for; to take a lent hotel back, PATCH reserved_for")
		return
	}
	if req.Lend != nil && h.held() {
		// Before the lend's attestation call; checked again under b.mu.
		writeErr(w, 409, "custom_guest_held", "hotel "+id+" is held for a custom guest: a lend waits until the restore clears the hold")
		return
	}
	lc, e := b.prepareLend(r.Context(), h, req.Lend != nil, reserve)
	if e != nil {
		writeErr(w, e.status, e.code, e.msg)
		return
	}
	b.mu.Lock()
	if e := b.holdRefusalLocked(h, holdPatch{hr: hr, reserve: reserve, ref: ref, lend: req.Lend != nil, pinOnly: req.PinOnly, drain: req.Drain}); e != nil {
		b.mu.Unlock()
		writeErr(w, e.status, e.code, e.msg)
		return
	}
	// An owner change of a pin_only hotel is an operator procedure: the broker
	// cannot prove from its own clocks that no dispatched create is still
	// starting a room, so it takes the hotel only while drained (AB#982). The
	// one-time switch on (the hotel is not pin_only yet) is not covered. The
	// drain is the one the file or a PATCH set: a hold's forced drain does not
	// count, so the restore that clears it needs the hotel really drained.
	if h.pinOnly() && !h.cfgDrain() {
		changesOwner := (reserve != nil && !lc.reclaim && (*reserve != h.reservedFor() || ref != h.cfg.ReservationRef)) ||
			req.Lend != nil || (req.PinOnly != nil && !*req.PinOnly)
		if changesOwner {
			b.mu.Unlock()
			writeErr(w, 409, "owner_change_needs_drain", "hotel "+h.cfg.ID+" is pin_only: an owner change (reserved_for, reservation_ref, release, lend or pin_only off) needs the hotel drained first. "+
				"Operator procedure: check all customer work on the hotel (hotel-side workspace and image-pull lists) before drain — a timeout or zero room count is not terminal proof. Then drain the hotel, lock out the old owner, wait for the restart guard to show zero rooms with count_known, then send the one PATCH")
			return
		}
	}
	if reserve != nil && !lc.reclaim {
		if e := reserveErr(h, *reserve); e != nil {
			b.mu.Unlock()
			writeErr(w, e.status, e.code, e.msg)
			return
		}
	}
	if req.PinOnly != nil && !*req.PinOnly && h.pinGuardedLocked() && !h.occupancyKnown() {
		// Switching it off opens the hotel as much as switching it on closes it:
		// the same known-occupancy rule applies (Astra r6).
		b.mu.Unlock()
		writeErr(w, 409, "rooms_active", pinUnknownMsg(h))
		return
	}
	if req.PinOnly != nil && *req.PinOnly && !h.pinOnly() {
		// Turning pin_only on waits for every create, queued create and
		// prefetch or workspace call that selected h before (B5).
		if n := h.creating + h.queued + h.claims; n > 0 {
			b.mu.Unlock()
			writeErr(w, 409, "rooms_active", fmt.Sprintf("hotel %s has %d creates or calls in flight; wait until they end, then set pin_only", h.cfg.ID, n))
			return
		}
		if !h.occupancyKnown() {
			b.mu.Unlock()
			writeErr(w, 409, "rooms_active", fmt.Sprintf("hotel %s: its rooms are not known yet (no good room list since start, or unconfirmed create cleanup); retry when the room count is known", h.cfg.ID))
			return
		}
	}
	h.cfgMu.Lock()
	oldCfg := h.cfg
	// Under b.mu and h.cfgMu, which every reservation change holds (PATCH,
	// lend, the fail-closed check): of two PATCHes that read one generation
	// one wins (AB#982).
	if req.ExpectGeneration != nil && *req.ExpectGeneration != h.cfg.ReservationGeneration {
		h.cfgMu.Unlock()
		b.mu.Unlock()
		writeErr(w, 409, "reservation_conflict", fmt.Sprintf("hotel %s is at reservation_generation %d, not %d; read it again", h.cfg.ID, oldCfg.ReservationGeneration, *req.ExpectGeneration))
		return
	}
	// B8 (pin_only.go): a new reservation_ref on a pin_only hotel moves the
	// generation that fences every marker, so it waits until the hotel is
	// empty. Same b.mu and h.cfgMu hold as the compare above and the bump
	// below: a create that passed the dispatch recheck is in h.creating until
	// it ends, so the bump cannot overtake it.
	if reserve != nil && !lc.reclaim && h.cfg.PinOnly && *reserve == h.cfg.ReservedFor && ref != h.cfg.ReservationRef {
		if !h.occupancyKnown() {
			// Zero rooms after a restart or a failed list is unknown, not empty.
			h.cfgMu.Unlock()
			b.mu.Unlock()
			writeErr(w, 409, "rooms_active", fmt.Sprintf("hotel %s is pin_only and its rooms are not known (no good room list since start, or unconfirmed create cleanup); retry when the room count is known", h.cfg.ID))
			return
		}
		if n := len(h.rooms) + h.creating + h.queued + h.claims; n > 0 {
			h.cfgMu.Unlock()
			b.mu.Unlock()
			writeErr(w, 409, "rooms_active", fmt.Sprintf("hotel %s is pin_only and has %d rooms, creates or calls; wait until it is empty, then change reservation_ref", h.cfg.ID, n))
			return
		}
	}
	// A hold is set under the same b.mu and h.cfgMu hold as the compare
	// above: H3 only on a known-empty drained hotel, kit_down only with no
	// create, claim or secret call counted (custom_guest_hold.go).
	if hr.hold != nil {
		if e := b.holdSetCheckLocked(h, hr.hold); e != nil {
			h.cfgMu.Unlock()
			b.mu.Unlock()
			writeErr(w, e.status, e.code, e.msg)
			return
		}
	}
	// A resent notice (same notice_id) keeps its first received_at, so a
	// retry cannot shorten its lead. A new notice may not replace one whose
	// window is still open.
	var newNotice *drainNoticeRecord
	if notice != nil {
		cur := h.cfg.DrainNotice
		switch {
		case cur != nil && cur.Notice.NoticeID == notice.NoticeID:
		case cur != nil && time.Now().Unix() < cur.Notice.Until:
			h.cfgMu.Unlock()
			b.mu.Unlock()
			writeErr(w, 409, "drain_notice_active", fmt.Sprintf("hotel %s has an open maintenance window until %d", h.cfg.ID, cur.Notice.Until))
			return
		default:
			newNotice = &drainNoticeRecord{Notice: *notice, ReceivedAt: time.Now().Unix()}
		}
	}
	// The lend or reclaim is checked again under the locks pick takes, and
	// the other fields apply only when it passes.
	if e := lc.applyLend(h); e != nil {
		h.cfgMu.Unlock()
		b.mu.Unlock()
		writeErr(w, e.status, e.code, e.msg)
		return
	}
	if req.Drain != nil {
		h.cfg.Drain = *req.Drain
		if !*req.Drain {
			h.cfg.DrainNotice = nil // the operator ended the maintenance
		}
	}
	anchorFetch := h.setDrainAnchorLocked(oldCfg, req.Drain)
	if newNotice != nil {
		h.cfg.DrainNotice = newNotice
	}
	if req.Labels != nil {
		// The sealed and miner labels stay: guests select and deny by them.
		h.cfg.Labels = fixedLabels(h.cfg, req.Labels)
	}
	if req.MaxSlots != nil {
		h.cfg.MaxSlots = *req.MaxSlots
	}
	if reserve != nil {
		if lc.reclaim { // applyLend set reserved_for and bumped the generation
			h.cfg.ReservationRef = ref
		} else {
			setReservation(h, *reserve, ref)
		}
	}
	if req.PinOnly != nil && *req.PinOnly != h.cfg.PinOnly {
		h.cfg.PinOnly = *req.PinOnly
		if h.cfg.ReservationGeneration == oldCfg.ReservationGeneration {
			h.cfg.ReservationGeneration++ // markers issued before the switch are void
		}
	}
	if hr.present {
		h.cfg.CustomGuestHold = hr.hold
	}
	if req.AlertChatID != nil {
		h.cfg.AlertChatID = *req.AlertChatID
	}
	if memFull != nil {
		h.cfg.MemFullPct = *memFull
	}
	h.cfgMu.Unlock()
	beforeHotelPatchSave(h.cfg.ID)
	var err error
	if newNotice != nil {
		// The log line goes first: it is the record that outlives the hotel.
		// If the hotel save then fails, the PATCH fails and the line stays as
		// evidence that the miner sent the notice at received_at.
		err = b.appendDrainNotice(*newNotice)
	}
	// A config file hotel's drain is kept in hotel-drains.json (drains.go,
	// AB#946). It is written first, and put back if a later save fails, so
	// a PATCH with drain and lend keeps both or neither.
	var drainsBefore map[string]drainRecord
	drainSaved := false
	if err == nil && req.Drain != nil && !h.runtime && b.cfg.StateDir != "" {
		drainsBefore = maps.Clone(b.drains)
		b.noteConfigDrainLocked(h)
		if err = b.saveConfigDrainsLocked(); err != nil {
			b.drains = drainsBefore
		} else {
			drainSaved = true
		}
	}
	// A config file hotel's max_slots is kept in hotel-max-slots.json
	// (max_slots.go). Same save-before-200 and put-back rules as drains.
	var maxSlotsBefore map[string]maxSlotsRecord
	maxSlotsSaved := false
	if err == nil && req.MaxSlots != nil && !h.runtime && b.cfg.StateDir != "" {
		maxSlotsBefore = maps.Clone(b.maxSlots)
		b.noteConfigMaxSlotsLocked(h)
		if err = b.saveConfigMaxSlotsLocked(); err != nil {
			b.maxSlots = maxSlotsBefore
		} else {
			maxSlotsSaved = true
		}
	}
	// A config file hotel's reservation is kept in hotel-reservations.json
	// (reservations.go, AB#982), the same way: saved before the 200 and put
	// back if a later save fails.
	var reservationsBefore map[string]reservationRecord
	reservationSaved := false
	if err == nil && (h.cfg.ReservationGeneration != oldCfg.ReservationGeneration || !sameHold(h.cfg.CustomGuestHold, oldCfg.CustomGuestHold)) && !h.runtime && b.cfg.StateDir != "" {
		reservationsBefore = maps.Clone(b.reservations)
		b.noteConfigReservationLocked(h)
		if err = b.saveConfigReservationsLocked(); err != nil {
			b.reservations = reservationsBefore
		} else {
			reservationSaved = true
		}
	}
	switch {
	case err != nil:
	case lc.lend || lc.reclaim || h.cfg.DrainLaunchID != oldCfg.DrainLaunchID:
		err = b.saveLendStateLocked(h) // the lend state must survive a restart (lend.go)
	case h.runtime:
		err = b.saveRuntimeHotelsLocked()
	}
	if err != nil && drainSaved {
		b.drains = drainsBefore
		if e := b.saveConfigDrainsLocked(); e != nil {
			log.Printf("hotel %s: %s not put back: %v", h.cfg.ID, drainsFile, e)
		}
	}
	if err != nil && maxSlotsSaved {
		b.maxSlots = maxSlotsBefore
		if e := b.saveConfigMaxSlotsLocked(); e != nil {
			log.Printf("hotel %s: %s not put back: %v", h.cfg.ID, maxSlotsFile, e)
		}
	}
	if err != nil && reservationSaved {
		b.reservations = reservationsBefore
		if e := b.saveConfigReservationsLocked(); e != nil {
			log.Printf("hotel %s: %s not put back: %v", h.cfg.ID, reservationsFile, e)
		}
	}
	if err != nil {
		log.Printf("hotel %s update not saved: %v", h.cfg.ID, err)
		h.cfgMu.Lock()
		h.cfg.Drain = oldCfg.Drain
		h.cfg.DrainNotice = oldCfg.DrainNotice
		h.cfg.Labels = oldCfg.Labels
		h.cfg.MaxSlots = oldCfg.MaxSlots
		h.cfg.ReservedFor = oldCfg.ReservedFor
		h.cfg.ReservationGeneration = oldCfg.ReservationGeneration
		h.cfg.ReservationRef = oldCfg.ReservationRef
		h.cfg.PinOnly = oldCfg.PinOnly
		h.cfg.CustomGuestHold = oldCfg.CustomGuestHold
		h.cfg.LentFrom = oldCfg.LentFrom
		h.cfg.LentReportID = oldCfg.LentReportID
		h.cfg.DrainLaunchID = oldCfg.DrainLaunchID
		h.cfg.AlertChatID = oldCfg.AlertChatID
		h.cfg.MemFullPct = oldCfg.MemFullPct
		h.cfgMu.Unlock()
		b.mu.Unlock()
		writeErr(w, 500, "state_write_failed", "cannot keep the hotel update; nothing changed")
		return
	}
	if req.MaxSlots != nil {
		if h.cfg.MaxSlots > 0 && h.slots > h.cfg.MaxSlots {
			h.resize(h.cfg.MaxSlots)
		}
	}
	afterHoldPatchApplied(h)
	b.mu.Unlock()
	if anchorFetch {
		// After the drain is applied and saved, so a launch seen now began
		// before or while no new room could start (lend.go). Answered after
		// the id is on disk.
		if err := b.anchorDrain(r.Context(), h); err != nil {
			log.Printf("hotel %s: drain_launch_id not saved: %v", h.cfg.ID, err)
			writeErr(w, 500, "state_write_failed", "the drain is set but its launch could not be saved; the reclaim refuses until drain is set again")
			return
		}
	}
	writeJSON(w, 200, b.hotelDoc(h))
}

func (b *broker) leaveHotel(w http.ResponseWriter, id string, enroller, forget bool) {
	b.hotelsMutationMu.Lock()
	defer b.hotelsMutationMu.Unlock()
	h := b.hotelByID(id)
	if h == nil {
		writeErr(w, 404, "hotel_not_found", "no hotel "+id)
		return
	}
	if enroller && h.cfg.MinerHotkey == "" {
		writeErr(w, 403, "enroller_scope", "miner enrollment can leave only miner hotels")
		return
	}
	if forget && enroller {
		writeErr(w, 403, "enroller_scope", "only the operator key can forget rooms")
		return
	}
	if !h.runtime {
		writeErr(w, 409, "hotel_in_config", "hotel "+id+" is in the config file; remove it there")
		return
	}
	if forget {
		b.forgetAndLeave(w, h, id)
		return
	}
	// The check and the mark are one step under b.mu: pick holds b.mu, so
	// no create can be placed on the hotel between "empty" and "gone".
	b.mu.Lock()
	busy := len(h.rooms) + h.creating + h.queued
	// A pin_only hotel keeps its unresolved creates: a rejoin starts a fresh
	// hotel with none (pin_only.go).
	unresolved := 0
	if h.pinGuardedLocked() {
		unresolved = h.lostPending + len(h.unreaped)
	}
	leaving := h.leaving
	if busy == 0 && unresolved == 0 {
		h.leaving = true
	}
	b.mu.Unlock()
	if leaving {
		writeErr(w, 404, "hotel_not_found", "hotel "+id+" is leaving")
		return
	}
	if busy > 0 {
		writeErr(w, 409, "hotel_not_empty", fmt.Sprintf("hotel %s has %d rooms; drain it and wait until they are gone", id, busy))
		return
	}
	if unresolved > 0 {
		writeErr(w, 409, "hotel_not_empty", fmt.Sprintf("hotel %s is pin_only and has %d create(s) with an unknown outcome or unconfirmed cleanup; wait until they resolve, then leave", id, unresolved))
		return
	}
	if !b.dropHotelIf(id, h) {
		writeErr(w, 409, "hotel_changed", "hotel changed during leave; retry")
		return
	}
	b.mu.Lock()
	rtSnap := b.snapshotRuntimeHotelsLocked()
	b.mu.Unlock()
	err := b.writeRuntimeHotels(rtSnap)
	if err != nil {
		log.Printf("runtime hotels not saved: %v", err)
		if addErr := b.addHotelRestored(h); addErr != nil {
			log.Printf("runtime hotel %s could not be restored after failed save: %v", id, addErr)
		}
		b.mu.Lock()
		h.leaving = false
		b.mu.Unlock()
		writeErr(w, 500, "state_write_failed", "cannot keep the runtime hotel removal")
		return
	}
	if h.stop != nil {
		h.stop()
	}
	h.closeIdle()
	_ = os.Remove(h.cfg.KeyFile)
	b.saveProbationLogged()
	w.WriteHeader(204)
}

func (b *broker) hotelDoc(h *hotel) map[string]any {
	// Everything under b.mu, the owner, tuple and hold in one h.cfgMu hold:
	// a PATCH holds b.mu from its checks through its save and any rollback,
	// so the view never shows a value a failed save undoes (the API fences
	// its retries on this read-back).
	b.mu.Lock()
	defer b.mu.Unlock()
	labels := h.labels()
	if labels == nil {
		labels = map[string]string{}
	}
	v := h.reservationView()
	var reserved, lent, lentReport, drainLaunch any
	if v.reservedFor != "" {
		reserved = v.reservedFor
	}
	if v.lentFrom != "" {
		lent, lentReport = v.lentFrom, v.lentReportID
		if v.drainLaunchID != "" {
			drainLaunch = v.drainLaunchID
		}
	}
	var resRef any // null when none, like reserved_for
	if v.ref != "" {
		resRef = v.ref
	}
	now := time.Now()
	d := map[string]any{"id": h.cfg.ID, "name": h.cfg.Name, "labels": labels, "drain": v.drain, "runtime": h.runtime,
		"reserved_for": reserved, "reservation_generation": v.gen, "reservation_ref": resRef, "pin_only": v.pinOnly, // AB#982
		"lent_from": lent, "lent_report_id": lentReport, "drain_launch_id": drainLaunch, "class": hotelClass(h), "up": h.ok, "slots": h.slots, "max_slots": h.cfg.MaxSlots,
		"free_rooms": b.reportedFree(h, now), "miner_hotkey": h.cfg.MinerHotkey, "admission": b.admissionDoc(h, now),
		"commitment": b.commitmentDoc(h), "drain_notice": h.drainNotice(),
		// rooms_in_use: rooms the broker holds on the hotel, plus creates queued or in flight. A
		// guest TLS hotel's host has no key to count them, so a re-seal waits for 0 here (AB#817).
		"rooms_in_use": h.used(),
		// forks_waiting: snapshot forks held for a free room here (snapshot_hold.go).
		"forks_waiting": len(h.forkLine),
		"mem_pct":       h.memPct, "mem_full_pct": b.memFullLimit(h), "mem_full": b.memFull(h),
		"custom_guest_hold": holdDoc(v.hold)} // null when unset (custom_guest_hold.go)
	diskDoc(h, d)
	var mb *minerBudget // as reportedFree reads the miner caps
	if h.cfg.MinerHotkey != "" {
		mb = b.minerBudgetNow()
	}
	b.memQuotaDoc(h, now, mb, d) // memory quota rule (quota_mem.go)
	resourcesDoc(h, d)           // real RAM, disk split, open deletes (hotel_resources.go, AB#1186)
	if h.cfg.AutoSlots.mode() != autoSlotsModeOff {
		d["auto_slots"] = h.autoSlots
	}
	if p := b.probationDoc(h); p != nil {
		d["probation"] = p
	}
	return d
}

func (b *broker) guestExists(id string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.guestByID(id) != nil
}

// ---------------------------------------------------------------- persistence

const runtimeHotelsFile = "hotels.json"

// snapshotRuntimeHotelsLocked copies the current runtime hotel configs so
// marshalling and writeFileDurable can run outside b.mu. Caller holds b.mu.
func (b *broker) snapshotRuntimeHotelsLocked() []hotelConfig {
	var list []hotelConfig
	for _, h := range b.hotelList() {
		if h.runtime {
			h.cfgMu.RLock()
			list = append(list, h.cfg)
			h.cfgMu.RUnlock()
		}
	}
	return list
}

// writeRuntimeHotels writes state_dir/hotels.json durably. Caller holds
// hotelsMutationMu and should not hold b.mu.
func (b *broker) writeRuntimeHotels(list []hotelConfig) error {
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	// A joined hotel's drain lives here: synced like the drains file (AB#875).
	return writeFileDurable(filepath.Join(b.cfg.StateDir, runtimeHotelsFile), raw)
}

// saveRuntimeHotelsLocked keeps the current runtime snapshot stable through
// the atomic file replacement. Callers hold b.mu and hotelsMutationMu.
func (b *broker) saveRuntimeHotelsLocked() error {
	return b.writeRuntimeHotels(b.snapshotRuntimeHotelsLocked())
}

// loadRuntimeHotels adds the hotels that joined at runtime before a restart,
// with their miner probation state (probation.go). The caller starts their
// sync loops.
func (b *broker) loadRuntimeHotels() error {
	if err := b.loadRuntimeHotelList(); err != nil {
		return err
	}
	// loadBroker installed the replayed revocations before these hotels were
	// in the set; theirs are installed here, before any sync (claims_state.go).
	b.mu.Lock()
	b.installRevocationsLocked()
	b.mu.Unlock()
	if err := b.loadProbation(); err != nil {
		// Fail closed: the restored miner hotels stay on probation (fresh).
		log.Printf("miner probation state not loaded: %v", err)
	}
	return nil
}

func (b *broker) loadRuntimeHotelList() error {
	if b.cfg.StateDir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(b.cfg.StateDir, runtimeHotelsFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var list []hotelConfig
	if err := json.Unmarshal(raw, &list); err != nil {
		return err
	}
	for _, hc := range list {
		if hc.CustomGuestHold != nil {
			log.Printf("runtime hotel %s: custom_guest_hold dropped: a joined hotel takes no hold", hc.ID)
			hc.CustomGuestHold = nil
		}
		if !hc.Sealed {
			// Joined before AB#776 removed the unsealed class.
			log.Printf("runtime hotel %s skipped: not sealed; every hotel must be sealed (AB#776)", hc.ID)
			continue
		}
		if hc.MinerHotkey != "" && hc.TLSSPKISHA256 == "" {
			log.Printf("runtime miner hotel %s skipped: no attested TLS pin", hc.ID)
			continue
		}
		// A sealed hotel that joined before require_sealed_guest_tls was turned
		// on would otherwise get the hotel key over its configured address.
		if b.cfg.RequireSealedGuestTLS && hc.Sealed && !hc.GuestTLS && hc.MinerHotkey == "" {
			log.Printf("runtime hotel %s skipped: require_sealed_guest_tls is on and it joined without guest TLS; remove and re-add it", hc.ID)
			continue
		}
		k, err := os.ReadFile(hc.KeyFile)
		if err != nil {
			log.Printf("runtime hotel %s skipped: key: %v", hc.ID, err)
			continue
		}
		h := newHotel(hc, strings.TrimSpace(string(k)))
		h.runtime = true
		h.roomsUnchecked = true // a reserved hotel waits for its first room list (lend.go)
		if err := b.addHotelRestored(h); err != nil {
			log.Printf("runtime hotel %s skipped: %v", hc.ID, err)
		}
	}
	// Keep every restored hotel in the snapshot, but stop new placement on any
	// miner hotel outside the current per-hotkey or global admission limits.
	for _, h := range b.hotelList() {
		if b.minerOverCap(h) {
			h.cfgMu.Lock()
			h.cfg.Drain = true
			h.cfgMu.Unlock()
			log.Printf("runtime miner hotel %s retained but drained: admission cap changed", h.cfg.ID)
		}
	}
	return nil
}
