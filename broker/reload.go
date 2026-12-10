// Live config reload (AB#946): new customer keys, new hotels and new
// measurements without a restart.
//
//	POST /v1/broker/config/reload   operator key; body {"sha256": "<hex of the config file>"}
//
// The broker reads its config file again (the path it started with) and
// checks it exactly as a start does (validateTopConfig, prepareConfigHotel,
// buildGuests). It then compares the file with the last file it applied (the
// start's, or the last reload's), never with live state: a runtime PATCH
// (guest limits, a drain, a lend) stays unless the file changed that same
// field. Only these changes apply; any other change refuses the whole reload
// (409 needs_restart, naming each field) and nothing changes:
//
//   - a new guest; key_sha256 and next_key_sha256 of a guest (the old hash
//     stops working at once; rooms stay the guest's); each changed limit of a
//     guest (max_rooms, max_creates_per_minute, default_sealed, hotels,
//     policy, own_hosts_only, pin_max_gib);
//   - sealed_measurements, sealed_host_data, miner_hotkey_caps and
//     miner_max_hotels;
//   - a new hotel; drain, disk_admit_used_pct and hippius_admit_used_pct of
//     a config file hotel (disk_admit_used_pct may be set, changed or
//     removed: the hotel then admits by the disk_extra_gib rule again);
//     pull_outside_slot of a config file hotel (create_pull.go);
//     refill_images and refill_stop_used_pct of a config file hotel
//     (refill.go); mem_quota_admit of a config file hotel (quota_mem.go);
//     pool_stop_used_pct, pool_release_used_pct, ready_rooms_cap,
//     pool_slot_share, pool_mem_share, pool_keep_free_mem_gib and
//     disk_tier_alerts of a config file hotel (disk_tiers.go / pool.go);
//     disk_declared_admit of a config file hotel (disk.go) and the top-level
//     placement_mem_strategy (placement_bestfit.go), AB#1185;
//     guard_key_sha256 of a config file hotel (restart_guard.go).
//
// A guest or hotel removed from the file, and every other field, needs a
// restart: they have start-time state (allowances, the usage meter, the pool,
// listeners) a reload would skip. The body's sha256 must be the file's, so a
// reload applies the file its caller wrote and not one a second writer put
// there since. The answer names what changed; it never holds a key or hash.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"
)

// admissionLists are the config lists a reload swaps while admission and
// joins read them. nil in b.adml: the start values in b.cfg.
type admissionLists struct {
	measurements []string
	hostData     []string
	hotkeyCaps   map[string]int
	maxHotels    int
}

func (b *broker) admLists() *admissionLists {
	if p := b.adml.Load(); p != nil {
		return p
	}
	return &admissionLists{b.cfg.SealedMeasurements, b.cfg.SealedHostData, b.cfg.MinerHotkeyCaps, b.cfg.MinerMaxHotels}
}

func (b *broker) sealedMeasurements() []string { return b.admLists().measurements }
func (b *broker) sealedHostData() []string     { return b.admLists().hostData }
func (b *broker) minerHotkeyCaps() map[string]int {
	return b.admLists().hotkeyCaps
}
func (b *broker) minerMaxHotels() int { return b.admLists().maxHotels }

// guestByID reads b.guests. A reload adds guests while handlers without b.mu
// look them up, so the map is guarded by guestsMu (writers also hold b.mu).
func (b *broker) guestByID(id string) *guestState {
	b.guestsMu.RLock()
	defer b.guestsMu.RUnlock()
	return b.guests[id]
}

// keyGuest finds the guest of a key hash: the reload's index once one ran,
// else the start's.
func (b *broker) keyGuest(hash string) *guestState {
	if p := b.keys.Load(); p != nil {
		return (*p)[hash]
	}
	return b.byKey[hash]
}

// configReloadable are the top-level fields a reload may change. Guests and
// hotels are compared entry by entry.
var configReloadable = map[string]bool{"guests": true, "hotels": true, "sealed_measurements": true,
	"sealed_host_data": true, "miner_hotkey_caps": true, "miner_max_hotels": true, "placement_mem_strategy": true,
	"placement_weight_mode": true, "placement_lent_weight": true,
	"snapshot_hold":              true, // swapped like placement_mem_strategy (snapshot_hold.go)
	"create_hold":                true, // swapped like snapshot_hold (create_hold.go)
	"autopilot_alarms":           true, // autopilot_alarms: read from fileCfg each pass (autopilot_alarms.go)
	"autopilot_remediate":        true, // autopilot_remediate: read from fileCfg each pass (autopilot_remediate.go)
	"strict_signed_measurements": true, "min_tcb": true, "signed_measurements_max_age_seconds": true}

// guestLimitFields are the guest fields a reload applies one by one.
var guestLimitFields = map[string]bool{"key_sha256": true, "next_key_sha256": true, "max_rooms": true,
	"max_creates_per_minute": true, "default_sealed": true, "hotels": true, "policy": true,
	"own_hosts_only": true, "pin_max_gib": true, "native_idempotency": true, "claim_names_sandbox": true,
	"honest_refusals": true, "yield": true}

// reloadSummary is the reload answer: ids and counts only.
type reloadSummary struct {
	SHA256                string   `json:"sha256"`
	GuestsAdded           []string `json:"guests_added"`
	GuestKeysChanged      []string `json:"guest_keys_changed"`
	GuestLimitsChanged    []string `json:"guest_limits_changed"`
	MeasurementsAdded     int      `json:"sealed_measurements_added"`
	MeasurementsGone      int      `json:"sealed_measurements_removed"`
	HostDataChanged       bool     `json:"sealed_host_data_changed"`
	MinerCapsChanged      bool     `json:"miner_caps_changed"`
	HotelsAdded           []string `json:"hotels_added"`
	HotelsDrainChanged    []string `json:"hotels_drain_changed"`
	HotelsDiskLineChanged []string `json:"hotels_disk_admit_changed"`
	HotelsPullChanged     []string `json:"hotels_pull_outside_slot_changed"`
	HotelsRefillChanged   []string `json:"hotels_refill_changed"`
	HotelsMemQuotaChanged []string `json:"hotels_mem_quota_admit_changed"`
	HotelsDiskTierChanged []string `json:"hotels_disk_tier_changed"`
	// AB#1185: hotels whose disk_declared_admit changed, and whether
	// placement_mem_strategy did.
	HotelsDiskDeclaredChanged []string `json:"hotels_disk_declared_admit_changed"`
	HotelsGuardKeyChanged     []string `json:"hotels_guard_key_changed"`
	MemStrategyChanged        bool     `json:"placement_mem_strategy_changed"`
	PlacementFairShareChanged bool     `json:"placement_fair_share_changed"`
	AutopilotAlarmsChanged    bool     `json:"autopilot_alarms_changed"`
	AutopilotRemediateChanged bool     `json:"autopilot_remediate_changed"`
	SnapshotHoldChanged       bool     `json:"snapshot_hold_changed"`
	CreateHoldChanged         bool     `json:"create_hold_changed"`
	// strict_signed_measurements, min_tcb or signed_measurements_max_age_seconds
	// changed (strict_admission.go).
	StrictChanged bool `json:"strict_changed"`
}

func (s reloadSummary) empty() bool {
	return len(s.GuestsAdded)+len(s.GuestKeysChanged)+len(s.GuestLimitsChanged)+len(s.HotelsAdded)+len(s.HotelsDrainChanged)+len(s.HotelsDiskLineChanged)+len(s.HotelsPullChanged)+len(s.HotelsRefillChanged)+len(s.HotelsMemQuotaChanged)+len(s.HotelsDiskTierChanged)+len(s.HotelsDiskDeclaredChanged)+len(s.HotelsGuardKeyChanged)+s.MeasurementsAdded+s.MeasurementsGone == 0 &&
		!s.HostDataChanged && !s.MinerCapsChanged && !s.MemStrategyChanged && !s.PlacementFairShareChanged && !s.SnapshotHoldChanged && !s.CreateHoldChanged && !s.AutopilotAlarmsChanged && !s.AutopilotRemediateChanged && !s.StrictChanged
}

// reloadErr is a refused reload.
type reloadErr struct {
	status int
	code   string
	msg    string
}

func (e *reloadErr) Error() string { return e.msg }

func (b *broker) handleConfigReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeErr(w, 405, "method_not_allowed", "POST only")
		return
	}
	var req struct {
		SHA256 string `json:"sha256"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	if json.Unmarshal(raw, &req) != nil {
		writeErr(w, 400, "invalid_json", `body must be {"sha256": "<hex sha256 of the config file>"}`)
		return
	}
	sum, err := b.reloadConfig(strings.ToLower(strings.TrimSpace(req.SHA256)))
	if err != nil {
		var re *reloadErr
		if errors.As(err, &re) {
			writeErr(w, re.status, re.code, re.msg)
			return
		}
		writeErr(w, 500, "reload_failed", err.Error())
		return
	}
	writeJSON(w, 200, sum)
}

// parseConfigFile decodes and checks a config file as a start does, with no
// side effect: nothing in state_dir is read or written, no hotel is called.
// It returns the config and the prepared hotels and guests.
func parseConfigFile(raw []byte) (config, []*hotel, map[string]*guestState, map[string]*guestState, error) {
	var c config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, nil, nil, nil, fmt.Errorf("config: %w", err)
	}
	if err := validateTopConfig(c); err != nil {
		return c, nil, nil, nil, err
	}
	if _, err := newAlerter(c.Alerts); err != nil {
		return c, nil, nil, nil, err
	}
	var hotels []*hotel
	seen := map[string]bool{}
	for _, hc := range c.Hotels {
		h, err := prepareConfigHotel(c, hc)
		if err != nil {
			return c, nil, nil, nil, err
		}
		if seen[hc.ID] {
			return c, nil, nil, nil, fmt.Errorf("hotel %s exists", hc.ID)
		}
		seen[hc.ID] = true
		hotels = append(hotels, h)
	}
	if len(c.PrewarmCatalogHotels) > 0 && !c.PrewarmCatalog {
		return c, nil, nil, nil, errors.New("config: prewarm_catalog_hotels needs \"prewarm_catalog\": true (the list only narrows it)")
	}
	for _, id := range c.PrewarmCatalogHotels {
		if !seen[id] {
			return c, nil, nil, nil, fmt.Errorf("config: prewarm_catalog_hotels entry %q is not a hotel in hotels", id)
		}
	}
	guests, byKey, err := buildGuests(c)
	if err != nil {
		return c, nil, nil, nil, err
	}
	if err := checkMeteredGuests(c, guests); err != nil {
		return c, nil, nil, nil, err
	}
	if guests[poolGuestID] != nil {
		return c, nil, nil, nil, fmt.Errorf("config: guest id %q is reserved for the ready-room pool (AB#894) and cannot be a configured guest", poolGuestID)
	}
	if err := c.AMDVerifier.validate(); err != nil {
		return c, nil, nil, nil, fmt.Errorf("config: amd_verifier: %w", err)
	}
	if err := c.ACMEDNS.validate(); err != nil {
		return c, nil, nil, nil, fmt.Errorf("config: acme_dns: %w", err)
	}
	for _, h := range hotels {
		if rf := h.cfg.ReservedFor; rf != "" && guests[rf] == nil {
			return c, nil, nil, nil, fmt.Errorf("config: hotel %q is reserved_for unknown guest %q", h.cfg.ID, rf)
		}
		if h.cfg.LentFrom != "" || h.cfg.LentReportID != "" || h.cfg.DrainLaunchID != "" {
			return c, nil, nil, nil, fmt.Errorf("config: hotel %q: lent_from and lent_report_id are set by PATCH {\"lend\": true} and kept in state_dir, not in the config file", h.cfg.ID)
		}
		if h.cfg.ReservationGeneration != 0 || h.cfg.ReservationRef != "" {
			return c, nil, nil, nil, fmt.Errorf("config: hotel %q: reservation_generation and reservation_ref are set by PATCH and kept in state_dir, not in the config file", h.cfg.ID)
		}
		if h.cfg.CustomGuestHold != nil {
			return c, nil, nil, nil, fmt.Errorf("config: hotel %q: custom_guest_hold is set by PATCH and kept in state_dir, not in the config file", h.cfg.ID)
		}
		if err := pinOnlyConfigError(h.cfg, c.StateDir); err != nil {
			return c, nil, nil, nil, fmt.Errorf("config: hotel %q: %w", h.cfg.ID, err)
		}
	}
	return c, hotels, guests, byKey, nil
}

// checkConfigFile is the -check-config flag: the start's checks, no side effect.
func checkConfigFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	c, _, _, _, err := parseConfigFile(raw)
	if err != nil {
		return err
	}
	// The room token key file is read at start (loadBroker), so check it the same way here.
	if _, err := loadRoomTokenSecrets(c); err != nil {
		return err
	}
	return checkFreshMeasurementsSealed(c)
}

// fields is a JSON object's members, for a field-by-field compare.
func fields(v any) map[string]json.RawMessage {
	raw, _ := json.Marshal(v)
	m := map[string]json.RawMessage{}
	_ = json.Unmarshal(raw, &m)
	return m
}

// changedFields lists the members of a and b that differ, minus skip.
func changedFields(a, b any, skip map[string]bool) []string {
	fa, fb := fields(a), fields(b)
	var out []string
	for k := range fa {
		if !skip[k] && !bytes.Equal(fa[k], fb[k]) {
			out = append(out, k)
		}
	}
	for k := range fb {
		if _, ok := fa[k]; !ok && !skip[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func (b *broker) reloadConfig(wantSHA string) (reloadSummary, error) {
	// Lists are [] when empty, never null: readers index them.
	sum := reloadSummary{GuestsAdded: []string{}, GuestKeysChanged: []string{}, GuestLimitsChanged: []string{},
		HotelsAdded: []string{}, HotelsDrainChanged: []string{}, HotelsDiskLineChanged: []string{}, HotelsPullChanged: []string{},
		HotelsRefillChanged: []string{}, HotelsMemQuotaChanged: []string{}, HotelsDiskTierChanged: []string{}, HotelsDiskDeclaredChanged: []string{},
		HotelsGuardKeyChanged: []string{}}
	if raw, err := hex.DecodeString(wantSHA); err != nil || len(raw) != sha256.Size {
		return sum, &reloadErr{400, "invalid_sha256", "sha256 must be the hex SHA-256 of the config file"}
	}
	b.hotelsMutationMu.Lock() // one reload at a time, and none during a join, PATCH or leave
	defer b.hotelsMutationMu.Unlock()
	if b.selfServe != nil { // no self-serve PUT or DELETE while the key index is rebuilt (self_serve.go)
		b.selfServe.mu.Lock()
		defer b.selfServe.mu.Unlock()
	}
	if b.dedications != nil { // no dedication POST or DELETE while the key index is rebuilt (dedications.go)
		b.dedications.mu.Lock()
		defer b.dedications.mu.Unlock()
	}
	raw, err := os.ReadFile(b.cfgPath)
	if err != nil {
		return sum, &reloadErr{500, "config_unreadable", "cannot read the config file"}
	}
	if sha(string(raw)) != wantSHA {
		return sum, &reloadErr{409, "config_changed", "the config file's sha256 is not the one asked; read it again"}
	}
	sum.SHA256 = wantSHA
	nc, newHotels, newGuests, _, err := parseConfigFile(raw)
	if err != nil {
		return sum, &reloadErr{400, "invalid_config", err.Error()}
	}
	old := b.fileCfg.Load()
	if old == nil {
		return sum, &reloadErr{500, "no_baseline", "the broker has no applied config to compare with"}
	}

	// 1. Refuse anything outside the reloadable set.
	var restart []string
	for _, k := range changedFields(*old, nc, configReloadable) {
		restart = append(restart, k)
	}
	oldHotels := map[string]hotelConfig{}
	for _, hc := range old.Hotels {
		oldHotels[hc.ID] = hc
	}
	newHotelCfg := map[string]bool{}
	for _, hc := range nc.Hotels {
		newHotelCfg[hc.ID] = true
		if o, ok := oldHotels[hc.ID]; ok {
			for _, f := range changedFields(o, hc, map[string]bool{"drain": true, "disk_admit_used_pct": true, "hippius_admit_used_pct": true,
				"pull_outside_slot": true, "refill_images": true, "refill_stop_used_pct": true, "mem_quota_admit": true, "mem_limit_reserve_gib": true,
				"pool_stop_used_pct": true, "pool_release_used_pct": true, "disk_warn_used_pct": true, "ready_rooms_cap": true, "disk_tier_alerts": true,
				"pool_slot_share": true, "pool_mem_share": true, "pool_keep_free_mem_gib": true,
				"disk_declared_admit": true, "guard_key_sha256": true, "auto_slots": true}) {
				restart = append(restart, "hotels["+hc.ID+"]."+f)
			}
		}
	}
	for id := range oldHotels {
		if !newHotelCfg[id] {
			restart = append(restart, "hotels["+id+"] removed")
		}
	}
	oldGuests := map[string]guestConfig{}
	for _, gc := range old.Guests {
		oldGuests[gc.ID] = gc
	}
	for _, gc := range nc.Guests {
		if o, ok := oldGuests[gc.ID]; ok {
			for _, f := range changedFields(o, gc, guestLimitFields) {
				restart = append(restart, "guests["+gc.ID+"]."+f)
			}
		}
	}
	for id := range oldGuests {
		if newGuests[id] == nil {
			restart = append(restart, "guests["+id+"] removed")
		}
	}
	if len(restart) > 0 {
		sort.Strings(restart)
		return sum, &reloadErr{409, "needs_restart", "these changes need a restart; nothing was applied: " + strings.Join(restart, ", ")}
	}

	// 2. Checks against the live broker, before anything applies.
	var added []*hotel
	for _, h := range newHotels {
		if _, ok := oldHotels[h.cfg.ID]; ok {
			continue
		}
		if b.hotelByID(h.cfg.ID) != nil {
			return sum, &reloadErr{409, "hotel_exists", "hotel " + h.cfg.ID + " is already in the broker (joined at runtime); nothing was applied"}
		}
		added = append(added, h)
	}
	b.mu.Lock()
	for id := range newGuests {
		if _, inOld := oldGuests[id]; !inOld && b.guests[id] != nil {
			b.mu.Unlock()
			what := "already exists in the broker"
			if b.guests[id].selfServe {
				what = "is a self-serve guest (self_serve.go)"
			}
			if b.guests[id].dedicated {
				what = "is the guest of a hotel dedication (dedications.go)"
			}
			return sum, &reloadErr{409, "guest_exists", "guest " + id + " " + what + "; nothing was applied"}
		}
	}
	selfKeys := b.selfServeKeysLocked()
	for k, g := range b.dedicationKeysLocked() {
		selfKeys[k] = g // kept like self-serve keys: not in the file (dedications.go)
	}
	for _, gc := range nc.Guests {
		for _, k := range []string{gc.KeySHA256, gc.NextKeySHA256, gc.ViewTokenSHA256} {
			if g := selfKeys[strings.ToLower(k)]; k != "" && g != nil {
				b.mu.Unlock()
				return sum, &reloadErr{409, "key_in_use", "guest " + gc.ID + ": a key hash is the key of runtime guest " + g.cfg.ID + " (self-serve or dedication)" + "; nothing was applied"}
			}
		}
	}
	// The new key index: every hash of the new file, each on the guest that
	// is live (an existing guest keeps its state: counters, pending creates).
	keys := map[string]*guestState{}
	live := func(id string) *guestState {
		if g := b.guests[id]; g != nil {
			return g
		}
		return newGuests[id]
	}
	for _, gc := range nc.Guests {
		for _, k := range []string{gc.KeySHA256, gc.NextKeySHA256} {
			if k != "" {
				keys[strings.ToLower(k)] = live(gc.ID)
			}
		}
	}
	for k, g := range b.currentKeysLocked() {
		if g.cfg.ID == poolGuestID {
			keys[k] = g // not in the file
		}
	}
	for k, g := range selfKeys {
		keys[k] = g // not in the file either (self_serve.go)
	}

	// 3. Apply, all under b.mu: a create sees the old config or the new one.
	b.guestsMu.Lock()
	for _, gc := range nc.Guests {
		o, inOld := oldGuests[gc.ID]
		if !inOld {
			b.guests[gc.ID] = newGuests[gc.ID]
			sum.GuestsAdded = append(sum.GuestsAdded, gc.ID)
			continue
		}
		if !strings.EqualFold(o.KeySHA256, gc.KeySHA256) || !strings.EqualFold(o.NextKeySHA256, gc.NextKeySHA256) {
			sum.GuestKeysChanged = append(sum.GuestKeysChanged, gc.ID)
		}
		if applyGuestLimits(b.guests[gc.ID], o.guestLimits, gc.guestLimits) {
			sum.GuestLimitsChanged = append(sum.GuestLimitsChanged, gc.ID)
		}
	}
	b.guestsMu.Unlock()
	b.keys.Store(&keys)

	nl := &admissionLists{nc.SealedMeasurements, nc.SealedHostData, nc.MinerHotkeyCaps, nc.MinerMaxHotels}
	ol := b.admLists()
	for _, m := range nl.measurements {
		if !inFold(ol.measurements, m) {
			sum.MeasurementsAdded++
		}
	}
	for _, m := range ol.measurements {
		if !inFold(nl.measurements, m) {
			sum.MeasurementsGone++
		}
	}
	sum.HostDataChanged = !slices.Equal(ol.hostData, nl.hostData)
	sum.MinerCapsChanged = ol.maxHotels != nl.maxHotels || !reflect.DeepEqual(ol.hotkeyCaps, nl.hotkeyCaps)
	if sum.MeasurementsAdded+sum.MeasurementsGone > 0 || sum.HostDataChanged || sum.MinerCapsChanged {
		b.adml.Store(nl)
		b.admissionListsChangedLocked(sum.MeasurementsGone > 0)
	}

	drainKept := false
	for _, hc := range nc.Hotels {
		o, ok := oldHotels[hc.ID]
		if !ok || o.Drain == hc.Drain {
			continue // only a drain the file changed applies; a PATCHed drain stays
		}
		h := b.hotelByID(hc.ID)
		if h == nil || h.runtime {
			continue
		}
		// A drain the file changed anchors no reclaim (lend.go). The cleared
		// anchor must be on disk before the hotel can reopen: a stale one
		// would anchor a later drain. If it cannot be written, the hotel
		// stays as it is (drained, anchored) and the file's value is kept as
		// the saved drain, as after a PATCH; PATCH the drain to change it.
		h.cfgMu.Lock()
		old := h.cfg.DrainLaunchID
		h.cfg.DrainLaunchID = ""
		h.cfgMu.Unlock()
		if old != "" {
			if err := b.saveConfigLendsLocked(); err != nil {
				h.cfgMu.Lock()
				h.cfg.DrainLaunchID = old
				keep := h.cfg.Drain
				h.cfgMu.Unlock()
				log.Printf("config reload: hotel %s: drain_launch_id not cleared (%v); the hotel keeps drain=%v until a PATCH changes it", hc.ID, err, keep)
				h.fileDrain = hc.Drain
				b.noteConfigDrainLocked(h)
				drainKept = true
				continue
			}
		}
		h.cfgMu.Lock()
		h.cfg.Drain = hc.Drain
		h.cfgMu.Unlock()
		h.fileDrain = hc.Drain
		delete(b.drains, hc.ID) // the file wins over a saved PATCH
		sum.HotelsDrainChanged = append(sum.HotelsDrainChanged, hc.ID)
	}
	var drainsSnap map[string]drainRecord
	if len(sum.HotelsDrainChanged) > 0 || drainKept {
		drainsSnap = b.snapshotConfigDrainsLocked()
	}

	// disk_admit_used_pct: swap the pointer, never write through it. Readers
	// (diskFits, the capacity docs, prefetchDiskFull) hold b.mu, which this
	// block holds; the h.cfg copies in hotels.go read under h.cfgMu, so the
	// write takes it too (the same pair lend.go and the reservation writers take).
	for _, hc := range nc.Hotels {
		o, ok := oldHotels[hc.ID]
		if !ok || (diskLineEqual(o.DiskAdmitUsedPct, hc.DiskAdmitUsedPct) && diskLineEqual(o.HippiusAdmitUsedPct, hc.HippiusAdmitUsedPct)) {
			continue
		}
		h := b.hotelByID(hc.ID)
		if h == nil || h.runtime {
			continue
		}
		h.cfgMu.Lock()
		h.cfg.DiskAdmitUsedPct = copyDiskLine(hc.DiskAdmitUsedPct)
		h.cfg.HippiusAdmitUsedPct = copyDiskLine(hc.HippiusAdmitUsedPct)
		h.cfgMu.Unlock()
		sum.HotelsDiskLineChanged = append(sum.HotelsDiskLineChanged, hc.ID)
	}
	// pull_outside_slot: read by createPullFor under h.cfgMu. Pulls already
	// running finish; marks stay and only matter while it is on.
	for _, hc := range nc.Hotels {
		o, ok := oldHotels[hc.ID]
		if !ok || o.PullOutsideSlot == hc.PullOutsideSlot {
			continue
		}
		h := b.hotelByID(hc.ID)
		if h == nil || h.runtime {
			continue
		}
		h.cfgMu.Lock()
		h.cfg.PullOutsideSlot = hc.PullOutsideSlot
		h.cfgMu.Unlock()
		sum.HotelsPullChanged = append(sum.HotelsPullChanged, hc.ID)
	}
	// refill_images, refill_stop_used_pct: read under h.cfgMu or b.mu
	// (refill.go). A refill already running keeps its list; the saved lists
	// follow the switch at the next save.
	for _, hc := range nc.Hotels {
		o, ok := oldHotels[hc.ID]
		if !ok || (o.RefillImages == hc.RefillImages && diskLineEqual(o.RefillStopUsedPct, hc.RefillStopUsedPct)) {
			continue
		}
		h := b.hotelByID(hc.ID)
		if h == nil || h.runtime {
			continue
		}
		h.cfgMu.Lock()
		h.cfg.RefillImages = hc.RefillImages
		h.cfg.RefillStopUsedPct = copyDiskLine(hc.RefillStopUsedPct)
		h.cfgMu.Unlock()
		b.refill.dirty.Store(true)
		sum.HotelsRefillChanged = append(sum.HotelsRefillChanged, hc.ID)
	}
	// pool_stop_used_pct, pool_release_used_pct, ready_rooms_cap,
	// disk_tier_alerts, disk_warn_used_pct (disk_tiers.go), plus pool_slot_share,
	// pool_mem_share, pool_keep_free_mem_gib (pool.go): read by the pool under
	// b.mu, which this block holds. The pool's next step follows.
	for _, hc := range nc.Hotels {
		o, ok := oldHotels[hc.ID]
		if !ok || (diskLineEqual(o.PoolStopUsedPct, hc.PoolStopUsedPct) && diskLineEqual(o.PoolReleaseUsedPct, hc.PoolReleaseUsedPct) &&
			diskLineEqual(o.DiskWarnUsedPct, hc.DiskWarnUsedPct) &&
			maps.Equal(o.ReadyRoomsCap, hc.ReadyRoomsCap) && o.DiskTierAlerts == hc.DiskTierAlerts &&
			diskLineEqual(o.PoolSlotShare, hc.PoolSlotShare) && diskLineEqual(o.PoolMemShare, hc.PoolMemShare) &&
			diskLineEqual(o.PoolKeepFreeMemGiB, hc.PoolKeepFreeMemGiB)) {
			continue
		}
		h := b.hotelByID(hc.ID)
		if h == nil || h.runtime {
			continue
		}
		h.cfgMu.Lock()
		h.cfg.PoolStopUsedPct = copyDiskLine(hc.PoolStopUsedPct)
		h.cfg.PoolReleaseUsedPct = copyDiskLine(hc.PoolReleaseUsedPct)
		h.cfg.DiskWarnUsedPct = copyDiskLine(hc.DiskWarnUsedPct)
		h.cfg.ReadyRoomsCap = maps.Clone(hc.ReadyRoomsCap)
		h.cfg.DiskTierAlerts = hc.DiskTierAlerts
		h.cfg.PoolSlotShare = copyDiskLine(hc.PoolSlotShare)
		h.cfg.PoolMemShare = copyDiskLine(hc.PoolMemShare)
		h.cfg.PoolKeepFreeMemGiB = copyDiskLine(hc.PoolKeepFreeMemGiB)
		h.cfgMu.Unlock()
		if !hc.DiskTierAlerts {
			h.diskTiers.poolStopped = false
			h.diskTiers.createStopped = false
		}
		if hc.DiskWarnUsedPct == nil {
			h.diskTiers.warned = false
		}
		sum.HotelsDiskTierChanged = append(sum.HotelsDiskTierChanged, hc.ID)
	}
	// mem_quota_admit: read by the placer and the capacity reads under b.mu,
	// which this block holds; h.cfgMu for the h.cfg copies in hotels.go.
	for _, hc := range nc.Hotels {
		o, ok := oldHotels[hc.ID]
		if !ok || o.MemQuotaAdmit == hc.MemQuotaAdmit {
			continue
		}
		h := b.hotelByID(hc.ID)
		if h == nil || h.runtime {
			continue
		}
		h.cfgMu.Lock()
		h.cfg.MemQuotaAdmit = hc.MemQuotaAdmit
		h.cfgMu.Unlock()
		sum.HotelsMemQuotaChanged = append(sum.HotelsMemQuotaChanged, hc.ID)
	}
	// auto_slots: mode/factor for shadow or enforce (auto_slots.go).
	// Precedence matches startup: if settings_store is enabled, a stored PATCH
	// row wins over the config file, and a corrupt store fails closed to off.
	for _, hc := range nc.Hotels {
		o, ok := oldHotels[hc.ID]
		if !ok || reflect.DeepEqual(o.AutoSlots, hc.AutoSlots) {
			continue
		}
		h := b.hotelByID(hc.ID)
		if h == nil || h.runtime {
			continue
		}
		h.fileAutoSlots = cloneAutoSlots(hc.AutoSlots)
		if b.settingsStoreCorrupt() {
			h.cfgMu.Lock()
			h.cfg.AutoSlots = &autoSlotsConfig{Mode: autoSlotsModeOff}
			h.cfgMu.Unlock()
			sum.HotelsMemQuotaChanged = append(sum.HotelsMemQuotaChanged, hc.ID)
			continue
		}
		if b.settingsHasAutoSlotsPatch(hc.ID) {
			continue
		}
		h.cfgMu.Lock()
		h.cfg.AutoSlots = cloneAutoSlots(hc.AutoSlots)
		h.cfgMu.Unlock()
		sum.HotelsMemQuotaChanged = append(sum.HotelsMemQuotaChanged, hc.ID)
	}
	// mem_limit_reserve_gib: read under b.mu like mem_quota_admit.
	// Stored PATCH rows win over config file on reload, matching startup.
	for _, hc := range nc.Hotels {
		o, ok := oldHotels[hc.ID]
		if !ok || sameReserve(o.MemLimitReserveGiB, hc.MemLimitReserveGiB) {
			continue
		}
		h := b.hotelByID(hc.ID)
		if h == nil || h.runtime {
			continue
		}
		h.fileMemLimitReserveGiB = copyDiskLine(hc.MemLimitReserveGiB)
		if b.settingsHasReservePatch(hc.ID) {
			continue
		}
		h.cfgMu.Lock()
		h.cfg.MemLimitReserveGiB = copyDiskLine(hc.MemLimitReserveGiB)
		h.cfgMu.Unlock()
		sum.HotelsMemQuotaChanged = append(sum.HotelsMemQuotaChanged, hc.ID)
	}
	// disk_declared_admit (AB#1185): read by diskFits under b.mu, which this
	// block holds. Creates in flight hold their declared disk whether it is on
	// or off (holdCreate), so a switch never unbalances a hold.
	for _, hc := range nc.Hotels {
		o, ok := oldHotels[hc.ID]
		if !ok || o.DiskDeclaredAdmit == hc.DiskDeclaredAdmit {
			continue
		}
		h := b.hotelByID(hc.ID)
		if h == nil || h.runtime {
			continue
		}
		h.cfgMu.Lock()
		h.cfg.DiskDeclaredAdmit = hc.DiskDeclaredAdmit
		h.cfgMu.Unlock()
		sum.HotelsDiskDeclaredChanged = append(sum.HotelsDiskDeclaredChanged, hc.ID)
	}
	// guard_key_sha256: host restart-check key (restart_guard.go). Read under
	// h.cfgMu by isHotelGuardKey; empty disables the host key.
	for _, hc := range nc.Hotels {
		o, ok := oldHotels[hc.ID]
		if !ok || strings.EqualFold(strings.TrimSpace(o.GuardKeySHA256), strings.TrimSpace(hc.GuardKeySHA256)) {
			continue
		}
		h := b.hotelByID(hc.ID)
		if h == nil || h.runtime {
			continue
		}
		h.cfgMu.Lock()
		h.cfg.GuardKeySHA256 = strings.ToLower(strings.TrimSpace(hc.GuardKeySHA256))
		h.cfgMu.Unlock()
		sum.HotelsGuardKeyChanged = append(sum.HotelsGuardKeyChanged, hc.ID)
	}
	// placement_mem_strategy (AB#1185): swapped, never written into b.cfg,
	// which other readers copy without b.mu (like adml).
	if old.PlacementMemStrategy != nc.PlacementMemStrategy {
		s := nc.PlacementMemStrategy
		b.memStrategy.Store(&s)
		sum.MemStrategyChanged = true
	}
	// placement_weight_mode / placement_lent_weight (placement_fair_share.go):
	// swapped atomically like memStrategy.
	if old.PlacementWeightMode != nc.PlacementWeightMode || !sameLentWeight(old.PlacementLentWeight, nc.PlacementLentWeight) {
		v := fairShareSettingsOf(nc)
		b.fairShareCfg.Store(&v)
		sum.PlacementFairShareChanged = true
	}
	// snapshot_hold (snapshot_hold.go): swapped the same way.
	if !reflect.DeepEqual(old.SnapshotHold, nc.SnapshotHold) {
		v := nc.SnapshotHold.resolve()
		b.snapHold.Store(&v)
		sum.SnapshotHoldChanged = true
	}
	// create_hold (create_hold.go): swapped like snapshot_hold.
	if !reflect.DeepEqual(old.CreateHold, nc.CreateHold) {
		v := nc.CreateHold.resolve()
		b.createHold.Store(&v)
		b.signalRoomFreedLocked()
		sum.CreateHoldChanged = true
	}
	// Strict admission (strict_admission.go): swapped like memStrategy. Every
	// gated hotel is asked again at once; passes stand until that check.
	if strictChanged(*old, nc) {
		b.strictCfg.Store(strictSettingsOf(nc))
		sum.StrictChanged = true
		b.admissionListsChangedLocked(false)
		log.Printf("config reload: strict_signed_measurements is now %s", b.strict().mode)
		noteStrictWithoutList(b.strict().mode, b.cfg.SignedMeasurementsURL)
	}
	reservationsChanged := false
	for _, h := range added {
		h.roomsUnchecked = true // a reserved hotel waits for its first room list (lend.go)
		h.fileDrain = h.cfg.Drain
		// A hotel back in the file keeps its saved reservation while the
		// file still says what it said then (reservations.go, AB#982).
		if b.applySavedReservationLocked(h) {
			reservationsChanged = true
		}
		if e, ok := b.lendsOnDisk[h.cfg.ID]; ok { // a lent hotel back in the file keeps its lend
			h.cfg.LentFrom, h.cfg.LentReportID, h.cfg.ReservedFor, h.cfg.PinOnly = e.LentFrom, e.LentReportID, "", false
			h.cfg.DrainLaunchID = "" // the hotel left the file: its drain is not known to have held
			delete(b.lendsOnDisk, h.cfg.ID)
		}
	}
	var reservationsSnap map[string]reservationRecord
	if reservationsChanged {
		reservationsSnap = b.snapshotConfigReservationsLocked()
	}
	b.mu.Unlock()
	// Durable writes run outside b.mu while hotelsMutationMu serialises them.
	if drainsSnap != nil {
		if err := b.writeConfigDrains(drainsSnap); err != nil {
			log.Printf("config reload: drains not saved: %v; a restart reads the file's drain", err)
		}
	}
	if reservationsSnap != nil {
		if err := b.writeConfigReservations(reservationsSnap); err != nil {
			log.Printf("config reload: reservations not saved: %v; a restart applies the same file-wins rule", err)
		}
	}
	for _, h := range added {
		if err := b.addHotel(h); err != nil {
			// Checked above under hotelsMutationMu, which every join takes
			// before it adds: this does not happen.
			log.Printf("config reload: hotel %s not added: %v", h.cfg.ID, err)
			continue
		}
		b.startSync(b.loopsContext(), h)
		sum.HotelsAdded = append(sum.HotelsAdded, h.cfg.ID)
	}
	sum.AutopilotAlarmsChanged = len(changedFields(struct {
		A *autopilotAlarmsConfig `json:"a"`
	}{old.AutopilotAlarms}, struct {
		A *autopilotAlarmsConfig `json:"a"`
	}{nc.AutopilotAlarms}, nil)) > 0
	sum.AutopilotRemediateChanged = len(changedFields(struct {
		A *autopilotRemediateConfig `json:"a"`
	}{old.AutopilotRemediate}, struct {
		A *autopilotRemediateConfig `json:"a"`
	}{nc.AutopilotRemediate}, nil)) > 0
	b.fileCfg.Store(&nc)
	for _, l := range [][]string{sum.GuestsAdded, sum.GuestKeysChanged, sum.GuestLimitsChanged, sum.HotelsAdded, sum.HotelsDrainChanged, sum.HotelsDiskLineChanged, sum.HotelsPullChanged, sum.HotelsRefillChanged, sum.HotelsMemQuotaChanged, sum.HotelsDiskTierChanged, sum.HotelsGuardKeyChanged} {
		sort.Strings(l)
	}
	if sum.empty() {
		log.Printf("config reload %s: no change", wantSHA[:12])
	} else {
		log.Printf("config reload %s: guests added %v, keys changed %v, limits changed %v, measurements +%d -%d, host data changed %v, miner caps changed %v, hotels added %v, drains changed %v, disk lines changed %v, pull outside slot changed %v, refill changed %v, mem quota admit changed %v, disk tiers changed %v",
			wantSHA[:12], sum.GuestsAdded, sum.GuestKeysChanged, sum.GuestLimitsChanged, sum.MeasurementsAdded, sum.MeasurementsGone,
			sum.HostDataChanged, sum.MinerCapsChanged, sum.HotelsAdded, sum.HotelsDrainChanged, sum.HotelsDiskLineChanged, sum.HotelsPullChanged, sum.HotelsRefillChanged, sum.HotelsMemQuotaChanged, sum.HotelsDiskTierChanged)
	}
	return sum, nil
}

// currentKeysLocked is the live key index. Caller holds b.mu.
func (b *broker) currentKeysLocked() map[string]*guestState {
	if p := b.keys.Load(); p != nil {
		return *p
	}
	return b.byKey
}

// applyGuestLimits sets on g each limit the file changed from was to now,
// field by field, so a runtime PATCH of another field stays. Caller holds b.mu.
func applyGuestLimits(g *guestState, was, now guestLimits) bool {
	changed := false
	if was.MaxRooms != now.MaxRooms {
		g.limits.MaxRooms, changed = now.MaxRooms, true
	}
	if was.MaxCreatesPerMinute != now.MaxCreatesPerMinute {
		g.limits.MaxCreatesPerMinute, changed = now.MaxCreatesPerMinute, true
	}
	if was.DefaultSealed != now.DefaultSealed {
		g.limits.DefaultSealed, changed = now.DefaultSealed, true
	}
	if !slices.Equal(was.Hotels, now.Hotels) {
		g.limits.Hotels, changed = append([]string(nil), now.Hotels...), true
	}
	if !reflect.DeepEqual(was.Policy, now.Policy) {
		g.limits.Policy, changed = now.Policy, true // never changed in place (guests.go)
	}
	if was.OwnHostsOnly != now.OwnHostsOnly {
		g.limits.OwnHostsOnly, changed = now.OwnHostsOnly, true
	}
	if was.PinMaxGiB != now.PinMaxGiB {
		g.limits.PinMaxGiB, changed = now.PinMaxGiB, true
	}
	if was.NativeIdempotency != now.NativeIdempotency {
		g.limits.NativeIdempotency, changed = now.NativeIdempotency, true
	}
	if was.ClaimNamesSandbox != now.ClaimNamesSandbox {
		g.limits.ClaimNamesSandbox, changed = now.ClaimNamesSandbox, true
	}
	if was.HonestRefusals != now.HonestRefusals {
		g.limits.HonestRefusals, changed = now.HonestRefusals, true
	}
	if !reflect.DeepEqual(was.Yield, now.Yield) {
		g.limits.Yield, changed = now.Yield, true // never changed in place (yield.go copies a rule per create)
	}
	return changed
}

// diskLineEqual compares two disk_admit_used_pct values; nil is "not set".
func diskLineEqual(a, b *float64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// copyDiskLine gives the hotel its own pointer, so nothing it reads is shared
// with the parsed config.
func copyDiskLine(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// admissionListsChangedLocked makes every gated hotel check again now, and
// refuses at once a hotel whose admitted measurement left the list. Other
// passes stand until that check (a few seconds), so a reload that only adds
// never stops a hotel. A check that started before the swap is discarded
// (admGen). Caller holds b.mu.
func (b *broker) admissionListsChangedLocked(narrowed bool) {
	b.admGen.Add(1)
	ms := b.sealedMeasurements()
	for _, h := range b.hotelList() {
		if !b.needsAttestation(h) {
			continue
		}
		h.adm.checkedAt = time.Time{}
		if narrowed && !h.adm.attestedAt.IsZero() && !inFold(ms, h.adm.measurement) {
			h.adm.attestedAt = time.Time{}
			h.adm.reason = "measurement no longer in sealed_measurements (config reload)"
			log.Printf("hotel %s refused: %s", h.cfg.ID, h.adm.reason)
		}
	}
}
