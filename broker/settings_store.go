// One settings store for operator-visible running vs file values (auto-slots plan).
//
// Switch: settings_store true on the broker config (default false). When on,
// GET /v1/broker/settings returns file, stored, running and computed values
// for the auto-slots and slot-related knobs. PATCH /v1/broker/settings writes
// durable rows to state_dir/settings.json (value, source, who, when) and
// applies auto_slots + mem_limit_reserve_gib so they survive a broker restart
// and config reload the same way hotel-max-slots.json does for max_slots.
// Drains/lends stay on their own files; this store owns the Doc3 knobs that
// used to die on restart.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const settingsStoreFile = "settings.json"

// settingsStore is the in-memory + disk record set.
type settingsStore struct {
	mu      sync.Mutex // guards rows and corrupt
	saveMu  sync.Mutex // serializes PATCH validation + disk writes outside b.mu
	enabled bool
	corrupt bool
	path    string
	rows    map[string]settingsRow
}

type settingsRow struct {
	Value  any       `json:"value"`
	Source string    `json:"source"` // "file" | "patch" | "computed"
	Who    string    `json:"who,omitempty"`
	When   time.Time `json:"when,omitempty"`
}

type settingsPatchBody struct {
	Hotels map[string]settingsHotelPatch `json:"hotels"`
}

type settingsHotelPatch struct {
	AutoSlots          *autoSlotsConfig `json:"auto_slots,omitempty"`
	MemLimitReserveGiB *float64         `json:"mem_limit_reserve_gib,omitempty"`
}

func cloneAutoSlots(a *autoSlotsConfig) *autoSlotsConfig {
	if a == nil {
		return nil
	}
	cp := *a
	if a.LimitFactor != nil {
		f := *a.LimitFactor
		cp.LimitFactor = &f
	}
	return &cp
}

func (b *broker) initSettingsStore() {
	on := b.cfg.SettingsStore
	s := &settingsStore{enabled: on, rows: map[string]settingsRow{}}
	for _, h := range b.hotelList() {
		if h.runtime {
			continue
		}
		h.fileAutoSlots = cloneAutoSlots(h.cfg.AutoSlots)
		h.fileMemLimitReserveGiB = copyDiskLine(h.cfg.MemLimitReserveGiB)
	}
	if b.cfg.StateDir != "" {
		s.path = filepath.Join(b.cfg.StateDir, settingsStoreFile)
		if raw, err := os.ReadFile(s.path); err == nil {
			if err := json.Unmarshal(raw, &s.rows); err != nil {
				aside := s.path + ".corrupt-" + time.Now().UTC().Format("20060102T150405Z")
				_ = os.WriteFile(aside, raw, 0o600)
				log.Printf("settings store: %s unreadable (%v); kept aside at %s; failing auto_slots closed (off)", settingsStoreFile, err, aside)
				s.rows = map[string]settingsRow{}
				s.corrupt = true
			}
		}
	}
	b.settings = s
	if on {
		if s.corrupt {
			// Fail closed: never silently revert a patched-off hotel back to
			// file config enforce after settings.json corruption.
			for _, h := range b.hotelList() {
				if h.runtime {
					continue
				}
				h.cfgMu.Lock()
				h.cfg.AutoSlots = &autoSlotsConfig{Mode: autoSlotsModeOff}
				h.cfgMu.Unlock()
			}
			return
		}
		b.applyStoredSettingsLocked()
	}
}

func (b *broker) settingsStoreCorrupt() bool {
	if b.settings == nil || !b.settings.enabled {
		return false
	}
	b.settings.mu.Lock()
	defer b.settings.mu.Unlock()
	return b.settings.corrupt
}

func (b *broker) settingsHasAutoSlotsPatch(hotelID string) bool {
	if b.settings == nil || !b.settings.enabled {
		return false
	}
	b.settings.mu.Lock()
	defer b.settings.mu.Unlock()
	if row, ok := b.settings.rows["hotels."+hotelID+".auto_slots.mode"]; ok && row.Source == "patch" {
		return true
	}
	if row, ok := b.settings.rows["hotels."+hotelID+".auto_slots.limit_factor"]; ok && row.Source == "patch" {
		return true
	}
	return false
}

func (b *broker) settingsHasReservePatch(hotelID string) bool {
	if b.settings == nil || !b.settings.enabled {
		return false
	}
	b.settings.mu.Lock()
	defer b.settings.mu.Unlock()
	row, ok := b.settings.rows["hotels."+hotelID+".mem_limit_reserve_gib"]
	return ok && row.Source == "patch"
}

// applyStoredSettingsLocked reapplies patch rows onto config hotels after load.
// Caller may hold no lock at init; hotels are already built.
func (b *broker) applyStoredSettingsLocked() {
	if b.settings == nil || !b.settings.enabled {
		return
	}
	b.settings.mu.Lock()
	rows := map[string]settingsRow{}
	for k, v := range b.settings.rows {
		rows[k] = v
	}
	b.settings.mu.Unlock()

	for _, h := range b.hotelList() {
		if h.runtime {
			continue
		}
		keyMode := "hotels." + h.cfg.ID + ".auto_slots.mode"
		keyFactor := "hotels." + h.cfg.ID + ".auto_slots.limit_factor"
		keyReserve := "hotels." + h.cfg.ID + ".mem_limit_reserve_gib"
		var mode string
		var factor *float64
		changed := false
		if row, ok := rows[keyMode]; ok && row.Source == "patch" {
			if s, ok := row.Value.(string); ok {
				mode = s
				changed = true
			}
		}
		if row, ok := rows[keyFactor]; ok && row.Source == "patch" {
			switch v := row.Value.(type) {
			case float64:
				f := v
				factor = &f
				changed = true
			case json.Number:
				if f, err := v.Float64(); err == nil {
					factor = &f
					changed = true
				}
			}
		}
		if changed {
			// A stored PATCH replaces the whole auto_slots block, as the PATCH did at
			// runtime and as reload does: no factor row means the default factor, not
			// the config file's (else the factor flips across restart and reload).
			cfg := &autoSlotsConfig{}
			if mode != "" {
				cfg.Mode = mode
			}
			if factor != nil {
				cfg.LimitFactor = factor
			}
			if err := checkAutoSlotsConfig(hotelConfig{AutoSlots: cfg}); err != nil {
				log.Printf("settings store: hotel %s auto_slots row dropped: %v", h.cfg.ID, err)
			} else {
				h.cfgMu.Lock()
				h.cfg.AutoSlots = cfg
				h.cfgMu.Unlock()
				log.Printf("hotel %s: auto_slots kept from %s", h.cfg.ID, settingsStoreFile)
			}
		}
		if row, ok := rows[keyReserve]; ok && row.Source == "patch" {
			var reserve *float64
			switch v := row.Value.(type) {
			case float64:
				f := v
				reserve = &f
			case json.Number:
				if f, err := v.Float64(); err == nil {
					reserve = &f
				}
			case nil:
				reserve = nil
			}
			hc := hotelConfig{MemLimitReserveGiB: reserve, RAMGiB: h.cfg.RAMGiB}
			if err := checkMemLimitReserve(hc); err != nil {
				log.Printf("settings store: hotel %s mem_limit_reserve_gib row dropped: %v", h.cfg.ID, err)
			} else {
				h.cfgMu.Lock()
				h.cfg.MemLimitReserveGiB = reserve
				h.cfgMu.Unlock()
				log.Printf("hotel %s: mem_limit_reserve_gib kept from %s", h.cfg.ID, settingsStoreFile)
			}
		}
	}
}

func persistSettingsRows(path string, rows map[string]settingsRow) error {
	if path == "" {
		return errors.New("no settings store path")
	}
	raw, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileDurable(path, raw)
}

func (b *broker) handleBrokerSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		b.handleBrokerSettingsGET(w, r)
	case "PATCH":
		b.handleBrokerSettingsPATCH(w, r)
	default:
		writeErr(w, 405, "method_not_allowed", "GET or PATCH")
	}
}

func (b *broker) handleBrokerSettingsGET(w http.ResponseWriter, r *http.Request) {
	if !b.isOperator(r) && !b.isOperatorReader(r) {
		writeErr(w, 401, "unauthorized", "operator key required")
		return
	}
	if b.settings == nil || !b.settings.enabled {
		writeJSON(w, 200, map[string]any{"settings_store": false, "hotels": map[string]any{}})
		return
	}
	b.mu.Lock()
	b.settings.mu.Lock()
	corrupt := b.settings.corrupt
	rows := map[string]settingsRow{}
	for k, v := range b.settings.rows {
		rows[k] = v
	}
	b.settings.mu.Unlock()
	hotels := map[string]any{}
	for _, h := range b.hotelList() {
		fileMode, fileFactor := "off", autoSlotsDefaultFactor
		if h.fileAutoSlots != nil {
			fileMode = h.fileAutoSlots.mode()
			fileFactor = h.fileAutoSlots.factor()
		}
		stored := map[string]any{}
		if row, ok := rows["hotels."+h.cfg.ID+".auto_slots.mode"]; ok {
			stored["auto_slots.mode"] = row
		}
		if row, ok := rows["hotels."+h.cfg.ID+".auto_slots.limit_factor"]; ok {
			stored["auto_slots.limit_factor"] = row
		}
		if row, ok := rows["hotels."+h.cfg.ID+".mem_limit_reserve_gib"]; ok {
			stored["mem_limit_reserve_gib"] = row
		}
		hotels[h.cfg.ID] = map[string]any{
			"auto_slots": map[string]any{
				"file":     map[string]any{"mode": fileMode, "limit_factor": fileFactor},
				"running":  map[string]any{"mode": h.cfg.AutoSlots.mode(), "limit_factor": h.cfg.AutoSlots.factor()},
				"computed": h.autoSlots,
			},
			"max_slots": map[string]any{
				"file":    h.fileMaxSlots,
				"running": h.cfg.MaxSlots,
				"slots":   h.slots,
			},
			"mem_limit_reserve_gib":      h.cfg.MemLimitReserveGiB,
			"file_mem_limit_reserve_gib": h.fileMemLimitReserveGiB,
			"stored":                     stored,
		}
	}
	b.mu.Unlock()
	writeJSON(w, 200, map[string]any{
		"settings_store": true,
		"corrupt":        corrupt,
		"observed_at":    time.Now().UTC().Format(time.RFC3339Nano),
		"hotels":         hotels,
	})
}

func (b *broker) handleBrokerSettingsPATCH(w http.ResponseWriter, r *http.Request) {
	if !b.isOperator(r) {
		writeErr(w, 401, "unauthorized", "operator key required")
		return
	}
	if b.settings == nil || !b.settings.enabled {
		writeErr(w, 503, "settings_store_off", "settings_store is false on this broker")
		return
	}
	var body settingsPatchBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Hotels == nil {
		writeErr(w, 400, "invalid_body", "hotels object required")
		return
	}
	if len(body.Hotels) == 0 {
		writeErr(w, 400, "empty_patch", "hotels object must contain at least one hotel")
		return
	}
	who := "operator"
	now := time.Now().UTC()

	// Serialize PATCHes outside b.mu so disk marshalling and fsync never block
	// placement or health polling.
	b.settings.saveMu.Lock()
	defer b.settings.saveMu.Unlock()

	type validatedChange struct {
		h             *hotel
		autoSlots     *autoSlotsConfig
		hasAutoSlots  bool
		reserve       *float64
		hasReserve    bool
		responseEntry map[string]any
	}

	// Phase 1: validate EVERY hotel and build candidate rows under b.mu with
	// zero mutations. Any error leaves running state and settings.json untouched.
	b.mu.Lock()
	b.settings.mu.Lock()
	if b.settings.corrupt {
		b.settings.mu.Unlock()
		b.mu.Unlock()
		writeErr(w, 503, "settings_corrupt", "settings.json was corrupt at startup; repair or remove it and restart before patching")
		return
	}
	nextRows := map[string]settingsRow{}
	for k, v := range b.settings.rows {
		nextRows[k] = v
	}
	path := b.settings.path
	b.settings.mu.Unlock()

	changes := make([]validatedChange, 0, len(body.Hotels))
	applied := map[string]any{}
	for id, patch := range body.Hotels {
		h := b.hotelByID(id)
		if h == nil {
			b.mu.Unlock()
			writeErr(w, 404, "hotel_not_found", "unknown hotel "+id)
			return
		}
		if h.runtime {
			b.mu.Unlock()
			writeErr(w, 400, "runtime_hotel", "settings store PATCH is for config hotels; use hotel PATCH for joined miners")
			return
		}
		chg := validatedChange{h: h, responseEntry: map[string]any{}}
		if patch.AutoSlots != nil {
			if err := checkAutoSlotsConfig(hotelConfig{AutoSlots: patch.AutoSlots}); err != nil {
				b.mu.Unlock()
				writeErr(w, 400, "invalid_auto_slots", err.Error())
				return
			}
			cfg := cloneAutoSlots(patch.AutoSlots)
			chg.autoSlots = cfg
			chg.hasAutoSlots = true
			nextRows["hotels."+id+".auto_slots.mode"] = settingsRow{
				Value: cfg.mode(), Source: "patch", Who: who, When: now,
			}
			if cfg.LimitFactor != nil {
				nextRows["hotels."+id+".auto_slots.limit_factor"] = settingsRow{
					Value: *cfg.LimitFactor, Source: "patch", Who: who, When: now,
				}
			} else {
				delete(nextRows, "hotels."+id+".auto_slots.limit_factor")
			}
			chg.responseEntry["auto_slots"] = map[string]any{"mode": cfg.mode(), "limit_factor": cfg.factor()}
		}
		if patch.MemLimitReserveGiB != nil {
			hc := hotelConfig{MemLimitReserveGiB: patch.MemLimitReserveGiB, RAMGiB: h.cfg.RAMGiB}
			if err := checkMemLimitReserve(hc); err != nil {
				b.mu.Unlock()
				writeErr(w, 400, "invalid_mem_limit_reserve", err.Error())
				return
			}
			res := *patch.MemLimitReserveGiB
			chg.reserve = &res
			chg.hasReserve = true
			nextRows["hotels."+id+".mem_limit_reserve_gib"] = settingsRow{
				Value: res, Source: "patch", Who: who, When: now,
			}
			chg.responseEntry["mem_limit_reserve_gib"] = res
		}
		if len(chg.responseEntry) == 0 {
			b.mu.Unlock()
			writeErr(w, 400, "empty_patch", "hotel "+id+" patch needs auto_slots and/or mem_limit_reserve_gib")
			return
		}
		changes = append(changes, chg)
		applied[id] = chg.responseEntry
	}
	b.mu.Unlock()

	// Phase 2: marshal and durably write settings.json OUTSIDE b.mu before
	// mutating live hotel configs. If persistence fails, nothing was mutated.
	if err := persistSettingsRows(path, nextRows); err != nil {
		writeErr(w, 503, "settings_not_saved", fmt.Sprintf("could not write %s: %v", settingsStoreFile, err))
		return
	}

	// Phase 3: commit all validated changes atomically under b.mu.
	b.mu.Lock()
	b.settings.mu.Lock()
	b.settings.rows = nextRows
	b.settings.mu.Unlock()
	for _, chg := range changes {
		chg.h.cfgMu.Lock()
		if chg.hasAutoSlots {
			chg.h.cfg.AutoSlots = chg.autoSlots
		}
		if chg.hasReserve {
			chg.h.cfg.MemLimitReserveGiB = chg.reserve
		}
		chg.h.cfgMu.Unlock()
	}
	b.mu.Unlock()

	writeJSON(w, 200, map[string]any{
		"settings_store": true,
		"applied":        applied,
		"saved_at":       now.Format(time.RFC3339Nano),
	})
}
