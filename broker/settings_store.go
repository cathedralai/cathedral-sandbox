// One settings store for operator-visible running vs file values (auto-slots plan).
//
// Switch: settings_store true on the broker config (default false). When on,
// GET /v1/broker/settings returns file, stored, running and computed values
// for the auto-slots and slot-related knobs. Persistence of PATCH values that
// today die on restart (beyond max_slots) lands in a follow-up; this file is
// the read surface and the durable JSON scaffold.
package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const settingsStoreFile = "settings.json"

// settingsStore is the in-memory + disk record set.
type settingsStore struct {
	mu      sync.Mutex
	enabled bool
	path    string
	rows    map[string]settingsRow
}

type settingsRow struct {
	Value  any       `json:"value"`
	Source string    `json:"source"` // "file" | "patch" | "computed"
	Who    string    `json:"who,omitempty"`
	When   time.Time `json:"when,omitempty"`
}

func (b *broker) initSettingsStore() {
	on := b.cfg.SettingsStore
	s := &settingsStore{enabled: on, rows: map[string]settingsRow{}}
	if b.cfg.StateDir != "" {
		s.path = filepath.Join(b.cfg.StateDir, settingsStoreFile)
		if raw, err := os.ReadFile(s.path); err == nil {
			_ = json.Unmarshal(raw, &s.rows)
		}
	}
	b.settings = s
}

func (b *broker) handleBrokerSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" {
		writeErr(w, 405, "method_not_allowed", "GET only")
		return
	}
	if !b.isOperator(r) {
		writeErr(w, 401, "unauthorized", "operator key required")
		return
	}
	if b.settings == nil || !b.settings.enabled {
		writeJSON(w, 200, map[string]any{"settings_store": false, "hotels": map[string]any{}})
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	hotels := map[string]any{}
	for _, h := range b.hotelList() {
		fileMode, fileFactor := "off", autoSlotsDefaultFactor
		if h.cfg.AutoSlots != nil {
			fileMode = h.cfg.AutoSlots.mode()
			fileFactor = h.cfg.AutoSlots.factor()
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
			"mem_limit_reserve_gib": h.cfg.MemLimitReserveGiB,
		}
	}
	writeJSON(w, 200, map[string]any{
		"settings_store": true,
		"observed_at":    time.Now().UTC().Format(time.RFC3339Nano),
		"hotels":         hotels,
	})
}
