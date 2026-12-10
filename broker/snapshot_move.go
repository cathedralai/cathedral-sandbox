// Way 1 operator snapshot evacuation ("move-out" before restart) and restore
// ("bring-back" after restart) across hotels via Hippius + attested reseal.
//
// No snapshot encryption key survives a hotel restart:
//  1. Before restarting hotel A, operator calls:
//     POST /v1/broker/storage/snapshots/move-out
//     {"from_hotel": "A", "to_hotel": "B", "dry_run": false}
//     Hotel A reseals every stored snapshot DEK to hotel B's attested boot key
//     and hotel B imports the encrypted copies from Hippius (wrapping each DEK
//     under hotel B's own live memory key).
//  2. Hotel A restarts cleanly with a fresh boot attestation and fresh keys.
//  3. After hotel A is back up, operator calls:
//     POST /v1/broker/storage/snapshots/bring-back
//     {"from_hotel": "B", "to_hotel": "A", "cleanup_holding": true, "dry_run": false}
//     Live holding hotel B reseals each snapshot DEK to hotel A's new attested
//     boot key, hotel A imports from Hippius, and (when cleanup_holding is true)
//     the temporary holding copy on hotel B is deleted.
//
// Default OFF (evacuate_on: false in snapshot-store.json), operator-key only,
// dry_run defaults to true.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

type snapMoveItem struct {
	SnapshotID   string `json:"snapshot_id"`
	Guest        string `json:"guest"`
	Name         string `json:"name,omitempty"`
	Status       string `json:"status"`
	ElapsedMs    int64  `json:"elapsed_ms,omitempty"`
	Error        string `json:"error,omitempty"`
	CleanedUp    bool   `json:"cleaned_up,omitempty"`
	CleanupError string `json:"cleanup_error,omitempty"`
}

func (b *broker) snapshotEvacuateReady(w http.ResponseWriter) (*vmStore, *snapshotStoreState, bool) {
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	ss := st.snap
	if ss == nil || ss.err != nil {
		writeErr(w, 503, "storage_state_not_loaded", snapStoreFile+" did not read at start; fix it and restart the broker")
		return nil, nil, false
	}
	if !ss.evacuateOn {
		writeErr(w, 403, "snapshot_evacuate_disabled", "snapshot move-out and bring-back are disabled (set evacuate_on via POST /v1/broker/storage/snapshots)")
		return nil, nil, false
	}
	if !s.storageLiveLocked() {
		writeErr(w, 503, "storage_unavailable", "Hippius snapshot storage is not configured")
		return nil, nil, false
	}
	if ok, reason := s.storageHealthLocked(); !ok {
		writeErr(w, 503, "storage_unhealthy", "Hippius storage health gate is closed: "+reason)
		return nil, nil, false
	}
	return s, ss, true
}

func (b *broker) validateMoveHotels(w http.ResponseWriter, fromID, toID string) (*hotel, *hotel, bool) {
	fromID = strings.TrimSpace(fromID)
	toID = strings.TrimSpace(toID)
	if !snapStoreHotelRe.MatchString(fromID) || !snapStoreHotelRe.MatchString(toID) {
		writeErr(w, 400, "invalid_request", "from_hotel and to_hotel must be valid hotel ids")
		return nil, nil, false
	}
	if fromID == toID {
		writeErr(w, 400, "invalid_request", "from_hotel and to_hotel must be different hotels")
		return nil, nil, false
	}
	fromH := b.hotelByID(fromID)
	if fromH == nil {
		writeErr(w, 404, "hotel_not_found", "unknown from_hotel "+fromID)
		return nil, nil, false
	}
	toH := b.hotelByID(toID)
	if toH == nil {
		writeErr(w, 404, "hotel_not_found", "unknown to_hotel "+toID)
		return nil, nil, false
	}
	now := time.Now()
	b.mu.Lock()
	fromOK := fromH.ok
	toOK := toH.ok
	toDrain := toH.drain()
	toSilent := toH.listSilent
	toAdmitted := b.admitted(toH, now)
	toFresh := b.freshAttestOK(toH, now)
	b.mu.Unlock()
	if !fromOK {
		writeErr(w, 409, "hotel_unavailable", "from_hotel "+fromID+" is down")
		return nil, nil, false
	}
	if !toOK || toDrain || toSilent || !toAdmitted || !toFresh {
		writeErr(w, 409, "hotel_unavailable", "to_hotel "+toID+" is not up, admitted, and ready for snapshot imports")
		return nil, nil, false
	}
	if roomStorageEgressIP(toH) == "" {
		writeErr(w, 409, "hotel_missing_egress_ip", "to_hotel "+toID+" has no public egress_ip label")
		return nil, nil, false
	}
	return fromH, toH, true
}

func snapshotEntryCopyLocked(e *snapshotStoreLine) *snapshotFallbackEntry {
	wraps := make([]json.RawMessage, len(e.KeyWraps))
	for i, w := range e.KeyWraps {
		wraps[i] = append(json.RawMessage(nil), w...)
	}
	return &snapshotFallbackEntry{
		SnapshotID:  e.SnapshotID,
		SourceHotel: e.SourceHotel,
		HotelSnapID: e.HotelSnapID,
		Guest:       e.Guest,
		Name:        e.Name,
		Bucket:      e.Bucket,
		Prefix:      e.Prefix,
		ManifestSHA: e.ManifestSHA,
		KeyWraps:    wraps,
	}
}

// POST /v1/broker/storage/snapshots/move-out
// Moves every verified off-host snapshot currently on from_hotel onto holding
// hotel to_hotel before from_hotel restarts. dry_run defaults to true.
func (b *broker) storageSnapshotsMoveOut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FromHotel   string   `json:"from_hotel"`
		ToHotel     string   `json:"to_hotel"`
		DryRun      *bool    `json:"dry_run"`
		SkipUnready bool     `json:"skip_unready"`
		SnapshotIDs []string `json:"snapshot_ids"`
	}
	if !readVMBody(w, r, &req, false) {
		return
	}
	s, ss, ok := b.snapshotEvacuateReady(w)
	if !ok {
		return
	}
	fromH, toH, ok := b.validateMoveHotels(w, req.FromHotel, req.ToHotel)
	if !ok {
		return
	}
	dryRun := true
	if req.DryRun != nil {
		dryRun = *req.DryRun
	}
	filter := map[string]bool{}
	for _, id := range req.SnapshotIDs {
		filter[strings.TrimSpace(id)] = true
	}

	// Read live snapshots on from_hotel across all guests; fail closed if any guest read fails.
	liveSnaps, unanswered := b.hotelAllSnapshots(r.Context(), fromH)
	if len(unanswered) > 0 {
		writeJSON(w, 502, map[string]any{
			"error": map[string]any{
				"code":              "hotel_snapshots_unreadable",
				"message":           fmt.Sprintf("could not list all snapshots on %s; unanswered guests: %s", fromH.cfg.ID, strings.Join(unanswered, ", ")),
				"unanswered_guests": unanswered,
			},
		})
		return
	}

	var entries []*snapshotFallbackEntry
	var unready []map[string]any
	now := s.now().Unix()
	s.mu.Lock()
	for _, row := range liveSnaps {
		sid, _ := row["snapshot_id"].(string)
		guestID, _ := row["guest"].(string)
		if sid == "" {
			continue
		}
		if len(filter) > 0 && !filter[sid] {
			continue
		}
		e := ss.entries[sid]
		if e == nil || e.Guest != guestID || e.State != snapStateStored || (e.ExpiresAt > 0 && now >= e.ExpiresAt) {
			state := "not_offloaded"
			if e != nil {
				state = e.State
				if e.ExpiresAt > 0 && now >= e.ExpiresAt {
					state = "expired"
				}
			}
			unready = append(unready, map[string]any{"snapshot_id": sid, "guest": guestID, "state": state})
			continue
		}
		entries = append(entries, snapshotEntryCopyLocked(e))
	}
	s.mu.Unlock()

	sort.Slice(entries, func(i, j int) bool { return entries[i].SnapshotID < entries[j].SnapshotID })

	if len(unready) > 0 && !req.SkipUnready {
		writeJSON(w, 409, map[string]any{
			"error": map[string]any{
				"code":    "snapshots_not_ready",
				"message": fmt.Sprintf("%d live snapshot(s) on %s do not have a verified off-host copy yet; wait for offload or set skip_unready=true", len(unready), fromH.cfg.ID),
			},
			"from_hotel": fromH.cfg.ID,
			"to_hotel":   toH.cfg.ID,
			"unready":    unready,
		})
		return
	}

	if dryRun {
		plan := make([]snapMoveItem, 0, len(entries))
		for _, e := range entries {
			plan = append(plan, snapMoveItem{SnapshotID: e.SnapshotID, Guest: e.Guest, Name: e.Name, Status: "would_move"})
		}
		writeJSON(w, 200, map[string]any{
			"action":     "move_out",
			"dry_run":    true,
			"from_hotel": fromH.cfg.ID,
			"to_hotel":   toH.cfg.ID,
			"total":      len(plan),
			"unready":    unready,
			"snapshots":  plan,
		})
		return
	}

	results := make([]snapMoveItem, 0, len(entries))
	moved, failed := 0, 0
	for _, entry := range entries {
		t0 := time.Now()
		g := b.guestByID(entry.Guest)
		if g == nil {
			failed++
			results = append(results, snapMoveItem{SnapshotID: entry.SnapshotID, Guest: entry.Guest, Name: entry.Name, Status: "failed", Error: "unknown guest " + entry.Guest})
			continue
		}
		if err := b.restoreSnapshotToHotelFrom(r.Context(), g, toH, entry, fromH); err != nil {
			failed++
			log.Printf("snapshots: move-out %s (%s -> %s) failed: %v", entry.SnapshotID, fromH.cfg.ID, toH.cfg.ID, err)
			results = append(results, snapMoveItem{SnapshotID: entry.SnapshotID, Guest: entry.Guest, Name: entry.Name, Status: "failed", ElapsedMs: time.Since(t0).Milliseconds(), Error: err.Error()})
			continue
		}
		moved++
		results = append(results, snapMoveItem{SnapshotID: entry.SnapshotID, Guest: entry.Guest, Name: entry.Name, Status: "moved", ElapsedMs: time.Since(t0).Milliseconds()})
	}
	statusCode := 200
	if failed > 0 {
		statusCode = 502
	}
	writeJSON(w, statusCode, map[string]any{
		"action":       "move_out",
		"dry_run":      false,
		"from_hotel":   fromH.cfg.ID,
		"to_hotel":     toH.cfg.ID,
		"moved_count":  moved,
		"failed_count": failed,
		"unready":      unready,
		"snapshots":    results,
	})
}

// POST /v1/broker/storage/snapshots/bring-back
// Restores snapshots belonging to restarted hotel to_hotel from live holding
// hotel from_hotel (resealing DEKs from from_hotel to to_hotel's new attested
// boot key), and optionally cleans up the holding copy on from_hotel once
// to_hotel confirms imported. dry_run defaults to true; cleanup_holding defaults
// to false.
func (b *broker) storageSnapshotsBringBack(w http.ResponseWriter, r *http.Request) {
	var req struct {
		FromHotel      string   `json:"from_hotel"`
		ToHotel        string   `json:"to_hotel"`
		DryRun         *bool    `json:"dry_run"`
		CleanupHolding bool     `json:"cleanup_holding"`
		SnapshotIDs    []string `json:"snapshot_ids"`
	}
	if !readVMBody(w, r, &req, false) {
		return
	}
	s, ss, ok := b.snapshotEvacuateReady(w)
	if !ok {
		return
	}
	fromH, toH, ok := b.validateMoveHotels(w, req.FromHotel, req.ToHotel)
	if !ok {
		return
	}
	dryRun := true
	if req.DryRun != nil {
		dryRun = *req.DryRun
	}
	filter := map[string]bool{}
	for _, id := range req.SnapshotIDs {
		filter[strings.TrimSpace(id)] = true
	}

	var entries []*snapshotFallbackEntry
	now := s.now().Unix()
	s.mu.Lock()
	for _, e := range ss.entries {
		if e == nil || e.State != snapStateStored {
			continue
		}
		if e.ExpiresAt > 0 && now >= e.ExpiresAt {
			continue
		}
		if e.SourceHotel != toH.cfg.ID || !slices.Contains(e.ImportedHotels, fromH.cfg.ID) {
			continue
		}
		if len(filter) > 0 && !filter[e.SnapshotID] {
			continue
		}
		entries = append(entries, snapshotEntryCopyLocked(e))
	}
	s.mu.Unlock()

	sort.Slice(entries, func(i, j int) bool { return entries[i].SnapshotID < entries[j].SnapshotID })

	if dryRun {
		plan := make([]snapMoveItem, 0, len(entries))
		for _, e := range entries {
			plan = append(plan, snapMoveItem{SnapshotID: e.SnapshotID, Guest: e.Guest, Name: e.Name, Status: "would_restore"})
		}
		writeJSON(w, 200, map[string]any{
			"action":          "bring_back",
			"dry_run":         true,
			"from_hotel":      fromH.cfg.ID,
			"to_hotel":        toH.cfg.ID,
			"cleanup_holding": req.CleanupHolding,
			"total":           len(plan),
			"snapshots":       plan,
		})
		return
	}

	results := make([]snapMoveItem, 0, len(entries))
	restored, failed, cleaned := 0, 0, 0
	for _, entry := range entries {
		t0 := time.Now()
		g := b.guestByID(entry.Guest)
		if g == nil {
			failed++
			results = append(results, snapMoveItem{SnapshotID: entry.SnapshotID, Guest: entry.Guest, Name: entry.Name, Status: "failed", Error: "unknown guest " + entry.Guest})
			continue
		}
		// Invalidate any stale per-boot import cache for restarted to_hotel before restoring.
		b.invalidateImportedOnHotel(toH.cfg.ID, entry.SnapshotID)
		if err := b.restoreSnapshotToHotelFrom(r.Context(), g, toH, entry, fromH); err != nil {
			failed++
			log.Printf("snapshots: bring-back %s (%s -> %s) failed: %v", entry.SnapshotID, fromH.cfg.ID, toH.cfg.ID, err)
			results = append(results, snapMoveItem{SnapshotID: entry.SnapshotID, Guest: entry.Guest, Name: entry.Name, Status: "failed", ElapsedMs: time.Since(t0).Milliseconds(), Error: err.Error()})
			continue
		}
		restored++
		item := snapMoveItem{SnapshotID: entry.SnapshotID, Guest: entry.Guest, Name: entry.Name, Status: "restored", ElapsedMs: time.Since(t0).Milliseconds()}
		if req.CleanupHolding {
			if b.deleteSnapshotOnHotel(r.Context(), g, fromH.cfg.ID, entry.HotelSnapID) {
				b.removeImportedHotel(entry.SnapshotID, fromH.cfg.ID)
				b.invalidateImportedOnHotel(fromH.cfg.ID, entry.SnapshotID)
				item.CleanedUp = true
				cleaned++
			} else {
				item.CleanupError = fmt.Sprintf("holding copy on %s could not be deleted; remove manually", fromH.cfg.ID)
			}
		}
		results = append(results, item)
	}
	statusCode := 200
	if failed > 0 {
		statusCode = 502
	}
	writeJSON(w, statusCode, map[string]any{
		"action":          "bring_back",
		"dry_run":         false,
		"from_hotel":      fromH.cfg.ID,
		"to_hotel":        toH.cfg.ID,
		"cleanup_holding": req.CleanupHolding,
		"restored_count":  restored,
		"failed_count":    failed,
		"cleaned_count":   cleaned,
		"snapshots":       results,
	})
}
