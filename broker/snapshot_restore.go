// Cross-hotel snapshot fork fallback via Hippius (AB#897 / Toby 23464).
//
// Fast path (normal same-hotel fork when the snapshot's hotel has room):
//   - lockForkTurn sees forkMayGo == true and places directly on pl.only.
//   - Nothing in this file runs on the normal same-hotel fork path (zero
//     added latency).
//
// Fallback path (when the snapshot's hotel cannot take the fork within the
// hold, or is draining/down/line-full):
//   - If no verified "stored" shared copy exists (or restore_on is false),
//     the broker behaves identically to today (503 snapshot_hotel_unavailable).
//   - If a verified "stored" shared copy exists and restore_on is true, the
//     broker widens placement to other admissible hotels (keeping guest policy,
//     own_hosts_only, labels, chip, memory, disk and public egress_ip checks),
//     asks the source hotel to re-seal the DEK to the target hotel's attested
//     binding (pure ciphertext; falls back to stored key_wraps when present),
//     mints a short-lived read-only Hippius sub-token scoped to that snapshot's
//     prefix, asks the target hotel to POST /v1/snapshots/import, immediately
//     revokes the read token, and starts the fork on the target hotel.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// snapshotFallbackEntry is an immutable snapshot of a verified "stored" catalog
// entry eligible for cross-hotel restore.
type snapshotFallbackEntry struct {
	SnapshotID  string
	SourceHotel string
	HotelSnapID string
	Guest       string
	Name        string
	Bucket      string
	Prefix      string
	ManifestSHA string
	KeyWraps    []json.RawMessage
}

// snapshotStoreReadyForRestore returns the verified shared copy for (guestID,
// snapshotRef) when restore_on is enabled, the guest is admitted, the Hippius
// gate is healthy, and the copy is in state "stored" and not expired.
// Fast path when off: single atomic bool check.
func (b *broker) snapshotStoreReadyForRestore(guestID, snapshotRef string) *snapshotFallbackEntry {
	s := b.vms
	if s == nil || s.st == nil || !s.st.snapRestoreOn.Load() || snapshotRef == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	ss := st.snap
	if !s.storageLiveLocked() || ss == nil || ss.err != nil || !ss.restoreOn {
		return nil
	}
	if !slices.Contains(ss.guests, guestID) {
		return nil
	}
	ok, _ := s.storageHealthLocked()
	if !ok {
		return nil
	}
	e := ss.entries[snapshotRef]
	if e == nil {
		if hotelPart, restPart, ok := strings.Cut(snapshotRef, "."); ok {
			e = snapshotStoreLookupByHotelSIDLocked(ss, guestID, hotelPart, restPart)
		}
	}
	if e == nil || e.Guest != guestID || e.State != snapStateStored {
		return nil
	}
	if e.ExpiresAt > 0 && s.now().Unix() >= e.ExpiresAt {
		return nil
	}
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

// snapshotStoreResolveRef finds a stored shared copy by broker ref
// ("<hotel>.<sid>" or "<hotel>.<name>" or bare name/id) when the source hotel
// is down or restarted and could not list it. Only active when restore_on is true.
func (b *broker) snapshotStoreResolveRef(guestID, ref string) (*hotel, string, bool) {
	s := b.vms
	if s == nil || s.st == nil || !s.st.snapRestoreOn.Load() || ref == "" {
		return nil, "", false
	}
	s.mu.Lock()
	st := s.st
	ss := st.snap
	if !s.storageLiveLocked() || ss == nil || ss.err != nil || !ss.restoreOn || !slices.Contains(ss.guests, guestID) {
		s.mu.Unlock()
		return nil, "", false
	}
	now := s.now().Unix()
	var match *snapshotStoreLine
	hotelPart, restPart, hasDot := strings.Cut(ref, ".")
	for _, e := range ss.entries {
		if e.Guest != guestID || e.State != snapStateStored {
			continue
		}
		if e.ExpiresAt > 0 && now >= e.ExpiresAt {
			continue
		}
		if hasDot {
			if e.SourceHotel == hotelPart && (e.HotelSnapID == restPart || (e.Name != "" && e.Name == restPart)) {
				match = e
				break
			}
		} else if e.HotelSnapID == ref || (e.Name != "" && e.Name == ref) {
			if match != nil {
				s.mu.Unlock()
				return nil, "", false // ambiguous across hotels
			}
			match = e
		}
	}
	s.mu.Unlock()
	if match == nil {
		return nil, "", false
	}
	h := b.hotelByID(match.SourceHotel)
	if h == nil {
		return nil, "", false
	}
	return h, match.HotelSnapID, true
}

// snapshotStoreRestorableIDs returns the sorted broker snapshot IDs
// ("<source_hotel>.<hotel_snap_id>") for which guestID has a verified,
// unexpired "stored" shared copy, and whether that list is known. known is
// false when restore is on for this guest but the catalog or storage cannot be
// read right now: an empty list then means "cannot tell", not "no copy", and
// the API's lost-snapshot reconciler must not count a miss (polaris#2579).
// With restore off (or not for this guest) there is no restore path, so an
// empty list is known.
func (b *broker) snapshotStoreRestorableIDs(guestID string) ([]string, bool) {
	s := b.vms
	if s == nil || s.st == nil || guestID == "" {
		return []string{}, true // Hippius storage not configured: no restore path exists
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	ss := st.snap
	// A fenced VM storage or snapshot catalog leaves the restore flag false, but the
	// catalog's true contents are then unknown: never report that as "no copy".
	if st.err != nil || ss == nil || ss.err != nil {
		return []string{}, false
	}
	if !st.snapRestoreOn.Load() || !ss.restoreOn || !slices.Contains(ss.guests, guestID) {
		return []string{}, true // restore off (or not for this guest): no Hippius fork path
	}
	if !s.storageLiveLocked() {
		return []string{}, false
	}
	if ok, _ := s.storageHealthLocked(); !ok {
		return []string{}, false
	}
	now := s.now().Unix()
	out := make([]string, 0, len(ss.entries))
	for _, e := range ss.entries {
		if e == nil || e.Guest != guestID || e.State != snapStateStored {
			continue
		}
		if e.ExpiresAt > 0 && now >= e.ExpiresAt {
			continue
		}
		sid := e.SnapshotID
		if sid == "" && e.SourceHotel != "" && e.HotelSnapID != "" {
			sid = e.SourceHotel + "." + e.HotelSnapID
		}
		if sid != "" {
			out = append(out, sid)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), true
}

// snapshotStoreDedupeHits resolves multiple hotel hits for a bare snapshot name
// or id when every hit is a known replica of the same catalog snapshot (same
// hotel snapshot id across source_hotel and imported_hotels). Genuine name
// collisions between distinct snapshots remain ambiguous (returns false).
func (b *broker) snapshotStoreDedupeHits(guestID string, hits []snapshotHit) (*hotel, string, bool) {
	if len(hits) < 2 {
		return nil, "", false
	}
	sid0 := hits[0].sid
	for _, h := range hits[1:] {
		if h.sid != sid0 {
			return nil, "", false
		}
	}
	s := b.vms
	if s == nil || s.st == nil || s.st.snap == nil {
		return nil, "", false
	}
	s.mu.Lock()
	ss := s.st.snap
	var match *snapshotStoreLine
	if ss.err == nil {
		for _, e := range ss.entries {
			if e.Guest != guestID || e.HotelSnapID != sid0 || e.State == snapStateDeleting {
				continue
			}
			allKnown := true
			for _, h := range hits {
				if h.h.cfg.ID != e.SourceHotel && !slices.Contains(e.ImportedHotels, h.h.cfg.ID) {
					allKnown = false
					break
				}
			}
			if allKnown {
				match = e
				break
			}
		}
	}
	var srcHotel string
	if match != nil {
		srcHotel = match.SourceHotel
	}
	s.mu.Unlock()
	if match == nil {
		return nil, "", false
	}
	// Prefer the canonical source hotel when present so same-hotel fast path and
	// fallback catalog lookup stay canonical.
	for _, h := range hits {
		if h.h.cfg.ID == srcHotel {
			return h.h, sid0, true
		}
	}
	best := hits[0]
	for _, h := range hits[1:] {
		if h.h.cfg.ID < best.h.cfg.ID {
			best = h
		}
	}
	return best.h, sid0, true
}

// enterSnapshotFallback widens a single-hotel fork placement to any other
// admissible hotel, marking the busy/unavailable source hotel as tried.
func enterSnapshotFallback(pl placement, tried map[*hotel]bool, entry *snapshotFallbackEntry) (placement, bool) {
	if pl.only != nil {
		tried[pl.only] = true
	}
	fb := pl
	fb.only = nil
	fb.snapshotFallback = entry
	return fb, true
}

func (b *broker) hotelBootKey(h *hotel) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if h.adm.reportID != "" {
		return h.adm.reportID
	}
	if h.adm.bindingSHA != "" {
		return h.adm.bindingSHA
	}
	return "boot"
}

func (b *broker) clearImportedSnapshot(snapID string) {
	s := b.vms
	if s == nil || s.st == nil || s.st.snap == nil {
		return
	}
	ss := s.st.snap
	ss.restoreMu.Lock()
	suffix := "|" + snapID
	for k := range ss.imported {
		if strings.HasSuffix(k, suffix) {
			delete(ss.imported, k)
		}
	}
	ss.restoreMu.Unlock()
}

func (b *broker) invalidateImportedOnHotel(hotelID, snapID string) {
	s := b.vms
	if s == nil || s.st == nil || s.st.snap == nil {
		return
	}
	ss := s.st.snap
	ss.restoreMu.Lock()
	delete(ss.imported, hotelID+"|"+snapID)
	ss.restoreMu.Unlock()
}

// restoreSnapshotToHotel ensures target holds entry's snapshot (imported from
// Hippius), deduplicating concurrent imports onto the same target hotel.
func (b *broker) restoreSnapshotToHotel(ctx context.Context, g *guestState, target *hotel, entry *snapshotFallbackEntry) error {
	s := b.vms
	if s == nil || s.st == nil || s.st.snap == nil {
		return errors.New("snapshot restore unavailable")
	}
	ss := s.st.snap
	cacheKey := target.cfg.ID + "|" + entry.SnapshotID
	bootKey := b.hotelBootKey(target)

	ss.restoreMu.Lock()
	if ss.imported[cacheKey] == bootKey {
		ss.restoreMu.Unlock()
		return nil
	}
	if fl := ss.importing[cacheKey]; fl != nil {
		ss.restoreMu.Unlock()
		select {
		case <-fl.done:
			return fl.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	fl := &importFlight{done: make(chan struct{})}
	ss.importing[cacheKey] = fl
	ss.restoreMu.Unlock()

	err := b.doRestoreSnapshotToHotel(ctx, g, target, entry)

	ss.restoreMu.Lock()
	if err == nil {
		ss.imported[cacheKey] = bootKey
	}
	fl.err = err
	delete(ss.importing, cacheKey)
	close(fl.done)
	ss.restoreMu.Unlock()
	return err
}

func (b *broker) doRestoreSnapshotToHotel(ctx context.Context, g *guestState, target *hotel, entry *snapshotFallbackEntry) error {
	s := b.vms
	s.mu.Lock()
	st := s.st
	if !s.storageLiveLocked() || st.snap == nil || st.snap.err != nil {
		s.mu.Unlock()
		return errors.New("snapshot storage not live")
	}
	client := st.client
	endpoint, region := st.cfg.S3Endpoint, st.cfg.S3Region
	s.mu.Unlock()

	targetIP := roomStorageEgressIP(target)
	if targetIP == "" {
		return fmt.Errorf("target hotel %s has no public egress_ip label", target.cfg.ID)
	}

	// 1. Obtain a target-openable DEK wrap without exposing plaintext DEK to the broker.
	//    When the source hotel is up, ask it to re-seal DEK to the target's attested
	//    binding; otherwise use any stored cross-hotel key_wraps.
	var keyWrap json.RawMessage
	if src := b.hotelByID(entry.SourceHotel); src != nil {
		b.mu.Lock()
		srcUp := src.ok
		targetBinding := target.adm.bindingSHA
		targetMeas := target.adm.measurement
		targetChip := target.adm.chipFull
		b.mu.Unlock()
		if srcUp {
			resealReq, _ := json.Marshal(map[string]any{
				"target_hotel":          target.cfg.ID,
				"target_binding_sha256": targetBinding,
				"target_measurement":    targetMeas,
				"target_chip_id":        targetChip,
			})
			status, _, out, rerr := src.doGuest(ctx, g, http.MethodPost, "/v1/snapshots/"+url.PathEscape(entry.HotelSnapID)+"/reseal", nil, resealReq, snapStoreResealTimeout)
			if rerr == nil && status == http.StatusUnprocessableEntity {
				return fmt.Errorf("source hotel %s refused cross-hotel reseal (HTTP 422)", entry.SourceHotel)
			}
			if rerr == nil && status/100 == 2 {
				var res struct {
					KeyWrap json.RawMessage `json:"key_wrap"`
				}
				if json.Unmarshal(out, &res) == nil && len(res.KeyWrap) > 0 {
					keyWrap = res.KeyWrap
				}
			}
		}
	}
	if len(keyWrap) == 0 && len(entry.KeyWraps) == 0 {
		return fmt.Errorf("no target key wrap available for %s on %s", entry.SnapshotID, target.cfg.ID)
	}

	// 2. Mint a short-lived read-only Hippius sub-token for target's egress_ip.
	exp := s.now().Add(snapStoreReadTokenTTL)
	tokName := snapTokenName("csnr", target.cfg.ID, entry.HotelSnapID, s.now().Unix())
	tokID, akid, secret, err := client.createSubTokenWithActions(ctx, tokName, entry.Bucket, entry.Prefix, []string{targetIP}, exp, hippiusReadOnly)
	if err != nil {
		s.noteHippiusErr(err)
		return fmt.Errorf("hippius read token mint failed: %w", err)
	}
	defer func() {
		if rerr := client.revokeSubToken(context.WithoutCancel(ctx), tokID); rerr != nil {
			s.noteHippiusErr(rerr)
			log.Printf("snapshots: read token %s for %s on %s not revoked: %v", tokID, entry.SnapshotID, target.cfg.ID, rerr)
		}
	}()

	// 3. Ask target hotel to fetch, verify and import the sealed snapshot.
	importDoc := map[string]any{
		"snapshot_id":       entry.HotelSnapID,
		"source_hotel":      entry.SourceHotel,
		"bucket":            entry.Bucket,
		"prefix":            entry.Prefix,
		"endpoint":          endpoint,
		"region":            region,
		"access_key_id":     akid,
		"secret_access_key": string(secret),
		"expires_at":        exp.UTC().Truncate(time.Second).Format(time.RFC3339),
	}
	if entry.Name != "" {
		importDoc["name"] = snapshotName(g, entry.Name)
	}
	if entry.ManifestSHA != "" {
		importDoc["manifest_sha256"] = entry.ManifestSHA
	}
	if len(keyWrap) > 0 {
		importDoc["key_wrap"] = keyWrap
	}
	if len(entry.KeyWraps) > 0 {
		importDoc["key_wraps"] = entry.KeyWraps
	}
	body, err := json.Marshal(importDoc)
	if err != nil {
		return err
	}
	// Persist target hotel BEFORE sending /import so a customer delete always
	// knows to clean target even if the broker crashes mid-import.
	b.recordImportedHotel(entry.SnapshotID, target.cfg.ID)

	status, _, _, err := target.doGuest(ctx, g, http.MethodPost, "/v1/snapshots/import", nil, body, snapStoreImportTimeout)
	if err != nil {
		return fmt.Errorf("target hotel %s import unreachable: %w", target.cfg.ID, err)
	}
	if status/100 != 2 {
		return fmt.Errorf("target hotel %s import HTTP %d", target.cfg.ID, status)
	}
	log.Printf("snapshots: restored %s onto hotel %s from %s/%s", entry.SnapshotID, target.cfg.ID, entry.Bucket, entry.Prefix)
	return nil
}
