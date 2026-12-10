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
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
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

const snapResealFreshDomain = "cathedral.snapshot.reseal-fresh/v1"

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
	return b.restoreSnapshotToHotelFrom(ctx, g, target, entry, nil)
}

// restoreSnapshotToHotelFrom ensures target holds entry's snapshot, asking
// resealSource (or entry.SourceHotel when resealSource is nil) to re-seal the
// DEK. Used by Way 1 operator move-out/bring-back so a live holding hotel can
// reseal a snapshot back to its restarted original hotel with no key surviving
// the restart.
func (b *broker) restoreSnapshotToHotelFrom(ctx context.Context, g *guestState, target *hotel, entry *snapshotFallbackEntry, resealSource *hotel) error {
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

	err := b.doRestoreSnapshotToHotel(ctx, g, target, entry, resealSource)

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

func (b *broker) doRestoreSnapshotToHotel(ctx context.Context, g *guestState, target *hotel, entry *snapshotFallbackEntry, resealSource *hotel) error {
	s := b.vms
	s.mu.Lock()
	st := s.st
	if !s.storageLiveLocked() || st.snap == nil || st.snap.err != nil {
		s.mu.Unlock()
		return errors.New("snapshot storage not live")
	}
	client := st.client
	endpoint, region := st.cfg.S3Endpoint, st.cfg.S3Region
	attestedOn := st.snap.attestedResealOn
	s.mu.Unlock()

	targetIP := roomStorageEgressIP(target)
	if targetIP == "" {
		return fmt.Errorf("target hotel %s has no public egress_ip label", target.cfg.ID)
	}

	// 1. Obtain a target-openable DEK wrap without exposing plaintext DEK to the broker.
	//    When attested_reseal_on is enabled (Spec 068, default OFF), run the 3-step
	//    untrusted relay so the live reseal source TEE verifies the target's SEV-SNP
	//    attestation, freshness nonce, AMD chain, and signed approved list before
	//    wrapping DEK to the target's per-boot X25519 public key (never persisted to
	//    snapshot-store.json). When off, keep the existing cluster-KEK / stored
	//    key_wraps path unchanged.
	var keyWrap json.RawMessage
	if attestedOn {
		var err error
		keyWrap, err = b.doAttestedReseal(ctx, g, target, entry, resealSource)
		if err != nil {
			return err
		}
	} else {
		src := resealSource
		if src == nil {
			src = b.hotelByID(entry.SourceHotel)
		}
		if src != nil {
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
					return fmt.Errorf("source hotel %s refused cross-hotel reseal (HTTP 422)", src.cfg.ID)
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
	if !attestedOn && len(entry.KeyWraps) > 0 {
		importDoc["key_wraps"] = entry.KeyWraps
	}
	body, err := json.Marshal(importDoc)
	if err != nil {
		return err
	}
	// Persist target hotel BEFORE sending /import so a customer delete always
	// knows to clean target even if the broker crashes mid-import. Skip when
	// bringing a snapshot back onto its own canonical SourceHotel.
	if target.cfg.ID != entry.SourceHotel {
		b.recordImportedHotel(entry.SnapshotID, target.cfg.ID)
	}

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

// snapResealReportData computes the 64-byte SHA-512 REPORT_DATA that the source
// hotel TEE expects in the target hotel's fresh SEV-SNP report (Spec 068 §3.2).
func snapResealReportData(sourceHotel, targetHotel, snapshotID string, bindingBytes, nonce []byte) [64]byte {
	h := sha512.New()
	h.Write([]byte(snapResealFreshDomain))
	h.Write([]byte{0})
	h.Write([]byte(sourceHotel))
	h.Write([]byte{0})
	h.Write([]byte(targetHotel))
	h.Write([]byte{0})
	h.Write([]byte(snapshotID))
	h.Write([]byte{0})
	h.Write(bindingBytes)
	h.Write(nonce)
	var out [64]byte
	h.Sum(out[:0])
	return out
}

func parseResealErrorCode(body []byte) string {
	var doc struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &doc) == nil {
		return doc.Error.Code
	}
	return ""
}

func certChainComplete(m map[string]string) bool {
	return m != nil && m["vcek"] != "" && m["ask"] != "" && m["ark"] != ""
}

// doAttestedReseal executes the Spec 068 3-step untrusted relay:
//  1. POST /v1/snapshots/{sid}/reseal-challenge on source hotel
//  2. POST /room/attest on target hotel over SHA-512(domain||src||dst||sid||binding||nonce)
//  3. POST /v1/snapshots/{sid}/reseal on source hotel with target boot attestation,
//     fresh SNP report, AMD cert chain (auxblob or kds_cache fallback), and signed approved list.
//
// Fails closed without minting a Hippius read token if the source is down, the
// signed approved list is missing/expired, or the source refuses (422). Retries
// at most once on 409 snapshot_reseal_challenge_invalid. Never rests source hotel
// and never persists the transient X25519 key_wrap to disk.
func (b *broker) doAttestedReseal(ctx context.Context, g *guestState, target *hotel, entry *snapshotFallbackEntry, resealSource *hotel) (json.RawMessage, error) {
	src := resealSource
	if src == nil {
		src = b.hotelByID(entry.SourceHotel)
	}
	if src == nil {
		return nil, fmt.Errorf("source hotel %s not found for attested reseal", entry.SourceHotel)
	}
	srcID := src.cfg.ID
	b.mu.Lock()
	srcUp := src.ok
	rawAtt := append(json.RawMessage(nil), target.adm.rawAttestation...)
	b.mu.Unlock()
	if !srcUp {
		return nil, fmt.Errorf("source hotel %s is unavailable for attested reseal", srcID)
	}

	now := time.Now().UTC()
	if b.vms != nil && b.vms.now != nil {
		now = b.vms.now().UTC()
	}
	approvedRaw, err := b.rawApprovedListForReseal(ctx, now)
	if err != nil {
		if b.vms != nil {
			b.vms.opsAlert(fmt.Sprintf("ATTESTED RESEAL REFUSED: %v", err))
		}
		return nil, fmt.Errorf("attested reseal refused: %w", err)
	}

	// Ensure we have target's raw boot attestation JSON (cached per boot, or fetch on demand).
	if len(rawAtt) == 0 {
		base := target.cfg.Health
		if base == "" {
			base = target.cfg.API
		}
		st, _, fetched, ferr := target.doBase(ctx, base, http.MethodGet, "/room/attestation", nil, nil, 10*time.Second)
		if ferr != nil || st != http.StatusOK || len(fetched) == 0 {
			return nil, fmt.Errorf("target hotel %s boot attestation unavailable (HTTP %d, err=%v)", target.cfg.ID, st, ferr)
		}
		rawAtt = fetched
	}
	var attMeta struct {
		BindingSHA string `json:"binding_sha256"`
		ReportB64  string `json:"report_b64"`
	}
	if err := json.Unmarshal(rawAtt, &attMeta); err != nil || !snapStoreSHARe.MatchString(attMeta.BindingSHA) || attMeta.ReportB64 == "" {
		return nil, fmt.Errorf("target hotel %s boot attestation is malformed or unsealed", target.cfg.ID)
	}
	bindingBytes, err := hex.DecodeString(attMeta.BindingSHA)
	if err != nil || len(bindingBytes) != 32 {
		return nil, fmt.Errorf("target hotel %s binding_sha256 invalid", target.cfg.ID)
	}

	kdsCacheDir := ""
	if b.cfg.AMDVerifier != nil {
		kdsCacheDir = b.cfg.AMDVerifier.KDSCache
	}
	approvedB64 := base64.StdEncoding.EncodeToString(approvedRaw)
	challengePath := "/v1/snapshots/" + url.PathEscape(entry.HotelSnapID) + "/reseal-challenge"
	resealPath := "/v1/snapshots/" + url.PathEscape(entry.HotelSnapID) + "/reseal"

	for attempt := 0; attempt < 2; attempt++ {
		// Step 1: obtain single-use 60s challenge nonce from source hotel TEE.
		chReq, _ := json.Marshal(map[string]string{"target_hotel": target.cfg.ID})
		chStatus, _, chOut, chErr := src.doGuest(ctx, g, http.MethodPost, challengePath, nil, chReq, snapStoreResealTimeout)
		if chErr != nil {
			return nil, fmt.Errorf("source hotel %s reseal-challenge unreachable: %w", srcID, chErr)
		}
		if chStatus/100 != 2 {
			code := parseResealErrorCode(chOut)
			return nil, fmt.Errorf("source hotel %s reseal-challenge refused (HTTP %d %s)", srcID, chStatus, code)
		}
		var chResp struct {
			ChallengeID string `json:"challenge_id"`
			NonceHex    string `json:"nonce_hex"`
		}
		if err := json.Unmarshal(chOut, &chResp); err != nil || chResp.ChallengeID == "" {
			return nil, fmt.Errorf("source hotel %s returned malformed reseal challenge", srcID)
		}
		nonce, err := hex.DecodeString(chResp.NonceHex)
		if err != nil || len(nonce) != 32 {
			return nil, fmt.Errorf("source hotel %s returned invalid reseal nonce", srcID)
		}

		// Step 2: obtain fresh SEV-SNP report from target hotel binding the challenge nonce.
		// Note: room_receipts.py:4773 binds REPORT_DATA to self.ledger.hotel (the live
		// resealing hotel srcID, which is the holding hotel during Way 1 bring-back).
		rd := snapResealReportData(srcID, target.cfg.ID, entry.HotelSnapID, bindingBytes, nonce)
		attReq, _ := json.Marshal(map[string]string{"report_data_hex": hex.EncodeToString(rd[:])})
		attStatus, _, attOut, attErr := target.doGuest(ctx, g, http.MethodPost, "/room/attest", nil, attReq, snapStoreResealTimeout)
		if attErr != nil {
			return nil, fmt.Errorf("target hotel %s /room/attest unreachable: %w", target.cfg.ID, attErr)
		}
		if attStatus/100 != 2 {
			return nil, fmt.Errorf("target hotel %s /room/attest failed (HTTP %d)", target.cfg.ID, attStatus)
		}
		var freshResp struct {
			ReportB64 string            `json:"report_b64"`
			CertChain map[string]string `json:"cert_chain"`
		}
		if err := json.Unmarshal(attOut, &freshResp); err != nil || freshResp.ReportB64 == "" {
			return nil, fmt.Errorf("target hotel %s returned malformed /room/attest response", target.cfg.ID)
		}
		certChain := freshResp.CertChain
		if !certChainComplete(certChain) {
			certChain, err = loadKDSCertChainFromCache(kdsCacheDir, attMeta.ReportB64)
			if err != nil {
				return nil, fmt.Errorf("target hotel %s AMD cert_chain unavailable (auxblob empty and KDS cache fallback failed: %w)", target.cfg.ID, err)
			}
		}

		// Step 3: submit all proofs to source hotel TEE /reseal (untrusted relay).
		resealReq, err := json.Marshal(map[string]any{
			"challenge_id":            chResp.ChallengeID,
			"target_hotel":            target.cfg.ID,
			"target_attestation":      json.RawMessage(rawAtt),
			"target_fresh_report_b64": freshResp.ReportB64,
			"target_cert_chain":       certChain,
			"approved_list_b64":       approvedB64,
		})
		if err != nil {
			return nil, err
		}
		rStatus, _, rOut, rErr := src.doGuest(ctx, g, http.MethodPost, resealPath, nil, resealReq, snapStoreResealTimeout)
		if rErr != nil {
			return nil, fmt.Errorf("source hotel %s reseal unreachable: %w", entry.SourceHotel, rErr)
		}
		if rStatus/100 == 2 {
			var res struct {
				KeyWrap json.RawMessage `json:"key_wrap"`
			}
			if err := json.Unmarshal(rOut, &res); err != nil || len(res.KeyWrap) == 0 {
				return nil, fmt.Errorf("source hotel %s returned empty key_wrap on reseal", entry.SourceHotel)
			}
			return res.KeyWrap, nil
		}
		code := parseResealErrorCode(rOut)
		if rStatus == http.StatusConflict && code == "snapshot_reseal_challenge_invalid" && attempt == 0 {
			continue // retry once with a fresh challenge
		}
		if rStatus == http.StatusUnprocessableEntity {
			if code == "snapshot_reseal_approved_list_invalid" && b.vms != nil {
				b.vms.opsAlert(fmt.Sprintf("ATTESTED RESEAL APPROVED LIST REFUSED by source hotel %s (422 %s)", entry.SourceHotel, code))
			}
			return nil, fmt.Errorf("source hotel %s refused attested reseal (HTTP 422 %s)", entry.SourceHotel, code)
		}
		return nil, fmt.Errorf("source hotel %s attested reseal failed (HTTP %d %s)", entry.SourceHotel, rStatus, code)
	}
	return nil, fmt.Errorf("source hotel %s attested reseal exhausted challenge retry", entry.SourceHotel)
}
