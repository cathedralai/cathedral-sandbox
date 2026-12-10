// Shared snapshot catalog and async Hippius copy-on-save (AB#1187 / Toby 23464).
//
// When enabled in state_dir/snapshot-store.json (off by default, per-guest and
// optional per-hotel allowlist), every successful room snapshot save enqueues
// an async background copy AFTER the save HTTP response has already been sent
// to the caller (zero added save latency).
//
// Security (docs/specs/snapshots-hippius.md sections 1, 3.1-3.4):
//   - Plaintext snapshot bytes never leave the sealed guest. The broker mints
//     a short-lived Hippius sub-token scoped strictly to snap/<hotel>/<sid>/
//     bound to the source hotel's public egress_ip, delivers it to the source
//     hotel's POST /v1/snapshots/<sid>/offload route (attested guest TLS on
//     sealed hotels), and revokes the upload sub-token immediately once the
//     offload finishes or fails.
//   - The source guest encrypts /work, image and manifest with snapshot_seal.py
//     and returns only opaque metadata (sealed_bytes, manifest_sha256,
//     key_wraps). Secrets are hippiusSecret and are never logged or written to
//     snapshot-store.json.
//   - On customer delete or after expires_at + snapStoreDeleteGrace, the broker
//     deletes the prefix with the master S3 key (deletePrefix).
//
// Reliability:
//   - snapshot-store.json is its own file with DisallowUnknownFields, so
//     vm-storage.json and sandbox-storage.json keep their shapes.
//   - An unreadable snapshot-store.json at start fences snapshot storage only
//     (OPS-ALERT, switches off, file never overwritten); VMs and sandbox extra
//     disks are unaffected.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"sync"
	"time"
)

const (
	snapStoreFile           = "snapshot-store.json"
	snapStatePending        = "pending"
	snapStateCopying        = "copying"
	snapStateStored         = "stored"
	snapStateFailed         = "failed"
	snapStateUnsupported    = "unsupported"
	snapStateDeleting       = "deleting"
	snapStoreDefaultTTL     = 7 * 86400
	snapStoreDeleteGrace    = 3600 // 1 h grace past expires_at (spec 2.7)
	snapStoreUploadTokenTTL = 2 * time.Hour
	snapStoreReadTokenTTL   = 30 * time.Minute
	snapStoreMaxAttempts    = 3
	snapStoreOffloadTimeout = 10 * time.Minute
	snapStoreImportTimeout  = 10 * time.Minute
	snapStoreResealTimeout  = 30 * time.Second
	snapStoreTickEvery      = 5 * time.Minute
	snapStoreQueueCap       = 256
	snapStoreWorkers        = 2
)

var (
	snapStoreHotelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	snapStoreSIDRe   = regexp.MustCompile(`^snap_[A-Za-z0-9_-]{1,64}$`)
	snapStoreSHARe   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// savedSnapshot is the metadata returned by roomSnapshot after writing the
// client's HTTP response.
type savedSnapshot struct {
	sid       string
	name      string
	expiresAt int64
}

type snapSaveJob struct {
	snapshotID  string
	sourceHotel string
	hotelSnapID string
	guest       string
	name        string
	expiresAt   int64
}

// snapshotStoreLine is one snapshot's shared-storage catalog record in
// state_dir/snapshot-store.json. Never stores any secret key.
type snapshotStoreLine struct {
	SnapshotID          string            `json:"snapshot_id"`
	SourceHotel         string            `json:"source_hotel"`
	HotelSnapID         string            `json:"hotel_snap_id"`
	Guest               string            `json:"guest"`
	Name                string            `json:"name,omitempty"`
	Bucket              string            `json:"bucket"`
	Prefix              string            `json:"prefix"`
	State               string            `json:"state"`
	Created             int64             `json:"created"`
	ExpiresAt           int64             `json:"expires_at"`
	SealedBytes         int64             `json:"sealed_bytes,omitempty"`
	ManifestSHA         string            `json:"manifest_sha256,omitempty"`
	KeyWraps            []json.RawMessage `json:"key_wraps,omitempty"`
	ImportedHotels      []string          `json:"imported_hotels,omitempty"`
	PendingHotelDeletes []string          `json:"pending_hotel_deletes,omitempty"`
	PendingTokenID      string            `json:"pending_token_id,omitempty"`
	Attempts            int               `json:"attempts,omitempty"`
	RetryAt             int64             `json:"retry_at,omitempty"`
	DeletingSince       int64             `json:"deleting_since,omitempty"`
	LastError           string            `json:"last_error,omitempty"`
}

type snapshotStoreDoc struct {
	Version          int                  `json:"version"`
	On               bool                 `json:"on,omitempty"`
	RestoreOn        bool                 `json:"restore_on,omitempty"`
	AttestedResealOn bool                 `json:"attested_reseal_on,omitempty"`
	EvacuateOn       bool                 `json:"evacuate_on,omitempty"`
	Guests           []string             `json:"guests"`
	Hotels           []string             `json:"hotels,omitempty"`
	Snapshots        []*snapshotStoreLine `json:"snapshots"`
}

type snapshotStoreState struct {
	err              error // unreadable snapshot-store.json: fenced, never overwritten
	on               bool  // copy-on-save switch (default off)
	restoreOn        bool  // cross-hotel restore switch (default off)
	attestedResealOn bool  // Spec 068 attested X25519 reseal relay switch (default off)
	evacuateOn       bool  // Way 1 operator move-out / bring-back switch (default off)
	file             bool
	guests           []string
	hotels           []string
	entries          map[string]*snapshotStoreLine // snapshot_id -> line
	inFlight         map[string]bool               // snapshot_id currently offloading or deleting
	queue            chan snapSaveJob
	wake             chan struct{}

	// Cross-hotel restore cache & single-flight (snapshot_restore.go).
	restoreMu sync.Mutex
	imported  map[string]string        // targetHotel|snapshotID -> target boot key
	importing map[string]*importFlight // targetHotel|snapshotID -> in-flight import
}

type importFlight struct {
	done chan struct{}
	err  error
}

func newSnapshotStoreState() *snapshotStoreState {
	return &snapshotStoreState{
		guests:    []string{},
		hotels:    []string{},
		entries:   map[string]*snapshotStoreLine{},
		inFlight:  map[string]bool{},
		queue:     make(chan snapSaveJob, snapStoreQueueCap),
		wake:      make(chan struct{}, 1),
		imported:  map[string]string{},
		importing: map[string]*importFlight{},
	}
}

func (l *snapshotStoreLine) check() error {
	switch {
	case !snapStoreHotelRe.MatchString(l.SourceHotel):
		return errors.New("bad source_hotel")
	case !snapStoreSIDRe.MatchString(l.HotelSnapID):
		return errors.New("bad hotel_snap_id")
	case l.SnapshotID != l.SourceHotel+"."+l.HotelSnapID:
		return errors.New("snapshot_id must be <source_hotel>.<hotel_snap_id>")
	case !roomStorageGuestRe.MatchString(l.Guest):
		return errors.New("bad guest")
	case !hippiusBucketRe.MatchString(l.Bucket):
		return errors.New("bad bucket")
	case l.Prefix != "snap/"+l.SourceHotel+"/"+l.HotelSnapID+"/":
		return errors.New("prefix must be snap/<hotel>/<sid>/")
	case l.State != snapStatePending && l.State != snapStateCopying && l.State != snapStateStored &&
		l.State != snapStateFailed && l.State != snapStateUnsupported && l.State != snapStateDeleting:
		return errors.New("bad state")
	case l.ManifestSHA != "" && !snapStoreSHARe.MatchString(l.ManifestSHA):
		return errors.New("bad manifest_sha256")
	case l.PendingTokenID != "" && !hippiusTokenIDRe.MatchString(l.PendingTokenID):
		return errors.New("bad pending_token_id")
	}
	for _, h := range l.ImportedHotels {
		if !snapStoreHotelRe.MatchString(h) {
			return errors.New("bad imported_hotel")
		}
	}
	for _, h := range l.PendingHotelDeletes {
		if !snapStoreHotelRe.MatchString(h) {
			return errors.New("bad pending_hotel_delete")
		}
	}
	return nil
}

func parseSnapshotStoreDoc(raw []byte) (snapshotStoreDoc, error) {
	var doc snapshotStoreDoc
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil || dec.More() {
		return doc, errors.New("not a version 1 snapshot-store document")
	}
	if doc.Version != 1 {
		return doc, fmt.Errorf("version %d", doc.Version)
	}
	for _, g := range doc.Guests {
		if !roomStorageGuestRe.MatchString(g) {
			return doc, errors.New("bad guest")
		}
	}
	for _, h := range doc.Hotels {
		if !snapStoreHotelRe.MatchString(h) {
			return doc, errors.New("bad hotel")
		}
	}
	seen := map[string]bool{}
	for _, l := range doc.Snapshots {
		if l == nil || seen[l.SnapshotID] {
			return doc, errors.New("bad or duplicate snapshot")
		}
		seen[l.SnapshotID] = true
		if err := l.check(); err != nil {
			return doc, fmt.Errorf("%s: %w", l.SnapshotID, err)
		}
	}
	return doc, nil
}

// loadSnapshotStore reads snapshot-store.json into s.st.snap. An unreadable
// file fences snapshot storage only, leaving VMs and sandbox disks untouched.
func (s *vmStore) loadSnapshotStore() {
	st := s.st
	ss := newSnapshotStoreState()
	st.snap = ss
	raw, err := os.ReadFile(filepath.Join(s.dir, snapStoreFile))
	if os.IsNotExist(err) {
		return
	}
	var doc snapshotStoreDoc
	if err == nil {
		doc, err = parseSnapshotStoreDoc(raw)
	}
	if err != nil {
		ss.err = fmt.Errorf("%s: %w", snapStoreFile, err)
		s.opsAlert(fmt.Sprintf("SNAPSHOT STORAGE NOT LOADED: %v; snapshot Hippius copy and restore stay off and the file is not overwritten until it is fixed and the broker restarts.", ss.err))
		return
	}
	ss.file = true
	ss.on, ss.restoreOn, ss.attestedResealOn, ss.evacuateOn = doc.On, doc.RestoreOn, doc.AttestedResealOn, doc.EvacuateOn
	ss.guests = append([]string{}, doc.Guests...)
	ss.hotels = append([]string{}, doc.Hotels...)
	for _, l := range doc.Snapshots {
		// Any entry that was mid-copy before a restart goes back to pending so
		// the loop revokes PendingTokenID and retries cleanly.
		if l.State == snapStateCopying {
			l.State = snapStatePending
		}
		ss.entries[l.SnapshotID] = l
	}
	st.snapOn.Store(ss.on)
	st.snapRestoreOn.Store(ss.restoreOn)
	log.Printf("snapshots: Hippius catalog: %d entries, copy on %v, restore on %v, attested_reseal on %v, evacuate on %v, guests %v", len(ss.entries), ss.on, ss.restoreOn, ss.attestedResealOn, ss.evacuateOn, ss.guests)
}

func (s *vmStore) snapshotStoreAnyOnLocked() bool {
	if s.st == nil || s.st.snap == nil || s.st.snap.err != nil {
		return false
	}
	return s.st.snap.on || s.st.snap.restoreOn
}

// saveSnapshotStoreLocked writes snapshot-store.json atomically. Never while
// fenced. Caller holds s.mu.
func (s *vmStore) saveSnapshotStoreLocked() error {
	st := s.st
	if st == nil || st.snap == nil || st.snap.err != nil {
		return nil
	}
	if st.saveHook != nil {
		if err := st.saveHook(snapStoreFile); err != nil {
			return err
		}
	}
	ss := st.snap
	doc := snapshotStoreDoc{
		Version:          1,
		On:               ss.on,
		RestoreOn:        ss.restoreOn,
		AttestedResealOn: ss.attestedResealOn,
		EvacuateOn:       ss.evacuateOn,
		Guests:           append([]string{}, ss.guests...),
		Hotels:           append([]string{}, ss.hotels...),
		Snapshots:        make([]*snapshotStoreLine, 0, len(ss.entries)),
	}
	for _, l := range ss.entries {
		doc.Snapshots = append(doc.Snapshots, l)
	}
	sort.Slice(doc.Snapshots, func(i, j int) bool { return doc.Snapshots[i].SnapshotID < doc.Snapshots[j].SnapshotID })
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileDurable(filepath.Join(s.dir, snapStoreFile), raw); err != nil {
		return err
	}
	ss.file = true
	return nil
}

// snapshotStoreCopyGateLocked checks whether copy-on-save may run for (guest,
// hotel) and returns the open bucket name. Caller holds s.mu.
func (s *vmStore) snapshotStoreCopyGateLocked(guest, hotelID string) (string, bool) {
	st := s.st
	if st == nil || st.err != nil || st.snap == nil || st.snap.err != nil || !st.snap.on {
		return "", false
	}
	if !slices.Contains(st.snap.guests, guest) {
		return "", false
	}
	if len(st.snap.hotels) > 0 && !slices.Contains(st.snap.hotels, hotelID) {
		return "", false
	}
	ok, _ := s.storageHealthLocked()
	if !ok {
		return "", false
	}
	bucket := s.pickBucketLocked("")
	if bucket == "" {
		return "", false
	}
	return bucket, true
}

// onSnapshotSaved enqueues an async Hippius copy after roomSnapshot has already
// written its 2xx response to the caller. Fast path when off: one atomic bool
// load, zero locks, zero I/O.
func (b *broker) onSnapshotSaved(g *guestState, h *hotel, saved savedSnapshot) {
	s := b.vms
	if s == nil || s.st == nil || !s.st.snapOn.Load() || saved.sid == "" {
		return
	}
	if !snapStoreHotelRe.MatchString(h.cfg.ID) || !snapStoreSIDRe.MatchString(saved.sid) {
		return
	}
	ss := s.st.snap
	if ss == nil {
		return
	}
	job := snapSaveJob{
		snapshotID:  h.cfg.ID + "." + saved.sid,
		sourceHotel: h.cfg.ID,
		hotelSnapID: saved.sid,
		guest:       g.cfg.ID,
		name:        saved.name,
		expiresAt:   saved.expiresAt,
	}
	select {
	case ss.queue <- job:
	default:
		log.Printf("snapshots: Hippius copy queue full; %s will not be copied automatically", job.snapshotID)
	}
}

// snapshotStoreLoop runs the background copy workers and periodic expiry /
// delete / retry sweep.
func (b *broker) snapshotStoreLoop(ctx context.Context) {
	s := b.vms
	if s == nil || s.st == nil || s.st.snap == nil {
		return
	}
	ss := s.st.snap
	var wg sync.WaitGroup
	for i := 0; i < snapStoreWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case job := <-ss.queue:
					b.handleSnapSaveJob(ctx, job)
				}
			}
		}()
	}
	defer wg.Wait()
	tick := time.NewTicker(snapStoreTickEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			b.snapshotStoreTick(ctx)
		case <-ss.wake:
			b.snapshotStoreTick(ctx)
		}
	}
}

func (b *broker) handleSnapSaveJob(ctx context.Context, job snapSaveJob) {
	s := b.vms
	if s == nil || s.st == nil || s.st.snap == nil {
		return
	}
	s.mu.Lock()
	bucket, ok := s.snapshotStoreCopyGateLocked(job.guest, job.sourceHotel)
	if !ok {
		s.mu.Unlock()
		return
	}
	ss := s.st.snap
	now := s.now().Unix()
	if existing := ss.entries[job.snapshotID]; existing != nil {
		// Repeat get-or-create snapshot name: already tracked.
		state := existing.State
		s.mu.Unlock()
		if state == snapStatePending {
			b.snapshotStoreCopyOne(ctx, job.snapshotID)
		}
		return
	}
	exp := job.expiresAt
	if exp <= now {
		exp = now + snapStoreDefaultTTL
	}
	ss.entries[job.snapshotID] = &snapshotStoreLine{
		SnapshotID:  job.snapshotID,
		SourceHotel: job.sourceHotel,
		HotelSnapID: job.hotelSnapID,
		Guest:       job.guest,
		Name:        job.name,
		Bucket:      bucket,
		Prefix:      "snap/" + job.sourceHotel + "/" + job.hotelSnapID + "/",
		State:       snapStatePending,
		Created:     now,
		ExpiresAt:   exp,
	}
	if err := s.saveSnapshotStoreLocked(); err != nil {
		delete(ss.entries, job.snapshotID)
		s.mu.Unlock()
		log.Printf("snapshots: %s not saved for %s: %v", snapStoreFile, job.snapshotID, err)
		return
	}
	s.mu.Unlock()
	b.snapshotStoreCopyOne(ctx, job.snapshotID)
}

func (b *broker) snapshotStoreCopyOne(ctx context.Context, snapID string) {
	s := b.vms
	if s == nil || s.st == nil || s.st.snap == nil {
		return
	}
	s.mu.Lock()
	st := s.st
	ss := st.snap
	if !s.storageLiveLocked() || ss.err != nil {
		s.mu.Unlock()
		return
	}
	e := ss.entries[snapID]
	if e == nil || ss.inFlight[snapID] || e.State == snapStateStored || e.State == snapStateDeleting || e.State == snapStateUnsupported {
		s.mu.Unlock()
		return
	}
	now := s.now().Unix()
	if e.RetryAt > now {
		s.mu.Unlock()
		return
	}
	if e.Attempts >= snapStoreMaxAttempts {
		s.mu.Unlock()
		return
	}
	ss.inFlight[snapID] = true
	e.State = snapStateCopying
	pending := e.PendingTokenID
	sourceHotel, hotelSnapID, guestID := e.SourceHotel, e.HotelSnapID, e.Guest
	bucket, prefix := e.Bucket, e.Prefix
	endpoint, region := st.cfg.S3Endpoint, st.cfg.S3Region
	client := st.client
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(ss.inFlight, snapID)
		s.mu.Unlock()
	}()

	failCopy := func(errMsg string, permanent bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		cur := ss.entries[snapID]
		if cur == nil || cur.State == snapStateDeleting {
			return
		}
		cur.LastError = errMsg
		if permanent {
			cur.State = snapStateUnsupported
		} else {
			cur.Attempts++
			if cur.Attempts >= snapStoreMaxAttempts {
				cur.State = snapStateFailed
			} else {
				cur.State = snapStatePending
			}
			cur.RetryAt = st.backoffLocked("snap-copy/"+snapID, s.now().Unix())
		}
		_ = s.saveSnapshotStoreLocked()
	}

	// 1. Revoke any leftover upload token from a prior interrupted attempt.
	if pending != "" {
		if err := client.revokeSubToken(ctx, pending); err != nil {
			s.noteHippiusErr(err)
			failCopy("revoke pending token failed", false)
			return
		}
		s.mu.Lock()
		if cur := ss.entries[snapID]; cur != nil && cur.PendingTokenID == pending {
			cur.PendingTokenID = ""
			_ = s.saveSnapshotStoreLocked()
		}
		s.mu.Unlock()
	}

	h := b.hotelByID(sourceHotel)
	if h == nil {
		failCopy("source hotel unknown", false)
		return
	}
	g := b.guestByID(guestID)
	if g == nil {
		failCopy("guest unknown", true)
		return
	}
	ip := roomStorageEgressIP(h)
	if ip == "" {
		failCopy("source hotel has no public egress_ip label", false)
		return
	}

	// 2. Mint a short-lived upload sub-token scoped strictly to this snapshot prefix.
	exp := s.now().Add(snapStoreUploadTokenTTL)
	tokName := snapTokenName("csnp", sourceHotel, hotelSnapID, s.now().Unix())
	tokID, akid, secret, err := client.createSubToken(ctx, tokName, bucket, prefix, []string{ip}, exp)
	if err != nil {
		s.noteHippiusErr(err)
		failCopy("hippius sub-token mint failed", false)
		return
	}

	// Persist PendingTokenID (never the secret) so a crash can revoke it.
	s.mu.Lock()
	if cur := ss.entries[snapID]; cur == nil || cur.State == snapStateDeleting {
		s.mu.Unlock()
		_ = client.revokeSubToken(context.WithoutCancel(ctx), tokID)
		return
	} else {
		cur.PendingTokenID = tokID
		_ = s.saveSnapshotStoreLocked()
	}
	s.mu.Unlock()

	// Always revoke the short-lived upload token as soon as offload completes.
	defer func() {
		rerr := client.revokeSubToken(context.WithoutCancel(ctx), tokID)
		if rerr != nil {
			s.noteHippiusErr(rerr)
			log.Printf("snapshots: upload token %s for %s not revoked: %v; expires at %s", tokID, snapID, rerr, exp.UTC().Format(time.RFC3339))
			return
		}
		s.mu.Lock()
		if cur := ss.entries[snapID]; cur != nil && cur.PendingTokenID == tokID {
			cur.PendingTokenID = ""
			_ = s.saveSnapshotStoreLocked()
		}
		s.mu.Unlock()
	}()

	// 3. Ask the sealed guest on the source hotel to seal & upload to Hippius.
	reqBody, err := json.Marshal(map[string]any{
		"endpoint":          endpoint,
		"region":            region,
		"bucket":            bucket,
		"prefix":            prefix,
		"access_key_id":     akid,
		"secret_access_key": string(secret),
		"expires_at":        exp.UTC().Truncate(time.Second).Format(time.RFC3339),
	})
	if err != nil {
		failCopy("marshal offload body failed", false)
		return
	}
	status, _, resp, err := h.doGuest(ctx, g, http.MethodPost, "/v1/snapshots/"+url.PathEscape(hotelSnapID)+"/offload", nil, reqBody, snapStoreOffloadTimeout)
	if err != nil {
		failCopy("source hotel offload unreachable", false)
		return
	}
	if status == http.StatusNotFound || status == http.StatusNotImplemented {
		// Older hotel API image without /offload: stop retrying until rolled.
		failCopy(fmt.Sprintf("source hotel offload unsupported (HTTP %d)", status), true)
		return
	}
	if status/100 != 2 {
		failCopy(fmt.Sprintf("source hotel offload HTTP %d", status), false)
		return
	}
	var out struct {
		SealedBytes int64             `json:"sealed_bytes"`
		ManifestSHA string            `json:"manifest_sha256"`
		KeyWraps    []json.RawMessage `json:"key_wraps"`
	}
	if err := json.Unmarshal(resp, &out); err != nil {
		failCopy("invalid offload response JSON", false)
		return
	}
	if out.ManifestSHA != "" && !snapStoreSHARe.MatchString(out.ManifestSHA) {
		failCopy("invalid manifest_sha256 in offload response", false)
		return
	}

	s.mu.Lock()
	cur := ss.entries[snapID]
	if cur != nil && cur.State != snapStateDeleting {
		cur.State = snapStateStored
		cur.SealedBytes = out.SealedBytes
		cur.ManifestSHA = out.ManifestSHA
		cur.KeyWraps = out.KeyWraps
		cur.LastError = ""
		cur.RetryAt = 0
		delete(st.retry, "snap-copy/"+snapID)
		_ = s.saveSnapshotStoreLocked()
		log.Printf("snapshots: copied %s to %s/%s (%d bytes)", snapID, bucket, prefix, out.SealedBytes)
	}
	s.mu.Unlock()
}

// snapTokenName builds a hippiusNameRe-safe sub-token name <= 128 chars.
func snapTokenName(kind, hotelID, sid string, ts int64) string {
	base := fmt.Sprintf("%s-%s-%s-%d", kind, hotelID, sid, ts)
	if len(base) <= 128 {
		return base
	}
	suffix := fmt.Sprintf("-%d", ts)
	keep := 128 - len(suffix)
	if keep < 1 {
		keep = 1
	}
	return base[:keep] + suffix
}

// snapshotStoreLookupByHotelSIDLocked returns the catalog entry matching
// (guestID, hotelID, sid) whether hotelID is the source hotel or a recorded
// imported target hotel. Caller holds s.mu.
func snapshotStoreLookupByHotelSIDLocked(ss *snapshotStoreState, guestID, hotelID, sid string) *snapshotStoreLine {
	if e := ss.entries[hotelID+"."+sid]; e != nil && (guestID == "" || e.Guest == guestID) {
		return e
	}
	for _, e := range ss.entries {
		if guestID != "" && e.Guest != guestID {
			continue
		}
		if e.HotelSnapID != sid {
			continue
		}
		if e.SourceHotel == hotelID || slices.Contains(e.ImportedHotels, hotelID) {
			return e
		}
	}
	return nil
}

// recordImportedHotel persists targetHotel on snapID's catalog entry before
// importing onto targetHotel so a later delete always knows to clean it up,
// even across a broker restart.
func (b *broker) recordImportedHotel(snapID, targetHotel string) {
	s := b.vms
	if s == nil || s.st == nil || s.st.snap == nil || targetHotel == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.st.snap
	if ss.err != nil {
		return
	}
	e := ss.entries[snapID]
	if e == nil || e.SourceHotel == targetHotel || slices.Contains(e.ImportedHotels, targetHotel) {
		return
	}
	e.ImportedHotels = append(e.ImportedHotels, targetHotel)
	sort.Strings(e.ImportedHotels)
	_ = s.saveSnapshotStoreLocked()
}

func (b *broker) removeImportedHotel(snapID, holdingHotel string) {
	s := b.vms
	if s == nil || s.st == nil || s.st.snap == nil || holdingHotel == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.st.snap
	if ss.err != nil {
		return
	}
	e := ss.entries[snapID]
	if e == nil || !slices.Contains(e.ImportedHotels, holdingHotel) {
		return
	}
	e.ImportedHotels = slices.DeleteFunc(e.ImportedHotels, func(h string) bool { return h == holdingHotel })
	_ = s.saveSnapshotStoreLocked()
}

// deleteSnapshotOnHotel sends DELETE /v1/snapshots/<sid> to one hotel.
// Returns true when the copy is confirmed gone (2xx or 404).
func (b *broker) deleteSnapshotOnHotel(ctx context.Context, g *guestState, hotelID, sid string) bool {
	h := b.hotelByID(hotelID)
	if h == nil {
		return true
	}
	status, _, _, err := h.doGuest(ctx, g, http.MethodDelete, "/v1/snapshots/"+url.PathEscape(sid), nil, nil, 15*time.Second)
	if err != nil {
		return false
	}
	return status/100 == 2 || status == http.StatusNotFound
}

// onSnapshotDeleted marks a catalog entry deleting after customer delete,
// removes any restored copies on other hotels (immediately when reachable,
// persisted in PendingHotelDeletes for teardown retry otherwise), and wakes
// the teardown loop.
func (b *broker) onSnapshotDeleted(ctx context.Context, g *guestState, deletedHotel, sid string) {
	s := b.vms
	if s == nil || s.st == nil || s.st.snap == nil {
		return
	}
	guestID := ""
	if g != nil {
		guestID = g.cfg.ID
	}
	s.mu.Lock()
	ss := s.st.snap
	if ss.err != nil {
		s.mu.Unlock()
		return
	}
	e := snapshotStoreLookupByHotelSIDLocked(ss, guestID, deletedHotel, sid)
	if e == nil {
		s.mu.Unlock()
		return
	}
	canonicalID := e.SnapshotID
	hotelSnapID := e.HotelSnapID
	var others []string
	if e.SourceHotel != "" && e.SourceHotel != deletedHotel {
		others = append(others, e.SourceHotel)
	}
	for _, ih := range e.ImportedHotels {
		if ih != deletedHotel && !slices.Contains(others, ih) {
			others = append(others, ih)
		}
	}
	for _, ph := range e.PendingHotelDeletes {
		if ph != deletedHotel && !slices.Contains(others, ph) {
			others = append(others, ph)
		}
	}
	sort.Strings(others)
	e.State = snapStateDeleting
	if e.DeletingSince == 0 {
		e.DeletingSince = s.now().Unix()
	}
	e.PendingHotelDeletes = others
	e.ImportedHotels = slices.DeleteFunc(slices.Clone(e.ImportedHotels), func(hid string) bool { return hid == deletedHotel })
	_ = s.saveSnapshotStoreLocked()
	s.mu.Unlock()

	b.clearImportedSnapshot(canonicalID)

	if len(others) > 0 && g != nil {
		delCtx := context.WithoutCancel(ctx)
		if _, hasDeadline := delCtx.Deadline(); !hasDeadline {
			var cancel context.CancelFunc
			delCtx, cancel = context.WithTimeout(delCtx, 20*time.Second)
			defer cancel()
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		var gone []string
		for _, hid := range others {
			wg.Add(1)
			go func(hid string) {
				defer wg.Done()
				if b.deleteSnapshotOnHotel(delCtx, g, hid, hotelSnapID) {
					mu.Lock()
					gone = append(gone, hid)
					mu.Unlock()
				}
			}(hid)
		}
		wg.Wait()
		if len(gone) > 0 {
			s.mu.Lock()
			if cur := ss.entries[canonicalID]; cur != nil {
				cur.PendingHotelDeletes = slices.DeleteFunc(cur.PendingHotelDeletes, func(hid string) bool {
					return slices.Contains(gone, hid)
				})
				cur.ImportedHotels = slices.DeleteFunc(cur.ImportedHotels, func(hid string) bool {
					return slices.Contains(gone, hid)
				})
				_ = s.saveSnapshotStoreLocked()
			}
			s.mu.Unlock()
		}
	}

	select {
	case ss.wake <- struct{}{}:
	default:
	}
}

// snapshotStoreTick handles expiry transitions, pending retries, and prefix
// teardown for deleted/expired snapshots.
func (b *broker) snapshotStoreTick(ctx context.Context) {
	s := b.vms
	if s == nil || s.st == nil || s.st.snap == nil {
		return
	}
	s.mu.Lock()
	st := s.st
	ss := st.snap
	if !s.storageLiveLocked() || ss.err != nil {
		s.mu.Unlock()
		return
	}
	now := s.now().Unix()
	changed := false
	var toCopy, toDelete []string
	for id, e := range ss.entries {
		if e.State != snapStateDeleting && e.ExpiresAt > 0 && now >= e.ExpiresAt+snapStoreDeleteGrace {
			e.State = snapStateDeleting
			e.DeletingSince = now
			changed = true
		}
		if ss.inFlight[id] {
			continue
		}
		switch e.State {
		case snapStateDeleting:
			toDelete = append(toDelete, id)
		case snapStatePending:
			if ss.on && e.RetryAt <= now && e.Attempts < snapStoreMaxAttempts {
				toCopy = append(toCopy, id)
			}
		}
	}
	if changed {
		_ = s.saveSnapshotStoreLocked()
	}
	s.mu.Unlock()

	for _, id := range toDelete {
		if ctx.Err() != nil {
			return
		}
		b.snapshotStoreTeardownOne(ctx, id)
	}
	for _, id := range toCopy {
		if ctx.Err() != nil {
			return
		}
		b.snapshotStoreCopyOne(ctx, id)
	}
}

func (b *broker) snapshotStoreTeardownOne(ctx context.Context, snapID string) {
	s := b.vms
	if s == nil || s.st == nil || s.st.snap == nil {
		return
	}
	s.mu.Lock()
	st := s.st
	ss := st.snap
	if !s.storageLiveLocked() || ss.err != nil {
		s.mu.Unlock()
		return
	}
	e := ss.entries[snapID]
	if e == nil || e.State != snapStateDeleting || ss.inFlight[snapID] {
		s.mu.Unlock()
		return
	}
	ss.inFlight[snapID] = true
	pending := e.PendingTokenID
	bucket, prefix := e.Bucket, e.Prefix
	hotelSnapID := e.HotelSnapID
	guestID := e.Guest
	pendingDeletes := append([]string(nil), e.PendingHotelDeletes...)
	client := st.client
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(ss.inFlight, snapID)
		s.mu.Unlock()
	}()

	if len(pendingDeletes) > 0 {
		g := b.guestByID(guestID)
		var remaining []string
		for _, hid := range pendingDeletes {
			if g == nil || b.deleteSnapshotOnHotel(ctx, g, hid, hotelSnapID) {
				continue
			}
			remaining = append(remaining, hid)
		}
		s.mu.Lock()
		if cur := ss.entries[snapID]; cur != nil {
			cur.PendingHotelDeletes = remaining
			cur.ImportedHotels = slices.DeleteFunc(cur.ImportedHotels, func(hid string) bool {
				return !slices.Contains(remaining, hid)
			})
			_ = s.saveSnapshotStoreLocked()
		}
		s.mu.Unlock()
		if len(remaining) > 0 {
			// Keep deleting entry until unreachable replica hotels confirm deletion.
			log.Printf("snapshots: delete of %s still pending on hotels %v", snapID, remaining)
		}
	}

	if pending != "" {
		if err := client.revokeSubToken(ctx, pending); err != nil {
			s.noteHippiusErr(err)
			return
		}
		s.mu.Lock()
		if cur := ss.entries[snapID]; cur != nil && cur.PendingTokenID == pending {
			cur.PendingTokenID = ""
			_ = s.saveSnapshotStoreLocked()
		}
		s.mu.Unlock()
	}
	if _, err := client.deletePrefix(ctx, bucket, prefix); err != nil {
		s.noteHippiusErr(err)
		log.Printf("snapshots: deletePrefix %s/%s for %s failed: %v", bucket, prefix, snapID, err)
		return
	}
	s.mu.Lock()
	if cur := ss.entries[snapID]; cur != nil && len(cur.PendingHotelDeletes) > 0 {
		// Hippius prefix is gone, but keep the entry until remaining replica hotels are cleaned.
		_ = s.saveSnapshotStoreLocked()
		s.mu.Unlock()
		b.clearImportedSnapshot(snapID)
		return
	}
	delete(ss.entries, snapID)
	delete(st.retry, "snap-copy/"+snapID)
	_ = s.saveSnapshotStoreLocked()
	s.mu.Unlock()
	b.clearImportedSnapshot(snapID)
}

// snapshotCopyState returns the catalog copy state for hotel_snapshots.go, or
// "" when the snapshot has no catalog entry.
func (b *broker) snapshotCopyState(snapID string) string {
	s := b.vms
	if s == nil || s.st == nil || s.st.snap == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.st.snap.entries[snapID]; e != nil {
		return e.State
	}
	return ""
}

// Admin routes: GET/POST /v1/broker/storage/snapshots (wired in vm_storage_admin.go).
func (b *broker) storageSnapshotsGet(w http.ResponseWriter, r *http.Request) {
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.st.snap
	if ss == nil {
		writeJSON(w, 200, map[string]any{"on": false, "restore_on": false, "attested_reseal_on": false, "evacuate_on": false, "guests": []string{}, "hotels": []string{}, "snapshots": []any{}})
		return
	}
	out := make([]map[string]any, 0, len(ss.entries))
	for _, e := range ss.entries {
		out = append(out, map[string]any{
			"snapshot_id":     e.SnapshotID,
			"source_hotel":    e.SourceHotel,
			"guest":           e.Guest,
			"name":            e.Name,
			"bucket":          e.Bucket,
			"prefix":          e.Prefix,
			"state":           e.State,
			"created":         e.Created,
			"expires_at":      e.ExpiresAt,
			"sealed_bytes":    e.SealedBytes,
			"manifest_sha256": e.ManifestSHA,
			"imported_hotels": append([]string{}, e.ImportedHotels...),
			"attempts":        e.Attempts,
			"last_error":      e.LastError,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["snapshot_id"].(string) < out[j]["snapshot_id"].(string) })
	resp := map[string]any{
		"on":                 ss.on,
		"restore_on":         ss.restoreOn,
		"attested_reseal_on": ss.attestedResealOn,
		"evacuate_on":        ss.evacuateOn,
		"guests":             append([]string{}, ss.guests...),
		"hotels":             append([]string{}, ss.hotels...),
		"snapshots":          out,
	}
	if ss.err != nil {
		resp["error"] = ss.err.Error()
	}
	writeJSON(w, 200, resp)
}

func (b *broker) storageSnapshotsSwitch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		On               *bool    `json:"on"`
		RestoreOn        *bool    `json:"restore_on"`
		AttestedResealOn *bool    `json:"attested_reseal_on"`
		EvacuateOn       *bool    `json:"evacuate_on"`
		Guests           []string `json:"guests"`
		Hotels           []string `json:"hotels"`
	}
	if !readVMBody(w, r, &req, false) {
		return
	}
	if req.On == nil && req.RestoreOn == nil && req.AttestedResealOn == nil && req.EvacuateOn == nil && req.Guests == nil && req.Hotels == nil {
		writeErr(w, 400, "invalid_request", "send at least one of on, restore_on, attested_reseal_on, evacuate_on, guests, hotels")
		return
	}
	for _, g := range req.Guests {
		if !roomStorageGuestRe.MatchString(g) {
			writeErr(w, 400, "invalid_guests", "a guest id must match "+roomStorageGuestRe.String())
			return
		}
	}
	for _, h := range req.Hotels {
		if !snapStoreHotelRe.MatchString(h) {
			writeErr(w, 400, "invalid_hotels", "a hotel id must match "+snapStoreHotelRe.String())
			return
		}
	}
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	ss := st.snap
	if ss == nil {
		ss = newSnapshotStoreState()
		st.snap = ss
	}
	if ss.err != nil {
		writeErr(w, 503, "storage_state_not_loaded", snapStoreFile+" did not read at start; fix it and restart the broker")
		return
	}
	prevOn, prevRestore, prevAttested, prevEvac, prevGuests, prevHotels := ss.on, ss.restoreOn, ss.attestedResealOn, ss.evacuateOn, ss.guests, ss.hotels
	if req.On != nil {
		ss.on = *req.On
	}
	if req.RestoreOn != nil {
		ss.restoreOn = *req.RestoreOn
	}
	if req.AttestedResealOn != nil {
		ss.attestedResealOn = *req.AttestedResealOn
	}
	if req.EvacuateOn != nil {
		ss.evacuateOn = *req.EvacuateOn
	}
	if req.Guests != nil {
		g := slices.Clone(req.Guests)
		slices.Sort(g)
		ss.guests = slices.Compact(g)
	}
	if req.Hotels != nil {
		h := slices.Clone(req.Hotels)
		slices.Sort(h)
		ss.hotels = slices.Compact(h)
	}
	if err := s.saveSnapshotStoreLocked(); err != nil {
		ss.on, ss.restoreOn, ss.attestedResealOn, ss.evacuateOn, ss.guests, ss.hotels = prevOn, prevRestore, prevAttested, prevEvac, prevGuests, prevHotels
		writeErr(w, 500, "state_not_saved", "the switch could not be recorded")
		return
	}
	st.snapOn.Store(ss.on)
	st.snapRestoreOn.Store(ss.restoreOn)
	if (ss.on && !prevOn) || (ss.restoreOn && !prevRestore) {
		select {
		case st.kick <- struct{}{}:
		default:
		}
	}
	writeJSON(w, 200, map[string]any{
		"on":                 ss.on,
		"restore_on":         ss.restoreOn,
		"attested_reseal_on": ss.attestedResealOn,
		"evacuate_on":        ss.evacuateOn,
		"guests":             append([]string{}, ss.guests...),
		"hotels":             append([]string{}, ss.hotels...),
	})
}
