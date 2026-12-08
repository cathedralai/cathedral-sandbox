package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type snapStoreTest struct {
	*testChain
	api    *fakeHippiusAPI
	s3     *fakeHippiusS3
	s      *vmStore
	cancel context.CancelFunc

	mu            sync.Mutex
	offloadDelay  time.Duration
	offloadStatus map[string]int // hotel -> forced HTTP status
	offloads      []map[string]any
	reseals       []map[string]any
	imports       []map[string]any
	importStatus  map[string]int // hotel -> forced HTTP status
	resealStatus  map[string]int // hotel -> forced HTTP status
}

func newSnapStoreTest(t *testing.T, on, restoreOn bool, guests ...string) *snapStoreTest {
	t.Helper()
	tc := newChain(t)
	for i, id := range []string{"a", "b", "c"} {
		egressHotel(tc, id, fmt.Sprintf("203.0.113.%d", 20+i))
	}
	s := &vmStore{dir: t.TempDir(), recs: map[string]*vmRecord{}, busy: map[string]bool{}, now: time.Now}
	s.loadStorageAtStart(&hippiusConfig{HotkeySS58: hippiusTestHotkey, SignerSocket: "/run/hippius-signer/sign.sock"}, nil)
	api := &fakeHippiusAPI{t: t, balance: "10.000000000"}
	apiSrv := httptest.NewServer(api)
	t.Cleanup(apiSrv.Close)
	s3, s3Srv := newFakeHippiusS3(t)
	c := newHippiusClientWith(apiSrv.URL, s3Srv.URL, hippiusRegion, hippiusTestHotkey, &fakeHippiusSigner{}, hippiusTestCred())
	c.backoffBase, c.backoffCap = time.Millisecond, 2*time.Millisecond
	s.mu.Lock()
	st := s.st
	st.client, st.masterErr = c, nil
	st.buckets.Buckets = []hippiusBucket{{Name: hippiusTestBucket, Open: true, Created: time.Now().Unix()}}
	st.signer = hippiusSignerStatus{Hotkey: hippiusTestHotkey, Receiver: hippiusReceiver, Day: "2026-12-08", Cap: 500}
	st.signerOK, st.signerAt = true, time.Now().Unix()
	st.balanceOK, st.balanceUSD, st.balanceAt = true, 10, time.Now().Unix()
	st.snap.on = on
	st.snap.restoreOn = restoreOn
	st.snap.guests = append([]string{}, guests...)
	st.snapOn.Store(on)
	st.snapRestoreOn.Store(restoreOn)
	s.mu.Unlock()
	tc.b.vms = s

	ctx, cancel := context.WithCancel(context.Background())

	stTest := &snapStoreTest{
		testChain:     tc,
		api:           api,
		s3:            s3,
		s:             s,
		cancel:        cancel,
		offloadStatus: map[string]int{},
		importStatus:  map[string]int{},
		resealStatus:  map[string]int{},
	}

	for id, fh := range tc.hotels {
		hotelID, hotel := id, fh
		hotel.mu.Lock()
		hotel.snapRoute = func(w http.ResponseWriter, r *http.Request, p string, req map[string]any) bool {
			return stTest.handleFakeHotelSnap(hotelID, hotel, w, r, p, req)
		}
		hotel.mu.Unlock()
	}

	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		tc.b.snapshotStoreLoop(ctx)
	}()
	// Registered after apiSrv.Close and s3Srv.Close so LIFO cleanup stops the
	// worker cleanly before fake Hippius servers shut down.
	t.Cleanup(func() {
		cancel()
		<-loopDone
	})
	return stTest
}

func (st *snapStoreTest) handleFakeHotelSnap(hotelID string, f *fakeHotel, w http.ResponseWriter, r *http.Request, p string, req map[string]any) bool {
	switch {
	case strings.HasPrefix(p, "/v1/snapshots/") && strings.HasSuffix(p, "/offload") && r.Method == http.MethodPost:
		sid := strings.TrimSuffix(strings.TrimPrefix(p, "/v1/snapshots/"), "/offload")
		st.mu.Lock()
		delay := st.offloadDelay
		forced := st.offloadStatus[hotelID]
		st.offloads = append(st.offloads, map[string]any{"hotel": hotelID, "sid": sid, "req": req})
		st.mu.Unlock()
		if delay > 0 {
			f.mu.Unlock()
			time.Sleep(delay)
			f.mu.Lock()
		}
		if forced != 0 {
			writeErr(w, forced, "offload_error", "forced offload error")
			return true
		}
		bucket, _ := req["bucket"].(string)
		prefix, _ := req["prefix"].(string)
		// Simulate sealed objects uploaded to Hippius S3.
		st.s3.mu.Lock()
		if st.s3.buckets[bucket] == nil {
			st.s3.buckets[bucket] = map[string]int64{}
		}
		st.s3.buckets[bucket][prefix+"manifest.sealed"] = 256
		st.s3.buckets[bucket][prefix+"work.tar.gz.sealed"] = 1024
		st.s3.buckets[bucket][prefix+"image.tar.sealed"] = 2816
		st.s3.mu.Unlock()
		writeJSON(w, 200, map[string]any{
			"sealed_bytes":    4096,
			"manifest_sha256": strings.Repeat("a", 64),
			"key_wraps":       []map[string]any{{"kind": "k1", "wrap": "opaque-k1-wrap"}},
		})
		return true

	case strings.HasPrefix(p, "/v1/snapshots/") && strings.HasSuffix(p, "/reseal") && r.Method == http.MethodPost:
		sid := strings.TrimSuffix(strings.TrimPrefix(p, "/v1/snapshots/"), "/reseal")
		st.mu.Lock()
		forced := st.resealStatus[hotelID]
		st.reseals = append(st.reseals, map[string]any{"hotel": hotelID, "sid": sid, "req": req})
		st.mu.Unlock()
		if forced != 0 {
			writeErr(w, forced, "reseal_error", "forced reseal error")
			return true
		}
		writeJSON(w, 200, map[string]any{
			"key_wrap": map[string]any{
				"kind":         "x25519_reseal",
				"target_hotel": req["target_hotel"],
				"ciphertext":   "sealed-dek-for-target",
			},
		})
		return true

	case p == "/v1/snapshots/import" && r.Method == http.MethodPost:
		st.mu.Lock()
		forced := st.importStatus[hotelID]
		st.imports = append(st.imports, map[string]any{"hotel": hotelID, "req": req})
		st.mu.Unlock()
		if forced != 0 {
			writeErr(w, forced, "import_error", "forced import error")
			return true
		}
		sid, _ := req["snapshot_id"].(string)
		guest := r.Header.Get(guestHeader)
		doc := map[string]any{
			"snapshot_id": sid,
			"labels":      map[string]any{guestLabel: guest},
			"size_bytes":  10,
		}
		if name, ok := req["name"].(string); ok && name != "" {
			doc["name"] = name
		}
		f.snaps[sid] = doc
		writeJSON(w, 200, map[string]any{"imported": true, "snapshot_id": sid})
		return true
	}
	return false
}

func (st *snapStoreTest) waitCatalogState(t *testing.T, snapID, want string) *snapshotStoreLine {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st.s.mu.Lock()
		e := st.s.st.snap.entries[snapID]
		if e != nil && e.State == want && !st.s.st.snap.inFlight[snapID] {
			cp := *e
			st.s.mu.Unlock()
			return &cp
		}
		st.s.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	st.s.mu.Lock()
	e := st.s.st.snap.entries[snapID]
	st.s.mu.Unlock()
	t.Fatalf("snapshot %s did not reach state %q (got %+v)", snapID, want, e)
	return nil
}

func TestSnapshotCopyOnSaveAsyncAndCatalogRecord(t *testing.T) {
	st := newSnapStoreTest(t, false, false, "g1")
	// Switch on through admin route (also tests GET/POST /v1/broker/storage/snapshots).
	code, doc := st.call(t, "operator-key", "POST", "/v1/broker/storage/snapshots", map[string]any{
		"on":     true,
		"guests": []string{"g1"},
	})
	if code != 200 || doc["on"] != true {
		t.Fatalf("switch on: %d %v", code, doc)
	}
	st.mu.Lock()
	st.offloadDelay = 150 * time.Millisecond
	st.mu.Unlock()

	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	t0 := time.Now()
	sCode, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "rel-1", "ttl_seconds": 3600})
	saveDur := time.Since(t0)
	if sCode != 202 {
		t.Fatalf("snapshot save: %d %v", sCode, sDoc)
	}
	if saveDur >= 120*time.Millisecond {
		t.Fatalf("snapshot save blocked on async offload: took %v (offloadDelay=150ms)", saveDur)
	}
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)

	entry := st.waitCatalogState(t, snapID, snapStateStored)
	if entry.Bucket != hippiusTestBucket || entry.Prefix != "snap/c/"+entry.HotelSnapID+"/" {
		t.Fatalf("unexpected catalog location: %+v", entry)
	}
	if entry.SealedBytes != 4096 || entry.ManifestSHA != strings.Repeat("a", 64) || len(entry.KeyWraps) != 1 {
		t.Fatalf("unexpected catalog metadata: %+v", entry)
	}
	if entry.PendingTokenID != "" {
		t.Fatalf("pending upload token not cleared: %q", entry.PendingTokenID)
	}

	// Verify upload token was minted for source hotel egress IP and revoked immediately after offload.
	st.api.mu.Lock()
	if len(st.api.tokens) != 1 {
		st.api.mu.Unlock()
		t.Fatalf("expected 1 upload token minted, got %d", len(st.api.tokens))
	}
	tok := st.api.tokens[0]
	st.api.mu.Unlock()
	if tok.Prefix != entry.Prefix || tok.Status != "revoked" || len(tok.IPs) != 1 || tok.IPs[0] != "203.0.113.22" {
		t.Fatalf("unexpected upload token: %+v", tok)
	}

	// Verify snapshot-store.json contains no secrets and parses cleanly.
	raw, err := os.ReadFile(filepath.Join(st.s.dir, snapStoreFile))
	if err != nil {
		t.Fatalf("read snapshot-store.json: %v", err)
	}
	if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "hip_sec") {
		t.Fatalf("secret leaked into snapshot-store.json: %s", raw)
	}
	if _, err := parseSnapshotStoreDoc(raw); err != nil {
		t.Fatalf("parse snapshot-store.json: %v", err)
	}

	// Verify GET /v1/broker/hotels/c/snapshots annotates shared_copy.
	hCode, hDoc := st.call(t, "operator-key", "GET", "/v1/broker/hotels/c/snapshots", nil)
	if hCode != 200 {
		t.Fatalf("hotel snapshots: %d %v", hCode, hDoc)
	}
	snaps := hDoc["snapshots"].([]any)
	if len(snaps) != 1 || snaps[0].(map[string]any)["shared_copy"] != snapStateStored {
		t.Fatalf("hotel snapshots missing shared_copy=stored: %v", snaps)
	}
}

func TestSnapshotCopyOnSaveOffDoesNothing(t *testing.T) {
	st := newSnapStoreTest(t, false, false, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	sCode, _ := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "off-1"})
	if sCode != 202 {
		t.Fatalf("save: %d", sCode)
	}
	time.Sleep(50 * time.Millisecond)
	st.api.mu.Lock()
	calls := st.api.calls
	st.api.mu.Unlock()
	if calls != 0 {
		t.Fatalf("expected 0 Hippius calls when off, got %d", calls)
	}
}

func TestSnapshotCopyUnsupportedHotelStopsRetrying(t *testing.T) {
	st := newSnapStoreTest(t, true, false, "g1")
	st.mu.Lock()
	st.offloadStatus["c"] = 404
	st.mu.Unlock()

	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "old-hotel"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)

	st.waitCatalogState(t, snapID, snapStateUnsupported)
	st.api.mu.Lock()
	tok := st.api.tokens[0]
	st.api.mu.Unlock()
	if tok.Status != "revoked" {
		t.Fatalf("upload token not revoked after 404: %+v", tok)
	}
	// Another tick does not retry unsupported entries.
	st.b.snapshotStoreTick(context.Background())
	st.mu.Lock()
	nOff := len(st.offloads)
	st.mu.Unlock()
	if nOff != 1 {
		t.Fatalf("unsupported hotel retried: %d offloads", nOff)
	}
}

func TestSnapshotDeleteAndExpiryTearDownHippiusPrefix(t *testing.T) {
	st := newSnapStoreTest(t, true, false, "g1")
	room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
	_, sDoc := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "del-1"})
	snapID := sDoc["result"].(map[string]any)["snapshot_id"].(string)
	entry := st.waitCatalogState(t, snapID, snapStateStored)

	// Customer delete marks deleting and tears down Hippius prefix.
	dCode, _ := st.call(t, "key1", "DELETE", "/v1/snapshots/"+snapID, nil)
	if dCode != 200 {
		t.Fatalf("delete snapshot: %d", dCode)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st.s.mu.Lock()
		_, exists := st.s.st.snap.entries[snapID]
		st.s.mu.Unlock()
		if !exists {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st.s.mu.Lock()
	_, stillThere := st.s.st.snap.entries[snapID]
	st.s.mu.Unlock()
	if stillThere {
		t.Fatalf("entry %s still in catalog after delete teardown", snapID)
	}
	st.s3.mu.Lock()
	for k := range st.s3.buckets[entry.Bucket] {
		if strings.HasPrefix(k, entry.Prefix) {
			st.s3.mu.Unlock()
			t.Fatalf("S3 object %s left behind after delete", k)
		}
	}
	st.s3.mu.Unlock()

	// Expiry past expires_at + grace tears down prefix on tick.
	_, sDoc2 := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": "exp-1"})
	snapID2 := sDoc2["result"].(map[string]any)["snapshot_id"].(string)
	entry2 := st.waitCatalogState(t, snapID2, snapStateStored)
	st.s.mu.Lock()
	st.s.st.snap.entries[snapID2].ExpiresAt = time.Now().Unix() - snapStoreDeleteGrace - 10
	st.s.mu.Unlock()
	st.b.snapshotStoreTick(context.Background())
	st.s.mu.Lock()
	_, stillExp := st.s.st.snap.entries[snapID2]
	st.s.mu.Unlock()
	if stillExp {
		t.Fatalf("expired entry %s still in catalog after tick", snapID2)
	}
	st.s3.mu.Lock()
	for k := range st.s3.buckets[entry2.Bucket] {
		if strings.HasPrefix(k, entry2.Prefix) {
			st.s3.mu.Unlock()
			t.Fatalf("S3 object %s left behind after expiry", k)
		}
	}
	st.s3.mu.Unlock()
}

func TestSnapshotStoreUnreadableFileFencesWithoutOverwriting(t *testing.T) {
	dir := t.TempDir()
	bad := []byte("{corrupt json")
	if err := os.WriteFile(filepath.Join(dir, snapStoreFile), bad, 0o600); err != nil {
		t.Fatal(err)
	}
	s := &vmStore{dir: dir, recs: map[string]*vmRecord{}, busy: map[string]bool{}, now: time.Now}
	s.loadStorageAtStart(&hippiusConfig{HotkeySS58: hippiusTestHotkey, SignerSocket: "/run/hippius-signer/sign.sock"}, nil)
	if s.st.snap.err == nil || s.st.snap.on || s.st.snap.restoreOn {
		t.Fatalf("expected fenced snapshot store, got err=%v on=%v restore=%v", s.st.snap.err, s.st.snap.on, s.st.snap.restoreOn)
	}
	if s.st.err != nil {
		t.Fatalf("corrupt snapshot-store.json must not fence VM storage: %v", s.st.err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, snapStoreFile))
	if string(got) != string(bad) {
		t.Fatalf("corrupt snapshot-store.json was overwritten")
	}
}

func percentile(durs []time.Duration, pct float64) time.Duration {
	cp := append([]time.Duration(nil), durs...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(float64(len(cp)-1) * pct)
	return cp[idx]
}

func TestSnapshotSaveLatencyBeforeAfter(t *testing.T) {
	const iters = 20
	measure := func(on bool) (med, p95 time.Duration) {
		st := newSnapStoreTest(t, on, false, "g1")
		st.mu.Lock()
		st.offloadDelay = 150 * time.Millisecond
		st.mu.Unlock()
		room := st.room(t, "key1", map[string]any{"image": "alpine:3.20", "hotels": []string{"c"}})
		durs := make([]time.Duration, 0, iters)
		for i := 0; i < iters; i++ {
			t0 := time.Now()
			code, _ := st.call(t, "key1", "POST", "/v1/sandboxes/"+room+"/snapshot", map[string]any{"name": fmt.Sprintf("bench-%d", i)})
			d := time.Since(t0)
			if code != 202 {
				t.Fatalf("save %d: %d", i, code)
			}
			durs = append(durs, d)
		}
		return percentile(durs, 0.50), percentile(durs, 0.95)
	}

	bMed, bP95 := measure(false)
	aMed, aP95 := measure(true)
	t.Logf("SAVE_LATENCY before(off): median=%v p95=%v | after(on, 150ms async offload): median=%v p95=%v", bMed, bP95, aMed, aP95)
	// Save must stay well under the 150 ms async offload delay.
	if aP95 >= 100*time.Millisecond {
		t.Fatalf("save p95 slowed down by async offload: %v (before p95=%v)", aP95, bP95)
	}
}
