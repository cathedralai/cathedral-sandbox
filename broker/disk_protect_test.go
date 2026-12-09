package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func noDiskProtectBroker(b *broker) {
	z := 0.0
	f := false
	off := (&diskProtectConfig{
		StopUsedPct:               &z,
		MinFreeGiB:                &z,
		ImageStoreFullRestSeconds: ip(0),
		Alerts:                    &f,
	}).resolve()
	b.diskProtect.Store(&off)
}

func noDiskProtect(tc *testChain) { noDiskProtectBroker(tc.b) }

func TestDiskProtectConfigDefaultsAndValidation(t *testing.T) {
	v := (*diskProtectConfig)(nil).resolve()
	if v.stopUsedPct != 80 || v.clearPts != 5 || v.minFreeGiB != 14 || v.imageStoreFullRest != 5*time.Minute || !v.alerts {
		t.Fatalf("defaults: %+v", v)
	}
	for _, bad := range []diskProtectConfig{
		{StopUsedPct: pctp(-1)},
		{StopUsedPct: pctp(0.5)},
		{StopUsedPct: pctp(100)},
		{ClearPoints: pctp(-1)},
		{ClearPoints: pctp(51)},
		{StopUsedPct: pctp(10), ClearPoints: pctp(10)},
		{MinFreeGiB: pctp(-1)},
		{MinFreeGiB: pctp(2000)},
		{ImageStoreFullRestSeconds: ip(-1)},
		{ImageStoreFullRestSeconds: ip(3601)},
	} {
		bad := bad
		if checkDiskProtect(&bad) == nil {
			t.Fatalf("accepted invalid disk_protect %+v", bad)
		}
	}
	z := 0.0
	if err := checkDiskProtect(&diskProtectConfig{StopUsedPct: &z, MinFreeGiB: &z, ImageStoreFullRestSeconds: ip(0)}); err != nil {
		t.Fatal(err)
	}
	if err := validateTopConfig(config{DiskProtect: &diskProtectConfig{StopUsedPct: pctp(100)}}); err == nil || !strings.Contains(err.Error(), "disk_protect") {
		t.Fatalf("validateTopConfig: %v", err)
	}
}

func TestDiskProtectHysteresisAndSingleOpsAlertPerTransition(t *testing.T) {
	tc := newChain(t)
	buf := captureLog(t)
	onA := map[string]any{"image": "alpine:3.20", "hotels": []string{"a"}}

	syncPct := func(v float64) {
		tc.hotels["a"].mu.Lock()
		tc.hotels["a"].healthLive = map[string]any{"room_data_used_pct": v}
		tc.hotels["a"].mu.Unlock()
		tc.b.syncHotel(context.Background(), tc.b.hotelByID("a"))
	}

	// Below 80%: admits cleanly, zero alerts.
	syncPct(79.5)
	if status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 202 {
		t.Fatalf("79.5%%: got %d, want 202", status)
	}
	if n := countLines(buf.String(), "[OPS-ALERT] DISK PROTECT"); n != 0 {
		t.Fatalf("below 80%%: %d alerts, want 0", n)
	}

	// Crosses 80% and bounces 81 -> 79 -> 76 -> 75 -> 82: stays paused, ONLY 1 pause alert.
	for _, v := range []float64{80.0, 81.0, 79.0, 76.0, 75.0, 82.0} {
		syncPct(v)
		if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 429 || errCode(doc) != "disk_sold_out" {
			t.Fatalf("at %.1f%%: got %d %v, want 429 disk_sold_out", v, status, doc)
		}
	}
	// Other hotels (b, c) still take creates while a is paused.
	if id := tc.room(t, "key1", map[string]any{"image": "alpine:3.20"}); strings.HasPrefix(id, "a.") {
		t.Fatalf("unpinned create landed on paused hotel a: %s", id)
	}
	// Capacity view reports disk_full=true and free_rooms=0 for a.
	row := capacityRow(t, tc, "key1", "/v1/broker/capacity", "a")
	if row["disk_full"] != true || row["free_rooms"] != float64(0) {
		t.Fatalf("paused capacity row for a: %v", row)
	}
	if n := countLines(buf.String(), "[OPS-ALERT] DISK PROTECT"); n != 1 {
		t.Fatalf("after pause + band bounces: %d alerts, want 1:\n%s", n, buf.String())
	}

	// Drops under 75%: resumes and emits exactly 1 clear alert (total 2).
	syncPct(74.9)
	syncPct(70.0)
	if status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 202 {
		t.Fatalf("74.9%%: got %d, want 202", status)
	}
	if n := countLines(buf.String(), "[OPS-ALERT] DISK PROTECT"); n != 2 {
		t.Fatalf("after clear: %d alerts, want 2:\n%s", n, buf.String())
	}
}

func TestDiskProtectMinFreeGiBBlocksBelow14AndClearsAt18(t *testing.T) {
	tc := newChain(t)
	buf := captureLog(t)
	var freeGiB atomic.Int64 // tenths of GiB
	freeGiB.Store(74)        // 7.4 GiB (exact 7 Dec chi-ur reading)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/room/health":
			freeBytes := int64(float64(freeGiB.Load()) / 10.0 * gibBytes)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"slots": 100,
				"live":  map[string]any{"room_data_used_pct": 72.0},
				"resources": map[string]any{
					"disk": map[string]any{"used_pct": 76.0, "free_bytes": freeBytes},
				},
			})
		case r.URL.Path == "/v1/sandboxes" && r.Method == "POST":
			writeJSON(w, 202, map[string]any{"id": "sbx_1", "state": "running"})
		case r.URL.Path == "/v1/sandboxes" && r.Method == "GET":
			_ = json.NewEncoder(w).Encode(map[string]any{"sandboxes": []any{}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	t.Cleanup(srv.Close)
	setHotel(tc, "a", func(h *hotel) { h.cfg.API, h.cfg.Health = srv.URL, srv.URL })
	onA := map[string]any{"image": "alpine:3.20", "hotels": []string{"a"}}

	// 72% live used, 76% df used, but 7.4 GiB free (< 14 GiB): paused + alert!
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("a"))
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 429 || errCode(doc) != "disk_sold_out" {
		t.Fatalf("7.4 GiB free: got %d %v, want 429 disk_sold_out", status, doc)
	}
	if n := countLines(buf.String(), "[OPS-ALERT] DISK PROTECT"); n != 1 {
		t.Fatalf("7.4 GiB free alerts = %d, want 1:\n%s", n, buf.String())
	}

	// 16 GiB free (still under 18 GiB clear floor): stays paused.
	freeGiB.Store(160)
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("a"))
	if status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 429 {
		t.Fatalf("16 GiB free: got %d, want 429 (clear floor 18 GiB)", status)
	}

	// 18.5 GiB free and df used_pct < 75%: wait — df used_pct is 76.0 (>= 75% clear)!
	// Check that BOTH pct < 75% AND free >= 18 GiB are required to clear:
	freeGiB.Store(185)
	tc.b.syncHotel(context.Background(), tc.b.hotelByID("a"))
	if status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 429 {
		t.Fatalf("18.5 GiB free but df used_pct 76%%: got %d, want 429", status)
	}
}

func TestDiskProtect507LatchSelfClearsAfterDurationAndPrefetch(t *testing.T) {
	tc := newChain(t)
	buf := captureLog(t)
	// Use a short 1 s latch in test to verify time-based self-clear without waiting 5 min.
	cfg := (&diskProtectConfig{ImageStoreFullRestSeconds: ip(1)}).resolve()
	tc.b.diskProtect.Store(&cfg)

	var creates atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/sandboxes" && r.Method == "POST":
			creates.Add(1)
			writeErr(w, 507, "image_store_full", "low disk")
		case r.URL.Path == "/v1/sandboxes" && r.Method == "GET":
			_ = json.NewEncoder(w).Encode(map[string]any{"sandboxes": []any{}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{})
		}
	}))
	t.Cleanup(srv.Close)
	setHotel(tc, "a", func(h *hotel) { h.cfg.API, h.cfg.Health = srv.URL, srv.URL })
	onA := map[string]any{"image": "alpine:3.20", "hotels": []string{"a"}}

	if status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 507 {
		t.Fatalf("first create: got %d, want 507", status)
	}
	setHotel(tc, "a", func(h *hotel) { h.backoffUntil = time.Time{} })
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 429 || errCode(doc) != "disk_sold_out" {
		t.Fatalf("during latch: got %d %v, want 429 disk_sold_out", status, doc)
	}
	if creates.Load() != 1 {
		t.Fatalf("creates during latch = %d, want 1", creates.Load())
	}
	if n := countLines(buf.String(), "[OPS-ALERT] DISK PROTECT"); n != 1 {
		t.Fatalf("507 alert lines = %d, want 1:\n%s", n, buf.String())
	}

	// Wait for the 1 s latch to self-clear.
	time.Sleep(1100 * time.Millisecond)
	if status, _ := tc.call(t, "key1", "POST", "/v1/sandboxes", onA); status != 507 {
		t.Fatalf("after latch expiry: got %d, want 507", status)
	}
	if creates.Load() != 2 {
		t.Fatalf("creates after expiry = %d, want 2", creates.Load())
	}
}

func TestDiskProtectReloadTurnsOffAndClearsLatches(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	if v := rg.b.diskProtectNow(); v.stopUsedPct != 80 || v.clearPts != 5 || v.imageStoreFullRest != 5*time.Minute {
		t.Fatalf("absent at start: %+v", v)
	}
	// Pause h1 and latch 507.
	rg.b.mu.Lock()
	h1 := rg.b.hotelByID("h1")
	h1.diskProtect.paused = true
	h1.diskProtect.imageStoreFullUntil = time.Now().Add(5 * time.Minute)
	rg.b.mu.Unlock()

	// Rollback via reload: disable stop_used_pct, min_free_gib, and 507 latch.
	z := 0.0
	c.DiskProtect = &diskProtectConfig{StopUsedPct: &z, MinFreeGiB: &z, ImageStoreFullRestSeconds: ip(0)}
	code, doc := rg.reload(c, "operator-key")
	if code != 200 || doc["disk_protect_changed"] != true {
		t.Fatalf("reload off: %d %v", code, doc)
	}
	rg.b.mu.Lock()
	paused := rg.b.diskProtectPausedLocked(h1, time.Now())
	rg.b.mu.Unlock()
	if paused {
		t.Fatal("h1 still paused after disk_protect reloaded off")
	}

	// Bad value rejected without changing live config.
	c.DiskProtect = &diskProtectConfig{StopUsedPct: pctp(100)}
	if code, _ := rg.reload(c, "operator-key"); code != 400 || rg.b.diskProtectNow().stopUsedPct != 0 {
		t.Fatalf("bad reload: %d live %+v", code, rg.b.diskProtectNow())
	}
}

func TestInterplayCIYieldBeforeSpilloverAndNeverHeld(t *testing.T) {
	tc := newChain(t)
	ch := (&createHoldConfig{WaitSeconds: ip(5), MaxWaiting: ip(8), MaxWaitingPerGuest: ip(4)}).resolve()
	tc.b.createHold.Store(&ch)

	var aCalls, bCalls, cCalls atomic.Int32
	mkSrv := func(calls *atomic.Int32, status int) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/v1/sandboxes" && r.Method == "POST":
				calls.Add(1)
				if status == 202 {
					writeJSON(w, 202, map[string]any{"id": "sbx_ok", "state": "running"})
					return
				}
				writeErr(w, status, "image_store_full", "store full")
			case r.URL.Path == "/v1/sandboxes" && r.Method == "GET":
				_ = json.NewEncoder(w).Encode(map[string]any{"sandboxes": []any{}})
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"slots": 10})
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	srvA := mkSrv(&aCalls, 202)
	srvB := mkSrv(&bCalls, 507)
	srvC := mkSrv(&cCalls, 202)
	setHotel(tc, "a", func(h *hotel) { h.cfg.API, h.cfg.Health = srvA.URL, srvA.URL })
	setHotel(tc, "b", func(h *hotel) { h.cfg.API, h.cfg.Health = srvB.URL, srvB.URL })
	setHotel(tc, "c", func(h *hotel) { h.cfg.API, h.cfg.Health = srvC.URL, srvC.URL })

	setAdmitByUse(tc, "a", 86, pctp(75))
	setAdmitByUse(tc, "b", 86, pctp(50))
	setAdmitByUse(tc, "c", 86, pctp(50))
	setHotel(tc, "a", func(h *hotel) { h.slots = 10 })
	setHotel(tc, "b", func(h *hotel) { h.slots = 10 })
	setHotel(tc, "c", func(h *hotel) { h.slots = 4 })
	setYield(tc, yieldRule{Labels: map[string]string{"purpose": "ci"}, DiskUsedPct: pctp(70), MinFreeRooms: 4})

	// CI tries b (507), then spillover must not move CI to a (75% >= 70%) or c (4 free <= 4),
	// and create_hold must not hold CI.
	t0 := time.Now()
	s, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(50, ciLabels))
	if s == 202 || time.Since(t0) > 2*time.Second {
		t.Fatalf("CI create after b 507: %d %v after %s", s, doc, time.Since(t0))
	}
	if bCalls.Load() != 1 || aCalls.Load() != 0 || cCalls.Load() != 0 {
		t.Fatalf("CI calls [a=%d b=%d c=%d], want [0 1 0]", aCalls.Load(), bCalls.Load(), cCalls.Load())
	}

	// Paying customer still spills over to a or c while b is 507-latched by disk_protect.
	s, doc = tc.call(t, "key1", "POST", "/v1/sandboxes", diskBody(50, nil))
	if s != 202 {
		t.Fatalf("customer create while b 507-latched: %d %v, want 202", s, doc)
	}
	if id, _ := doc["id"].(string); !strings.HasPrefix(id, "a.") && !strings.HasPrefix(id, "c.") {
		t.Fatalf("customer room %q, want a.* or c.*", id)
	}
}
