package main

import (
	"strings"
	"testing"
	"time"
)

// setDisk makes fake hotel id report room_data_used_pct v and syncs it.
func (pc *poolChain) setDisk(id string, v float64) {
	pc.t.Helper()
	pc.hotels[id].set(func(f *fakePoolHotel) { f.diskPct = &v })
	pc.sync(id)
}

func countLines(buf string, sub string) int {
	n := 0
	for _, l := range strings.Split(buf, "\n") {
		if strings.Contains(l, sub) {
			n++
		}
	}
	return n
}

// Unset, the pool stop line is 80 as before; pool_stop_used_pct moves it.
func TestDiskTierPoolStopLine(t *testing.T) {
	pc := newPoolChain(t, []string{"a", "b"}, func(c *config) { c.Hotels[1].PoolStopUsedPct = tierPct(70) })
	pc.up("a")
	pc.up("b")
	pc.target(1)
	pc.setDisk("a", 75)
	pc.setDisk("b", 75)
	pc.steps("a", 3)
	pc.steps("b", 3)
	pc.b.mu.Lock()
	whyA := pc.b.poolCreateRefusalLocked(pc.b.hotelByID("a"), pc.b.pool.hotel("a"), time.Now())
	whyB := pc.b.poolCreateRefusalLocked(pc.b.hotelByID("b"), pc.b.pool.hotel("b"), time.Now())
	pc.b.mu.Unlock()
	if whyA != "" {
		t.Fatalf("hotel a (default line 80) at 75%%: refused %q", whyA)
	}
	if !strings.Contains(whyB, "70% or more") {
		t.Fatalf("hotel b (line 70) at 75%%: %q, want a refusal at 70%%", whyB)
	}
	if a, b := pc.counts("a").ready, pc.counts("b").ready; a != 1 || b != 0 {
		t.Fatalf("ready a=%d b=%d, want 1 and 0", a, b)
	}
	pc.setDisk("a", 80)
	pc.b.mu.Lock()
	whyA = pc.b.poolCreateRefusalLocked(pc.b.hotelByID("a"), pc.b.pool.hotel("a"), time.Now())
	pc.b.mu.Unlock()
	if !strings.Contains(whyA, "80% or more") {
		t.Fatalf("hotel a at 80%%: %q, want today's refusal", whyA)
	}
}

// At pool_release_used_pct the idle ready rooms go, with one OPS-ALERT line;
// a claiming room stays. Without the line (positive control) none goes.
func TestDiskTierReleasesIdleReadyRooms(t *testing.T) {
	for _, on := range []bool{true, false} {
		pc := newPoolChain(t, []string{"a"}, func(c *config) {
			if on {
				c.Hotels[0].PoolReleaseUsedPct = tierPct(80)
			}
		})
		pc.up("a")
		pc.target(3)
		pc.setDisk("a", 50)
		pc.fill("a", 3)
		// One room is being claimed: quarantined "claiming" (ready_rooms.go).
		pc.b.mu.Lock()
		var claiming *poolRoom
		for _, pr := range sortedPoolRooms(pc.b.pool.hotel("a")) {
			claiming = pr
			break
		}
		claiming.state, claiming.why = poolQuarantined, "claiming"
		pc.b.mu.Unlock()
		buf := captureLog(t)
		pc.setDisk("a", 82)
		pc.steps("a", 3)
		c := pc.counts("a")
		pc.b.mu.Lock()
		st := claiming.state
		pc.b.mu.Unlock()
		if st != poolQuarantined {
			t.Fatalf("on=%v: the claiming room is %s, want it untouched", on, st)
		}
		alerts := countLines(buf.String(), "[OPS-ALERT] DISK TIER hotel a")
		if on {
			if c.ready != 0 || len(pc.hotels["a"].roomDeletes()) != 2 {
				t.Fatalf("release on: %+v, %d deletes; want 0 ready, 2 deletes\n%s", c, len(pc.hotels["a"].roomDeletes()), pc.debug("a"))
			}
			if alerts != 1 || !strings.Contains(buf.String(), "released 2 idle ready rooms") {
				t.Fatalf("release on: %d alert lines, want 1:\n%s", alerts, buf.String())
			}
		} else {
			if c.ready != 2 || len(pc.hotels["a"].roomDeletes()) != 0 {
				t.Fatalf("release off: %+v, %d deletes; want 2 ready kept", c, len(pc.hotels["a"].roomDeletes()))
			}
			if alerts != 0 {
				t.Fatalf("release off: %d alert lines, want 0", alerts)
			}
		}
	}
}

// ready_rooms_cap lowers a key's target on one hotel only.
func TestDiskTierReadyRoomsCap(t *testing.T) {
	pc := newPoolChain(t, []string{"a", "b"}, func(c *config) { c.Hotels[0].ReadyRoomsCap = map[string]int{"node-22": 1} })
	pc.up("a")
	pc.up("b")
	pc.target(3)
	pc.steps("a", 8)
	pc.fill("b", 3)
	if n := pc.counts("a").ready; n != 1 {
		t.Fatalf("hotel a with cap 1: %d ready, want 1\n%s", n, pc.debug("a"))
	}
	// Lowered under what it holds: the extra rooms go as over target.
	pc.b.mu.Lock()
	pc.b.hotelByID("b").cfg.ReadyRoomsCap = map[string]int{"node-22": 1}
	pc.b.mu.Unlock()
	pc.steps("b", 3)
	if n := pc.counts("b").ready; n != 1 {
		t.Fatalf("hotel b after cap 1: %d ready, want 1", n)
	}
	// A cap above the per_hotel setting raises nothing.
	pc.b.mu.Lock()
	h := pc.b.hotelByID("a")
	h.cfg.ReadyRoomsCap = map[string]int{"node-22": 9}
	got := pc.b.poolTargetLocked(h, "node-22")
	pc.b.mu.Unlock()
	if got != 3 {
		t.Fatalf("cap 9 over per_hotel 3: target %d, want 3", got)
	}
}

// disk_tier_alerts: one line on each crossing, none while it stays over or
// inside the 5-point band, one when it is 5 under. Off (the default): none.
func TestDiskTierCrossingAlerts(t *testing.T) {
	for _, on := range []bool{true, false} {
		pc := newPoolChain(t, []string{"a"}, func(c *config) {
			c.Hotels[0].DiskAdmitUsedPct = tierPct(85)
			c.Hotels[0].DiskTierAlerts = on
		})
		pc.up("a")
		buf := captureLog(t)
		for _, v := range []float64{70, 80, 81, 78, 82, 86, 87, 84, 86, 79, 74} {
			pc.setDisk("a", v)
		}
		out := buf.String()
		pool := countLines(out, "the ready-room line 80%: no ready-room refill")
		poolBack := countLines(out, "under the ready-room line 80%: ready-room refill here again")
		create := countLines(out, "at or over the create line 85%")
		createBack := countLines(out, "under the create line 85%: new rooms here again")
		want := 1
		if !on {
			want = 0
		}
		if pool != want || poolBack != want || create != want || createBack != want {
			t.Fatalf("on=%v: pool %d/%d create %d/%d, want %d each:\n%s", on, pool, poolBack, create, createBack, want, out)
		}
	}
}

func TestCheckPoolTierConfig(t *testing.T) {
	rr := &readyRoomsConfig{Keys: []readyRoomKeyEntry{{Template: "node-22"}}}
	cases := []struct {
		hc hotelConfig
		ok bool
	}{
		{hotelConfig{}, true},
		{hotelConfig{PoolStopUsedPct: tierPct(75), PoolReleaseUsedPct: tierPct(80)}, true},
		{hotelConfig{DiskWarnUsedPct: tierPct(70)}, true},
		{hotelConfig{DiskWarnUsedPct: tierPct(0)}, false},
		{hotelConfig{DiskWarnUsedPct: tierPct(100)}, false},
		{hotelConfig{PoolReleaseUsedPct: tierPct(80)}, true},
		{hotelConfig{PoolReleaseUsedPct: tierPct(79)}, false}, // under the default stop line 80
		{hotelConfig{PoolStopUsedPct: tierPct(85), PoolReleaseUsedPct: tierPct(80)}, false},
		{hotelConfig{PoolStopUsedPct: tierPct(0)}, false},
		{hotelConfig{PoolStopUsedPct: tierPct(100)}, false},
		{hotelConfig{ReadyRoomsCap: map[string]int{"node-22": 2}}, true},
		{hotelConfig{ReadyRoomsCap: map[string]int{"nope": 2}}, false},
		{hotelConfig{ReadyRoomsCap: map[string]int{"node-22": -1}}, false},
		{hotelConfig{PoolSlotShare: tierPct(0.30), PoolMemShare: tierPct(0.075)}, true},
		{hotelConfig{PoolSlotShare: tierPct(0.50)}, true},
		{hotelConfig{PoolSlotShare: tierPct(0.51)}, false},
		{hotelConfig{PoolMemShare: tierPct(0.26)}, false},
		{hotelConfig{PoolSlotShare: tierPct(0)}, false},
		{hotelConfig{PoolKeepFreeMemGiB: tierPct(32)}, true},
		{hotelConfig{PoolKeepFreeMemGiB: tierPct(-1)}, false},
	}
	for i, c := range cases {
		if err := checkPoolTierConfig(c.hc, rr); (err == nil) != c.ok {
			t.Errorf("case %d: err %v, want ok %v", i, err, c.ok)
		}
	}
	if err := checkPoolTierConfig(hotelConfig{ReadyRoomsCap: map[string]int{"node-22": 1}}, nil); err == nil {
		t.Error("ready_rooms_cap with no ready_rooms: accepted")
	}
}

// A config reload sets the disk tier fields live.
func TestReloadDiskTierFields(t *testing.T) {
	dir := t.TempDir()
	c := reloadBase(t, dir)
	rg := newReloadRig(t, c)
	c.Hotels[0].PoolStopUsedPct, c.Hotels[0].PoolReleaseUsedPct, c.Hotels[0].DiskWarnUsedPct, c.Hotels[0].DiskTierAlerts = tierPct(70), tierPct(75), tierPct(70), true
	c.Hotels[0].PoolSlotShare, c.Hotels[0].PoolMemShare, c.Hotels[0].PoolKeepFreeMemGiB = tierPct(0.30), tierPct(0.075), tierPct(32)
	st, doc := rg.reload(c, "operator-key")
	if st != 200 {
		t.Fatalf("reload: %d %v", st, doc)
	}
	if got, _ := doc["hotels_disk_tier_changed"].([]any); len(got) != 1 || got[0] != "h1" {
		t.Fatalf("reload answer: %v", doc)
	}
	h := rg.b.hotelByID("h1")
	rg.b.mu.Lock()
	defer rg.b.mu.Unlock()
	if h.cfg.PoolStopUsedPct == nil || *h.cfg.PoolStopUsedPct != 70 || h.cfg.PoolReleaseUsedPct == nil || *h.cfg.PoolReleaseUsedPct != 75 ||
		h.cfg.DiskWarnUsedPct == nil || *h.cfg.DiskWarnUsedPct != 70 || !h.cfg.DiskTierAlerts ||
		h.cfg.PoolSlotShare == nil || *h.cfg.PoolSlotShare != 0.30 || h.cfg.PoolMemShare == nil || *h.cfg.PoolMemShare != 0.075 ||
		h.cfg.PoolKeepFreeMemGiB == nil || *h.cfg.PoolKeepFreeMemGiB != 32 {
		t.Fatalf("hotel cfg after reload: %+v", h.cfg)
	}
}

// disk_warn_used_pct: default nil (off) emits no warn alert; set to 70 emits
// one OPS-ALERT on crossing >= 70%, none while inside the 5-point band, and
// one clear line under 65%, independently of disk_tier_alerts.
func TestDiskWarnUsedPctAlerts(t *testing.T) {
	for _, on := range []bool{true, false} {
		pc := newPoolChain(t, []string{"a"}, func(c *config) {
			if on {
				c.Hotels[0].DiskWarnUsedPct = tierPct(70)
			}
		})
		pc.up("a")
		buf := captureLog(t)
		for _, v := range []float64{60, 69.9, 70.0, 74.5, 68.0, 65.0, 72.0, 64.9, 64.0, 70.5} {
			pc.setDisk("a", v)
		}
		out := buf.String()
		warned := countLines(out, "at or over the warn line 70% (disk_warn_used_pct)")
		cleared := countLines(out, "under the warn line 70%: disk warn cleared")
		wantWarn, wantClear := 0, 0
		if on {
			wantWarn, wantClear = 2, 1
		}
		if warned != wantWarn || cleared != wantClear {
			t.Fatalf("on=%v: warned=%d cleared=%d, want %d/%d:\n%s", on, warned, cleared, wantWarn, wantClear, out)
		}
	}
}

func tierPct(v float64) *float64 { return &v }

// Set, pool_stop_used_pct stops refill at the line and starts it again only
// 5 points under; unset (positive control), refill starts again just under 80
// as before.
func TestDiskTierPoolStopBand(t *testing.T) {
	pc := newPoolChain(t, []string{"a", "b"}, func(c *config) { c.Hotels[0].PoolStopUsedPct = tierPct(80) })
	pc.up("a")
	pc.up("b")
	pc.target(1)
	stopped := func(id string) bool {
		pc.b.mu.Lock()
		defer pc.b.mu.Unlock()
		return pc.b.poolCreateRefusalLocked(pc.b.hotelByID(id), pc.b.pool.hotel(id), time.Now()) != ""
	}
	pc.steps("a", 1)
	pc.steps("b", 1)
	for _, c := range []struct {
		v    float64
		a, b bool
	}{{70, false, false}, {80, true, true}, {79, true, false}, {76, true, false}, {75, true, false}, {74.9, false, false}, {79, false, false}, {80, true, true}} {
		pc.setDisk("a", c.v)
		pc.setDisk("b", c.v)
		if a, b := stopped("a"), stopped("b"); a != c.a || b != c.b {
			t.Fatalf("disk %.1f: stopped a=%v b=%v, want a=%v b=%v", c.v, a, b, c.a, c.b)
		}
	}
	// With the band, no create while inside it.
	pc.setDisk("a", 77)
	pc.b.mu.Lock()
	for _, pr := range pc.b.pool.hotel("a").rooms {
		pr.state, pr.why = poolStale, "test"
	}
	pc.b.mu.Unlock()
	n := len(pc.hotels["a"].creates())
	pc.steps("a", 3)
	if got := len(pc.hotels["a"].creates()); got != n {
		t.Fatalf("hotel a inside the band: %d new creates, want 0", got-n)
	}
}
