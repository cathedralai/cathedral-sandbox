package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const gib = float64(1 << 30)

func freeOf(tc *testChain, id string) int {
	tc.b.mu.Lock()
	defer tc.b.mu.Unlock()
	return tc.b.freeFor(tc.b.hotelByID(id))
}

func setHostRead(tc *testChain, host string, okAt time.Time, kits []string, watch map[string]any) {
	tc.b.hostProbes.mu.Lock()
	defer tc.b.hostProbes.mu.Unlock()
	if tc.b.hostProbes.last == nil {
		tc.b.hostProbes.last = map[string]*hostProbe{}
	}
	ks := []map[string]any{}
	for _, k := range kits {
		ks = append(ks, map[string]any{"name": k})
	}
	p := tc.b.hostProbes.last[host]
	if p == nil {
		p = &hostProbe{}
		tc.b.hostProbes.last[host] = p
	}
	p.okAt, p.doc = okAt, map[string]any{"kits": ks, "watch": watch}
}

func watchAt(now time.Time, over, usable, ratePerMin float64) map[string]any {
	return map[string]any{
		"at":         float64(now.UnixNano()) / 1e9,
		"level":      "CRIT",
		"overcommit": over * gib,
		"available":  usable * gib,
		"rate":       ratePerMin * gib / 60,
	}
}

func TestHostGuardClosesAnAtRiskHost(t *testing.T) {
	tc := newChain(t)
	fa := freeOf(tc, "a")
	fb := freeOf(tc, "b")
	if fa <= 0 {
		t.Fatalf("hotel a has no free rooms: %d", fa)
	}
	tc.b.cfg.HostRoomGuard, tc.b.cfg.HostProbeSeconds = true, 30
	setHostRead(tc, "fra", time.Now(), []string{"a"}, watchAt(time.Now(), 27.3, 10, 18.8))
	if got := freeOf(tc, "a"); got != 0 {
		t.Fatalf("freeOf a = %d, want 0 under a closed host", got)
	}
	if got := freeOf(tc, "b"); got != fb {
		t.Fatalf("freeOf b = %d, want %d (no host lists b)", got, fb)
	}
}

func TestHostGuardFloorIsTenMinutesAtTheRate(t *testing.T) {
	tc := newChain(t)
	fa := freeOf(tc, "a")
	tc.b.cfg.HostRoomGuard, tc.b.cfg.HostProbeSeconds = true, 30
	setHostRead(tc, "fra", time.Now(), []string{"a"}, watchAt(time.Now(), 27.3, 200, 18.8))
	if got := freeOf(tc, "a"); got != fa {
		t.Fatalf("usable 200 GiB: freeOf a = %d, want %d (open)", got, fa)
	}
	setHostRead(tc, "fra", time.Now(), []string{"a"}, watchAt(time.Now(), 27.3, 150, 18.8))
	if got := freeOf(tc, "a"); got != 0 {
		t.Fatalf("usable 150 GiB: freeOf a = %d, want 0 (closed)", got)
	}
	setHostRead(tc, "fra", time.Now(), []string{"a"}, watchAt(time.Now(), 27.3, 17, 0))
	if got := freeOf(tc, "a"); got != fa {
		t.Fatalf("rate 0 usable 17 GiB: freeOf a = %d, want %d (open)", got, fa)
	}
	setHostRead(tc, "fra", time.Now(), []string{"a"}, watchAt(time.Now(), 27.3, 15, 0))
	if got := freeOf(tc, "a"); got != 0 {
		t.Fatalf("rate 0 usable 15 GiB: freeOf a = %d, want 0 (closed)", got)
	}
}

func TestHostGuardNeverClosesAHostThatFits(t *testing.T) {
	tc := newChain(t)
	fa := freeOf(tc, "a")
	tc.b.cfg.HostRoomGuard, tc.b.cfg.HostProbeSeconds = true, 30
	setHostRead(tc, "fra", time.Now(), []string{"a"}, watchAt(time.Now(), -53, 1, 0))
	if got := freeOf(tc, "a"); got != fa {
		t.Fatalf("freeOf a = %d, want %d (host fits, open)", got, fa)
	}
}

func TestHostGuardStaleReadFallsBackToMemFull(t *testing.T) {
	tc := newChain(t)
	fa := freeOf(tc, "a")
	tc.b.cfg.HostRoomGuard, tc.b.cfg.HostProbeSeconds = true, 30
	setHostRead(tc, "fra", time.Now().Add(-5*time.Minute), []string{"a"}, watchAt(time.Now(), 27.3, 10, 18.8))
	if got := freeOf(tc, "a"); got != fa {
		t.Fatalf("stale probe read: freeOf a = %d, want %d (open)", got, fa)
	}
	setHostRead(tc, "fra", time.Now(), []string{"a"}, watchAt(time.Now().Add(-10*time.Minute), 27.3, 10, 18.8))
	if got := freeOf(tc, "a"); got != fa {
		t.Fatalf("stale watch at: freeOf a = %d, want %d (open)", got, fa)
	}
	staleWatch := watchAt(time.Now(), 27.3, 10, 18.8)
	staleWatch["level"] = "STALE"
	setHostRead(tc, "fra", time.Now(), []string{"a"}, staleWatch)
	if got := freeOf(tc, "a"); got != fa {
		t.Fatalf("STALE watch level: freeOf a = %d, want %d (open)", got, fa)
	}
	setHostRead(tc, "fra", time.Now().Add(-5*time.Minute), []string{"a"}, watchAt(time.Now(), 27.3, 10, 18.8))
	setHotel(tc, "a", func(h *hotel) { h.memPct = 99 })
	if got := freeOf(tc, "a"); got != 0 {
		t.Fatalf("stale read with mem_full_pct 99: freeOf a = %d, want 0", got)
	}
}

func TestHostGuardOffByDefault(t *testing.T) {
	tc := newChain(t)
	fa := freeOf(tc, "a")
	setHostRead(tc, "fra", time.Now(), []string{"a"}, watchAt(time.Now(), 27.3, 10, 18.8))
	if got := freeOf(tc, "a"); got != fa {
		t.Fatalf("guard off: freeOf a = %d, want %d", got, fa)
	}
}

func TestHostGuardNoticesOnChangeOnly(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.HostRoomGuard, tc.b.cfg.HostProbeSeconds = true, 30
	setHostRead(tc, "fra", time.Now(), []string{"a"}, watchAt(time.Now(), 27.3, 10, 18.8))
	msgs := tc.b.hostGuardNotices(time.Now())
	if len(msgs) != 1 || !strings.HasPrefix(msgs[0], "HOST GUARD CLOSED: host fra") || !strings.Contains(msgs[0], "a") {
		t.Fatalf("notices = %v, want one CLOSED message for fra listing a", msgs)
	}
	if msgs := tc.b.hostGuardNotices(time.Now()); len(msgs) != 0 {
		t.Fatalf("second call notices = %v, want none", msgs)
	}
	setHostRead(tc, "fra", time.Now(), []string{"a"}, watchAt(time.Now(), 27.3, 200, 18.8))
	msgs = tc.b.hostGuardNotices(time.Now())
	if len(msgs) != 1 || !strings.HasPrefix(msgs[0], "HOST GUARD OPEN") {
		t.Fatalf("notices = %v, want one OPEN message", msgs)
	}
	setHostRead(tc, "fra", time.Now().Add(-5*time.Minute), []string{"a"}, watchAt(time.Now(), 27.3, 10, 18.8))
	msgs = tc.b.hostGuardNotices(time.Now())
	if len(msgs) != 1 || !strings.HasPrefix(msgs[0], "HOST GUARD BLIND") {
		t.Fatalf("notices = %v, want one BLIND message", msgs)
	}
	setHostRead(tc, "chi", time.Now(), []string{"b"}, watchAt(time.Now(), -53, 200, 0))
	if msgs := tc.b.hostGuardNotices(time.Now()); len(msgs) != 0 {
		t.Fatalf("first read of fitting host chi: notices = %v, want none", msgs)
	}
}

func TestHostGuardNeedsHostProbe(t *testing.T) {
	c := vmConfig(t, true, t.TempDir())
	c.HostRoomGuard = true
	_, err := loadBroker(writeConfig(t, c))
	if err == nil || !strings.Contains(err.Error(), "host_room_guard needs host_probe_seconds") {
		t.Fatalf("err = %v, want host_room_guard needs host_probe_seconds", err)
	}
	c.HostProbeSeconds = 30
	if _, err := loadBroker(writeConfig(t, c)); err != nil {
		t.Fatalf("with host_probe_seconds set: %v", err)
	}
}

// Spock P3 at fd7e7d3d: usable memory near F must not flip the hotels
// between reads. Rate 0, so F is 16 GiB and a closed host opens at 20.
func TestHostGuardReopensOnlyFourGiBAboveTheFloor(t *testing.T) {
	tc := newChain(t)
	tc.b.cfg.HostRoomGuard, tc.b.cfg.HostProbeSeconds = true, 30
	read := func(usable float64) int {
		now := time.Now()
		setHostRead(tc, "fra", now, []string{"a"}, watchAt(now, 27.3, usable, 0))
		tc.b.hostProbes.mu.Lock()
		tc.b.latchHostGuard("fra", tc.b.hostProbes.last["fra"], now)
		tc.b.hostProbes.mu.Unlock()
		return freeOf(tc, "a")
	}
	for _, step := range []struct {
		usable float64
		closed bool
	}{{15, true}, {17, true}, {19.9, true}, {20.5, false}, {17, false}, {15.9, true}, {16.5, true}} {
		if got := read(step.usable); (got == 0) != step.closed {
			t.Fatalf("%.1f GiB usable: freeOf a = %d, want closed %v", step.usable, got, step.closed)
		}
	}
}

// host_guard.go reads b.cfg.HostRoomGuard without b.mu; that holds only
// while a reload can never change it.
func TestHostRoomGuardNeedsARestart(t *testing.T) {
	var before, after config
	after.HostRoomGuard, after.HostProbeSeconds = true, 30
	got := strings.Join(changedFields(before, after, configReloadable), ",")
	if !strings.Contains(got, "host_room_guard") || !strings.Contains(got, "host_probe_seconds") {
		t.Fatalf("changedFields = %q, want host_room_guard and host_probe_seconds refused by a reload", got)
	}
}

// The same hysteresis through the probe loop: each good read latches.
func TestHostGuardProbeLoopLatchesEachRead(t *testing.T) {
	tb := probeTestBroker(t)
	tb.b.cfg.HostRoomGuard = true
	usable := 15.0
	tb.host.answer = func(args []string) ([]byte, int, error) {
		if args[0] != "capacity" {
			return []byte("{\"ok\":true}\n"), 0, nil
		}
		var doc map[string]any
		_ = json.Unmarshal(hostLedgerAnswer("nc-sealed", float64(tb.now.Unix()), "CRIT"), &doc)
		w := doc["watch"].(map[string]any)
		w["overcommit"], w["available"], w["rate"] = 27.3*gib, usable*gib, 0.0
		raw, _ := json.Marshal(doc)
		return append(raw, '\n'), 0, nil
	}
	free := func() int {
		tb.b.mu.Lock()
		defer tb.b.mu.Unlock()
		return tb.b.freeFor(tb.b.hotelByID("nc-sealed"))
	}
	for _, step := range []struct {
		usable float64
		closed bool
	}{{15, true}, {18, true}, {21, false}, {18, false}} {
		usable = step.usable
		tb.b.probeHostsOnce(context.Background())
		if got := free(); (got == 0) != step.closed {
			t.Fatalf("%.0f GiB usable: free %d, want closed %v", step.usable, got, step.closed)
		}
	}
}
