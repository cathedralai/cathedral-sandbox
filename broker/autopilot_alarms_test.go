package main

import (
	"strings"
	"testing"
	"time"
)

// AB#1183: autopilot alarms (autopilot_alarms.go).

// setAlarms puts c in the applied config, as a start or a reload would.
func setAlarms(tc *testChain, c *autopilotAlarmsConfig) {
	fc := *tc.b.fileCfg.Load()
	fc.AutopilotAlarms = c
	tc.b.fileCfg.Store(&fc)
}

// alarmChain: g1 reaches a, b and c (10 slots each); nc (100 slots) is
// reserved for g2, the const shape.
func alarmChain(t *testing.T) *testChain {
	t.Helper()
	tc := reservedChain(t)
	for _, id := range []string{"a", "b", "c"} {
		syncNow(tc, id)
		setHotel(tc, id, func(h *hotel) { h.ok, h.slots = true, 10 })
	}
	setHotel(tc, "nc", func(h *hotel) { h.slots = 100 })
	return tc
}

func floorOf(tc *testChain, guests ...string) floorReading {
	tc.b.mu.Lock()
	defer tc.b.mu.Unlock()
	return tc.b.customerFloorReading(guests, time.Now())
}

func TestAlarmFloorCountsOnlyCustomerSpace(t *testing.T) {
	tc := alarmChain(t)
	r := floorOf(tc, "g1")
	// nc is reserved for g2: not customer space, whatever its free slots.
	if r.slots != 30 || r.free != 30 || len(r.hotels) != 3 {
		t.Fatalf("g1 space: %+v, want 30 free of 30 on a, b, c", r)
	}
	for _, s := range r.hotels {
		if strings.HasPrefix(s, "nc ") {
			t.Fatalf("reserved hotel nc counted: %v", r.hotels)
		}
	}
	// The owner's view does count nc: the reading follows the guest.
	if r2 := floorOf(tc, "g2"); r2.slots < 100 {
		t.Fatalf("g2 space %+v leaves out its own hotel nc", r2)
	}
	// A hotel lent away from g1 is closed to it (lend.go): out.
	setHotel(tc, "b", func(h *hotel) {
		h.cfgMu.Lock()
		h.cfg.LentFrom = "g1"
		h.cfgMu.Unlock()
	})
	if r := floorOf(tc, "g1"); r.slots != 20 || r.free != 20 {
		t.Fatalf("after lending b away from g1: %+v, want 20 of 20", r)
	}
	// A hotel that is down keeps its slots and has no free room.
	setHotel(tc, "c", func(h *hotel) { h.ok = false })
	r = floorOf(tc, "g1")
	if r.slots != 20 || r.free != 10 || !strings.Contains(strings.Join(r.hotels, ","), "c 0/10 down") {
		t.Fatalf("c down: %+v, want 10 free of 20 and c marked down", r)
	}
	// Rooms in use take free rooms.
	setHotel(tc, "a", func(h *hotel) { h.queued = 4 })
	if r := floorOf(tc, "g1"); r.free != 6 {
		t.Fatalf("4 rooms queued on a: free %d, want 6", r.free)
	}
}

func TestAlarmFloorRuleRoomsAndPercent(t *testing.T) {
	r := floorReading{free: 7, slots: 40}
	cases := []struct {
		c   autopilotAlarmsConfig
		low bool
	}{
		{autopilotAlarmsConfig{FloorFreeRooms: 8, FloorFreePct: -1}, true},
		{autopilotAlarmsConfig{FloorFreeRooms: 7, FloorFreePct: -1}, false},
		{autopilotAlarmsConfig{FloorFreeRooms: -1, FloorFreePct: 20}, true}, // 17.5%
		{autopilotAlarmsConfig{FloorFreeRooms: -1, FloorFreePct: 17.5}, false},
		{autopilotAlarmsConfig{FloorFreeRooms: 2, FloorFreePct: 20}, true},
		{autopilotAlarmsConfig{FloorFreeRooms: 2, FloorFreePct: 10}, false},
		// Defaults: 8 rooms or 20%.
		{autopilotAlarmsConfig{}, true},
		{autopilotAlarmsConfig{FloorFreeRooms: 7}, true}, // the 20% default still holds
		{autopilotAlarmsConfig{FloorFreeRooms: -1, FloorFreePct: -1}, false},
	}
	for _, k := range cases {
		if got := k.c.floorLow(r); got != k.low {
			t.Errorf("%+v on 7 of 40: low %v, want %v", k.c, got, k.low)
		}
	}
	// No customer slots at all is under any percent floor.
	if !(&autopilotAlarmsConfig{FloorFreeRooms: -1, FloorFreePct: 20}).floorLow(floorReading{}) {
		t.Error("no customer hotel is not under a 20% floor")
	}
}

func TestAlarmFloorHoldsThenRaisesOnceAndClears(t *testing.T) {
	c := &autopilotAlarmsConfig{FloorGuests: []string{"g1"}, FloorFreeRooms: 10, FloorFreePct: -1, FloorHoldSeconds: 60}
	low := floorReading{free: 3, slots: 30, hotels: []string{"a 3/30"}}
	high := floorReading{free: 20, slots: 30, hotels: []string{"a 20/30"}}
	st := &alarmState{}
	t0 := time.Unix(1_800_000_000, 0)
	if l := st.floorAlarm(c, high, t0); l != "" {
		t.Fatalf("above the floor: %q", l)
	}
	if l := st.floorAlarm(c, low, t0.Add(10*time.Second)); l != "" {
		t.Fatalf("under the floor for 0 s: %q", l)
	}
	if l := st.floorAlarm(c, low, t0.Add(69*time.Second)); l != "" {
		t.Fatalf("under the floor for 59 s: %q", l)
	}
	l := st.floorAlarm(c, low, t0.Add(70*time.Second))
	if !strings.HasPrefix(l, "CAPACITY FLOOR:") || !strings.Contains(l, "3 free of 30 slots (10.0%)") || !strings.Contains(l, "10 rooms") || !strings.Contains(l, "a 3/30") {
		t.Fatalf("raise line: %q", l)
	}
	if l := st.floorAlarm(c, low, t0.Add(100*time.Second)); l != "" {
		t.Fatalf("second line while still under: %q", l)
	}
	// One reading over the floor, then under again: no clear, no raise.
	st.floorAlarm(c, high, t0.Add(130*time.Second))
	if l := st.floorAlarm(c, low, t0.Add(160*time.Second)); l != "" {
		t.Fatalf("a blip over the floor sent %q", l)
	}
	if l := st.floorAlarm(c, high, t0.Add(200*time.Second)); l != "" {
		t.Fatalf("clear before the hold: %q", l)
	}
	l = st.floorAlarm(c, high, t0.Add(260*time.Second))
	if !strings.HasPrefix(l, "CAPACITY FLOOR CLEAR:") || !strings.Contains(l, "20 free of 30") {
		t.Fatalf("clear line: %q", l)
	}
	// Under again within alarmRepeatMin of the last raise: no second
	// raise and so no clear either.
	st.floorAlarm(c, low, t0.Add(300*time.Second))
	if l := st.floorAlarm(c, low, t0.Add(400*time.Second)); l != "" {
		t.Fatalf("raise inside the repeat gap: %q", l)
	}
	st.floorAlarm(c, high, t0.Add(500*time.Second))
	if l := st.floorAlarm(c, high, t0.Add(600*time.Second)); l != "" {
		t.Fatalf("clear of an unsent raise: %q", l)
	}
	// After the gap a new episode raises again.
	st.floorAlarm(c, low, t0.Add(70*time.Second+alarmRepeatMin))
	if l := st.floorAlarm(c, low, t0.Add(140*time.Second+alarmRepeatMin)); !strings.HasPrefix(l, "CAPACITY FLOOR:") {
		t.Fatalf("raise after the repeat gap: %q", l)
	}
}

func TestAlarmFloorThroughThePassWithStartGrace(t *testing.T) {
	tc := alarmChain(t)
	setAlarms(tc, &autopilotAlarmsConfig{FloorGuests: []string{"g1"}, FloorFreeRooms: -1, FloorFreePct: 20, FloorHoldSeconds: 1})
	now := time.Now()
	st := &alarmState{started: now}
	for _, id := range []string{"a", "b", "c"} {
		setHotel(tc, id, func(h *hotel) { h.queued = 9 }) // 3 free of 30: 10%
	}
	if l := tc.b.alarmLines(st, now.Add(time.Minute)); len(l) != 0 {
		t.Fatalf("a floor line inside the start grace: %v", l)
	}
	tc.b.alarmLines(st, now.Add(alarmStartGrace))
	l := tc.b.alarmLines(st, now.Add(alarmStartGrace+2*time.Second))
	if len(l) != 1 || !strings.Contains(l[0], "3 free of 30 slots (10.0%) on 3 customer hotels") || !strings.Contains(l[0], "20% of slots") {
		t.Fatalf("floor pass: %v", l)
	}
}

func TestAlarmSilentHotelWarnsAt2MinutesPagesAt10AndClears(t *testing.T) {
	tc := alarmChain(t)
	// Defaults: WARN at 2 min, CRIT page at 10 min; no floor in this test.
	setAlarms(tc, &autopilotAlarmsConfig{FloorFreeRooms: -1, FloorFreePct: -1})
	st := &alarmState{started: time.Now()}
	silence(t, tc, "b") // out of placement: the existing rule (list_silence.go)
	if n := admissibleOn(tc, "b"); n != 0 {
		t.Fatalf("silent b offers %d rooms", n)
	}
	// silence() ages listAnswered just past listSilentAfter (~2 min): WARN fires.
	l := tc.b.alarmLines(st, time.Now())
	if len(l) != 1 || !strings.HasPrefix(l[0], "HOTEL LIST SILENT WARN: hotel b") || !strings.Contains(l[0], "failed lists") {
		t.Fatalf("warn at 2 min: %v", l)
	}
	ageListAnswer(tc, "b", 9*time.Minute)
	if l := tc.b.alarmLines(st, time.Now()); len(l) != 0 {
		t.Fatalf("a CRIT page after 9 min of silence: %v", l)
	}
	ageListAnswer(tc, "b", 10*time.Minute+time.Second)
	l = tc.b.alarmLines(st, time.Now())
	if len(l) != 1 || !strings.HasPrefix(l[0], "HOTEL LIST SILENT: hotel b") || !strings.Contains(l[0], "10m") || !strings.Contains(l[0], "failed lists") {
		t.Fatalf("page at 10 min: %v", l)
	}
	if l := tc.b.alarmLines(st, time.Now().Add(time.Minute)); len(l) != 0 {
		t.Fatalf("a second page in the same silence: %v", l)
	}
	setListFail(tc, "b", false)
	syncNow(tc, "b")
	l = tc.b.alarmLines(st, time.Now())
	if len(l) != 1 || !strings.HasPrefix(l[0], "HOTEL LIST ANSWERS: hotel b") {
		t.Fatalf("answer line: %v", l)
	}
	if l := tc.b.alarmLines(st, time.Now()); len(l) != 0 {
		t.Fatalf("a second answer line: %v", l)
	}
}

func TestAlarmsOffByDefaultAndSilentPageOff(t *testing.T) {
	tc := alarmChain(t)
	if tc.b.alarmsCfg() != nil {
		t.Fatal("alarms on with no config block")
	}
	silence(t, tc, "b")
	ageListAnswer(tc, "b", time.Hour)
	for _, id := range []string{"a", "c"} {
		setHotel(tc, id, func(h *hotel) { h.ok = false })
	}
	st := &alarmState{started: time.Now().Add(-time.Hour)}
	if l := tc.b.alarmLines(st, time.Now()); len(l) != 0 {
		t.Fatalf("alarm lines with no config block: %v", l)
	}
	setAlarms(tc, &autopilotAlarmsConfig{SilentAlertSeconds: -1, SilentPageSeconds: -1, FloorFreeRooms: -1, FloorFreePct: -1})
	if l := tc.b.alarmLines(st, time.Now()); len(l) != 0 {
		t.Fatalf("silent alert/page -1 still fired: %v", l)
	}
}

func TestAlarmsConfigValidation(t *testing.T) {
	guests := map[string]bool{"g1": true}
	bad := []autopilotAlarmsConfig{
		{FloorFreeRooms: -2, FloorGuests: []string{"g1"}},
		{FloorFreePct: 101, FloorGuests: []string{"g1"}},
		{FloorFreePct: -0.5, FloorGuests: []string{"g1"}},
		{},                  // the default floor guest is not in this config
		{FloorFreeRooms: 5}, // the same
		{FloorFreeRooms: 5, FloorGuests: []string{"nope"}}, // unknown guest
		{SilentPageSeconds: 60},                            // under the 120 s silence rule
		{SilentAlertSeconds: 60},                           // under the 120 s silence rule
		{SilentAlertSeconds: 300, SilentPageSeconds: 120},  // page before alert
		{SilentPageSeconds: -2},
		{SilentAlertSeconds: -2},
		{EverySeconds: 1},
		{FloorHoldSeconds: 7200},
	}
	for _, c := range bad {
		if err := c.validate(guests); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
	good := []autopilotAlarmsConfig{{FloorFreeRooms: -1, FloorFreePct: -1}, {FloorGuests: []string{"g1"}, SilentPageSeconds: -1},
		{FloorFreeRooms: -1, FloorFreePct: -1, FloorGuests: []string{"nope"}}, // no floor: the guest list is not read
		{FloorGuests: []string{"g1"}, SilentAlertSeconds: 120, SilentPageSeconds: 600, EverySeconds: 30},
		{FloorGuests: []string{"g1"}, FloorFreeRooms: 8, FloorFreePct: 20, FloorHoldSeconds: 60}}
	for _, c := range good {
		if err := c.validate(guests); err != nil {
			t.Errorf("%+v refused: %v", c, err)
		}
	}
}

func TestReloadTurnsAlarmsOnAndOff(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	if rg.b.alarmsCfg() != nil {
		t.Fatal("alarms on at start with no block")
	}
	c.AutopilotAlarms = &autopilotAlarmsConfig{FloorGuests: []string{"g1"}, FloorFreeRooms: 4}
	code, doc := rg.reload(c, "operator-key")
	if code != 200 || doc["autopilot_alarms_changed"] != true {
		t.Fatalf("reload on: %d %v", code, doc)
	}
	if a := rg.b.alarmsCfg(); a == nil || a.FloorFreeRooms != 4 {
		t.Fatalf("after reload: %+v", a)
	}
	// A floor guest that is not in the file refuses the whole reload.
	bad := c
	bad.AutopilotAlarms = &autopilotAlarmsConfig{FloorGuests: []string{"ghost"}, FloorFreeRooms: 4}
	if code, doc := rg.reload(bad, "operator-key"); code != 400 {
		t.Fatalf("reload with unknown floor guest: %d %v", code, doc)
	}
	c.AutopilotAlarms = nil
	if code, doc := rg.reload(c, "operator-key"); code != 200 || doc["autopilot_alarms_changed"] != true {
		t.Fatalf("reload off: %d %v", code, doc)
	}
	if rg.b.alarmsCfg() != nil {
		t.Fatal("alarms still on after the block left the file")
	}
}

// Defaults: empty block = customer guest, 8 rooms or 20% of slots, silence
// WARN at 2 min and CRIT page at 10 min (hotel-operations checklist).
func TestAlarmDefaults(t *testing.T) {
	c := &autopilotAlarmsConfig{}
	if g := c.floorGuests(); len(g) != 1 || g[0] != "cathedral-customer-sealed" {
		t.Fatalf("default floor guests %v", g)
	}
	if c.floorRooms() != 8 || c.floorPct() != 20 || !c.floorOn() {
		t.Fatalf("default floor: %d rooms, %v%%, on %v", c.floorRooms(), c.floorPct(), c.floorOn())
	}
	if c.silentAlert() != 2*time.Minute || c.silentPage() != 10*time.Minute || c.floorHold() != time.Minute || c.every() != 30*time.Second {
		t.Fatalf("default alert %s, page %s, hold %s, every %s", c.silentAlert(), c.silentPage(), c.floorHold(), c.every())
	}
	if err := c.validate(map[string]bool{"cathedral-customer-sealed": true}); err != nil {
		t.Fatalf("empty block with the customer guest refused: %v", err)
	}
	if !strings.Contains(c.floorText(), "8 rooms or 20% of slots") {
		t.Fatalf("floor text %q", c.floorText())
	}
	off := &autopilotAlarmsConfig{FloorFreeRooms: -1, FloorFreePct: -1}
	if off.floorOn() {
		t.Fatal("both floor rules at -1 is still a floor")
	}
}
