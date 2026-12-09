// Autopilot alarms, phase 0 (AB#1183): alarms only, no action.
//
//	"autopilot_alarms": {}
//
// turns both alarms on with defaults: floor guest cathedral-customer-sealed,
// floor 8 rooms or 20% of slots, held 60 s, silence WARN at 120 s and CRIT
// page at 600 s (hotel-operations checklist §1.1 / §5), check every 30 s.
// Each field overrides one default: floor_guests, floor_free_rooms (-1: off),
// floor_free_pct (-1: off), floor_hold_seconds, silent_alert_seconds (-1: off),
// silent_page_seconds (-1: off), every_seconds.
//
// Absent (the default): no check runs and nothing changes. The block is
// read from the last applied config file each pass, so a config reload
// (reload.go) turns it on, changes it or turns it off with no restart.
//
// Capacity floor. Customer space is the hotels any floor guest reaches as
// placement sees them (guestReaches: its policy or hotel list, minus hotels
// reserved for another guest and hotels lent away from it, lend.go), less
// pin_only and quarantined hotels, as the guest's capacity totals count
// them. Free rooms are reportedFreeIn, the capacity catalog's free_rooms:
// default 4 GiB rooms a create would get now, 0 on a hotel that is down,
// draining, list silent or full. Slots are h.slots, room places, not RAM
// (quota_mem_gib is slots x 4 GiB, a booking allowance). The floor is
// crossed when free rooms < floor_free_rooms, or free rooms are under
// floor_free_pct of the slots; either rule is off at -1, both off is no
// floor check. It must hold for
// floor_hold_seconds (default 60 s) before the alarm, and be gone for as
// long before the clear line, so one slow sync pass neither raises nor
// clears it. A new alarm comes at most once per alarmRepeatMin.
//
// Silent hotel. A hotel whose room list has not answered for listSilentAfter
// over listSilentFails lists already takes no new room (list_silence.go).
// At silent_alert_seconds (default 120 s) a WARN fires; at silent_page_seconds
// (default 600 s) a CRIT page fires. One clear line when the list answers
// again. Running rooms are never touched. An empty or unanswered list never
// drives remediation (see autopilot_remediate.go).
//
// Every alarm is one [OPS-ALERT] line with the ids, the reason and the
// numbers, through the broker's alert path (alerts.go): the log, and the
// ops chat when alerts.ops_chat_id and a webhook are set. No customer data.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"
)

type autopilotAlarmsConfig struct {
	// FloorGuests: the customer guests whose hotels make up customer space.
	// Empty: alarmFloorGuestDefault.
	FloorGuests []string `json:"floor_guests,omitempty"`
	// FloorFreeRooms: alarm when free customer rooms are under this. 0:
	// alarmFloorRoomsDefault; -1: off.
	FloorFreeRooms int `json:"floor_free_rooms,omitempty"`
	// FloorFreePct: alarm when free customer rooms are under this percent
	// of customer slots. 0: alarmFloorPctDefault; -1: off.
	FloorFreePct float64 `json:"floor_free_pct,omitempty"`
	// FloorHoldSeconds: how long the floor must be crossed (or clear)
	// before the line. 0: 60.
	FloorHoldSeconds int `json:"floor_hold_seconds,omitempty"`
	// SilentAlertSeconds: list silence this long raises a WARN (checklist 1.1 /
	// hotel keeper: alert at 2 min). 0: 120; -1: off.
	SilentAlertSeconds int `json:"silent_alert_seconds,omitempty"`
	// SilentPageSeconds: list silence this long raises a CRIT page (checklist
	// section 5: page at 10 min). 0: 600; -1: off.
	SilentPageSeconds int `json:"silent_page_seconds,omitempty"`
	// EverySeconds: the check cadence. 0: 30.
	EverySeconds int `json:"every_seconds,omitempty"`
}

const (
	alarmFloorGuestDefault  = "cathedral-customer-sealed"
	alarmFloorRoomsDefault  = 8
	alarmFloorPctDefault    = 20.0
	alarmEveryDefault       = 30 * time.Second
	alarmFloorHoldDefault   = 60 * time.Second
	alarmSilentAlertDefault = 2 * time.Minute
	alarmSilentPageDefault  = 10 * time.Minute
	// alarmRepeatMin: a floor alarm that clears and comes back inside this
	// sends neither a second raise line nor its clear line.
	alarmRepeatMin = 15 * time.Minute
	// alarmStartGrace: no floor reading in the first minutes after start,
	// while hotels answer their first sync and lists.
	alarmStartGrace = 2 * time.Minute
)

func (c *autopilotAlarmsConfig) validate(guests map[string]bool) error {
	if c == nil {
		return nil
	}
	if c.FloorFreeRooms < -1 {
		return errors.New("config: autopilot_alarms.floor_free_rooms must be -1 (off), 0 (8) or more")
	}
	if (c.FloorFreePct < 0 && c.FloorFreePct != -1) || c.FloorFreePct > 100 {
		return errors.New("config: autopilot_alarms.floor_free_pct must be -1 (off), 0 (20) or up to 100")
	}
	if c.FloorHoldSeconds < 0 || c.FloorHoldSeconds > 3600 {
		return errors.New("config: autopilot_alarms.floor_hold_seconds must be 0 (60) to 3600")
	}
	if c.SilentAlertSeconds < -1 || (c.SilentAlertSeconds > 0 && c.SilentAlertSeconds < int(listSilentAfter/time.Second)) {
		return fmt.Errorf("config: autopilot_alarms.silent_alert_seconds must be -1 (off), 0 (120) or at least %d (the list silence rule)", int(listSilentAfter/time.Second))
	}
	if c.SilentPageSeconds < -1 || (c.SilentPageSeconds > 0 && c.SilentPageSeconds < int(listSilentAfter/time.Second)) {
		return fmt.Errorf("config: autopilot_alarms.silent_page_seconds must be -1 (off), 0 (600) or at least %d (the list silence rule)", int(listSilentAfter/time.Second))
	}
	alertSec, pageSec := c.SilentAlertSeconds, c.SilentPageSeconds
	if alertSec == 0 {
		alertSec = int(alarmSilentAlertDefault / time.Second)
	}
	if pageSec == 0 {
		pageSec = int(alarmSilentPageDefault / time.Second)
	}
	if alertSec > 0 && pageSec > 0 && pageSec < alertSec {
		return errors.New("config: autopilot_alarms.silent_page_seconds must be at least silent_alert_seconds")
	}
	if c.EverySeconds < 0 || (c.EverySeconds > 0 && c.EverySeconds < 5) || c.EverySeconds > 600 {
		return errors.New("config: autopilot_alarms.every_seconds must be 0 (30) or 5 to 600")
	}
	if !c.floorOn() {
		return nil
	}
	for _, id := range c.floorGuests() {
		if !guests[id] {
			return fmt.Errorf("config: autopilot_alarms.floor_guests: %q is not a guest (set floor_guests, or floor_free_rooms and floor_free_pct to -1 for no floor)", id)
		}
	}
	return nil
}

func (c *autopilotAlarmsConfig) floorGuests() []string {
	if len(c.FloorGuests) > 0 {
		return c.FloorGuests
	}
	return []string{alarmFloorGuestDefault}
}

// floorRooms and floorPct are the two rules with their defaults; 0 is off.
func (c *autopilotAlarmsConfig) floorRooms() int {
	switch {
	case c.FloorFreeRooms < 0:
		return 0
	case c.FloorFreeRooms == 0:
		return alarmFloorRoomsDefault
	}
	return c.FloorFreeRooms
}

func (c *autopilotAlarmsConfig) floorPct() float64 {
	switch {
	case c.FloorFreePct < 0:
		return 0
	case c.FloorFreePct == 0:
		return alarmFloorPctDefault
	}
	return c.FloorFreePct
}

func (c *autopilotAlarmsConfig) floorOn() bool {
	return c != nil && (c.floorRooms() > 0 || c.floorPct() > 0)
}

func (c *autopilotAlarmsConfig) floorHold() time.Duration {
	if c.FloorHoldSeconds > 0 {
		return time.Duration(c.FloorHoldSeconds) * time.Second
	}
	return alarmFloorHoldDefault
}

// silentAlert is 0 when the early silence WARN is off.
func (c *autopilotAlarmsConfig) silentAlert() time.Duration {
	switch {
	case c == nil || c.SilentAlertSeconds < 0:
		return 0
	case c.SilentAlertSeconds > 0:
		return time.Duration(c.SilentAlertSeconds) * time.Second
	}
	return alarmSilentAlertDefault
}

// silentPage is 0 when the silent hotel CRIT page is off.
func (c *autopilotAlarmsConfig) silentPage() time.Duration {
	switch {
	case c == nil || c.SilentPageSeconds < 0:
		return 0
	case c.SilentPageSeconds > 0:
		return time.Duration(c.SilentPageSeconds) * time.Second
	}
	return alarmSilentPageDefault
}

func (c *autopilotAlarmsConfig) every() time.Duration {
	if c != nil && c.EverySeconds > 0 {
		return time.Duration(c.EverySeconds) * time.Second
	}
	return alarmEveryDefault
}

// alarmsCfg is the block of the last applied config file (a reload's, else
// the start's). nil: off.
func (b *broker) alarmsCfg() *autopilotAlarmsConfig {
	if fc := b.fileCfg.Load(); fc != nil {
		return fc.AutopilotAlarms
	}
	return b.cfg.AutopilotAlarms
}

// alarmState is the state of the alarm loop. Only the loop's goroutine
// touches it.
type alarmState struct {
	started time.Time
	// Floor: low is the alarm state; edgeSince is when the reading last
	// disagreed with it (zero: it agrees).
	low         bool
	raised      bool // the raise line was sent for this episode
	edgeSince   time.Time
	lastRaise   time.Time
	silentAlert map[string]bool // hotel id -> WARN sent for current silence
	silentPage  map[string]bool // hotel id -> CRIT page sent for current silence
}

// floorReading is customer space at one moment.
type floorReading struct {
	free, slots int
	hotels      []string // "id free/slots", plus a note when it takes no room
}

func (r floorReading) pct() float64 {
	if r.slots <= 0 {
		return 0
	}
	return float64(r.free) * 100 / float64(r.slots)
}

// customerFloorReading sums free rooms and slots over the hotels the floor
// guests reach. Caller holds b.mu.
func (b *broker) customerFloorReading(guestIDs []string, now time.Time) floorReading {
	var gs []*guestState
	for _, id := range guestIDs {
		if g := b.guestByID(id); g != nil {
			gs = append(gs, g)
		}
	}
	var r floorReading
	mb := b.minerBudgetNow()
	for _, h := range b.hotelList() {
		reached := false
		for _, g := range gs {
			if g.guestReaches(h) {
				reached = true
				break
			}
		}
		if !reached || h.closedToShared() {
			continue
		}
		f := b.reportedFreeIn(h, now, mb)
		mb.consume(h, f)
		r.free += f
		r.slots += h.slots
		s := fmt.Sprintf("%s %d/%d", h.cfg.ID, f, h.slots)
		switch {
		case !h.ok:
			s += " down"
		case h.listSilent:
			s += " list silent"
		case h.drain():
			s += " draining"
		}
		r.hotels = append(r.hotels, s)
	}
	sort.Strings(r.hotels)
	return r
}

// floorLow: the reading is under the floor.
func (c *autopilotAlarmsConfig) floorLow(r floorReading) bool {
	if n := c.floorRooms(); n > 0 && r.free < n {
		return true
	}
	if p := c.floorPct(); p > 0 && (r.slots == 0 || r.pct() < p) {
		return true
	}
	return false
}

func (c *autopilotAlarmsConfig) floorText() string {
	var parts []string
	if n := c.floorRooms(); n > 0 {
		parts = append(parts, fmt.Sprintf("%d rooms", n))
	}
	if p := c.floorPct(); p > 0 {
		parts = append(parts, fmt.Sprintf("%.0f%% of slots", p))
	}
	return strings.Join(parts, " or ")
}

// floorAlarm advances the floor state by one reading and returns the line
// to send, or "".
func (st *alarmState) floorAlarm(c *autopilotAlarmsConfig, r floorReading, now time.Time) string {
	low := c.floorLow(r)
	if low == st.low {
		st.edgeSince = time.Time{}
		return ""
	}
	if st.edgeSince.IsZero() {
		st.edgeSince = now
	}
	held := now.Sub(st.edgeSince)
	if held < c.floorHold() {
		return ""
	}
	st.low, st.edgeSince = low, time.Time{}
	where := fmt.Sprintf("%d free of %d slots (%.1f%%) on %d customer hotels [%s]", r.free, r.slots, r.pct(), len(r.hotels), strings.Join(r.hotels, ", "))
	if low {
		if !st.lastRaise.IsZero() && now.Sub(st.lastRaise) < alarmRepeatMin {
			st.raised = false // within the repeat gap: active, no second raise line
			return ""
		}
		st.raised, st.lastRaise = true, now
		return fmt.Sprintf("CAPACITY FLOOR: customer rooms under the floor (%s) for %s: %s. Alarm only: no room is moved or ended.",
			c.floorText(), held.Round(time.Second), where)
	}
	if !st.raised {
		return ""
	}
	st.raised = false
	return fmt.Sprintf("CAPACITY FLOOR CLEAR: customer rooms back over the floor (%s) for %s: %s.",
		c.floorText(), held.Round(time.Second), where)
}

// silentAlarms returns WARN then CRIT lines for list silence, and one clear
// line when a paged/warned hotel answers again. Caller holds b.mu.
func (b *broker) silentAlarms(st *alarmState, alert, page time.Duration, now time.Time) []string {
	if st.silentAlert == nil {
		st.silentAlert = map[string]bool{}
	}
	if st.silentPage == nil {
		st.silentPage = map[string]bool{}
	}
	var out []string
	seen := map[string]bool{}
	for _, h := range b.hotelList() {
		id := h.cfg.ID
		seen[id] = true
		age := time.Duration(0)
		if !h.listAnswered.IsZero() {
			age = now.Sub(h.listAnswered)
		}
		up := "up"
		if !h.ok {
			up = "down"
		}
		warn := h.listSilent && !h.listAnswered.IsZero() && alert > 0 && age >= alert
		crit := h.listSilent && !h.listAnswered.IsZero() && page > 0 && age >= page
		if warn && !st.silentAlert[id] {
			st.silentAlert[id] = true
			out = append(out, fmt.Sprintf("HOTEL LIST SILENT WARN: %s room list unanswered for %s (%d failed lists in a row), hotel %s, %d rooms listed; it takes no new room. Alert only — do not restart (snapshots wipe until persistence lands). Running rooms are not touched.",
				hotelAlertName(h), age.Round(time.Second), h.listFails, up, len(h.rooms)))
		}
		if crit && !st.silentPage[id] {
			st.silentPage[id] = true
			out = append(out, fmt.Sprintf("HOTEL LIST SILENT: %s room list unanswered for %s (%d failed lists in a row), hotel %s, %d rooms listed; it takes no new room. Page — still do not auto-restart. Running rooms are not touched.",
				hotelAlertName(h), age.Round(time.Second), h.listFails, up, len(h.rooms)))
		}
		if !h.listSilent && (st.silentAlert[id] || st.silentPage[id]) {
			delete(st.silentAlert, id)
			delete(st.silentPage, id)
			out = append(out, fmt.Sprintf("HOTEL LIST ANSWERS: %s room list answers again; it takes new rooms.", hotelAlertName(h)))
		}
	}
	for id := range st.silentAlert {
		if !seen[id] {
			delete(st.silentAlert, id)
		}
	}
	for id := range st.silentPage {
		if !seen[id] {
			delete(st.silentPage, id) // the hotel left
		}
	}
	return out
}

// alarmLines runs one check and returns its lines.
func (b *broker) alarmLines(st *alarmState, now time.Time) []string {
	c := b.alarmsCfg()
	if c == nil {
		*st = alarmState{started: st.started} // off: a later turn-on starts clean
		return nil
	}
	var lines []string
	b.mu.Lock()
	defer b.mu.Unlock()
	alert, page := c.silentAlert(), c.silentPage()
	if alert > 0 || page > 0 {
		lines = append(lines, b.silentAlarms(st, alert, page, now)...)
	} else {
		st.silentAlert, st.silentPage = nil, nil
	}
	switch {
	case !c.floorOn():
		st.low, st.raised, st.edgeSince = false, false, time.Time{}
	case now.Sub(st.started) >= alarmStartGrace:
		r := b.customerFloorReading(c.floorGuests(), now)
		if line := st.floorAlarm(c, r, now); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// alarmPass runs one check and sends its lines, outside b.mu.
func (b *broker) alarmPass(st *alarmState, now time.Time) {
	for _, text := range b.alarmLines(st, now) {
		if b.alerts != nil {
			b.alerts.send("OPS-ALERT", b.alerts.opsChat, text, nil, nil)
		} else {
			log.Printf("[OPS-ALERT] %s", text)
		}
	}
}

// runAlarms checks every every_seconds until ctx ends. With no
// autopilot_alarms block a pass reads one pointer and returns.
func (b *broker) runAlarms(ctx context.Context) {
	if trialSkips("autopilot alarms") {
		return
	}
	st := &alarmState{started: time.Now()}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(b.alarmsCfg().every()):
		}
		b.alarmPass(st, time.Now())
	}
}
