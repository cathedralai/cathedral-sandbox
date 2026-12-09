// Capacity plane, slice 1: guest placement policy and the capacity catalog.
//
// A guest policy names hotels by selector instead of by a fixed id list:
//
//	"policy": {
//	  "prefer": [{"label": {"region": "eu"}}],
//	  "allow":  [{"class": "sealed"}],
//	  "deny":   [{"hotel": "nc-sealed"}]
//	}
//
// A selector is {"class": "sealed"}, {"hotel": "<id>"} or {"label": {"k":
// "v"}} (every pair must match). Every hotel is sealed (AB#776), so the class
// selector reaches every hotel the rest of the policy allows; "sealed" is the
// only class, and a policy naming any other class is refused so a stale
// "unsealed" policy fails loudly instead of matching nothing. Deny wins over
// prefer and allow. A create with no hotel choice goes to the preferred
// hotels while one of them has a free room, else to the allowed hotels. A
// hotel that joins at runtime is matched by class and label with no policy
// edit.
//
// When a guest has a policy, the policy replaces its "hotels" list. Miner
// hotels are denied unless the guest policy explicitly selects the miner=true
// label; broad sealed selectors do not opt in.
//
// A hotel can be reserved for one guest (hotel field "reserved_for", in the
// config or by PATCH /v1/broker/hotels/<id>). Every other guest treats it as
// denied and does not see it in the catalog; its owner reaches it through its
// own policy or hotel list as before. PATCH "reserved_for": null releases it
// to the pool: from then on every policy matches it by class and label.
// PATCH "lend": true lends an idle reserved sealed hotel to the pool until a
// reclaim after a re-seal; the owner does not reach it meanwhile (lend.go).
//
// GET /v1/broker/capacity lists the capacity the caller can reach: every
// hotel for the operator key, the hotels the guest's policy reaches (with
// the tier) for a guest key. Free rooms come from admissibleFree, the same
// count the placer uses, so a hotel listed with free rooms takes a create.
package main

import (
	"fmt"
	"net/http"
	"sort"
	"time"
)

const (
	classSealed = "sealed"
	tierPrefer  = "prefer"
	tierAllow   = "allow"
)

type selector struct {
	Class string            `json:"class,omitempty"`
	Hotel string            `json:"hotel,omitempty"`
	Label map[string]string `json:"label,omitempty"`
}

type guestPolicy struct {
	Prefer []selector `json:"prefer"`
	Allow  []selector `json:"allow"`
	Deny   []selector `json:"deny"`
	// MinerProbation: the guest sends test traffic, so its miner opt-in
	// also reaches miner hotels on probation (probation.go). Without it a
	// guest reaches graduated miner hotels only.
	MinerProbation bool `json:"miner_probation,omitempty"`
}

// hotelClass is "sealed" for a hotel with the sealed label (a sealed hotel
// always has it, see newHotel). The loader and the join take only sealed
// hotels (AB#776), so any other hotel is a leftover with no class: "".
func hotelClass(h *hotel) string {
	if h.labels()["sealed"] == "true" {
		return classSealed
	}
	return ""
}

func (s selector) matches(h *hotel) bool {
	switch {
	case s.Class != "":
		return hotelClass(h) == s.Class
	case s.Hotel != "":
		return h.cfg.ID == s.Hotel
	case len(s.Label) > 0:
		labels := h.labels()
		for k, v := range s.Label {
			if labels[k] != v {
				return false
			}
		}
		return true
	}
	return false
}

func anyMatch(list []selector, h *hotel) bool {
	for _, s := range list {
		if s.matches(h) {
			return true
		}
	}
	return false
}

// tier is "prefer", "allow" or "" (the policy does not reach h). Deny wins.
func (p *guestPolicy) tier(h *hotel) string {
	// Miner hotels require an explicit miner selector. A broad sealed class
	// or an absent policy must never opt an existing customer guest in.
	if h.cfg.MinerHotkey != "" && !p.minerOptIn(h) {
		return ""
	}
	switch {
	case anyMatch(p.Deny, h):
		return ""
	case anyMatch(p.Prefer, h):
		return tierPrefer
	case anyMatch(p.Allow, h):
		return tierAllow
	}
	return ""
}

func (p *guestPolicy) minerOptIn(h *hotel) bool {
	if p == nil {
		return false
	}
	// A miner hotel on probation takes test traffic only (probation.go).
	if h.inProbation() && !p.MinerProbation {
		return false
	}
	for _, list := range [][]selector{p.Prefer, p.Allow} {
		for _, s := range list {
			if s.Label["miner"] == "true" && s.matches(h) {
				return true
			}
		}
	}
	return false
}

// selectsMinerLabel reports whether a prefer or allow selector opts in to
// miner hotels (label miner=true), as minerOptIn requires.
func (p *guestPolicy) selectsMinerLabel() bool {
	for _, list := range [][]selector{p.Prefer, p.Allow} {
		for _, s := range list {
			if s.Label["miner"] == "true" {
				return true
			}
		}
	}
	return false
}

func validSelectors(field string, list []selector) error {
	for i, s := range list {
		n := 0
		if s.Class != "" {
			n++
			if s.Class != classSealed {
				return fmt.Errorf("policy.%s[%d].class must be \"sealed\" (every hotel is sealed, AB#776)", field, i)
			}
		}
		if s.Hotel != "" {
			n++
		}
		if len(s.Label) > 0 {
			n++
		}
		if n != 1 {
			return fmt.Errorf("policy.%s[%d] must have exactly one of class, hotel or label", field, i)
		}
	}
	return nil
}

// validate checks the selectors. A hotel id need not exist yet: a deny on a
// hotel that joins later must hold from its first minute.
func (p *guestPolicy) validate() error {
	if len(p.Prefer)+len(p.Allow) == 0 {
		return fmt.Errorf("policy must have at least one prefer or allow selector")
	}
	if p.MinerProbation && !p.selectsMinerLabel() {
		return fmt.Errorf("policy.miner_probation needs a prefer or allow selector with the label miner=true")
	}
	for _, f := range []struct {
		name string
		list []selector
	}{{"prefer", p.Prefer}, {"allow", p.Allow}, {"deny", p.Deny}} {
		if err := validSelectors(f.name, f.list); err != nil {
			return err
		}
	}
	return nil
}

// admissibleFree is the number of rooms a create may get on h now: 0 when h
// is down, draining, resting after a failure or not admitted (a joined sealed
// hotel without a fresh attestation pass, admission.go), else freeFor. pick and the
// capacity catalog both use it, so the catalog never lists a hotel with free
// rooms that the placer would refuse. Caller holds b.mu.
func (b *broker) admissibleFree(h *hotel, now time.Time) int {
	var mb *minerBudget
	if h.cfg.MinerHotkey != "" {
		mb = b.minerBudgetNow()
	}
	return b.admissibleFreeIn(h, now, mb)
}

// reportedFree and reportedFreeIn are what the capacity reads publish as free
// rooms (the catalog, its totals, the hotel list): admissibleFree, and 0 when
// the hotel's disk admission refuses even the smallest room, the base disk
// (diskFits with baseRoomDiskGiB, the rule pickIn runs for a base create). So a
// hotel with a disk_extra_gib budget, even 0, is never full here: a base room
// always fits it. Only a hotel with disk_admit_used_pct at or over its line is.
// No room_data_used_pct reading yet keeps admissibleFree as it was. The placer, the pool keeper and the "sold out of disk" probe keep
// admissibleFreeIn: they apply diskFits with the create's own disk, and a
// smaller or unchecked room must still find a hotel the default room cannot.
// Caller holds b.mu.
func (b *broker) reportedFree(h *hotel, now time.Time) int {
	var mb *minerBudget
	if h.cfg.MinerHotkey != "" {
		mb = b.minerBudgetNow()
	}
	return b.reportedFreeIn(h, now, mb)
}

func (b *broker) reportedFreeIn(h *hotel, now time.Time, mb *minerBudget) int {
	return b.reportedFreeSized(h, now, mb, 0)
}

// reportedFreeSized is reportedFreeIn for rooms of memGiB (0: the hotel
// default, 4 GiB): on a mem_quota_admit hotel, capped at the rooms of that
// size its memory quota still takes (quota_mem.go), as pickIn caps them.
// Caller holds b.mu.
func (b *broker) reportedFreeSized(h *hotel, now time.Time, mb *minerBudget, memGiB int) int {
	f := b.admissibleFreeIn(h, now, mb)
	if f > 0 && h.roomDataPct != nil && !b.diskFits(h, baseRoomDiskGiB) {
		return 0
	}
	return h.capByMemQuota(f, memGiB, now)
}

// admissibleFreeIn is admissibleFree with the miner caps (placement.go) read
// once by the caller; mb nil is no cap. Caller holds b.mu.
func (b *broker) admissibleFreeIn(h *hotel, now time.Time, mb *minerBudget) int {
	if !h.ok || h.leaving || h.drain() || now.Before(h.backoffUntil) || !b.admitted(h, now) || b.awaitsRoomCheck(h) {
		return 0
	}
	if h.listSilent {
		return 0 // its rooms cannot be metered while its list does not answer (list_silence.go)
	}
	if !b.freshAttestOK(h, now) {
		return 0 // a miner hotel without a fresh pass takes no new room (fresh_attest.go)
	}
	f := b.freeFor(h)
	if l := mb.limit(h); l >= 0 && l < f {
		f = l
	}
	if f > 0 {
		return f
	}
	return 0
}

// capacityEntry is one hotel in the catalog.
type capacityEntry struct {
	h *hotel
	// source is where the capacity comes from: "broker" for a hotel of the
	// config file, "join" for a hotel that joined at runtime (an SN94 miner
	// machine, or an operator hotel added without a restart). The catalog
	// and the placer read entries, not the source.
	source string
}

// capacityEntries lists the capacity sources. The seam for a later "join"
// source is here. Caller holds b.mu.
func (b *broker) capacityEntries() []capacityEntry {
	var out []capacityEntry
	for _, h := range b.hotelList() {
		src := "broker"
		if h.runtime {
			src = "join"
		}
		out = append(out, capacityEntry{h: h, source: src})
	}
	return out
}

func (b *broker) capacityDoc(e capacityEntry, now time.Time, mb *minerBudget) map[string]any {
	h := e.h
	labels := h.labels()
	if labels == nil {
		labels = map[string]string{}
	}
	var reserved any
	if r := h.reservedFor(); r != "" {
		reserved = r
	}
	d := map[string]any{
		"id": h.cfg.ID, "class": hotelClass(h), "labels": labels, "up": h.ok, "drain": h.drain(), "list_silent": h.listSilent,
		"free_rooms": b.reportedFreeIn(h, now, mb), "source": e.source, "down_since": downSince(h),
		"reserved_for": reserved, "slots": h.slots, "admission": b.admissionDoc(h, now),
		// last_ok_at: the last good /room/health answer. health_late: rooms
		// answer but health is slow; the hotel is still up and placed (AB#869).
		"last_ok_at": lastOKAt(h), "health_late": h.healthLate,
		// guest_port_ws: version of private-port WebSocket forwarding this hotel
		// advertises in /room/health; 0 means unsupported (the route is refused).
		"guest_port_ws": h.guestPortWS.Load(),
	}
	addHotelState(d, h, now) // state up, resting or down; resting_until (retry_after.go)
	if p := b.probationDoc(h); p != nil {
		d["probation"] = p
	}
	if h.pinOnly() {
		d["pin_only"] = true // takes only marked dedicated creates (pin_only.go)
	}
	return d
}

func lastOKAt(h *hotel) any {
	if h.lastOK.IsZero() {
		return nil
	}
	return h.lastOK.UTC().Format(time.RFC3339)
}

// classTotals is one class line of the catalog: hotels, how many take rooms
// now (up, admitted, not draining), and the rooms they have.
type classTotals struct {
	Hotels    int `json:"hotels"`
	Joined    int `json:"joined"`
	Up        int `json:"up"`
	Placeable int `json:"placeable"` // free_rooms > 0 is not needed: up, admitted, not draining, resting or list silent
	Pending   int `json:"pending_admission"`
	Draining  int `json:"draining"`
	// ListSilent: up, but its room list does not answer, so it takes no
	// new room (list_silence.go).
	ListSilent int `json:"list_silent"`
	Slots      int `json:"slots"`
	FreeRooms  int `json:"free_rooms"`
}

// addTotals adds h to the class totals. It takes h's free rooms from mb, so
// the totals never count one miner cap twice. Caller holds b.mu.
func (b *broker) addTotals(t map[string]*classTotals, e capacityEntry, now time.Time, mb *minerBudget) {
	h := e.h
	c := t[hotelClass(h)]
	if c == nil {
		return // a leftover hotel with no class (hotelClass)
	}
	c.Hotels++
	if e.source == "join" {
		c.Joined++
	}
	if h.ok {
		c.Up++
	}
	switch {
	case h.drain():
		c.Draining++
	case h.ok && (!b.admitted(h, now) || b.awaitsRoomCheck(h) || !b.freshAttestOK(h, now)):
		c.Pending++
	case h.ok && h.listSilent:
		c.ListSilent++
	case h.ok && !now.Before(h.backoffUntil):
		c.Placeable++
	}
	c.Slots += h.slots
	f := b.reportedFreeIn(h, now, mb)
	mb.consume(h, f)
	c.FreeRooms += f
}

var tierRank = map[string]int{tierPrefer: 0, tierAllow: 1, "hotels": 2}

// handleCapacity serves GET /v1/broker/capacity. g is nil for operator and
// miner enroller views. The enroller sees only miner hotels.
func (b *broker) handleCapacity(w http.ResponseWriter, g *guestState, minerOnly bool) {
	b.mu.Lock()
	now := time.Now()
	out := []map[string]any{}
	var guest map[string]any
	totals := map[string]*classTotals{classSealed: {}}
	// docs: what one hotel can take now; sum: a budget the totals use up.
	docs, sum := b.minerBudgetNow(), b.minerBudgetNow()
	for _, e := range b.capacityEntries() {
		if minerOnly && e.h.cfg.MinerHotkey == "" {
			continue
		}
		if g == nil {
			d := b.capacityDoc(e, now, docs)
			var lent any // operator view only: a guest never sees whose hotel it is
			if l := e.h.lentFrom(); l != "" {
				lent = l
			}
			d["lent_from"] = lent
			// rooms_in_use: rooms held plus creates in flight, as the hotel
			// admin view shows it; the capacity sweeper's low-use test reads it
			// (sweeper spec PR 9). Operator view only.
			d["rooms_in_use"] = e.h.used()
			// forks_waiting: snapshot forks queued on this hotel (snapshot_hold.go).
			// Operator/autopilot only: shows the Reliquary-style single-hotel fork cap.
			d["forks_waiting"] = len(e.h.forkLine)
			diskDoc(e.h, d) // disk budget (disk.go, AB#831)
			b.diskFullDoc(e.h, d)
			b.memQuotaDoc(e.h, now, docs, d) // memory quota rule (quota_mem.go)
			resourcesDoc(e.h, d)             // real RAM, disk split, open deletes (hotel_resources.go)
			// mem_pct: the guest's memory in use (MemTotal - MemAvailable) from the last good
			// health, as GET /v1/broker/hotels/<id> shows it; 0 before the first reading. Operator
			// views only (the autopilot page reads it, AB#1189).
			d["mem_pct"] = e.h.memPct
			out = append(out, d)
			b.addTotals(totals, e, now, sum)
			continue
		}
		if !g.guestReaches(e.h) { // placement skips it too (scope)
			continue
		}
		t := g.tierOf(e.h)
		if !e.h.closedToShared() { // a pin_only (or quarantined) hotel is listed, but no unmarked create can use it: out of the totals (B7)
			b.addTotals(totals, e, now, sum)
		}
		d := b.capacityDoc(e, now, docs)
		d["tier"] = t
		if e.h.reservedFor() == g.cfg.ID {
			// The owner reads the fence its dedicated creates carry (pin_only.go).
			gen, _ := e.h.reservation()
			d["reservation_generation"] = gen
		}
		guestDiskDoc(e.h, d)
		b.diskFullDoc(e.h, d)
		out = append(out, d)
	}
	heldOut := b.freshHeldOutCount(now)
	if g != nil {
		guest = map[string]any{"id": g.cfg.ID, "max_rooms": g.limits.maxRooms(), "active_rooms": b.activeRooms(g), "policy": g.limits.Policy != nil}
	}
	b.mu.Unlock()
	sort.SliceStable(out, func(i, j int) bool {
		ti, _ := out[i]["tier"].(string)
		tj, _ := out[j]["tier"].(string)
		if tierRank[ti] != tierRank[tj] {
			return tierRank[ti] < tierRank[tj]
		}
		return out[i]["id"].(string) < out[j]["id"].(string)
	})
	doc := map[string]any{"hotels": out, "classes": totals}
	if guest != nil {
		doc["guest"] = guest
	} else {
		if !minerOnly {
			if b.remediateCfg() != nil {
				b.mu.Lock()
				b.remediateDocLocked(doc, out)
				b.mu.Unlock()
			}
			b.addHostBlock(doc, out) // operator view only: guests and the enroller never see hosts
			b.addStorageBlock(doc)   // Hippius VMs, the switch, the balance (vm_storage_admin.go)
		}
		// The gate is always on (AB#596); the ops escape is per hotel.
		off := []string{}
		for _, h := range b.hotelList() {
			if h.cfg.Sealed && admissionOff(h) {
				off = append(off, h.cfg.ID)
			}
		}
		// Scoped joins verify the observed guest key against SNP REPORT_DATA,
		// and every subsequent miner call pins that key on both clients.
		doc["admission_policy"] = map[string]any{
			"sealed_admission":     "on",
			"sealed_admission_off": off,
			"amd_verifier":         b.cfg.AMDVerifier != nil,
			"sealed_measurements":  append([]string{}, b.sealedMeasurements()...),
			"miner_hotkey_caps":    b.minerHotkeyCaps(),
			"miner_max_hotels":     b.minerMaxHotels(),
			"miner_tls_pin":        true,
			// Miner probation (probation.go): 0 is off.
			"miner_probation_seconds":        b.cfg.MinerProbationSeconds,
			"miner_probation_min_uptime_pct": float64(b.probationMinBP()) / 100,
			"miner_min_commitment":           b.cfg.MinerMinCommitment, // null: a commitment is optional
			// Room caps (placement.go, AB#335); 0 is off.
			"miner_max_rooms_per_hotkey": b.cfg.MinerMaxRoomsPerHotkey,
			"miner_pool_share":           b.cfg.MinerPoolShare,
		}
		// Miner hotels up and admitted but held out of placement for a
		// stale or failed fresh proof (fresh_attest.go).
		doc["miner_fresh"] = map[string]any{"max_age_seconds": b.minerFreshAttest().Seconds(), "held_out": heldOut}
		if docs != nil && b.cfg.MinerPoolShare > 0 {
			doc["miner_pool"] = map[string]any{"own_slots": docs.ownPoolSlots, "miner_room_cap": docs.poolCap, "miner_rooms": docs.poolMinerRooms}
		}
	}
	writeJSON(w, 200, doc)
}
