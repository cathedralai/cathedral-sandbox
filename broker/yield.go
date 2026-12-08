// Yield rules: customers first (Toby, 7 Dec 2026).
//
// On 7 Dec our own CI shared the customer guest with paying customers. Its
// rooms filled two hotels to their disk line, and 1,046 creates were refused
// with 429 disk_sold_out, some of them customers'. The broker could not tell
// a CI room from a customer room: both came through the API under one guest.
//
// A guest may list yield rules. A create whose labels hold every pair of a
// rule (the CI dispatcher labels its rooms "purpose": "ci") yields to the
// guest's other creates on every hotel:
//
//	"yield": [{"labels": {"purpose": "ci"},
//	           "disk_used_pct": 70,      the hotel's room_data_used_pct must be under this (and known)
//	           "min_free_rooms": 4,      the hotel must keep this many free rooms after the room
//	           "hotels": ["nc-sealed-3"] non-empty: these hotels only (inside the guest's own reach)
//	}]
//
// Every matching rule applies. A rule only takes hotels away from a create:
// a customer that sets the same labels on its own rooms only limits itself.
// The hotel's own disk line (disk.go) still applies to every room. A yielding
// create refused by its disk_used_pct answers 429 disk_sold_out like any disk
// refusal; one refused by min_free_rooms or hotels answers as no free room.
// Rooms already running are never touched. A config reload changes the
// rules at runtime (reload.go).
package main

import (
	"fmt"
	"math"
)

// yieldRule is one guest yield rule (above).
type yieldRule struct {
	Labels       map[string]string `json:"labels"`
	DiskUsedPct  *float64          `json:"disk_used_pct,omitempty"`
	MinFreeRooms int               `json:"min_free_rooms,omitempty"`
	Hotels       []string          `json:"hotels,omitempty"`
}

// validateYield checks a guest's yield rules.
func validateYield(rules []yieldRule) error {
	for i, r := range rules {
		if len(r.Labels) == 0 {
			return fmt.Errorf("yield[%d]: labels must name at least one pair (a rule with none would hold every create)", i)
		}
		for k, v := range r.Labels {
			if k == "" || v == "" {
				return fmt.Errorf("yield[%d]: label keys and values must not be empty", i)
			}
		}
		if p := r.DiskUsedPct; p != nil && (math.IsNaN(*p) || *p < 1 || *p > 99) {
			return fmt.Errorf("yield[%d]: disk_used_pct must be absent or 1 to 99", i)
		}
		if r.MinFreeRooms < 0 {
			return fmt.Errorf("yield[%d]: min_free_rooms must be 0 or more", i)
		}
		if r.DiskUsedPct == nil && r.MinFreeRooms == 0 && len(r.Hotels) == 0 {
			return fmt.Errorf("yield[%d]: set disk_used_pct, min_free_rooms or hotels (a rule with none changes nothing)", i)
		}
	}
	return nil
}

// matches reports whether a create's labels hold every pair of r.
func (r *yieldRule) matches(labels any) bool {
	m, ok := labels.(map[string]any)
	if !ok {
		return false
	}
	for k, v := range r.Labels {
		if s, ok := m[k].(string); !ok || s != v {
			return false
		}
	}
	return true
}

// scopeYield sets pl.yield to the rules of g that the create's labels match.
func (b *broker) scopeYield(g *guestState, pl *placement, labels any) {
	b.mu.Lock()
	rules := g.limits.Yield
	b.mu.Unlock()
	pl.yield = nil
	for i := range rules {
		if rules[i].matches(labels) {
			r := rules[i]
			pl.yield = append(pl.yield, &r)
		}
	}
}

// yieldAllows reports whether pl's yield rules let h take the room at all
// (hotel list and disk line). Caller holds b.mu.
func (pl placement) yieldAllows(h *hotel) bool {
	for _, r := range pl.yield {
		if len(r.Hotels) > 0 {
			in := false
			for _, id := range r.Hotels {
				if id == h.cfg.ID {
					in = true
					break
				}
			}
			if !in {
				return false
			}
		}
		// The disk line is a disk check: a pick without one (withoutDisk,
		// which decides whether a refusal is disk_sold_out) skips it.
		if r.DiskUsedPct != nil && pl.diskGiB != noDiskCheck {
			if h.roomDataPct == nil || *h.roomDataPct >= *r.DiskUsedPct {
				return false
			}
		}
	}
	return true
}

// yieldFree is the free rooms h may give a yielding create: free less the
// largest min_free_rooms of pl's rules.
func (pl placement) yieldFree(free int) int {
	keep := 0
	for _, r := range pl.yield {
		keep = max(keep, r.MinFreeRooms)
	}
	return free - keep
}
