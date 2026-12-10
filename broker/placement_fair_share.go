// Fair-share placement by live free capacity share (default OFF, reloadable).
//
// In the default "slots" mode, a hotel's placement weight multiplies by its
// raw free slot count (placement.go), and ready-room desktop claims pick the
// hotel holding the most ready rooms (ready_rooms.go). On a mixed fleet where
// a lent hotel has 1,000+ slots and a new owned hotel has 16 slots, raw slot
// count sends almost every new room to the huge lent hotel, and ready-room
// claims stick to whichever hotel has the largest warm shelf.
//
// With placement_weight_mode "free_share":
//  1. Weight scales with the hotel's real free share — min(free slot share,
//     free memory share, free disk share) — multiplied by existing CPU
//     headroom and create/queue-wait penalties. Picks stay weighted random,
//     so bursts spread instead of herding onto one hotel.
//  2. Lent hotels (h.lentFrom() != "") are multiplied by placement_lent_weight
//     (default 0.2, range (0, 1]), so owned machines fill first and future
//     reclaim drains stay short while lent hotels still absorb overflow.
//  3. Ready-room claims (takeReadyRoom) use the same weighted-random
//     fair-share rule across hotels with ready rooms (preferring hotels with
//     uncontested ready rooms first), instead of always picking the largest
//     ready shelf.
//
// Default ("", "slots") is byte-identical to main. Reloadable via
// POST /v1/broker/reload with zero restart.
package main

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
)

const (
	placementWeightModeSlots     = "slots"
	placementWeightModeFreeShare = "free_share"
	defaultPlacementLentWeight   = 0.2
	minResourceFreeShare         = 0.05
)

type fairShareSettings struct {
	mode       string
	lentWeight float64
}

func fairShareSettingsOf(c config) fairShareSettings {
	mode := c.PlacementWeightMode
	if mode == "" {
		mode = placementWeightModeSlots
	}
	lw := defaultPlacementLentWeight
	if c.PlacementLentWeight != nil {
		lw = *c.PlacementLentWeight
	}
	return fairShareSettings{mode: mode, lentWeight: lw}
}

func checkFairSharePlacement(c config) error {
	switch c.PlacementWeightMode {
	case "", placementWeightModeSlots, placementWeightModeFreeShare:
	default:
		return fmt.Errorf("config: placement_weight_mode must be absent (%q), %q or %q",
			placementWeightModeSlots, placementWeightModeSlots, placementWeightModeFreeShare)
	}
	if p := c.PlacementLentWeight; p != nil {
		if math.IsNaN(*p) || math.IsInf(*p, 0) || *p <= 0 || *p > 1 {
			return fmt.Errorf("config: placement_lent_weight must be absent (%v) or in (0, 1]",
				defaultPlacementLentWeight)
		}
	}
	return nil
}

func sameLentWeight(a, b *float64) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

func (b *broker) fairShareNow() fairShareSettings {
	if p := b.fairShareCfg.Load(); p != nil {
		return *p
	}
	return fairShareSettingsOf(b.cfg)
}

func clampFreeShare(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < minResourceFreeShare {
		return minResourceFreeShare
	}
	if v > 1.0 {
		return 1.0
	}
	return v
}

// liveResourceFreeShares extracts the live memory and disk free fractions
// (0..1) from h's latest health/resources readings. Caller holds b.mu.
func (h *hotel) liveResourceFreeShares() (memShare float64, hasMem bool, diskShare float64, hasDisk bool) {
	if h.memPct > 0 && !math.IsNaN(h.memPct) && !math.IsInf(h.memPct, 0) {
		memShare, hasMem = clampFreeShare((100.0-h.memPct)/100.0), true
	}
	if h.roomDataPct != nil && !math.IsNaN(*h.roomDataPct) && !math.IsInf(*h.roomDataPct, 0) {
		diskShare, hasDisk = clampFreeShare((100.0-*h.roomDataPct)/100.0), true
	}
	if (hasMem && hasDisk) || len(h.resources) == 0 {
		return memShare, hasMem, diskShare, hasDisk
	}
	var doc struct {
		Memory *struct {
			TotalBytes     *float64 `json:"total_bytes"`
			AvailableBytes *float64 `json:"available_bytes"`
		} `json:"memory"`
		Disk *struct {
			UsedPct    *float64 `json:"used_pct"`
			FreeBytes  *float64 `json:"free_bytes"`
			TotalBytes *float64 `json:"total_bytes"`
		} `json:"disk"`
	}
	if err := json.Unmarshal(h.resources, &doc); err != nil {
		return memShare, hasMem, diskShare, hasDisk
	}
	if !hasMem && doc.Memory != nil && doc.Memory.TotalBytes != nil && doc.Memory.AvailableBytes != nil {
		total, avail := *doc.Memory.TotalBytes, *doc.Memory.AvailableBytes
		if total > 0 && avail >= 0 && !math.IsNaN(avail) && !math.IsNaN(total) {
			memShare, hasMem = clampFreeShare(avail/total), true
		}
	}
	if !hasDisk && doc.Disk != nil {
		if doc.Disk.UsedPct != nil && !math.IsNaN(*doc.Disk.UsedPct) && !math.IsInf(*doc.Disk.UsedPct, 0) {
			diskShare, hasDisk = clampFreeShare((100.0-*doc.Disk.UsedPct)/100.0), true
		} else if doc.Disk.TotalBytes != nil && doc.Disk.FreeBytes != nil {
			total, free := *doc.Disk.TotalBytes, *doc.Disk.FreeBytes
			if total > 0 && free >= 0 && !math.IsNaN(free) && !math.IsNaN(total) {
				diskShare, hasDisk = clampFreeShare(free/total), true
			}
		}
	}
	return memShare, hasMem, diskShare, hasDisk
}

// fairShareWeight computes a hotel's weighted-random placement score under
// placement_weight_mode "free_share". Caller holds b.mu.
func (h *hotel) fairShareWeight(free int, fs fairShareSettings) float64 {
	if free <= 0 {
		return 0
	}
	denom := h.slots
	if denom < free {
		denom = free
	}
	if denom < 1 {
		denom = 1
	}
	share := clampFreeShare(float64(free) / float64(denom))
	memShare, hasMem, diskShare, hasDisk := h.liveResourceFreeShares()
	if hasMem && memShare < share {
		share = memShare
	}
	if hasDisk && diskShare < share {
		share = diskShare
	}
	headroom := h.cpuHeadroom()
	create := h.createEWMA
	if create <= 0 {
		create = defaultCreateSec
	}
	slots := cap(h.sem)
	if slots < 1 {
		slots = 1
	}
	wait := float64(h.queued+h.creating) / float64(slots) * create
	w := share * headroom / (create * (1 + wait))
	if h.lentFrom() != "" {
		w *= fs.lentWeight
	}
	return w
}

// placementWeight returns h's placement weight using either legacy slot count
// ("slots", default) or live free share ("free_share"). Caller holds b.mu.
func (b *broker) placementWeight(h *hotel, free int) float64 {
	fs := b.fairShareNow()
	if fs.mode != placementWeightModeFreeShare {
		return h.weight(free)
	}
	return h.fairShareWeight(free, fs)
}

type readyCandidate struct {
	h     *hotel
	free  int
	avail int // ready - claims - len(claimQueue)
}

// pickReadyCandidateFairShare picks one ready-room hotel using weighted random
// by live free capacity share (and lower lent weight), preferring hotels with
// uncontested ready rooms (avail > 0) when any exist. Caller holds b.mu.
func pickReadyCandidateFairShare(cands []readyCandidate, fs fairShareSettings) *hotel {
	if len(cands) == 0 {
		return nil
	}
	hasUncontested := false
	for _, c := range cands {
		if c.avail > 0 {
			hasUncontested = true
			break
		}
	}
	filtered := make([]readyCandidate, 0, len(cands))
	weights := make([]float64, 0, len(cands))
	total := 0.0
	for _, c := range cands {
		if hasUncontested && c.avail <= 0 {
			continue
		}
		w := c.h.fairShareWeight(c.free, fs)
		if w <= 0 {
			continue
		}
		filtered = append(filtered, c)
		weights = append(weights, w)
		total += w
	}
	if len(filtered) == 0 || total <= 0 {
		return cands[0].h
	}
	n := rand.Float64() * total
	for i, w := range weights {
		if n < w {
			return filtered[i].h
		}
		n -= w
	}
	return filtered[len(filtered)-1].h
}
