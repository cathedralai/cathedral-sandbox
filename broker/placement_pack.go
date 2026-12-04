// Sweeper spec PR 8, section 3.1. SNP guests never give touched memory back,
// so a room placed on a guest that has already touched its declared memory
// costs the host about 0 new memory, while a room on a fresh guest makes the
// host back more. With placement_pack on, new rooms go first to sunk hotels
// on hosts that are not at risk (tier A), then to every other candidate
// (tier B); inside the best tier the fullest hotel fills first.

package main

import (
	"strings"
	"time"
)

const (
	// packSunkShare: touched/declared at or above it means the hotel's own
	// SNP guest has sunk its memory.
	packSunkShare = 0.9
	// packNearEqual: scores at or above this share of the best score are
	// near-equal and share the pick at random.
	packNearEqual = 0.9
	// packCPUBusy: a hotel at or above this CPU percent is not packed into.
	// Headroom has a 0.05 floor, so without this line a hotel at 95% CPU with
	// 30 rooms (score 1.55) would out-score an idle empty one (score 1).
	packCPUBusy = 85.0
)

type packTier struct {
	sunk bool
	safe bool
}

// guestSunk reports whether the hotel's own SNP guest in the host watch has
// touched at least packSunkShare of its declared memory. A missing or
// malformed guest is not sunk.
func guestSunk(watch map[string]any, hotelID string) bool {
	if watch == nil {
		return false
	}
	guests, _ := watch["guests"].([]any)
	want := "room-sealed-" + hotelID + ".service"
	for _, g := range guests {
		gm, ok := g.(map[string]any)
		if !ok {
			continue
		}
		cg, _ := gm["cgroup"].(string)
		cg = strings.TrimSuffix(cg, "/")
		if i := strings.LastIndex(cg, "/"); i >= 0 {
			cg = cg[i+1:]
		}
		if cg != want {
			continue
		}
		declared, _ := gm["declared"].(float64)
		touched, _ := gm["touched"].(float64)
		return declared > 0 && touched >= packSunkShare*declared
	}
	return false
}

// packTiers classifies every hotel named by a host probe. A hotel is sunk
// only when its host reading is fresh, and safe only when the room guard's
// closed() test is false on a fresh reading. A kit listed by two hosts keeps
// the first, as hostRiskFor does. Caller holds b.mu.
func (b *broker) packTiers(now time.Time) map[string]packTier {
	out := map[string]packTier{}
	b.hostProbes.mu.Lock()
	defer b.hostProbes.mu.Unlock()
	stale := b.hostReadStale()
	for _, id := range sortedProbeIDs(b.hostProbes.last) {
		p := b.hostProbes.last[id]
		if p == nil {
			continue
		}
		kits, _ := p.doc["kits"].([]map[string]any)
		watch, _ := p.doc["watch"].(map[string]any)
		r := riskOf(id, p, now, stale)
		for _, k := range kits {
			name, _ := k["name"].(string)
			if name == "" {
				continue
			}
			if _, ok := out[name]; ok {
				continue
			}
			out[name] = packTier{sunk: r.fresh && guestSunk(watch, name), safe: r.fresh && !r.closed()}
		}
	}
	return out
}

// packWeights rewrites weight for placement packing and returns the new
// total. Only the best tier that has a candidate is used; inside it the
// fullest hotel fills first, with a random pick among near-equal scores.
// Caller holds b.mu.
func (b *broker) packWeights(hotels []*hotel, weight []float64, total float64) float64 {
	if !b.cfg.PlacementPack || total <= 0 {
		return total
	}
	tiers := b.packTiers(b.guardNow())
	tierA := false
	for i, h := range hotels {
		if weight[i] <= 0 {
			continue
		}
		t := tiers[h.cfg.ID]
		if t.sunk && t.safe {
			tierA = true
		}
	}
	score := make([]float64, len(hotels))
	best := 0.0
	for i, h := range hotels {
		if weight[i] <= 0 {
			continue
		}
		if tierA {
			t := tiers[h.cfg.ID]
			if !(t.sunk && t.safe) {
				continue
			}
		}
		if h.cpuPct >= packCPUBusy {
			continue
		}
		score[i] = float64(h.used()+1) * h.cpuHeadroom()
		if score[i] > best {
			best = score[i]
		}
	}
	if best <= 0 {
		// Every candidate of the tier is CPU busy: keep the normal weights
		// rather than refuse a room the plain pick would place.
		return total
	}
	n := 0.0
	for i := range hotels {
		if score[i] > 0 && score[i] >= packNearEqual*best {
			weight[i] = 1
			n++
		} else {
			weight[i] = 0
		}
	}
	return n
}
