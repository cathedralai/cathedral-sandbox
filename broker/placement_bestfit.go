// Placement by real memory left (AB#1185).
//
// The limit rule (mem_limits.go) refuses a room a hotel's real guest RAM
// cannot hold: ram_gib less mem_limit_reserve_gib less the memory limits of
// its rooms. It does not choose between hotels that can all hold the room:
// the weighted pick (placement.go) spreads rooms by free slots.
//
// "placement_mem_strategy" chooses between them:
//
//   - "best_fit": the pick goes to the hotel whose memory left after the
//     room is the smallest. Small rooms fill the guests that are already
//     full, and the guests with the most memory left stay free for big
//     rooms (a 16 GiB room still finds a guest).
//   - "most_free": the pick goes to the hotel whose memory left is the
//     largest, so no one guest runs hot.
//   - "" (the default): the weighted spread, exactly as before.
//
// Either way:
//
//   - A hotel without mem_limit_reserve_gib has no known memory left: it
//     keeps the exact share of picks it had (its weight is not touched), so
//     hotels without the setting place as today.
//   - The hotels with the rule keep their total share; it moves to the
//     chosen one. Hotels with equal memory left share it by their old
//     weights.
//   - A hotel at or above packCPUBusy CPU is not a target: it keeps its own
//     weight, as in placement_pack.
//   - It runs after every other pick rule (disk, memory, warm image, chip,
//     placement_pack), on the hotels those rules left, so it only orders
//     hotels that can already take the room.
//
// A config reload changes the strategy (reload.go).
package main

import "fmt"

const (
	memStrategyBestFit  = "best_fit"
	memStrategyMostFree = "most_free"
)

// checkMemStrategy refuses a placement_mem_strategy that is not one of the
// two, or empty.
func checkMemStrategy(s string) error {
	switch s {
	case "", memStrategyBestFit, memStrategyMostFree:
		return nil
	}
	return fmt.Errorf("config: placement_mem_strategy must be absent, %q or %q", memStrategyBestFit, memStrategyMostFree)
}

// memStrategyNow is the strategy in force: a reload's, else the start's.
func (b *broker) memStrategyNow() string {
	if p := b.memStrategy.Load(); p != nil {
		return *p
	}
	return b.cfg.PlacementMemStrategy
}

// memStrategyWeights rewrites weight so the share of the limit-rule hotels
// goes to the strategy's choice for a room of memGiB (0: the hotel default),
// and returns the new total (the same as total: only shares move). Caller
// holds b.mu.
func (b *broker) memStrategyWeights(hotels []*hotel, weight []float64, total float64, memGiB int) float64 {
	strategy := b.memStrategyNow()
	if (strategy != memStrategyBestFit && strategy != memStrategyMostFree) || total <= 0 {
		return total
	}
	need := float64(roomMemGiB(memGiB))
	left := make([]float64, len(hotels))
	in := make([]bool, len(hotels))
	share, best, found := 0.0, 0.0, false
	for i, h := range hotels {
		if weight[i] <= 0 || h.cpuPct >= packCPUBusy {
			continue
		}
		free, ok := h.memLimitsFree()
		if !ok {
			continue // no limit rule: its weight stays as it is
		}
		in[i], left[i] = true, free-need
		share += weight[i]
		better := left[i] < best
		if strategy == memStrategyMostFree {
			better = left[i] > best
		}
		if !found || better {
			best, found = left[i], true
		}
	}
	if !found {
		return total
	}
	tied := 0.0
	for i := range hotels {
		if in[i] && left[i] == best {
			tied += weight[i]
		}
	}
	for i := range hotels {
		if !in[i] {
			continue
		}
		if left[i] == best {
			weight[i] = share * weight[i] / tied
		} else {
			weight[i] = 0
		}
	}
	return total
}

// bestFitDoc adds the operator readback of the strategy to a hotel row: the
// memory the limit rule leaves for new rooms (null with no rule), which the
// strategy ranks by. Caller holds b.mu.
func bestFitDoc(h *hotel, d map[string]any) {
	var left any
	if free, ok := h.memLimitsFree(); ok {
		left = free
	}
	d["mem_limit_free_gib"] = left
}
