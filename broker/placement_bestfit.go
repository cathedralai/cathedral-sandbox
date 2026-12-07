// Best fit by real memory (AB#1185).
//
// The limit rule (mem_limits.go) refuses a room a hotel's real guest RAM
// cannot hold: ram_gib less mem_limit_reserve_gib less the memory limits of
// its rooms. It does not choose between hotels that can all hold the room:
// the weighted pick (placement.go) spreads rooms by free slots, so every
// hotel fills a little and a 16 GiB room can find no hotel with 16 GiB left
// while the pool as a whole has plenty.
//
// With "placement_best_fit": true, the hotels that run the limit rule share
// one pick between them, as before, but that pick goes to the one whose
// memory left after the room is the smallest (best fit). Small rooms fill
// the hotels that are already full, and the hotels with the most memory left
// stay free for big rooms.
//
//   - A hotel without mem_limit_reserve_gib has no known memory left: it
//     keeps the exact share of picks it had before (its weight is not
//     touched), so hotels without the setting place as today.
//   - The hotels with the rule keep their total share; it moves to the best
//     fit. Hotels whose memory left is equal share it by their old weights.
//   - A hotel at or above packCPUBusy CPU is not a best-fit target: it keeps
//     its own weight, as in placement_pack.
//   - It runs after every other pick rule (disk, memory, warm image, chip,
//     placement_pack), on the hotels those rules left, so it only orders
//     hotels that can already take the room.
//
// Off (the default), the pick is exactly as before. A change needs a
// restart.
package main

// bestFitWeights rewrites weight so the share of the limit-rule hotels goes
// to the best fit for a room of memGiB (0: the hotel default), and returns
// the new total (the same as total: only shares move). Caller holds b.mu.
func (b *broker) bestFitWeights(hotels []*hotel, weight []float64, total float64, memGiB int) float64 {
	if !b.cfg.PlacementBestFit || total <= 0 {
		return total
	}
	need := float64(roomMemGiB(memGiB))
	left := make([]float64, len(hotels))
	fit := make([]bool, len(hotels))
	share, best, found := 0.0, 0.0, false
	for i, h := range hotels {
		if weight[i] <= 0 || h.cpuPct >= packCPUBusy {
			continue
		}
		free, ok := h.memLimitsFree()
		if !ok {
			continue // no limit rule: its weight stays as it is
		}
		fit[i], left[i] = true, free-need
		share += weight[i]
		if !found || left[i] < best {
			best, found = left[i], true
		}
	}
	if !found {
		return total
	}
	tied := 0.0
	for i := range hotels {
		if fit[i] && left[i] == best {
			tied += weight[i]
		}
	}
	for i := range hotels {
		if !fit[i] {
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

// bestFitDoc adds the operator readback of best fit to a hotel row: the
// memory the limit rule leaves for new rooms (null with no rule), which
// best fit ranks by. Caller holds b.mu.
func bestFitDoc(h *hotel, d map[string]any) {
	var left any
	if free, ok := h.memLimitsFree(); ok {
		left = free
	}
	d["mem_limit_free_gib"] = left
}
