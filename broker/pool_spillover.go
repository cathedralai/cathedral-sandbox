// Warm-pool spillover for stopped shared hotels (Task 104a):
//
// By default (spillover_stopped_hotels false), each hotel refills only its own
// per_hotel target (capped by ready_rooms_cap): when a shared hotel is stopped
// (disk over pool_stop_used_pct, slots full, draining, list_silent, down, or
// otherwise unable to create for a key), its share goes unfilled.
//
// With spillover_stopped_hotels true (opt-in via PUT /v1/broker/ready-rooms,
// persisted in state_dir/ready-rooms.json), the missing share of stopped shared
// operator hotels is refilled on other eligible shared operator hotels, ranked
// by lowest room_data_used_pct first, then most free memory/slots, then hotel
// id.
//
// Hard guards:
//   - Reserved hotels (reserved_for != ""), lent hotels (lent_from != "", e.g.
//     Const-lent hotels), pin_only hotels, and miner hotels NEVER donate
//     stopped shares and NEVER receive spillover rooms.
//   - A receiving hotel never exceeds its ready_rooms_cap for the key (when
//     set) or its poolBoundsLocked (20% slots, 5% memory).
//   - Anti-thrash: spillover rooms already ready on an eligible shared hotel
//     are not trimmed when another healthy hotel's disk reading moves slightly
//     lower; they are trimmed only when the fleet-wide unmet base drops (e.g.
//     the stopped hotel recovers and refills its own rooms), ready_rooms_cap or
//     per_hotel drops, or spillover_stopped_hotels is turned off.
package main

import (
	"math"
	"sort"
	"time"
)

// isSharedPoolHotel reports whether h belongs to the shared operator warm-pool
// cohort that participates in stopped-hotel spillover. Reserved, lent (Const),
// pin-only, and miner hotels are excluded from both donating and receiving.
// Caller holds b.mu.
func isSharedPoolHotel(h *hotel) bool {
	return h != nil && h.cfg.MinerHotkey == "" && h.reservedFor() == "" && h.lentFrom() == "" && !h.pinOnly()
}

// poolHotelHealthyForSpilloverLocked reports whether shared hotel h is still
// healthy enough to retain spillover ready rooms of key k (independent of
// whether it has headroom to create an additional room). Does not mutate
// ph.diskStop. Caller holds b.mu.
func (b *broker) poolHotelHealthyForSpilloverLocked(h *hotel, ph *poolHotel, k *poolKey, now time.Time) bool {
	if !b.pool.journalOK() || ph == nil || !ph.listed || ph.full || !isSharedPoolHotel(h) {
		return false
	}
	if !h.ok || h.drain() || h.listSilent || !b.poolAttestOKLocked(h, ph, now) || !b.freshAttestOK(h, now) {
		return false
	}
	if poolDiskStoppedNow(h, ph) {
		return false
	}
	return h.warm[k.image] && poolStartOK(h, k)
}

// poolCanSupplyKeyLocked reports whether h can currently create pool rooms of
// key k without mutating ph.diskStop. Caller holds b.mu.
func (b *broker) poolCanSupplyKeyLocked(h *hotel, ph *poolHotel, k *poolKey, now time.Time) bool {
	if !b.poolHotelHealthyForSpilloverLocked(h, ph, k, now) {
		return false
	}
	if b.admissibleFree(h, now) <= 0 || float64(poolFreeSlots(h)) < poolMinFreeShare*float64(h.slots) {
		return false
	}
	return b.diskFits(h, k.diskGiB) && h.capByMemQuota(1, memGiBOf(k.resources), now) > 0 && poolKeepFreeAllowsCreateLocked(h, poolKeyMemGiB(k), now)
}

// poolSpilloverCapLocked is the maximum ready rooms of key name that h may
// hold including spillover: ready_rooms_cap[name] when configured on h, else
// poolTargetMax. Caller holds b.mu.
func poolSpilloverCapLocked(h *hotel, name string) int {
	if len(h.cfg.ReadyRoomsCap) > 0 {
		if c, ok := h.cfg.ReadyRoomsCap[name]; ok {
			return c
		}
	}
	return poolTargetMax
}

// poolSpilloverDiskRank returns a sortable disk-usage metric for h: its
// room_data_used_pct when known, else poolDiskFullPct so hotels with a known
// low disk reading are preferred over hotels without a reading yet.
// Caller holds b.mu.
func poolSpilloverDiskRank(h *hotel) float64 {
	if h.roomDataPct != nil {
		return *h.roomDataPct
	}
	return poolDiskFullPct
}

// poolSpilloverFreeMemMiB returns an estimate of h's free memory in MiB for
// tie-breaking receivers with equal disk usage. Caller holds b.mu.
func poolSpilloverFreeMemMiB(h *hotel, ph *poolHotel) float64 {
	total := poolHotelMemMiB(h, ph)
	if total <= 0 {
		return 0
	}
	if h.memPct > 0 {
		return max(0.0, total*(1.0-h.memPct/100.0))
	}
	return total
}

// poolSpilloverNeedLocked reports whether h should create one spillover room
// of key k now (above h's own base target) to cover stopped shared hotels,
// along with the shared fleet's current (fleetHave, fleetTarget) counts for
// key ordering. Caller holds b.mu.
func (b *broker) poolSpilloverNeedLocked(h *hotel, ph *poolHotel, k *poolKey, now time.Time) (want bool, fleetHave int, fleetTarget int) {
	p := b.pool
	if !p.settings.SpilloverStoppedHotels || !isSharedPoolHotel(h) {
		return false, 0, 0
	}
	baseH := b.poolTargetLocked(h, k.name)
	if baseH <= 0 {
		return false, 0, 0
	}
	haveH := p.readyOfLocked(h, ph, k.name) + ph.creating[k.name]
	if haveH < baseH {
		return false, 0, 0
	}
	if haveH >= poolSpilloverCapLocked(h, k.name) || !b.poolFitsLocked(h, ph, k.idleMiB) || !b.poolCanSupplyKeyLocked(h, ph, k, now) {
		return false, 0, 0
	}

	stoppedShare := 0
	alreadySpilled := 0
	var receivers []*hotel
	for _, cand := range b.hotelList() {
		if !isSharedPoolHotel(cand) {
			continue
		}
		baseC := b.poolTargetLocked(cand, k.name)
		if baseC <= 0 {
			continue
		}
		phC := p.hotels[cand.cfg.ID]
		readyC, creatingC := 0, 0
		if phC != nil {
			readyC = p.readyOfLocked(cand, phC, k.name)
			creatingC = phC.creating[k.name]
		}
		haveC := readyC + creatingC
		fleetTarget += baseC
		fleetHave += haveC

		if haveC > baseC {
			alreadySpilled += haveC - baseC
		}
		canSupply := phC != nil && b.poolCanSupplyKeyLocked(cand, phC, k, now)
		if !canSupply {
			if baseC > haveC {
				stoppedShare += baseC - haveC
			}
			continue
		}
		// Eligible receiver candidate for the next spillover room: has room
		// under cap and pool bounds, and is not backed off or at in-flight max.
		inflightC := 0
		for _, n := range phC.creating {
			inflightC += n
		}
		if haveC < poolSpilloverCapLocked(cand, k.name) && b.poolFitsLocked(cand, phC, k.idleMiB) &&
			!now.Before(phC.backoff) && inflightC < poolCreatesInFlight {
			receivers = append(receivers, cand)
		}
	}
	if stoppedShare <= alreadySpilled || len(receivers) == 0 {
		return false, fleetHave, fleetTarget
	}

	sort.Slice(receivers, func(i, j int) bool {
		a, c := receivers[i], receivers[j]
		da, dc := poolSpilloverDiskRank(a), poolSpilloverDiskRank(c)
		if math.Abs(da-dc) > 1e-9 {
			return da < dc
		}
		ma, mc := poolSpilloverFreeMemMiB(a, p.hotels[a.cfg.ID]), poolSpilloverFreeMemMiB(c, p.hotels[c.cfg.ID])
		if math.Abs(ma-mc) > 1e-6 {
			return ma > mc
		}
		if fa, fc := poolFreeSlots(a), poolFreeSlots(c); fa != fc {
			return fa > fc
		}
		return a.cfg.ID < c.cfg.ID
	})

	// Pick h when it is the top-ranked receiver (lowest disk usage, then most
	// free memory/slots, then hotel id). Once receivers[0] hits its cap, pool
	// bound, backoff, or in-flight limit, it drops out of receivers and the
	// next healthiest shared hotel automatically takes the remaining share.
	return receivers[0] == h, fleetHave, fleetTarget
}

// poolTrimLimitLocked is the maximum number of ready rooms of key name that h
// should retain during poolPlan before marking excess rooms stale.
// When spillover_stopped_hotels is off (or h is not a shared pool hotel), this
// equals poolTargetLocked(h, name). When on, h may retain spillover rooms up
// to ready_rooms_cap while other shared hotels have unmet base ready counts,
// avoiding receiver thrashing and recovery dips. Caller holds b.mu.
func (b *broker) poolTrimLimitLocked(h *hotel, name string, now time.Time) int {
	p := b.pool
	base := b.poolTargetLocked(h, name)
	if !p.settings.SpilloverStoppedHotels || !isSharedPoolHotel(h) || base <= 0 {
		return base
	}
	k := p.key(name)
	if k == nil {
		return base
	}
	ph := p.hotels[h.cfg.ID]
	if ph == nil || !b.poolHotelHealthyForSpilloverLocked(h, ph, k, now) {
		return base
	}
	unmetOtherBase := 0
	otherSpilled := 0
	for _, s := range b.hotelList() {
		if s == h || !isSharedPoolHotel(s) {
			continue
		}
		baseS := b.poolTargetLocked(s, name)
		if baseS <= 0 {
			continue
		}
		readyS := 0
		if phS := p.hotels[s.cfg.ID]; phS != nil {
			readyS = p.readyOfLocked(s, phS, name)
		}
		if readyS < baseS {
			unmetOtherBase += baseS - readyS
		} else if readyS > baseS {
			otherSpilled += readyS - baseS
		}
	}
	keepSpill := max(0, unmetOtherBase-otherSpilled)
	return min(poolSpilloverCapLocked(h, name), base+keepSpill)
}
