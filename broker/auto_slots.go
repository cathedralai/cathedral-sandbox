// Automatic slot limits from the hotel's reported capacity (AB auto-slots).
//
// Decision (Fred/Toby open Q0, chosen 9 Dec 2026): count room memory *limits*
// with a factor over usable RAM (default 2×), and keep the live real-memory
// stop (mem_full_pct / ~80%). Strict 1× limits would cut nc-sealed-3 roughly
// in half of what it holds today at ~9% real use; real-use-only needs per-room
// readings we do not have. Factor=2 in shadow first, then enforce.
//
//	auto_slots.mode: "off" (default) | "shadow" | "enforce"   per hotel, reloadable
//	auto_slots.limit_factor: default 2.0 (limits may sum to factor × usable RAM)
//
// usable = reported RAM − kernel-held − max(8 GiB, 6% of RAM)
// slot limit = min(hotel-reported slots, usable/(2 GiB), disk×create-line/(10 GiB))
//
// Shadow: compute and expose, never change slots. Enforce: slots =
// min(computed, max_slots if set); a human max_slots only lowers. With no
// fresh report the last limit stays and never rises.
package main

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	autoSlotsModeOff     = "off"
	autoSlotsModeShadow  = "shadow"
	autoSlotsModeEnforce = "enforce"

	autoSlotsDefaultFactor   = 2.0
	autoSlotsGiBPerSlot      = 2.0  // RAM divisor
	autoSlotsDiskGiBPerSlot  = 10.0 // disk ÷ create-line divisor
	autoSlotsReserveFloorGiB = 8.0
	autoSlotsReservePct      = 0.06
	autoSlotsReportMaxAge    = 30 * time.Second
)

// autoSlotsConfig is the per-hotel switch block (JSON on the hotel config).
type autoSlotsConfig struct {
	Mode        string   `json:"mode"`                   // off | shadow | enforce
	LimitFactor *float64 `json:"limit_factor,omitempty"` // nil: 2.0
}

func (a *autoSlotsConfig) mode() string {
	if a == nil {
		return autoSlotsModeOff
	}
	m := strings.ToLower(strings.TrimSpace(a.Mode))
	if m == "" {
		return autoSlotsModeOff
	}
	return m
}

func (a *autoSlotsConfig) factor() float64 {
	if a != nil && a.LimitFactor != nil && *a.LimitFactor > 0 {
		return *a.LimitFactor
	}
	return autoSlotsDefaultFactor
}

func checkAutoSlotsConfig(hc hotelConfig) error {
	a := hc.AutoSlots
	if a == nil {
		return nil
	}
	switch a.mode() {
	case autoSlotsModeOff, autoSlotsModeShadow, autoSlotsModeEnforce:
	default:
		return fmt.Errorf(`auto_slots.mode must be "off", "shadow" or "enforce"`)
	}
	if a.LimitFactor != nil && (math.IsNaN(*a.LimitFactor) || *a.LimitFactor <= 0 || *a.LimitFactor > 8) {
		return fmt.Errorf("auto_slots.limit_factor must be absent (2) or in (0, 8]")
	}
	return nil
}

// reportedCapacity is the hotel's last usable RAM/disk reading from resources.
type reportedCapacity struct {
	RAMGiB        float64   `json:"ram_gib"`
	KernelHeldGiB float64   `json:"kernel_held_gib"`
	DiskGiB       float64   `json:"disk_gib"`
	At            time.Time `json:"at"`
	Fresh         bool      `json:"fresh"`
	Source        string    `json:"source"` // "resources" | "none"
}

// reportedCapacityOf parses h.resources into usable figures. Caller holds b.mu.
func reportedCapacityOf(h *hotel, now time.Time) reportedCapacity {
	out := reportedCapacity{At: h.resourcesAt, Source: "none"}
	if h.resources == nil {
		return out
	}
	var doc struct {
		Memory *struct {
			TotalBytes          *float64 `json:"total_bytes"`
			KernelHeldFreeBytes *float64 `json:"kernel_held_free_bytes"`
			CmaTotalBytes       *float64 `json:"cma_total_bytes"`
		} `json:"memory"`
		Disk *struct {
			TotalBytes *float64 `json:"total_bytes"`
		} `json:"disk"`
	}
	if err := json.Unmarshal(h.resources, &doc); err != nil || doc.Memory == nil || doc.Memory.TotalBytes == nil || *doc.Memory.TotalBytes <= 0 {
		return out
	}
	out.Source = "resources"
	out.RAMGiB = *doc.Memory.TotalBytes / float64(1<<30)
	if doc.Memory.KernelHeldFreeBytes != nil && *doc.Memory.KernelHeldFreeBytes > 0 {
		out.KernelHeldGiB = *doc.Memory.KernelHeldFreeBytes / float64(1<<30)
	} else if doc.Memory.CmaTotalBytes != nil && *doc.Memory.CmaTotalBytes > 0 {
		out.KernelHeldGiB = *doc.Memory.CmaTotalBytes / float64(1<<30)
	}
	if doc.Disk != nil && doc.Disk.TotalBytes != nil && *doc.Disk.TotalBytes > 0 {
		out.DiskGiB = *doc.Disk.TotalBytes / float64(1<<30)
	}
	out.Fresh = !h.resourcesAt.IsZero() && now.Sub(h.resourcesAt) <= autoSlotsReportMaxAge
	return out
}

// autoSlotLimit is one computed slot ceiling.
type autoSlotLimit struct {
	Limit           int              `json:"limit"`
	UsableGiB       float64          `json:"usable_gib"`
	ShadowBudgetGiB float64          `json:"shadow_budget_gib,omitempty"`
	ByRAM           int              `json:"by_ram"`
	ByDisk          int              `json:"by_disk"` // -1: disk unknown
	HotelSlots      int              `json:"hotel_slots"`
	Mode            string           `json:"mode"`
	Factor          float64          `json:"limit_factor"`
	Reported        reportedCapacity `json:"reported"`
	Applied         bool             `json:"applied"` // enforce changed slots this pass
}

// computeSlotLimit returns the automatic slot ceiling for h. hotelSlots is
// the hotel's own reported slots this tick. Caller holds b.mu.
func computeSlotLimit(h *hotel, hotelSlots int, now time.Time) autoSlotLimit {
	mode := h.cfg.AutoSlots.mode()
	factor := h.cfg.AutoSlots.factor()
	rep := reportedCapacityOf(h, now)
	out := autoSlotLimit{
		HotelSlots: hotelSlots,
		Mode:       mode,
		Factor:     factor,
		Reported:   rep,
		ByDisk:     -1,
		Limit:      hotelSlots,
	}
	if mode == autoSlotsModeOff || !rep.Fresh || rep.RAMGiB <= 0 {
		return out
	}
	reserve := math.Max(autoSlotsReserveFloorGiB, autoSlotsReservePct*rep.RAMGiB)
	usable := rep.RAMGiB - rep.KernelHeldGiB - reserve
	if usable < 0 {
		usable = 0
	}
	out.UsableGiB = usable
	out.ShadowBudgetGiB = h.memLimitFactorBudgetGiB(now)
	// Factor expands how many limit-GiB fit in usable (decision a).
	byRAM := int(math.Floor(usable * factor / autoSlotsGiBPerSlot))
	out.ByRAM = byRAM
	limit := byRAM
	if rep.DiskGiB > 0 {
		line := poolStopLineOf(h.cfg) // percent; free fraction ≈ 1 - line/100 under create line
		freeFrac := math.Max(0, 1-line/100)
		byDisk := int(math.Floor(rep.DiskGiB * freeFrac / autoSlotsDiskGiBPerSlot))
		out.ByDisk = byDisk
		limit = min(limit, byDisk)
	}
	if hotelSlots > 0 {
		limit = min(limit, hotelSlots)
	}
	if h.cfg.MaxSlots > 0 {
		limit = min(limit, h.cfg.MaxSlots)
	}
	if limit < 0 {
		limit = 0
	}
	out.Limit = limit
	return out
}

// applyAutoSlotsLocked stores the computed limit and, in enforce mode, lowers
// slots to it (never raises above the hotel's offer, never lowers below rooms
// currently in use, never resizes to 0, and keeps the last enforced limit when
// a report is missing or stale). Caller holds b.mu. Returns whether slots were
// resized.
func (h *hotel) applyAutoSlotsLocked(hotelSlots int, now time.Time) (autoSlotLimit, bool) {
	prev := h.autoSlots
	lim := computeSlotLimit(h, hotelSlots, now)
	if lim.Mode != autoSlotsModeEnforce {
		h.autoSlots = lim
		return lim, false
	}
	inUse := len(h.rooms)
	if !lim.Reported.Fresh {
		// With no fresh report the last enforced limit stays and never rises.
		if prev.Applied && prev.Limit > 0 {
			keep := prev.Limit
			if keep < inUse {
				keep = inUse
			}
			if keep < hotelSlots && keep > 0 {
				h.resize(keep)
				lim.Limit = keep
				lim.Applied = true
				h.autoSlots = lim
				return lim, true
			}
		}
		h.autoSlots = lim
		return lim, false
	}
	target := lim.Limit
	if target <= 0 {
		// resize(0) is a no-op; treat computed 0 as no change so offered slots
		// stay consistent with placement.
		h.autoSlots = lim
		return lim, false
	}
	if target < inUse {
		target = inUse
	}
	if hotelSlots > 0 && target > hotelSlots {
		target = hotelSlots
	}
	lim.Limit = target
	// Never raise: only lower hotel-reported slots (and respect max_slots already in lim).
	if target < hotelSlots && target > 0 {
		h.resize(target)
		lim.Applied = true
		h.autoSlots = lim
		return lim, true
	}
	h.autoSlots = lim
	return lim, false
}
