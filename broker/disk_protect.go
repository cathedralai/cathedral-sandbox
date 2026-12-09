// Broker-side disk and image-store self-protection (Stage C1, no hotel roll).
//
// Configured by the top-level reloadable field disk_protect (default ON):
//   - stop_used_pct:                 80  (pause new room admission at >= 80%; 0: off)
//   - clear_points:                  5   (resume admission under 75%)
//   - min_free_gib:                  14  (pause when reported free bytes < 14 GiB, matching PullGate; resume >= 18 GiB; 0: off)
//   - image_store_full_rest_seconds: 300 (5-min self-clearing latch on 507 image_store_full; 0: off)
//   - alerts:                        true (emit [OPS-ALERT] via b.opsAlert on pause/clear and 507 latch/clear)
//
// Running rooms, execs, snapshots, and deletes are never affected: only new
// room admission (diskFits / diskFitsPlaced) pauses while the hotel is over
// the threshold or latched.
package main

import (
	"encoding/json"
	"fmt"
	"math"
	"time"
)

const (
	defaultDiskProtectStopPct      = 80.0
	defaultDiskProtectClearPts     = 5.0
	defaultDiskProtectMinFreeGiB   = 14.0
	defaultDiskProtectFreeClearGiB = 4.0
	defaultImageStoreFullRestSec   = 300
	maxDiskProtectMinFreeGiB       = 1024.0
	maxImageStoreFullRestSec       = 3600
	gibBytes                       = float64(1 << 30)
)

// diskProtectConfig is the top-level disk_protect config field. Nil pointer
// fields take their defaults (80% stop, 5 pt clear -> 75%, 14 GiB min free,
// 300 s 507 latch, alerts on). Reloadable for instant tuning or rollback.
type diskProtectConfig struct {
	StopUsedPct               *float64 `json:"stop_used_pct,omitempty"`
	ClearPoints               *float64 `json:"clear_points,omitempty"`
	MinFreeGiB                *float64 `json:"min_free_gib,omitempty"`
	ImageStoreFullRestSeconds *int     `json:"image_store_full_rest_seconds,omitempty"`
	Alerts                    *bool    `json:"alerts,omitempty"`
}

// diskProtect is the resolved disk_protect setting in force.
type diskProtect struct {
	stopUsedPct        float64
	clearPts           float64
	minFreeGiB         float64
	imageStoreFullRest time.Duration
	alerts             bool
}

func floatOr(p *float64, def float64) float64 {
	if p == nil {
		return def
	}
	return *p
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func (c *diskProtectConfig) resolve() diskProtect {
	if c == nil {
		c = &diskProtectConfig{}
	}
	return diskProtect{
		stopUsedPct:        floatOr(c.StopUsedPct, defaultDiskProtectStopPct),
		clearPts:           floatOr(c.ClearPoints, defaultDiskProtectClearPts),
		minFreeGiB:         floatOr(c.MinFreeGiB, defaultDiskProtectMinFreeGiB),
		imageStoreFullRest: time.Duration(intOr(c.ImageStoreFullRestSeconds, defaultImageStoreFullRestSec)) * time.Second,
		alerts:             boolOr(c.Alerts, true),
	}
}

func checkDiskProtect(c *diskProtectConfig) error {
	if c == nil {
		return nil
	}
	if p := c.StopUsedPct; p != nil {
		if math.IsNaN(*p) || math.IsInf(*p, 0) || (*p != 0 && (*p < 1 || *p > 99)) {
			return fmt.Errorf("config: disk_protect.stop_used_pct must be 0 (off) or 1 to 99")
		}
	}
	if p := c.ClearPoints; p != nil {
		if math.IsNaN(*p) || math.IsInf(*p, 0) || *p < 0 || *p > 50 {
			return fmt.Errorf("config: disk_protect.clear_points must be from 0 to 50")
		}
	}
	res := c.resolve()
	if res.stopUsedPct > 0 && res.clearPts >= res.stopUsedPct {
		return fmt.Errorf("config: disk_protect.clear_points must be under stop_used_pct")
	}
	if p := c.MinFreeGiB; p != nil {
		if math.IsNaN(*p) || math.IsInf(*p, 0) || *p < 0 || *p > maxDiskProtectMinFreeGiB {
			return fmt.Errorf("config: disk_protect.min_free_gib must be from 0 to %.0f", maxDiskProtectMinFreeGiB)
		}
	}
	if p := c.ImageStoreFullRestSeconds; p != nil {
		if *p < 0 || *p > maxImageStoreFullRestSec {
			return fmt.Errorf("config: disk_protect.image_store_full_rest_seconds must be from 0 to %d", maxImageStoreFullRestSec)
		}
	}
	return nil
}

// diskProtectNow is the setting in force: a reload's, else the start's.
func (b *broker) diskProtectNow() diskProtect {
	if p := b.diskProtect.Load(); p != nil {
		return *p
	}
	return b.cfg.DiskProtect.resolve()
}

// diskProtectState holds the broker-side self-protect latches for one hotel.
// Guarded by b.mu.
type diskProtectState struct {
	paused              bool      // latched true at >= stopUsedPct or free < minFreeGiB
	imageStoreFullAt    time.Time // when last 507 image_store_full arrived
	imageStoreFullUntil time.Time // 5-min self-clearing deadline on 507 image_store_full
	imageStoreAlerted   bool      // one OPS-ALERT per 507 latch episode
}

// healthDiskReadings reads the effective disk fill percent and usable free
// bytes from /room/health. When resources.disk is present (ROOM_HEALTH_RESOURCES=1),
// it takes the stricter of live.room_data_used_pct and df-based resources.disk.used_pct,
// and reads usable free bytes from live.room_data_free_bytes or resources.disk.free_bytes.
func healthDiskReadings(hd healthDoc) (pct *float64, freeBytes *int64) {
	if hd.Live.RoomDataPct != nil {
		v := *hd.Live.RoomDataPct
		pct = &v
	}
	if hd.Live.DataFreeBytes != nil {
		v := *hd.Live.DataFreeBytes
		freeBytes = &v
	}
	if len(hd.Resources) > 0 {
		var res struct {
			Disk *struct {
				UsedPct   *float64 `json:"used_pct"`
				FreeBytes *int64   `json:"free_bytes"`
			} `json:"disk"`
		}
		if json.Unmarshal(hd.Resources, &res) == nil && res.Disk != nil {
			if res.Disk.UsedPct != nil && !math.IsNaN(*res.Disk.UsedPct) {
				if pct == nil || *res.Disk.UsedPct > *pct {
					v := *res.Disk.UsedPct
					pct = &v
				}
			}
			if freeBytes == nil && res.Disk.FreeBytes != nil && *res.Disk.FreeBytes >= 0 {
				v := *res.Disk.FreeBytes
				freeBytes = &v
			}
		}
	}
	return pct, freeBytes
}

func formatDiskReading(pct *float64, freeBytes *int64) string {
	switch {
	case pct != nil && freeBytes != nil:
		return fmt.Sprintf("disk %.1f%% used (%.1f GiB free)", *pct, float64(*freeBytes)/gibBytes)
	case pct != nil:
		return fmt.Sprintf("disk %.1f%% used", *pct)
	case freeBytes != nil:
		return fmt.Sprintf("disk %.1f GiB free", float64(*freeBytes)/gibBytes)
	default:
		return "disk reading unknown"
	}
}

// noteDiskProtectLocked updates h's hysteretic disk admission latch and checks
// early/expiry clearing of the 507 image_store_full latch after a good health
// answer. healthAt is when the health call was started, so only a reading taken
// after a 507 can clear the 507 latch early. Caller holds b.mu.
func (b *broker) noteDiskProtectLocked(h *hotel, healthAt, now time.Time) {
	cfg := b.diskProtectNow()
	st := &h.diskProtect
	pct := h.protectPct
	freeBytes := h.protectFree

	pctHigh := cfg.stopUsedPct > 0 && pct != nil && *pct >= cfg.stopUsedPct
	pctClear := cfg.stopUsedPct <= 0 || pct == nil || *pct < cfg.stopUsedPct-cfg.clearPts
	freeLow := cfg.minFreeGiB > 0 && freeBytes != nil && float64(*freeBytes)/gibBytes < cfg.minFreeGiB
	freeClear := cfg.minFreeGiB <= 0 || freeBytes == nil || float64(*freeBytes)/gibBytes >= cfg.minFreeGiB+defaultDiskProtectFreeClearGiB

	if cfg.stopUsedPct <= 0 && cfg.minFreeGiB <= 0 {
		st.paused = false
	} else {
		switch {
		case !st.paused && (pctHigh || freeLow):
			st.paused = true
			if cfg.alerts {
				b.opsAlert(fmt.Sprintf("DISK PROTECT %s: %s (stop >= %.0f%% or < %.0f GiB free): paused new room admission, %d rooms here keep running",
					hotelAlertName(h), formatDiskReading(pct, freeBytes), cfg.stopUsedPct, cfg.minFreeGiB, len(h.rooms)))
			}
		case st.paused && pctClear && freeClear && (pct != nil || freeBytes != nil):
			st.paused = false
			if cfg.alerts {
				b.opsAlert(fmt.Sprintf("DISK PROTECT %s: %s (under %.0f%% and >= %.0f GiB free): resuming new room admission",
					hotelAlertName(h), formatDiskReading(pct, freeBytes), cfg.stopUsedPct-cfg.clearPts, cfg.minFreeGiB+defaultDiskProtectFreeClearGiB))
			}
		}
	}

	if !st.imageStoreFullUntil.IsZero() {
		expired := !now.Before(st.imageStoreFullUntil)
		healthyAfter := healthAt.After(st.imageStoreFullAt) && (pct != nil || freeBytes != nil) && pctClear && freeClear
		if expired || healthyAfter {
			st.imageStoreFullUntil = time.Time{}
			st.imageStoreFullAt = time.Time{}
			if st.imageStoreAlerted {
				st.imageStoreAlerted = false
				if cfg.alerts {
					why := "cooldown expired"
					if healthyAfter {
						why = fmt.Sprintf("recovered (%s)", formatDiskReading(pct, freeBytes))
					}
					b.opsAlert(fmt.Sprintf("DISK PROTECT %s: 507 image_store_full latch cleared (%s)", hotelAlertName(h), why))
				}
			}
		}
	}
}

// noteImageStoreFullLocked latches h out of new-room admission for
// image_store_full_rest_seconds (default 5 min) after h answers 507
// image_store_full, emitting one OPS-ALERT per episode. Caller holds b.mu.
func (b *broker) noteImageStoreFullLocked(h *hotel, now time.Time) {
	cfg := b.diskProtectNow()
	if cfg.imageStoreFullRest <= 0 {
		return
	}
	st := &h.diskProtect
	st.imageStoreFullAt = now
	st.imageStoreFullUntil = now.Add(cfg.imageStoreFullRest)
	if !st.imageStoreAlerted {
		st.imageStoreAlerted = true
		if cfg.alerts {
			b.opsAlert(fmt.Sprintf("DISK PROTECT %s: answered 507 image_store_full (%s): pausing new rooms for %d s (clears early under %.0f%%); %d rooms here keep running",
				hotelAlertName(h), formatDiskReading(h.protectPct, h.protectFree),
				int(cfg.imageStoreFullRest/time.Second), cfg.stopUsedPct-cfg.clearPts, len(h.rooms)))
		}
	}
}

// imageStoreFullLatchedLocked reports whether h is currently latched after a
// 507 image_store_full response. Caller holds b.mu.
func (b *broker) imageStoreFullLatchedLocked(h *hotel, now time.Time) bool {
	cfg := b.diskProtectNow()
	if cfg.imageStoreFullRest <= 0 {
		return false
	}
	return now.Before(h.diskProtect.imageStoreFullUntil)
}

// diskProtectPausedLocked reports whether broker-side disk self-protection
// currently pauses new-room admission on h (either the 80%/75% / 14 GiB latch
// or the 5-min 507 image_store_full latch). Caller holds b.mu.
func (b *broker) diskProtectPausedLocked(h *hotel, now time.Time) bool {
	if b.imageStoreFullLatchedLocked(h, now) {
		return true
	}
	cfg := b.diskProtectNow()
	if cfg.stopUsedPct <= 0 && cfg.minFreeGiB <= 0 {
		return false
	}
	return h.diskProtect.paused
}
