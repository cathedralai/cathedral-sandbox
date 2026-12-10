// Strict hotel admission (found by Bolt, item 1 of the 7 Dec hardening plan).
//
// Config "strict_signed_measurements" adds checks to the admission of every
// gated hotel (admission.go). It is off by default, so a broker without it
// behaves exactly as before. Values:
//
//	false, "off" (default)  nothing changes
//	"warn"                  every check runs; a check that would refuse only
//	                        logs "WOULD refuse" and shows in the hotel's
//	                        admission document as strict.would_refuse; the
//	                        hotel is admitted or refused exactly as before
//	true, "enforce"         a failed check refuses the hotel
//
// It, "min_tcb" and "signed_measurements_max_age_seconds" change with a
// config reload (reload.go); no restart. A reload that changes one asks
// every gated hotel again at once.
//
// The checks, on the report of the attestation the hotel served:
//
//   - the report is version 3 or later (it carries CPUID fields) and comes
//     from VMPL 0;
//   - the guest policy refuses a migration agent (MIGRATE_MA, bit 18), as
//     it already refuses debug (bit 19);
//   - with "min_tcb", every component of the current, reported, committed
//     and launch TCB is at or above the floor of the processor generation.
//     Generations and byte offsets are room-kit/verify_receipts.py's
//     TCB_GENERATIONS and TCB_COMPONENTS: genoa {bl, tee, snp, ucode},
//     turin {fmc, bl, tee, snp, ucode}. A generation the floor does not
//     name (Milan, an unknown model) is refused, never passed unchecked.
//     In enforce mode with a floor, the AMD chain is checked on every
//     report (as min_genoa_* does), so the floor reads signed bytes.
//
// And, when "signed_measurements_url" is set, on the signed sealed-hotels
// list (signed_measurements.go), from a cache of its own so the older
// signed_measurements_admission path is unchanged:
//
//   - a list loads only if its signature, pin window, valid_from /
//     valid_until window and age (generated_at no older than
//     signed_measurements_max_age_seconds, default 24 h) pass, and its
//     release is not below the highest this broker loaded (rollback), nor
//     the same release with other bytes (equivocation);
//   - at every check the cached list must still be inside its window and
//     age: a list the broker cannot refresh goes stale and refuses, with the
//     last fetch error in the reason, instead of passing silently;
//   - the hotel id must be in the list: no fallback to another hotel's
//     measurements;
//   - the measurement must be listed for that hotel id, and the report's
//     CHIP_ID must be the chip the list names for it (hotelsForChip).
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	strictOff     = "off"
	strictWarn    = "warn"
	strictEnforce = "enforce"

	defaultSignedMaxAge  = 24 * time.Hour
	signedFutureSkew     = 5 * time.Minute // as verify_sealed_hotels.py MAX_FUTURE_SKEW
	strictRefreshEvery   = 30 * time.Second
	strictWarnLogRepeat  = 10 * time.Minute
	strictListMaxBytes   = 64 << 10 // as verify_sealed_hotels.py MAX_BYTES
	snpPolicyMigrateBit  = 1 << 18
	snpReportMinVersion  = 3
	snpReportCPUIDFamily = 0x188
	snpReportCPUIDModel  = 0x189
)

// strictMode is strict_signed_measurements: a JSON bool (false: off, true:
// enforce) or one of "off", "warn", "enforce".
type strictMode string

func (m *strictMode) UnmarshalJSON(raw []byte) error {
	var on bool
	if json.Unmarshal(raw, &on) == nil {
		*m = strictOff
		if on {
			*m = strictEnforce
		}
		return nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return errors.New(`strict_signed_measurements must be false, true, "off", "warn" or "enforce"`)
	}
	switch s {
	case "", strictOff, strictWarn, strictEnforce:
		*m = strictMode(s)
		return nil
	}
	return fmt.Errorf(`strict_signed_measurements %q: use "off", "warn" or "enforce"`, s)
}

func (m strictMode) mode() string {
	if m == "" {
		return strictOff
	}
	return string(m)
}

// tcbGenerations and tcbComponents are room-kit/verify_receipts.py's
// TCB_GENERATIONS and TCB_COMPONENTS (AMD 56860 tables 4 and 5): CPUID family,
// model range [lo, hi), and each component's byte in one 8-byte TCB_VERSION.
var tcbGenerations = map[string]struct{ family, modelLo, modelHi int }{
	"genoa": {0x19, 0x10, 0x20},
	"turin": {0x1A, 0x00, 0x12},
}

var tcbComponents = map[string]map[string]int{
	"genoa": {"bl": 0, "tee": 1, "snp": 6, "ucode": 7},
	"turin": {"fmc": 0, "bl": 1, "tee": 2, "snp": 3, "ucode": 7},
}

var tcbFields = []struct {
	name   string
	offset int
}{{"current", 0x38}, {"reported", 0x180}, {"committed", 0x1E0}, {"launch", 0x1F0}}

// validateStrictConfig checks the strict admission fields of a config.
func validateStrictConfig(c config) error {
	for gen, floor := range c.MinTCB {
		comps, ok := tcbComponents[gen]
		if !ok {
			return fmt.Errorf("config: min_tcb: unknown generation %q (known: genoa, turin)", gen)
		}
		for name, v := range floor {
			if _, ok := comps[name]; !ok {
				return fmt.Errorf("config: min_tcb.%s: unknown component %q", gen, name)
			}
			if v < 0 || v > 255 {
				return fmt.Errorf("config: min_tcb.%s.%s must be from 0 to 255", gen, name)
			}
		}
		for name := range comps {
			if _, ok := floor[name]; !ok {
				return fmt.Errorf("config: min_tcb.%s: name every component (%s missing)", gen, name)
			}
		}
	}
	if c.SignedMeasurementsMaxAgeSeconds < 0 {
		return errors.New("config: signed_measurements_max_age_seconds must not be negative")
	}
	return nil
}

// strictSettings are the reloadable strict fields.
type strictSettings struct {
	mode   string
	minTCB map[string]map[string]int
	maxAge time.Duration
}

func strictSettingsOf(c config) *strictSettings {
	age := defaultSignedMaxAge
	if c.SignedMeasurementsMaxAgeSeconds > 0 {
		age = time.Duration(c.SignedMeasurementsMaxAgeSeconds * float64(time.Second))
	}
	return &strictSettings{mode: c.StrictSignedMeasurements.mode(), minTCB: c.MinTCB, maxAge: age}
}

// strict is the live strict settings: a reload's, else the start's.
func (b *broker) strict() *strictSettings {
	if p := b.strictCfg.Load(); p != nil {
		return p
	}
	return strictSettingsOf(b.cfg)
}

// strictChanged reports whether a reload changes the strict fields.
func strictChanged(old, nc config) bool {
	a, z := strictSettingsOf(old), strictSettingsOf(nc)
	return a.mode != z.mode || a.maxAge != z.maxAge || !floorsEqual(a.minTCB, z.minTCB)
}

func floorsEqual(a, z map[string]map[string]int) bool {
	if len(a) != len(z) {
		return false
	}
	for g, fa := range a {
		fz, ok := z[g]
		if !ok || len(fa) != len(fz) {
			return false
		}
		for k, v := range fa {
			if w, ok := fz[k]; !ok || w != v {
				return false
			}
		}
	}
	return true
}

// strictReportProblem is the report part of strict admission: version,
// VMPL, MIGRATE_MA and, with floors, the TCB floor. amd is the verifier's
// result for this report (its "product" must agree with the CPUID
// generation when present); nil when it was not run.
func strictReportProblem(report []byte, amd map[string]any, floors map[string]map[string]int) error {
	if len(report) < snpReportMinLen {
		return errors.New("strict: malformed attestation report")
	}
	if v := binary.LittleEndian.Uint32(report[0x00:0x04]); v < snpReportMinVersion {
		return fmt.Errorf("strict: report version %d has no CPUID fields; version 3 or later is required", v)
	}
	if vmpl := binary.LittleEndian.Uint32(report[0x30:0x34]); vmpl != 0 {
		return fmt.Errorf("strict: the report is from VMPL %d, not VMPL 0", vmpl)
	}
	if binary.LittleEndian.Uint64(report[0x08:0x10])&snpPolicyMigrateBit != 0 {
		return errors.New("strict: guest policy allows a migration agent (MIGRATE_MA, bit 18)")
	}
	if len(floors) == 0 {
		return nil
	}
	fam, model := int(report[snpReportCPUIDFamily]), int(report[snpReportCPUIDModel])
	gen := ""
	for name, g := range tcbGenerations {
		if fam == g.family && model >= g.modelLo && model < g.modelHi {
			gen = name
		}
	}
	floor, ok := floors[gen]
	if gen == "" || !ok {
		return fmt.Errorf("strict: TCB floor: the processor (CPUID family 0x%02x model 0x%02x) is not a generation min_tcb names", fam, model)
	}
	if p, ok := amd["product"].(string); ok && !strings.EqualFold(p, gen) {
		return fmt.Errorf("strict: TCB floor: the AMD verifier says %s, the report's CPUID says %s", p, gen)
	}
	names := make([]string, 0, len(floor))
	for name := range floor {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, f := range tcbFields {
		for _, name := range names {
			idx := tcbComponents[gen][name]
			if got := int(report[f.offset+idx]); got < floor[name] {
				return fmt.Errorf("strict: TCB floor: %s TCB %s %d is below %d (%s)", f.name, name, got, floor[name], gen)
			}
		}
	}
	return nil
}

// strictSignedCache is the signed list as strict admission loaded it: only
// a list that passed every list rule, and the highest release seen.
type strictSignedCache struct {
	mu          sync.Mutex
	byHotel     map[string][]string
	chipOf      map[string]string // hotel id -> chip_id (128 hex)
	byChip      map[string][]string
	release     int64
	digest      string
	generatedAt time.Time
	validFrom   time.Time
	validUntil  time.Time
	pinNB       time.Time
	pinNA       time.Time
	loaded      bool
	lastTry     time.Time
	tryURL      string // the URL lastTry fetched: the throttle holds after a failed first fetch too
	lastErr     string
	url         string
}

var strictSigned = &strictSignedCache{}

// listMeta reads the release fields strict admission needs.
type listMeta struct {
	Release     json.Number `json:"release"`
	GeneratedAt string      `json:"generated_at"`
	ValidFrom   string      `json:"valid_from"`
	ValidUntil  string      `json:"valid_until"`
	KeyID       string      `json:"key_id"`
}

// loadStrict verifies raw with every list rule at now and loads it. It
// returns why a list was not loaded; the cache then keeps what it had.
func (c *strictSignedCache) loadStrict(raw []byte, url string, pins map[string]signedMeasurementPin, maxAge time.Duration, now time.Time) error {
	if len(raw) > strictListMaxBytes {
		return fmt.Errorf("signed list is over %d bytes", strictListMaxBytes)
	}
	if err := verifySignedMeasurements(raw, pins, now); err != nil {
		return err
	}
	var meta listMeta
	var schema struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal(raw, &schema) != nil || schema.Schema != signedMeasurementsSchema {
		return fmt.Errorf("signed list: schema must be %s", signedMeasurementsSchema)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&meta); err != nil {
		return fmt.Errorf("signed list: %v", err)
	}
	rel, err := meta.Release.Int64()
	if err != nil || rel <= 0 {
		return errors.New("signed list: release must be a positive integer")
	}
	gen, err1 := time.Parse(time.RFC3339, meta.GeneratedAt)
	vf, err2 := time.Parse(time.RFC3339, meta.ValidFrom)
	vu, err3 := time.Parse(time.RFC3339, meta.ValidUntil)
	if err1 != nil || err2 != nil || err3 != nil {
		return errors.New("signed list: generated_at, valid_from and valid_until must be RFC 3339 UTC times")
	}
	if !vf.Before(vu) || !gen.Before(vu) {
		return errors.New("signed list: validity window is empty or inverted")
	}
	if gen.After(now.Add(signedFutureSkew)) {
		return errors.New("signed list: generated_at is in the future")
	}
	if err := listTimeProblem(rel, gen, vf, vu, maxAge, now); err != nil {
		return err
	}
	// verifySignedMeasurements skips the pin window when a pin leaves it
	// open; strict needs a closed one that holds generated_at and now.
	pin := pins[meta.KeyID]
	nb, errNB := time.Parse(time.RFC3339, pin.NotBefore)
	na, errNA := time.Parse(time.RFC3339, pin.NotAfter)
	if errNB != nil || errNA != nil || !nb.Before(na) {
		return fmt.Errorf("signed list: key %q has no closed pin window (not_before, not_after)", meta.KeyID)
	}
	if gen.Before(nb) || gen.After(na) || now.Before(nb) || now.After(na) {
		return fmt.Errorf("signed list: key %q pin window does not hold generated_at and now", meta.KeyID)
	}
	sum := sha256.Sum256(raw)
	digest := "sha256:" + hex.EncodeToString(sum[:])

	var doc signedHotelsRelease
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	byHotel, chipOf, byChip := map[string][]string{}, map[string]string{}, map[string][]string{}
	for id, e := range doc.Hotels {
		for _, m := range e.Measurements {
			if m = strings.ToLower(strings.TrimSpace(m)); len(m) == 96 {
				byHotel[id] = append(byHotel[id], m)
			}
		}
		if chip := strings.ToLower(strings.TrimSpace(e.ChipID)); len(chip) == 128 && chip != strings.Repeat("0", 128) {
			chipOf[id] = chip
			byChip[chip] = append(byChip[chip], id)
		}
	}
	if len(byHotel) == 0 {
		return errors.New("signed list has no 96-hex measurements")
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded && rel < c.release {
		return fmt.Errorf("signed list: rollback refused: release %d is below release %d already loaded", rel, c.release)
	}
	if c.loaded && rel == c.release && digest != c.digest {
		return fmt.Errorf("signed list: equivocation refused: release %d has other bytes than the one loaded", rel)
	}
	c.byHotel, c.chipOf, c.byChip = byHotel, chipOf, byChip
	c.release, c.digest, c.generatedAt, c.validFrom, c.validUntil = rel, digest, gen, vf, vu
	c.pinNB, c.pinNA, c.loaded, c.url = nb, na, true, url
	return nil
}

func listTimeProblem(rel int64, gen, vf, vu time.Time, maxAge time.Duration, now time.Time) error {
	switch {
	case now.Before(vf):
		return fmt.Errorf("signed list release %d is not yet valid (valid_from %s)", rel, vf.UTC().Format(time.RFC3339))
	case now.After(vu):
		return fmt.Errorf("signed list release %d has expired (valid_until %s)", rel, vu.UTC().Format(time.RFC3339))
	case now.Sub(gen) > maxAge:
		return fmt.Errorf("signed list release %d is older than the %s maximum age (generated_at %s)", rel, maxAge, gen.UTC().Format(time.RFC3339))
	}
	return nil
}

// check is the list part of strict admission for one hotel at now.
func (c *strictSignedCache) check(hotelID, measurement, chipFull string, maxAge time.Duration, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	stale := func(err error) error {
		if c.lastErr != "" {
			return fmt.Errorf("strict: %v; last refresh failed: %s", err, c.lastErr)
		}
		return fmt.Errorf("strict: %v", err)
	}
	if !c.loaded {
		if c.lastErr != "" {
			return fmt.Errorf("strict: signed list not loaded: %s", c.lastErr)
		}
		return errors.New("strict: signed list not loaded")
	}
	if err := listTimeProblem(c.release, c.generatedAt, c.validFrom, c.validUntil, maxAge, now); err != nil {
		return stale(err)
	}
	if now.Before(c.pinNB) || now.After(c.pinNA) {
		return stale(errors.New("the signing key's pin window does not contain now"))
	}
	ms, ok := c.byHotel[hotelID]
	if !ok {
		return fmt.Errorf("strict: hotel %s is not in signed list release %d", hotelID, c.release)
	}
	if !slices.Contains(ms, strings.ToLower(measurement)) {
		return fmt.Errorf("strict: measurement %s... is not listed for hotel %s in release %d", shortHex(measurement), hotelID, c.release)
	}
	if c.chipOf[hotelID] == "" {
		return fmt.Errorf("strict: signed list release %d names no chip for hotel %s", c.release, hotelID)
	}
	if !slices.Contains(c.byChip[strings.ToLower(chipFull)], hotelID) {
		return fmt.Errorf("strict: the report's chip %s... is not the chip listed for hotel %s in release %d", shortHex(chipFull), hotelID, c.release)
	}
	return nil
}

func shortHex(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

// refreshStrictSigned fetches and loads the list for strict admission, at
// most every strictRefreshEvery. A failure keeps the cache, which goes on
// being checked against its own window (check), and is logged.
func (b *broker) refreshStrictSigned(url string, st *strictSettings, now time.Time) {
	b.refreshStrictSignedCtx(context.Background(), url, st, now)
}

func (b *broker) refreshStrictSignedCtx(ctx context.Context, url string, st *strictSettings, now time.Time) {
	c := strictSigned
	c.mu.Lock()
	if c.tryURL == url && !c.lastTry.IsZero() && now.Sub(c.lastTry) < strictRefreshEvery {
		c.mu.Unlock()
		return
	}
	c.lastTry, c.tryURL = now, url
	c.mu.Unlock()
	raw, err := fetchSignedMeasurementsCtx(ctx, url)
	if err == nil {
		err = c.loadStrict(raw, url, pinsFor(&b.cfg), st.maxAge, now)
	}
	c.mu.Lock()
	prev := c.lastErr
	if err != nil {
		if ctx.Err() != nil {
			c.lastTry = time.Time{} // canceled before answer: allow next caller to retry
		} else {
			c.lastErr = err.Error()
		}
	} else {
		c.lastErr = ""
	}
	c.mu.Unlock()
	if err != nil && ctx.Err() == nil && err.Error() != prev {
		log.Printf("strict_signed_measurements %s: signed list not refreshed from %s: %v (the cached release is still checked against its own window)", st.mode, url, err)
	}
}

// strictCheck runs strict admission for h on an attestation whose report is
// reportB64 and whose plain check passed as res. nil: nothing to refuse.
//
// The report rules apply to every gated hotel. The list rules apply to
// operator hotels only: the signed list names our own enrolled hotels, and a
// miner hotel joins at runtime with its own chip (it is gated by
// sealed_measurements, the AMD chain, one hotel per chip, guest TLS and the
// fresh check instead). Every finding is returned, joined, so warn mode
// shows all of them, not the first.
func (b *broker) strictCheck(h *hotel, st *strictSettings, reportB64 string, amd map[string]any, res admission, now time.Time) error {
	return b.strictCheckCtx(context.Background(), h, st, reportB64, amd, res, now)
}

func (b *broker) strictCheckCtx(ctx context.Context, h *hotel, st *strictSettings, reportB64 string, amd map[string]any, res admission, now time.Time) error {
	var errs []error
	report, err := base64.StdEncoding.DecodeString(reportB64)
	if err != nil {
		errs = append(errs, errors.New("strict: report_b64 is not base64"))
	} else if err := strictReportProblem(report, amd, st.minTCB); err != nil {
		errs = append(errs, err)
	}
	if url := strings.TrimSpace(b.cfg.SignedMeasurementsURL); url != "" && h.cfg.MinerHotkey == "" {
		b.refreshStrictSignedCtx(ctx, url, st, now)
		if err := strictSigned.check(h.cfg.ID, res.measurement, res.chipFull, st.maxAge, now); err != nil {
			errs = append(errs, err)
		}
	}
	return joinStrict(errs)
}

// joinStrict joins findings into one error with a "; " between them.
func joinStrict(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	msgs := make([]string, len(errs))
	for i, e := range errs {
		msgs[i] = e.Error()
	}
	return errors.New(strings.Join(msgs, "; "))
}

// strictBootstrap is the report part of strict admission on a keyless
// bootstrap attestation (verifyMinerBootstrap): before a guest TLS key is
// pinned and the hotel key installed. id names the hotel in the warn log.
func (b *broker) strictBootstrap(id, reportB64 string, amd map[string]any) error {
	st := b.strict()
	if st.mode == strictOff {
		return nil
	}
	report, err := base64.StdEncoding.DecodeString(reportB64)
	if err != nil {
		err = errors.New("strict: report_b64 is not base64")
	} else {
		err = strictReportProblem(report, amd, st.minTCB)
	}
	if err == nil {
		return nil
	}
	if st.mode == strictEnforce {
		return err
	}
	noteStrictWouldRefuse("bootstrap", id, err, time.Now())
	return nil
}

// strictWarnLog logs a warn-mode finding once per hotel and reason, and again
// every strictWarnLogRepeat while it stands.
// The map is keyed by (where, hotel), so it stays one entry per hotel and
// place; a changed reason logs at once.
var strictWarnLog = struct {
	sync.Mutex
	last map[string]strictWarnSeen
}{last: map[string]strictWarnSeen{}}

type strictWarnSeen struct {
	reason string
	at     time.Time
}

func noteStrictWouldRefuse(where, hotelID string, err error, now time.Time) {
	key := where + "\x00" + hotelID
	strictWarnLog.Lock()
	prev, seen := strictWarnLog.last[key]
	if seen && prev.reason == err.Error() && now.Sub(prev.at) < strictWarnLogRepeat {
		strictWarnLog.Unlock()
		return
	}
	strictWarnLog.last[key] = strictWarnSeen{reason: err.Error(), at: now}
	strictWarnLog.Unlock()
	log.Printf("strict_signed_measurements warn: hotel %s WOULD be refused (%s): %v", hotelID, where, err)
}

// strictDoc is the strict part of a hotel's admission document, or nil when
// strict admission is off.
func (b *broker) strictDoc(h *hotel) map[string]any {
	st := b.strict()
	if st.mode == strictOff || !strictAttestation(h) {
		return nil
	}
	d := map[string]any{"mode": st.mode, "signed_list": b.strictListState(h)}
	if h.adm.strictWarn != "" {
		d["would_refuse"] = h.adm.strictWarn
	}
	return d
}

// strictListState says whether the list rules run for h, for the admission
// document: so "enforce" with no list is never mistaken for a list check.
func (b *broker) strictListState(h *hotel) any {
	switch {
	case strings.TrimSpace(b.cfg.SignedMeasurementsURL) == "":
		return "not configured (signed_measurements_url unset): only the report rules run"
	case h.cfg.MinerHotkey != "":
		return "skipped (miner hotel)"
	}
	c := strictSigned
	c.mu.Lock()
	defer c.mu.Unlock()
	d := map[string]any{"loaded": c.loaded}
	if c.loaded {
		d["release"], d["valid_until"] = c.release, c.validUntil.UTC().Format(time.RFC3339)
	}
	if c.lastErr != "" {
		d["last_error"] = c.lastErr
	}
	return d
}

// noteStrictWithoutList logs, at start and at a reload, that strict mode is on
// with no signed list to read. Only the report rules then run.
func noteStrictWithoutList(mode, url string) {
	if mode != strictOff && strings.TrimSpace(url) == "" {
		log.Printf("strict_signed_measurements %s: signed_measurements_url is not set, so the signed list rules do not run; only the report rules do", mode)
	}
}
