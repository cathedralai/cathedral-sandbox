// Flag-gated admission against Cathedral's signed sealed-hotels list (dedicated customer Q3).
//
// When config "signed_measurements_url" is set and "signed_measurements_admission"
// is true, a hotel's launch measurement must appear in the signed list for its
// own hotel id. A hotel id the list does not name is refused: there is no
// fallback to another hotel's measurements (Wave 3A, SEC-07; it was the
// c.all fallback). The list (v1 or v2) passes every rule of
// signed_list_verify.go before membership is trusted; a release below the
// highest loaded (rollback) or the same release with other bytes
// (equivocation) is refused. A list that was never loaded, or whose
// valid_until or 24 h age has passed, counts as absent: the broker falls back
// to the local sealed_measurements pin list so admission does not flap, and
// never to the stale list.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	signedMeasurementsSchema       = "cathedral_sealed_hotels_v1"
	signedMeasurementsRefreshEvery = 30 * time.Second // <= 1 min fetch bound (AB#382 Decision 3)
)

// Default pin for sealed-hotels-local-1 (same as room-kit/verify_sealed_hotels.py).
var defaultSignedMeasurementPins = map[string]signedMeasurementPin{
	"sealed-hotels-local-1": {
		PublicKeyHex: "fce2eb94433c0d0766be0c9c186de252e7fa99d6956ff1850f3159af6002e358",
		NotBefore:    "2026-11-17T15:59:33Z",
		NotAfter:     "2027-02-15T00:00:00Z",
	},
}

type signedMeasurementPin struct {
	PublicKeyHex string `json:"public_key_hex"`
	NotBefore    string `json:"not_before"`
	NotAfter     string `json:"not_after"`
}

type signedHotelsRelease struct {
	Schema      string `json:"schema"`
	Release     int64  `json:"release"`
	GeneratedAt string `json:"generated_at"`
	ValidFrom   string `json:"valid_from"`
	ValidUntil  string `json:"valid_until"`
	KeyID       string `json:"key_id"`
	Hotels      map[string]struct {
		Measurements []string        `json:"measurements"`
		ChipID       string          `json:"chip_id"`
		Capabilities map[string]bool `json:"capabilities"`
	} `json:"hotels"`
	Signature *struct {
		Algorithm   string `json:"algorithm"`
		ValueBase64 string `json:"value_base64"`
	} `json:"signature"`
}

type signedMeasurementsCache struct {
	mu         sync.Mutex
	byHotel    map[string][]string
	byChip     map[string][]string // chip_id -> hotel ids that list it
	all        []string            // every listed measurement; "loaded" marker only, never admits
	raw        []byte
	release    int64
	digest     string
	generated  time.Time
	validFrom  time.Time
	validUntil time.Time
	caps       map[string]map[string]bool // v2 signed capabilities per hotel
	loadedAt   time.Time
	source     string
	tryURL     string
	lastTry    time.Time
	inflight   chan struct{}
}

var signedMeas = &signedMeasurementsCache{}

// canonicalJSONASCII matches room-kit/verify_sealed_hotels.py:
// json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).
func canonicalJSONASCII(v any) ([]byte, error) {
	return marshalCanonical(v)
}

func marshalCanonical(v any) ([]byte, error) {
	switch x := v.(type) {
	case nil:
		return []byte("null"), nil
	case bool:
		if x {
			return []byte("true"), nil
		}
		return []byte("false"), nil
	case float64:
		// JSON numbers from encoding/json Unmarshal are float64; refuse non-integers
		// for release fields by formatting without decimal when whole.
		if x == float64(int64(x)) {
			return []byte(fmt.Sprintf("%d", int64(x))), nil
		}
		b, err := json.Marshal(x)
		return b, err
	case json.Number:
		return []byte(x.String()), nil
	case string:
		b, err := json.Marshal(x)
		return b, err
	case []any:
		parts := make([][]byte, len(x))
		for i, el := range x {
			b, err := marshalCanonical(el)
			if err != nil {
				return nil, err
			}
			parts[i] = b
		}
		out := []byte{'['}
		for i, p := range parts {
			if i > 0 {
				out = append(out, ',')
			}
			out = append(out, p...)
		}
		out = append(out, ']')
		return out, nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := []byte{'{'}
		for i, k := range keys {
			if i > 0 {
				out = append(out, ',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return nil, err
			}
			vb, err := marshalCanonical(x[k])
			if err != nil {
				return nil, err
			}
			out = append(out, kb...)
			out = append(out, ':')
			out = append(out, vb...)
		}
		out = append(out, '}')
		return out, nil
	default:
		// Fallback: re-encode through json then re-parse as map/list.
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		var anyVal any
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		if err := dec.Decode(&anyVal); err != nil {
			return nil, err
		}
		return marshalCanonical(anyVal)
	}
}

func parsePinTime(s string) (time.Time, error) {
	return time.Parse(time.RFC3339, s)
}

func pinsFor(cfg *config) map[string]signedMeasurementPin {
	if cfg != nil && len(cfg.SignedMeasurementsPins) > 0 {
		return cfg.SignedMeasurementsPins
	}
	return defaultSignedMeasurementPins
}

// verifySignedMeasurements applies every list rule (signed_list_verify.go):
// v1 or v2, canonical bytes, closed pin windows, valid_from / valid_until.
func verifySignedMeasurements(raw []byte, pins map[string]signedMeasurementPin, now time.Time) error {
	_, err := verifySignedList(raw, pins, now, signedListRefuseV1.Load())
	return err
}

func (c *signedMeasurementsCache) load(raw []byte, source string) error {
	var doc signedHotelsRelease
	if err := json.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if doc.Schema != "" && doc.Schema != signedMeasurementsSchema && doc.Schema != signedMeasurementsSchemaV2 {
		return fmt.Errorf("signed measurements schema %q, want %s or %s", doc.Schema, signedMeasurementsSchema, signedMeasurementsSchemaV2)
	}
	sum := sha256.Sum256(raw)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	byHotel := map[string][]string{}
	byChip := map[string][]string{}
	all := []string{}
	seen := map[string]bool{}
	for id, hotel := range doc.Hotels {
		ms := make([]string, 0, len(hotel.Measurements))
		for _, m := range hotel.Measurements {
			m = strings.ToLower(strings.TrimSpace(m))
			if len(m) != 96 {
				continue
			}
			ms = append(ms, m)
			if !seen[m] {
				seen[m] = true
				all = append(all, m)
			}
		}
		if len(ms) > 0 {
			byHotel[id] = ms
		}
		chip := strings.ToLower(strings.TrimSpace(hotel.ChipID))
		if len(chip) == 128 {
			byChip[chip] = append(byChip[chip], id)
		}
	}
	if len(all) == 0 {
		return fmt.Errorf("signed measurements list has no 96-hex measurements")
	}
	var vu, vf, gen time.Time
	if doc.ValidUntil != "" {
		if parsed, err := parsePinTime(doc.ValidUntil); err == nil {
			vu = parsed
		}
	}
	if parsed, err := parsePinTime(doc.ValidFrom); err == nil {
		vf = parsed
	}
	if parsed, err := parsePinTime(doc.GeneratedAt); err == nil {
		gen = parsed
	}
	caps := map[string]map[string]bool{}
	for id, hotel := range doc.Hotels {
		if hotel.Capabilities != nil {
			caps[id] = hotel.Capabilities
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// Monotonic release (SEC-07): never go back to a lower release, and never
	// take other bytes under a release already loaded.
	if doc.Release > 0 && c.release > 0 {
		if doc.Release < c.release {
			return fmt.Errorf("signed measurements: rollback refused: release %d is below release %d already loaded", doc.Release, c.release)
		}
		if doc.Release == c.release && digest != c.digest {
			return fmt.Errorf("signed measurements: equivocation refused: release %d has other bytes than the one loaded", doc.Release)
		}
	}
	c.byHotel, c.byChip, c.all = byHotel, byChip, all
	c.release, c.digest, c.generated, c.validFrom, c.caps = doc.Release, digest, gen, vf, caps
	c.raw = append([]byte(nil), raw...)
	c.validUntil = vu
	c.loadedAt, c.source = time.Now().UTC(), source
	return nil
}

// currentLocked reports whether the loaded list may still be used at now:
// loaded, inside valid_from / valid_until and no older than 24 h. A test
// list without times is only checked for being loaded.
func (c *signedMeasurementsCache) currentLocked(now time.Time) bool {
	if len(c.all) == 0 {
		return false
	}
	if !c.validUntil.IsZero() && now.After(c.validUntil) {
		return false
	}
	if !c.validFrom.IsZero() && now.Before(c.validFrom) {
		return false
	}
	if !c.generated.IsZero() && now.Sub(c.generated) > defaultSignedMaxAge {
		return false
	}
	return true
}

// capability is a v2 signed capability flag for hotelID; false when the
// list is v1, stale, or does not name the hotel.
func (c *signedMeasurementsCache) capability(hotelID, name string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.currentLocked(now) && c.caps[hotelID][name]
}

// rawApprovedList returns a copy of the verified raw approved-measurements.signed.json
// bytes for untrusted relay to source hotels during attested snapshot reseal (Spec 068).
func (c *signedMeasurementsCache) rawApprovedList(now time.Time) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.raw) == 0 {
		return nil, fmt.Errorf("signed approved measurements list is not loaded")
	}
	if !c.validUntil.IsZero() && now.After(c.validUntil) {
		return nil, fmt.Errorf("signed approved measurements list expired at %s", c.validUntil.UTC().Format(time.RFC3339))
	}
	return append([]byte(nil), c.raw...), nil
}

func (c *signedMeasurementsCache) allow(hotelID, measurement string) (bool, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.all) == 0 {
		return false, "signed measurements not loaded"
	}
	if !c.currentLocked(time.Now().UTC()) {
		return false, "signed measurements list is expired or older than 24 h"
	}
	m := strings.ToLower(measurement)
	ms, ok := c.byHotel[hotelID]
	if !ok {
		// No fallback to other hotels' measurements (SEC-07).
		return false, "hotel " + hotelID + " is not in the signed list"
	}
	for _, x := range ms {
		if x == m {
			return true, c.source
		}
	}
	return false, "measurement not in signed list for hotel " + hotelID
}

func (c *signedMeasurementsCache) hotelsForChip(chipID string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.byChip[strings.ToLower(chipID)]...)
}

func fetchSignedMeasurements(url string) ([]byte, error) {
	return fetchSignedMeasurementsCtx(context.Background(), url)
}

func fetchSignedMeasurementsCtx(ctx context.Context, url string) ([]byte, error) {
	if strings.HasPrefix(url, "file:") {
		return os.ReadFile(strings.TrimPrefix(url, "file:"))
	}
	if strings.HasPrefix(url, "/") || strings.HasPrefix(url, "./") {
		return os.ReadFile(url)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GET %s answered %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// refreshSignedMeasurements loads and verifies the signed list when configured.
// Refreshes are coalesced (single-flight) and bounded by signedMeasurementsRefreshEvery
// (30 s, within AB#382's 1-minute fetch bound) with zero locks held across network I/O.
func (b *broker) refreshSignedMeasurements(ctx context.Context) {
	if !b.cfg.SignedMeasurementsAdmission {
		return
	}
	b.refreshSignedMeasurementsURL(ctx)
}

func (b *broker) refreshSignedMeasurementsURL(ctx context.Context) {
	url := strings.TrimSpace(b.cfg.SignedMeasurementsURL)
	if url == "" {
		return
	}
	c := signedMeas
	for {
		now := time.Now().UTC()
		c.mu.Lock()
		if c.tryURL == url && !c.lastTry.IsZero() && now.Sub(c.lastTry) < signedMeasurementsRefreshEvery && c.inflight == nil {
			c.mu.Unlock()
			return
		}
		if c.inflight != nil {
			wait := c.inflight
			c.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return
			}
		}
		done := make(chan struct{})
		c.inflight = done
		c.mu.Unlock()

		signedListRefuseV1.Store(b.cfg.SignedMeasurementsRefuseV1)
		raw, err := fetchSignedMeasurementsCtx(ctx, url)
		if err == nil {
			var info *signedListInfo
			now := time.Now().UTC()
			if info, err = verifySignedList(raw, pinsFor(&b.cfg), now, b.cfg.SignedMeasurementsRefuseV1); err == nil {
				if err = listTimeProblem(info.Release, info.GeneratedAt, info.ValidFrom, info.ValidUntil, defaultSignedMaxAge, now); err == nil {
					err = c.load(raw, url)
				}
			}
		}
		var nHotels int
		c.mu.Lock()
		if err == nil {
			nHotels = len(c.byHotel)
		}
		if ctx.Err() == nil {
			c.lastTry = time.Now().UTC()
			c.tryURL = url
		}
		c.inflight = nil
		close(done)
		c.mu.Unlock()

		if err != nil {
			if ctx.Err() == nil {
				log.Printf("signed measurements: refresh failed (%v); keeping prior cache / local pin fallback", err)
			}
			return
		}
		log.Printf("signed measurements: verified and loaded %d hotels from %s", nHotels, url)
		return
	}
}

// rawApprovedListForReseal refreshes (if configured) and returns the raw canonical
// approved-measurements.signed.json bytes for untrusted relay to source TEE /reseal.
func (b *broker) rawApprovedListForReseal(ctx context.Context, now time.Time) ([]byte, error) {
	if strings.TrimSpace(b.cfg.SignedMeasurementsURL) != "" {
		b.refreshSignedMeasurementsURL(ctx)
	}
	return signedMeas.rawApprovedList(now)
}

// measurementAllowed reports whether measurement may admit hotelID. When the
// signed-admission flag is off, only the local pin list applies (caller). When
// on and the signed list is loaded, the measurement must be in that list; if
// the signed list is empty (never loaded), localPins are used as fallback.
func measurementAllowed(hotelID, measurement string, localPins []string, signedRequired bool) (bool, string) {
	if !signedRequired {
		if len(localPins) == 0 || inFold(localPins, measurement) {
			return true, "local"
		}
		return false, "measurement not in sealed_measurements"
	}
	ok, src := signedMeas.allow(hotelID, measurement)
	if ok {
		return true, src
	}
	// Fallback: never-loaded or stale list → local pin, so admission does not flap.
	signedMeas.mu.Lock()
	empty := !signedMeas.currentLocked(time.Now().UTC())
	signedMeas.mu.Unlock()
	if empty && len(localPins) > 0 && inFold(localPins, measurement) {
		return true, "local_fallback"
	}
	if empty {
		return false, "signed measurements not loaded or stale, and no local pin match"
	}
	return false, src
}
