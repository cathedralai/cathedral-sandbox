// Full verification of the signed sealed-hotels list, v1 and v2 (Wave 3A).
//
// Same rules as cathedral/sealed_hotels.py, cathedral/sealed_hotels_v2.py and
// room-kit/verify_sealed_hotels.py:
//
//   - at most 64 KiB, exact canonical JSON bytes (sorted keys, no spaces), no
//     unknown or missing fields;
//   - schema cathedral_sealed_hotels_v1 (refused when
//     signed_measurements_refuse_v1 is set, after the v2 cutover) or
//     cathedral_sealed_hotels_v2;
//   - v1: one Ed25519 signature over the canonical document without
//     "signature", by the pinned key_id;
//   - v2: 1 to 4 signatures, sorted by key_id, each over the 59-byte input
//     "cathedral_sealed_hotels_v2\x00" || SHA-256(canonical document without
//     "signatures"). A pinned key whose signature does not verify refuses the
//     list; an unpinned key is ignored; at least one pinned key whose closed
//     window holds generated_at and now must have signed. This is the
//     zero-downtime rotation: the publisher signs with the old local key and
//     the new KMS key while brokers carry either pin;
//   - every pin window is closed and holds generated_at and now;
//   - valid_from <= now <= valid_until, generated_at before valid_until and
//     no more than 5 minutes in the future. The maximum age is the caller's
//     (24 h default, strict's signed_measurements_max_age_seconds);
//   - v2 per generation TCB floors and per hotel signed capabilities; a Turin
//     CHIP_ID is 8 bytes followed by zeros.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"sync/atomic"
	"time"
)

const (
	signedMeasurementsSchemaV2 = "cathedral_sealed_hotels_v2"
	signedListV2Domain         = "cathedral_sealed_hotels_v2\x00"
	signedListMaxHotels        = 256
	signedListMaxMeasurements  = 16
	signedListMaxSignatures    = 4
)

// signedListRefuseV1 mirrors config signed_measurements_refuse_v1 (false
// until the v2 cutover is complete). Set from the config on every refresh.
var signedListRefuseV1 atomic.Bool

var (
	signedListIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	signedListTimeRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
	signedListChipRe = regexp.MustCompile(`^[0-9a-f]{128}$`)
	signedListMeasRe = regexp.MustCompile(`^[0-9a-f]{96}$`)
	signedListV1Keys = []string{"generated_at", "hotels", "key_id", "release", "schema", "signature", "valid_from", "valid_until"}
	signedListV2Keys = []string{"generated_at", "hotels", "min_tcb", "release", "schema", "signatures", "valid_from", "valid_until"}
	// v2 TCB components; Milan has Genoa's layout (room-kit/verify_receipts.py TCB_COMPONENTS).
	signedListTCBComponents = map[string][]string{
		"milan": {"bl", "snp", "tee", "ucode"},
		"genoa": {"bl", "snp", "tee", "ucode"},
		"turin": {"bl", "fmc", "snp", "tee", "ucode"},
	}
	signedListCapabilities = []string{"guest_tls", "sealed_exec", "sealed_secrets", "sealed_stream"}
)

type signedListHotel struct {
	ChipID       string
	Generation   string // "" for v1
	Measurements []string
	Capabilities map[string]bool // nil for v1
}

// signedListInfo is a list that passed every rule above.
type signedListInfo struct {
	Schema      string
	Release     int64
	Digest      string
	GeneratedAt time.Time
	ValidFrom   time.Time
	ValidUntil  time.Time
	KeyIDs      []string // pinned keys whose signature counted
	PinNB       time.Time
	PinNA       time.Time // widest window over the counted keys
	MinTCB      map[string]map[string]int
	Hotels      map[string]signedListHotel
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sameKeys(m map[string]any, want []string) bool {
	got := sortedKeys(m)
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func listTime(v any, name string) (time.Time, error) {
	s, _ := v.(string)
	if !signedListTimeRe.MatchString(s) {
		return time.Time{}, fmt.Errorf("signed list: %s must be canonical UTC time YYYY-MM-DDTHH:MM:SSZ", name)
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("signed list: %s must be canonical UTC time", name)
	}
	return t, nil
}

type closedPin struct {
	pub    ed25519.PublicKey
	nb, na time.Time
}

func closedPinOf(keyID string, p signedMeasurementPin) (closedPin, error) {
	pub, err := hex.DecodeString(p.PublicKeyHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return closedPin{}, fmt.Errorf("signed list: pin %q public key invalid", keyID)
	}
	nb, err1 := time.Parse(time.RFC3339, p.NotBefore)
	na, err2 := time.Parse(time.RFC3339, p.NotAfter)
	if err1 != nil || err2 != nil || !nb.Before(na) {
		return closedPin{}, fmt.Errorf("signed list: key %q has no closed pin window (not_before, not_after)", keyID)
	}
	return closedPin{ed25519.PublicKey(pub), nb, na}, nil
}

func (p closedPin) holds(t time.Time) bool { return !t.Before(p.nb) && !t.After(p.na) }

func decodeSig(v any) ([]byte, error) {
	s, _ := v.(string)
	sig, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != s {
		return nil, errors.New("signed list: signature must be 64 bytes in canonical base64")
	}
	return sig, nil
}

// verifySignedList checks raw at now against pins. refuseV1 refuses a v1 list.
func verifySignedList(raw []byte, pins map[string]signedMeasurementPin, now time.Time, refuseV1 bool) (*signedListInfo, error) {
	if len(raw) > strictListMaxBytes {
		return nil, fmt.Errorf("signed list is over %d bytes", strictListMaxBytes)
	}
	var top map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&top); err != nil {
		return nil, fmt.Errorf("signed measurements json: %w", err)
	}
	if dec.More() {
		return nil, errors.New("signed list: trailing data after the JSON object")
	}
	canon, err := marshalCanonical(top)
	if err != nil || !bytes.Equal(canon, raw) {
		return nil, errors.New("signed list: envelope bytes are not canonical JSON")
	}
	info := &signedListInfo{}
	info.Schema, _ = top["schema"].(string)
	switch info.Schema {
	case signedMeasurementsSchema:
		if refuseV1 {
			return nil, errors.New("signed list: cathedral_sealed_hotels_v1 is refused after the v2 cutover (signed_measurements_refuse_v1)")
		}
		if !sameKeys(top, signedListV1Keys) {
			return nil, errors.New("signed list: v1 envelope fields wrong")
		}
	case signedMeasurementsSchemaV2:
		if !sameKeys(top, signedListV2Keys) {
			return nil, errors.New("signed list: v2 envelope fields wrong")
		}
	default:
		return nil, fmt.Errorf("signed list: schema %q is unsupported", info.Schema)
	}
	relNum, _ := top["release"].(json.Number)
	rel, err := relNum.Int64()
	if err != nil || rel <= 0 || relNum.String() != fmt.Sprint(rel) {
		return nil, errors.New("signed list: release must be a positive integer")
	}
	info.Release = rel
	if info.GeneratedAt, err = listTime(top["generated_at"], "generated_at"); err != nil {
		return nil, err
	}
	if info.ValidFrom, err = listTime(top["valid_from"], "valid_from"); err != nil {
		return nil, err
	}
	if info.ValidUntil, err = listTime(top["valid_until"], "valid_until"); err != nil {
		return nil, err
	}

	// Signatures.
	var counted []closedPin
	if info.Schema == signedMeasurementsSchema {
		keyID, _ := top["key_id"].(string)
		if !signedListIDRe.MatchString(keyID) {
			return nil, errors.New("signed list: key_id is malformed")
		}
		sigObj, _ := top["signature"].(map[string]any)
		if sigObj == nil || !sameKeys(sigObj, []string{"algorithm", "value_base64"}) || sigObj["algorithm"] != "ed25519" {
			return nil, errors.New("signed list: signature object is invalid")
		}
		sig, err := decodeSig(sigObj["value_base64"])
		if err != nil {
			return nil, err
		}
		p, ok := pins[keyID]
		if !ok {
			return nil, fmt.Errorf("signed measurements key_id %q not pinned", keyID)
		}
		pin, err := closedPinOf(keyID, p)
		if err != nil {
			return nil, err
		}
		unsigned := map[string]any{}
		for k, v := range top {
			if k != "signature" {
				unsigned[k] = v
			}
		}
		msg, err := marshalCanonical(unsigned)
		if err != nil {
			return nil, err
		}
		if !ed25519.Verify(pin.pub, msg, sig) {
			return nil, errors.New("signed measurements signature verification failed")
		}
		if !pin.holds(info.GeneratedAt) || !pin.holds(now) {
			return nil, fmt.Errorf("signed list: key %q pin window does not hold generated_at and now", keyID)
		}
		counted = append(counted, pin)
		info.KeyIDs = []string{keyID}
	} else {
		sigs, _ := top["signatures"].([]any)
		if len(sigs) < 1 || len(sigs) > signedListMaxSignatures {
			return nil, fmt.Errorf("signed list: signatures must be a list of 1 to %d entries", signedListMaxSignatures)
		}
		unsigned := map[string]any{}
		for k, v := range top {
			if k != "signatures" {
				unsigned[k] = v
			}
		}
		body, err := marshalCanonical(unsigned)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(body)
		msg := append([]byte(signedListV2Domain), sum[:]...)
		prev := ""
		for i, s := range sigs {
			entry, _ := s.(map[string]any)
			if entry == nil || !sameKeys(entry, []string{"algorithm", "key_id", "value_base64"}) || entry["algorithm"] != "ed25519" {
				return nil, errors.New("signed list: signature entry is invalid")
			}
			keyID, _ := entry["key_id"].(string)
			if !signedListIDRe.MatchString(keyID) {
				return nil, errors.New("signed list: signature key_id is malformed")
			}
			if i > 0 && keyID <= prev {
				return nil, errors.New("signed list: signatures must be sorted by key_id with no key_id twice")
			}
			prev = keyID
			sig, err := decodeSig(entry["value_base64"])
			if err != nil {
				return nil, err
			}
			p, ok := pins[keyID]
			if !ok {
				continue // an unpinned key grants nothing and refuses nothing
			}
			pin, err := closedPinOf(keyID, p)
			if err != nil {
				return nil, err
			}
			if !ed25519.Verify(pin.pub, msg, sig) {
				return nil, fmt.Errorf("signed list: signature by pinned key %q does not verify", keyID)
			}
			if pin.holds(info.GeneratedAt) && pin.holds(now) {
				counted = append(counted, pin)
				info.KeyIDs = append(info.KeyIDs, keyID)
			}
		}
		if len(counted) == 0 {
			return nil, errors.New("signed list: no signature by a pinned key whose window holds generated_at and now")
		}
	}
	info.PinNB, info.PinNA = counted[0].nb, counted[0].na
	for _, p := range counted[1:] {
		if p.nb.Before(info.PinNB) {
			info.PinNB = p.nb
		}
		if p.na.After(info.PinNA) {
			info.PinNA = p.na
		}
	}

	// Times (age is the caller's).
	if !info.ValidFrom.Before(info.ValidUntil) || !info.GeneratedAt.Before(info.ValidUntil) {
		return nil, errors.New("signed list: validity window is empty or inverted")
	}
	if info.GeneratedAt.After(now.Add(signedFutureSkew)) {
		return nil, errors.New("signed list: generated_at is in the future")
	}
	if now.Before(info.ValidFrom) {
		return nil, fmt.Errorf("signed list release %d is not yet valid (valid_from %s)", rel, info.ValidFrom.Format(time.RFC3339))
	}
	if now.After(info.ValidUntil) {
		return nil, fmt.Errorf("signed list release %d has expired (valid_until %s)", rel, info.ValidUntil.Format(time.RFC3339))
	}

	// Floors (v2).
	if info.Schema == signedMeasurementsSchemaV2 {
		floors, _ := top["min_tcb"].(map[string]any)
		if len(floors) == 0 {
			return nil, errors.New("signed list: min_tcb must be a non-empty object keyed by generation")
		}
		info.MinTCB = map[string]map[string]int{}
		for gen, f := range floors {
			comps, ok := signedListTCBComponents[gen]
			fm, _ := f.(map[string]any)
			if !ok || fm == nil || !sameKeys(fm, comps) {
				return nil, fmt.Errorf("signed list: min_tcb.%s is unknown or does not name exactly its components", gen)
			}
			info.MinTCB[gen] = map[string]int{}
			for name, v := range fm {
				n, _ := v.(json.Number)
				x, err := n.Int64()
				if err != nil || x < 0 || x > 255 || n.String() != fmt.Sprint(x) {
					return nil, fmt.Errorf("signed list: min_tcb.%s.%s must be an integer from 0 to 255", gen, name)
				}
				info.MinTCB[gen][name] = int(x)
			}
		}
	}

	// Hotels.
	hotels, _ := top["hotels"].(map[string]any)
	if len(hotels) == 0 || len(hotels) > signedListMaxHotels {
		return nil, errors.New("signed list: hotels must be a non-empty object keyed by enrolled hotel ID")
	}
	hotelKeys := []string{"chip_id", "measurements"}
	if info.Schema == signedMeasurementsSchemaV2 {
		hotelKeys = []string{"capabilities", "chip_id", "generation", "measurements"}
	}
	info.Hotels = map[string]signedListHotel{}
	for id, e := range hotels {
		entry, _ := e.(map[string]any)
		if !signedListIDRe.MatchString(id) || entry == nil || !sameKeys(entry, hotelKeys) {
			return nil, fmt.Errorf("signed list: hotel %q is malformed or has missing or unknown fields", id)
		}
		h := signedListHotel{}
		h.ChipID, _ = entry["chip_id"].(string)
		if !signedListChipRe.MatchString(h.ChipID) || h.ChipID == zeroChip {
			return nil, fmt.Errorf("signed list: hotel %q chip_id must be 128 lowercase hex, not all zero", id)
		}
		ms, _ := entry["measurements"].([]any)
		if len(ms) == 0 || len(ms) > signedListMaxMeasurements {
			return nil, fmt.Errorf("signed list: hotel %q measurements must be a list of 1 to %d", id, signedListMaxMeasurements)
		}
		seen := map[string]bool{}
		for _, m := range ms {
			s, _ := m.(string)
			if !signedListMeasRe.MatchString(s) || seen[s] {
				return nil, fmt.Errorf("signed list: hotel %q measurement must be 96 lowercase hex, listed once", id)
			}
			seen[s] = true
			h.Measurements = append(h.Measurements, s)
		}
		if info.Schema == signedMeasurementsSchemaV2 {
			h.Generation, _ = entry["generation"].(string)
			if _, ok := info.MinTCB[h.Generation]; !ok {
				return nil, fmt.Errorf("signed list: hotel %q generation %q has no floor in min_tcb", id, h.Generation)
			}
			if h.Generation == "turin" && h.ChipID[16:] != zeroChip[16:] {
				return nil, fmt.Errorf("signed list: hotel %q is turin: chip_id must be 8 bytes followed by zeros", id)
			}
			caps, _ := entry["capabilities"].(map[string]any)
			if caps == nil || !sameKeys(caps, signedListCapabilities) {
				return nil, fmt.Errorf("signed list: hotel %q capabilities must name exactly %v", id, signedListCapabilities)
			}
			h.Capabilities = map[string]bool{}
			for name, v := range caps {
				b, ok := v.(bool)
				if !ok {
					return nil, fmt.Errorf("signed list: hotel %q capability %s must be true or false", id, name)
				}
				h.Capabilities[name] = b
			}
		}
		info.Hotels[id] = h
	}
	sum := sha256.Sum256(raw)
	info.Digest = "sha256:" + hex.EncodeToString(sum[:])
	return info, nil
}

var zeroChip = string(bytes.Repeat([]byte("0"), 128))
