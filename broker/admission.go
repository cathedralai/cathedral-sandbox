// Capacity plane, slice 2: admission of sealed hotels (AB#596).
//
// A sealed hotel ("sealed": true) takes rooms only after it passes admission,
// whether it came from the config file or a runtime join (hotels.go), and a
// miner hotel always is one:
//
//   - health: the sync loop got a good /room/health answer (h.ok). A hotel
//     that goes down leaves placement at once and must pass again.
//   - attestation: GET <health>/room/attestation answers an SEV-SNP binding
//     and report that agree (verifyAttestation), the measurement is in
//     sealed_measurements, and the AMD chain passes. The pass is good for
//     attest_ttl_seconds (default 600). The sync loop checks again every
//     attest_every_seconds (default 60), every 5 s while the hotel is not
//     admitted, and at once after the hotel was down: a reboot gives a new
//     binding.
//
// Every gated hotel takes the same check: a nonempty sealed_measurements and
// amd_verifier are required, and without either the hotel is refused. Before
// AB#596 a config hotel was gated only with "require_attestation": true; that
// field still loads and is now redundant on a sealed hotel.
//
// The one way past the gate is "sealed_admission": "off" on an operator
// hotel's entry in the config file, an emergency escape for ops. The config
// loader refuses it on a miner hotel or a require_attestation hotel, and a
// join refuses it: a joined hotel and a miner hotel are always gated. The
// top-level "sealed_admission": "off", which ungated joined operator hotels,
// is refused at load.
//
// What the broker checks is the check verify_receipts.py makes before the AMD
// signature: binding_sha256 is the SHA-256 of the binding as served, the
// report's REPORT_DATA commits to it, measurement, chip id, TCB, policy and
// HOST_DATA in the report equal the binding, debug is off in the policy and
// on the kernel command line. The measurement must be in sealed_measurements
// and, with sealed_host_data set, HOST_DATA in that list.
//
// AMD chain (VCEK, ASK, ARK and the report signature). The broker does not
// verify it itself: with config "amd_verifier" it runs the repository's own
// verifier, room-kit/verify_receipts.py, on the attestation exactly as the
// hotel served it, with --require-sealed and the pinned ARK (amd_chain.go).
// The broker adds no new cryptography. The chain check runs once per binding
// (a new binding comes only with a reboot), so a KDS outage does not refuse
// a hotel that already passed with its binding.
//
// Guest TLS: a miner hotel, and a sealed hotel with "guest_tls": true
// (AB#378), bind the broker's TLS channel to their attestation
// (tls_spki_sha256, miner_tls.go): the broker sends the hotel key only to the
// TLS key the AMD-verified binding names, and the binding must say the hotel
// key was installed inside the guest (hotel_key_source "install"), so the
// host never held it. A "guest_tls" hotel is pinned by the sync loop and
// re-pinned after a reboot, both after the full check; a miner hotel is
// pinned at its join. "require_sealed_guest_tls": true makes this every
// sealed hotel. Without it an operator hotel without "guest_tls" is reached
// over its configured address as before.
//
// One miner hotel per chip: a miner hotel whose report carries the CHIP_ID of
// another admitted miner hotel is refused (at join, 409 chip_in_use) or held
// refused (in the sync loop) with the other hotel's id as reason. It is
// admitted when the other hotel leaves placement and its own next check
// passes. Every SNP guest on one host reports the same CHIP_ID, so two miner
// hotels with one chip are one machine counted twice. Operator hotels are
// exempt: we run several sealed guests on one machine (live: nc-sealed,
// nc-sealed-2 and nc-sealed-3 on one chip; c46-sealed, c46-sealed-2 and a
// joined miner on another), each with its own slots.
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
	"strings"
	"time"
)

const (
	defaultAttestTTL   = 10 * time.Minute
	defaultAttestEvery = time.Minute
	attestRetry        = 5 * time.Second // a hotel that failed is asked again this often
	snpReportMinLen    = 0x4A0
	snpPolicyDebugBit  = 1 << 19
	admParallel        = 8 // concurrent background hotel admission checks across the broker
)

// admSem bounds concurrent background admission checks across hotels (SB-05).
var admSem = make(chan struct{}, admParallel)

// admission is the attestation state of a hotel. Guarded by broker.mu.
type admission struct {
	attestedAt  time.Time // last pass; zero: never, or cleared by a failure or a down hotel
	checkedAt   time.Time // last check, pass or fail
	reason      string    // why the last check failed; "" after a pass
	measurement string
	bindingSHA  string
	chipID      string // first 16 hex characters
	chipFull    string // the whole CHIP_ID (128 hex characters): one hotel per chip
	// reportID is the REPORT_ID of the report (64 hex characters): the
	// firmware sets it at SNP launch, so a new value means a new launch
	// (lend.go). Empty when the report carries all zeros there.
	reportID string
	// policy and launchTCB (LAUNCH_TCB, 0x1F0, 16 hex) of the admitted
	// report: a fresh report must carry the same (fresh_attest.go).
	policy    uint64
	launchTCB string
	// amd is the AMD chain result (product, ark_sha256, tcb) of the binding
	// amdBinding; nil when the chain was not checked.
	amd        map[string]any
	amdBinding string
	// receiptKey is receipt_key_ed25519_b64 from the attested binding.
	// REPORT_DATA commits to that binding, so this is the guest receipt
	// public key. Empty when the binding omitted a 32-byte key.
	receiptKey []byte
	// strictWarn is what strict admission would have refused this pass for
	// in "warn" mode (strict_admission.go); "" when nothing.
	strictWarn string
	// rawAttestation is the raw GET /room/attestation JSON served by this boot
	// (cached per boot for untrusted relay in Spec 068 attested snapshot reseal).
	rawAttestation json.RawMessage
	// running is true while a syncAdmission check for this hotel is in flight
	// (single flight per hotel, matching freshProof.running).
	running bool
}

// errChipInUse is a check that passed for a chip another admitted hotel has.
type errChipInUse struct{ other, chip string }

func (e errChipInUse) Error() string {
	return fmt.Sprintf("chip %s... is already hotel %s; one hotel per chip", e.chip, e.other)
}

func (b *broker) attestTTL() time.Duration {
	if b.cfg.AttestTTLSeconds > 0 {
		return time.Duration(b.cfg.AttestTTLSeconds * float64(time.Second))
	}
	return defaultAttestTTL
}

func (b *broker) attestEvery() time.Duration {
	if b.cfg.AttestEverySeconds > 0 {
		return time.Duration(b.cfg.AttestEverySeconds * float64(time.Second))
	}
	return defaultAttestEvery
}

// Values of a hotel entry's "sealed_admission". Absent is the gate.
const (
	sealedAdmissionGate = "gate"
	sealedAdmissionOff  = "off"
)

// admissionOff reports whether h skips the gate: an operator hotel from the
// config file whose entry sets "sealed_admission": "off". A joined hotel, a
// miner hotel or a require_attestation hotel never does, whatever its entry
// says (the config loader and the join refuse those; this holds for a state
// file edited by hand too).
func admissionOff(h *hotel) bool {
	return !h.runtime && h.cfg.MinerHotkey == "" && !h.cfg.RequireAttestation && h.cfg.SealedAdmission == sealedAdmissionOff
}

// validateSealedAdmission checks a config file hotel entry's
// sealed_admission. "off" is the ops escape for a sealed operator hotel only.
func validateSealedAdmission(hc hotelConfig) error {
	switch hc.SealedAdmission {
	case "", sealedAdmissionGate:
		return nil
	case sealedAdmissionOff:
	default:
		return fmt.Errorf(`config: hotel %q: sealed_admission %q: use "gate" (the default) or "off"`, hc.ID, hc.SealedAdmission)
	}
	switch {
	case hc.MinerHotkey != "":
		return fmt.Errorf(`config: hotel %q: sealed_admission "off" is refused for a miner hotel: a miner hotel is always gated`, hc.ID)
	case hc.RequireAttestation:
		return fmt.Errorf(`config: hotel %q: sealed_admission "off" and require_attestation contradict each other; remove one`, hc.ID)
	}
	return nil
}

// noteRequireAttestation logs, once per broker, that require_attestation is
// redundant. ids names the hotels that set it.
func (b *broker) noteRequireAttestation(ids string) {
	b.requireAttestationNoted.Do(func() {
		log.Printf("require_attestation is deprecated and redundant (AB#596): every sealed hotel is gated; remove it from hotel %s", ids)
	})
}

// strictAttestation reports whether h must pass the gate with a nonempty
// sealed_measurements and the AMD chain: a miner hotel, and every sealed
// hotel unless admissionOff. require_attestation adds nothing on a sealed
// hotel; it is kept so an older config file loads.
func strictAttestation(h *hotel) bool {
	return h.cfg.MinerHotkey != "" || h.cfg.RequireAttestation || (h.cfg.Sealed && !admissionOff(h))
}

// strictKind names a strict hotel in a refusal reason.
func strictKind(h *hotel) string {
	if h.cfg.MinerHotkey != "" {
		return "a miner hotel"
	}
	return "a sealed hotel"
}

// needsAttestation reports whether h must pass the attestation gate. Every
// gated hotel is strict, so this is strictAttestation. Caller holds b.mu.
func (b *broker) needsAttestation(h *hotel) bool {
	return strictAttestation(h)
}

// admitted reports whether h passed admission. Health is h.ok, checked by
// admissibleFree; this is the attestation part. Caller holds b.mu.
func (b *broker) admitted(h *hotel, now time.Time) bool {
	if strictAttestation(h) && len(b.sealedMeasurements()) == 0 {
		return false
	}
	// Older state may hold a hotel that joined unsealed (before AB#776).
	// Placement never takes it, whatever its labels say.
	if !h.cfg.Sealed {
		return false
	}
	if h.guestTLS() && (h.tlsPinErr != nil || h.guestPin.Load() == nil) {
		return false // no verified guest TLS key: no hotel key goes there
	}
	if h.installNeeded() {
		return false // the guest has no hotel key yet: every keyed call would answer 401
	}
	if b.escapeLaunchRetiredLocked(h.cfg.ID, h.adm.reportID) {
		return false // escape-destroy retired this launch: no create lands on it (escape_destroy.go)
	}
	if !b.needsAttestation(h) {
		return true
	}
	return !h.adm.attestedAt.IsZero() && now.Sub(h.adm.attestedAt) < b.attestTTL()
}

// admissionState is "admitted", "pending" (no check yet) or "refused" for the
// hotel lists. Caller holds b.mu.
func (b *broker) admissionState(h *hotel, now time.Time) string {
	switch {
	case !h.ok:
		if h.adm.reason != "" {
			return "refused"
		}
		return "pending"
	case b.admitted(h, now):
		return "admitted"
	case h.adm.reason != "":
		return "refused"
	}
	return "pending"
}

// admissionDoc is the admission part of a hotel document. Caller holds b.mu.
func (b *broker) admissionDoc(h *hotel, now time.Time) map[string]any {
	d := map[string]any{"state": b.admissionState(h, now), "attestation_required": b.needsAttestation(h),
		"amd_chain_required": strictAttestation(h)}
	if admissionOff(h) && h.cfg.Sealed {
		d["sealed_admission"] = sealedAdmissionOff // the ops escape is on: readbacks must show it
	}
	if h.adm.amd != nil && h.adm.amdBinding == h.adm.bindingSHA {
		d["amd_chain"] = h.adm.amd
	}
	if h.adm.reason != "" {
		d["reason"] = h.adm.reason
	}
	if inst := h.installDoc(); inst != nil {
		d["hotel_key_install"] = inst
	}
	if sd := b.strictDoc(h); sd != nil {
		d["strict"] = sd // strict_signed_measurements (strict_admission.go)
	}
	if fr := b.freshDoc(h, now); fr != nil {
		d["fresh"] = fr // miner hotels: the fresh attestation gate of new rooms (fresh_attest.go)
	}
	if !h.adm.attestedAt.IsZero() {
		d["attested_at"] = h.adm.attestedAt.UTC().Format(time.RFC3339)
		d["measurement"] = h.adm.measurement
		d["binding_sha256"] = h.adm.bindingSHA
		d["chip_id"] = h.adm.chipID
		if h.adm.reportID != "" {
			d["report_id"] = h.adm.reportID
		}
	}
	return d
}

// attestDue reports whether the sync loop should check h's attestation now.
// Caller holds b.mu.
func (b *broker) attestDue(h *hotel, now time.Time) bool {
	if !b.needsAttestation(h) {
		return false
	}
	if h.adm.checkedAt.IsZero() || h.adm.attestedAt.IsZero() {
		return now.Sub(h.adm.checkedAt) >= attestRetry
	}
	return now.Sub(h.adm.checkedAt) >= b.attestEvery()
}

// attestFetchErr is a check that did not get an answer. It does not clear an
// earlier pass: that pass runs out at attest_ttl_seconds, and health takes a
// dead hotel out sooner.
type attestFetchErr struct{ error }

// checkAttestation fetches and checks h's attestation. It does not lock.
func (b *broker) checkAttestation(ctx context.Context, h *hotel) (admission, error) {
	if strictAttestation(h) && len(b.sealedMeasurements()) == 0 {
		return admission{}, errors.New(strictKind(h) + " needs a nonempty sealed_measurements allowlist")
	}
	var att struct {
		Binding    json.RawMessage `json:"binding"`
		BindingSHA string          `json:"binding_sha256"`
		Report     string          `json:"report_b64"`
	}
	status, _, raw, err := h.doBase(ctx, h.cfg.Health, "GET", "/room/attestation", nil, nil, 10*time.Second)
	if err != nil || status != 200 || json.Unmarshal(raw, &att) != nil {
		return admission{}, attestFetchErr{errors.New("the hotel did not answer GET /room/attestation")}
	}
	res, err := verifyAttestation(att.Binding, att.BindingSHA, att.Report, b.sealedMeasurements(), b.sealedHostData())
	if err != nil {
		return res, err
	}
	res.rawAttestation = append(json.RawMessage(nil), raw...)
	// Dedicated customer Q3: optional membership in the published signed sealed-hotels list.
	if b.cfg.SignedMeasurementsAdmission {
		b.refreshSignedMeasurements(ctx)
		ok, why := measurementAllowed(h.cfg.ID, res.measurement, b.sealedMeasurements(), true)
		if !ok {
			return admission{}, fmt.Errorf("signed measurements: %s", why)
		}
	}
	// Every guest TLS hotel (a miner, or "guest_tls"): the binding must name
	// the key this broker pinned, and say the hotel key was installed.
	if h.guestTLS() {
		if err := verifyMinerTLSBinding(att.Binding, h.pinHex()); err != nil {
			return admission{}, err
		}
	}
	if b.cfg.AMDVerifier == nil && !strictAttestation(h) {
		b.archiveAttested(h, att.Binding, att.BindingSHA)
		return res, nil // chain not checked: an ungated hotel (sealed_admission off) asked by lend.go, no verifier configured
	}
	if b.cfg.AMDVerifier == nil {
		return admission{}, errors.New(strictKind(h) + " needs the AMD chain check; set amd_verifier in the broker config")
	}
	st := b.strict()
	b.mu.Lock()
	known := h.adm.amd != nil && h.adm.amdBinding == res.bindingSHA
	prev := h.adm.amd
	b.mu.Unlock()
	// With a firmware floor, the check reads TCB bytes from this exact report.
	// A binding can stay unchanged across reports, so the binding-keyed AMD
	// cache cannot authenticate those bytes or the report signature. The
	// strict floor in enforce mode is the same; in warn mode it only logs, so
	// it adds no verifier run (a verifier outage must not change warn mode).
	strictFloor := st.mode == strictEnforce && len(st.minTCB) > 0
	if !known || b.cfg.MinGenoaSNPSPL > 0 || b.cfg.MinGenoaMicrocodeSPL > 0 || strictFloor {
		if prev, err = b.verifyAMDChain(ctx, raw); err != nil {
			return admission{}, err
		}
	}
	res.amd, res.amdBinding = prev, res.bindingSHA
	if err := checkGenoaTCBFloor(att.Report, prev, b.cfg.MinGenoaSNPSPL, b.cfg.MinGenoaMicrocodeSPL); err != nil {
		return admission{}, err
	}
	// strict_signed_measurements (strict_admission.go): off by default.
	if st.mode != strictOff {
		if err := b.strictCheckCtx(ctx, h, st, att.Report, prev, res, time.Now().UTC()); err != nil {
			if st.mode == strictEnforce {
				return admission{}, err
			}
			res.strictWarn = err.Error()
			noteStrictWouldRefuse("admission", h.cfg.ID, err, time.Now())
		}
	}
	// Archive only after the AMD chain passed: a binding the chip did not vouch
	// for must not be able to fill state_dir.
	b.archiveAttested(h, att.Binding, att.BindingSHA)
	return res, nil
}

// snpBinding is the part of a sealed hotel's binding the broker compares.
type snpBinding struct {
	Hotel          string `json:"hotel"`
	Level          string `json:"level"`
	Measurement    string `json:"measurement"`
	ChipID         string `json:"chip_id"`
	ReportedTCB    string `json:"reported_tcb"`
	Policy         string `json:"policy"`
	HostData       string `json:"host_data"`
	KernelCmdline  string `json:"kernel_cmdline"`
	ReceiptKeyB64  string `json:"receipt_key_ed25519_b64"`
	TLSSPKISHA256  string `json:"tls_spki_sha256"`
	HotelKeySource string `json:"hotel_key_source"`
}

func verifyMinerTLSBinding(rawBinding []byte, peerSPKI string) error {
	var bd snpBinding
	if json.Unmarshal(rawBinding, &bd) != nil || len(peerSPKI) != 64 || bd.TLSSPKISHA256 != peerSPKI {
		return errors.New("guest TLS key does not match its SNP binding")
	}
	if bd.HotelKeySource != "install" {
		return errors.New("hotel key was not installed inside the guest")
	}
	return nil
}

// verifyMinerBootstrap checks a keyless HTTPS attestation before the broker
// constructs any client that holds the hotel key.
func (b *broker) verifyMinerBootstrap(ctx context.Context, raw []byte, peerSPKI string) error {
	if len(b.sealedMeasurements()) == 0 {
		return errors.New("a guest TLS hotel needs a nonempty sealed_measurements allowlist")
	}
	var att struct {
		Binding    json.RawMessage `json:"binding"`
		BindingSHA string          `json:"binding_sha256"`
		Report     string          `json:"report_b64"`
	}
	if json.Unmarshal(raw, &att) != nil {
		return errors.New("guest attestation is not JSON")
	}
	if _, err := verifyAttestation(att.Binding, att.BindingSHA, att.Report, b.sealedMeasurements(), b.sealedHostData()); err != nil {
		return err
	}
	if err := verifyMinerTLSBinding(att.Binding, peerSPKI); err != nil {
		return err
	}
	if b.cfg.AMDVerifier == nil {
		return errors.New("a guest TLS hotel needs the AMD chain check")
	}
	amd, err := b.verifyAMDChain(ctx, raw)
	if err != nil {
		return err
	}
	if err := checkGenoaTCBFloor(att.Report, amd, b.cfg.MinGenoaSNPSPL, b.cfg.MinGenoaMicrocodeSPL); err != nil {
		return err
	}
	// strict_signed_measurements: the report rules before any key is pinned
	// or installed (strict_admission.go). The list rules run at admission.
	var bd snpBinding
	_ = json.Unmarshal(att.Binding, &bd)
	return b.strictBootstrap(bd.Hotel, att.Report, amd)
}

// checkGenoaTCBFloor compares the SNP component (AMD-SB-3059) and the
// microcode component (AMD-SB-3061) in all four TCBs, each on its own. A
// scalar comparison of the packed TCB can accept a newer unrelated component
// while leaving one of them below the required floor. A zero floor is unset.
func checkGenoaTCBFloor(reportB64 string, amd map[string]any, snpFloor, microcodeFloor int) error {
	if snpFloor == 0 && microcodeFloor == 0 {
		return nil
	}
	product, ok := amd["product"].(string)
	if !ok {
		return errors.New("SNP firmware floor: AMD verifier did not identify the processor generation")
	}
	if product == "Milan" {
		return nil // these floors are specific to the Genoa guidance in AMD-SB-3059 and AMD-SB-3061
	}
	if product == "Turin" {
		// Turin has its own TCB layout (SNP at byte 3) and no published floor
		// values here, so it fails closed rather than skip like Milan (AB#938).
		return errors.New("SNP firmware floor: no Turin floor is defined; a Turin report is refused while a Genoa floor is set")
	}
	if product != "Genoa" {
		return errors.New("SNP firmware floor: unsupported AMD processor generation")
	}
	report, err := base64.StdEncoding.DecodeString(reportB64)
	if err != nil || len(report) < snpReportMinLen {
		return errors.New("SNP firmware floor: malformed attestation report")
	}
	for _, field := range []struct {
		name   string
		offset int
	}{
		{"current", 0x38}, {"reported", 0x180},
		{"committed", 0x1E0}, {"launch", 0x1F0},
	} {
		// Genoa TCB_VERSION (SEV-SNP ABI 56860 table 4): byte 6 SNP, byte 7 microcode.
		if int(report[field.offset+6]) < snpFloor {
			return fmt.Errorf("SNP firmware floor: %s TCB SNP component below %02x", field.name, snpFloor)
		}
		if int(report[field.offset+7]) < microcodeFloor {
			return fmt.Errorf("microcode floor: %s TCB microcode component below %02x", field.name, microcodeFloor)
		}
	}
	return nil
}

// verifyAttestation is the check of the package comment. rawBinding is the
// binding exactly as the hotel served it (room_receipts.py serves canonical
// JSON, so these bytes are the bytes binding_sha256 was taken over).
func verifyAttestation(rawBinding []byte, bindingSHA, reportB64 string, measurements, hostData []string) (admission, error) {
	fail := func(format string, a ...any) (admission, error) { return admission{}, fmt.Errorf(format, a...) }
	if len(rawBinding) == 0 || rawBinding[0] != '{' {
		return fail("no binding")
	}
	sum := sha256.Sum256(rawBinding)
	bsha := hex.EncodeToString(sum[:])
	if !strings.EqualFold(bindingSHA, bsha) {
		return fail("binding_sha256 does not match the binding")
	}
	var bd snpBinding
	if err := json.Unmarshal(rawBinding, &bd); err != nil {
		return fail("binding is not a JSON object")
	}
	if bd.Level == "hotel" || reportB64 == "" {
		return fail("level 1 binding: the hotel has no SEV-SNP report")
	}
	report, err := base64.StdEncoding.DecodeString(reportB64)
	if err != nil {
		return fail("report_b64 is not base64")
	}
	if len(report) < snpReportMinLen {
		return fail("report is %d bytes, expected 1184", len(report))
	}
	want := append(append([]byte{}, sum[:]...), make([]byte, 32)...)
	if !bytes.Equal(report[0x50:0x90], want) {
		return fail("REPORT_DATA does not commit to the binding")
	}
	measurement := hex.EncodeToString(report[0x90:0xC0])
	if measurement != strings.ToLower(bd.Measurement) {
		return fail("report measurement differs from the binding")
	}
	if hex.EncodeToString(report[0x1A0:0x1E0]) != strings.ToLower(bd.ChipID) {
		return fail("report chip id differs from the binding")
	}
	if hex.EncodeToString(report[0x180:0x188]) != strings.ToLower(bd.ReportedTCB) {
		return fail("report TCB differs from the binding")
	}
	host := hex.EncodeToString(report[0xC0:0xE0])
	if host != strings.ToLower(bd.HostData) {
		return fail("report HOST_DATA differs from the binding")
	}
	policy := binary.LittleEndian.Uint64(report[0x08:0x10])
	if fmt.Sprintf("%#x", policy) != strings.ToLower(bd.Policy) {
		return fail("report policy differs from the binding")
	}
	if policy&snpPolicyDebugBit != 0 {
		return fail("guest policy allows debug")
	}
	// Wave 3A (SEC-07): VMPL 0 and no migration agent on every sealed
	// admission, not only under strict_signed_measurements.
	if err := snpBaselineProblem(report); err != nil {
		return fail(err.Error())
	}
	for _, f := range strings.Fields(bd.KernelCmdline) {
		if f == "cathedral.debug=1" {
			return fail("debug build: the host can log in to this guest")
		}
	}
	if len(measurements) > 0 && !inFold(measurements, measurement) {
		return fail("measurement %s... is not in sealed_measurements", measurement[:16])
	}
	if len(hostData) > 0 && !inFold(hostData, host) {
		return fail("HOST_DATA %s... is not in sealed_host_data", host[:16])
	}
	chip := hex.EncodeToString(report[0x1A0:0x1E0])
	var receiptKey []byte
	if raw, decErr := base64.StdEncoding.DecodeString(bd.ReceiptKeyB64); decErr == nil && len(raw) == 32 {
		receiptKey = raw
	}
	return admission{measurement: measurement, bindingSHA: bsha, chipID: chip[:16], chipFull: chip, receiptKey: receiptKey,
		reportID: snpReportID(report), policy: policy, launchTCB: hex.EncodeToString(report[0x1F0:0x1F8])}, nil
}

// snpReportID is the REPORT_ID of an SEV-SNP attestation report as hex, or
// "" when it is all zeros. AMD SEV-SNP ABI, ATTESTATION_REPORT: REPORT_ID is
// at offset 0x140, 32 bytes, after HOST_DATA 0xC0 (32), ID_KEY_DIGEST 0xE0
// (48) and AUTHOR_KEY_DIGEST 0x110 (48), and before REPORT_ID_MA 0x160 (32)
// and REPORTED_TCB 0x180. (0x50 is REPORT_DATA, not REPORT_ID.)
func snpReportID(report []byte) string {
	id := report[0x140:0x160]
	if bytes.Equal(id, make([]byte, len(id))) {
		return ""
	}
	return hex.EncodeToString(id)
}

func inFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(strings.TrimSpace(x), v) {
			return true
		}
	}
	return false
}

// chipHolder is, for a miner hotel h, the admitted miner hotel other than h
// whose chip is chip, or nil. An operator hotel neither holds a chip nor is
// refused for one: several sealed operator guests on one machine are ours and
// each has its own slots (package comment). Caller holds b.mu.
func (b *broker) chipHolder(h *hotel, chip string, now time.Time) *hotel {
	if h.cfg.MinerHotkey == "" {
		return nil
	}
	for _, o := range b.hotelList() {
		if o != h && !o.leaving && o.cfg.MinerHotkey != "" && b.needsAttestation(o) && o.adm.chipFull == chip && !o.adm.attestedAt.IsZero() && b.admitted(o, now) {
			return o
		}
	}
	return nil
}

// noteAttestation records a check and returns the error that decides it: err,
// or errChipInUse for a pass on a chip another admitted hotel has. Caller
// holds b.mu.
func (b *broker) noteAttestation(h *hotel, res admission, err error, now time.Time) error {
	was := b.admitted(h, now)
	h.adm.checkedAt = now
	if err == nil {
		err = b.noteEscapeLaunch(h, res, now) // a retired fresh slot launch never passes again
	}
	if err == nil && res.chipFull != "" {
		if o := b.chipHolder(h, res.chipFull, now); o != nil {
			err = errChipInUse{other: o.cfg.ID, chip: res.chipID}
			// Keep what the check learned (chip, AMD result); only the pass is withheld.
			res.checkedAt, res.attestedAt, res.reason = now, time.Time{}, err.Error()
			h.adm = res
			if was || h.adm.reason != err.Error() {
				log.Printf("hotel %s refused: %v", h.cfg.ID, err)
			}
			return err
		}
	}
	var fe attestFetchErr
	switch {
	case err == nil:
		res.checkedAt, res.attestedAt = now, now
		h.adm = res
		if !was {
			log.Printf("hotel %s admitted: attestation passed (measurement %s...)", h.cfg.ID, res.measurement[:16])
		}
	case errors.As(err, &fe):
		h.adm.reason = err.Error() // an earlier pass stands until its TTL
	default:
		h.adm.attestedAt = time.Time{}
		if h.adm.reason != err.Error() || was {
			log.Printf("hotel %s refused: %v", h.cfg.ID, err)
		}
		h.adm.reason = err.Error()
	}
	return err
}

// syncAdmission runs the attestation step of the sync loop for h.
// Single-flight per hotel and bounded across hotels by admSem; never holds b.mu
// across remote attestation, signed-list, or AMD KDS calls.
func (b *broker) syncAdmission(ctx context.Context, h *hotel, healthOK bool) {
	b.mu.Lock()
	due := healthOK && !h.adm.running && b.attestDue(h, time.Now())
	if due {
		h.adm.running = true
	}
	b.mu.Unlock()
	if !due {
		return
	}
	select {
	case admSem <- struct{}{}:
		defer func() { <-admSem }()
	case <-ctx.Done():
		b.mu.Lock()
		h.adm.running = false
		b.mu.Unlock()
		return
	}
	gen := b.admGen.Load()
	res, err := b.checkAttestation(ctx, h)
	b.mu.Lock()
	// A reload changed the admission lists while this check ran with the
	// old ones, or the hotel sync loop was stopped: drop it; checkedAt was
	// cleared on reload, so the next tick checks again.
	if b.admGen.Load() == gen && ctx.Err() == nil {
		b.noteAttestation(h, res, err, time.Now())
	}
	h.adm.running = false
	b.mu.Unlock()
	b.saveEscapeSlotsIfDirty()
}

// snpBaselineProblem is the always-on report rule (Wave 3A, SEC-07): the
// report comes from VMPL 0 and the guest policy refuses a migration agent
// (MIGRATE_MA, bit 18). A guest at another VMPL, or one a migration agent may
// move, is not the sealed guest the measurement describes.
func snpBaselineProblem(report []byte) error {
	if len(report) < 0x34 {
		return errors.New("malformed attestation report")
	}
	if vmpl := binary.LittleEndian.Uint32(report[0x30:0x34]); vmpl != 0 {
		return fmt.Errorf("the report is from VMPL %d, not VMPL 0", vmpl)
	}
	if binary.LittleEndian.Uint64(report[0x08:0x10])&snpPolicyMigrateBit != 0 {
		return errors.New("guest policy allows a migration agent (MIGRATE_MA, bit 18)")
	}
	return nil
}
