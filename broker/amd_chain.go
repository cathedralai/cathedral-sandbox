// AMD chain check of a sealed hotel's attestation (admission.go).
//
// The broker does not verify the VCEK, ASK, ARK chain or the report
// signature itself. It runs the verifier this repository already ships,
// room-kit/verify_receipts.py, on the attestation document exactly as the
// hotel served it:
//
//	<command...> --attestation <file> --require-sealed --ark-sha256 <pin> [--ark-sha256 <pin>...] [--kds-cache <dir>]
//
// verify_receipts.py fetches ASK, ARK and the VCEK from AMD KDS (or its
// cache) for the report's product, checks the ARK against the pins, the ASK and VCEK signatures, the
// VCEK hwID and TCB against the report, and the report's ECDSA P-384
// signature. Its JSON verdict decides: PASS admits, FAIL refuses with its
// reason. A verifier that does not run or prints no verdict (KDS down, no
// Python) refuses too. The verifier runs only for a binding it has not
// passed, so an outage never takes out a hotel that already passed.
//
// Config:
//
//	"amd_verifier": {
//	  "command": ["python3", "/opt/room-kit/verify_receipts.py"],
//	  "ark_sha256": "<sha256 of the AMD ARK DER>",   required: the chain is pinned;
//	                                                 a list of pins admits any of them
//	  "kds_cache": "/var/lib/thin-broker/amd-kds",   optional
//	  "timeout_seconds": 120,                         optional
//	  "check_ark_crl": false                          optional (Wave 3A): also
//	                                                 check the AMD ARK CRL
//	}
//
// ark_sha256 is one pin (a string) or a list. Each AMD product has its own
// ARK, so a fleet of several products lists one pin per product. The
// verifier is run once with every pin (one --ark-sha256 each); it fetches
// the chain of the report's product and passes if that ARK is any pin. A
// FAIL is final: there is no retry with another pin. A verifier older than
// the repeatable flag keeps only the last pin, so a list fails closed there.
//
// ARK SHA-256 (DER) per product, from AMD KDS:
//
//	Milan  69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd
//	Genoa  4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1
//	Turin  1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a
//
// A miner hotel's fresh check (fresh_attest.go) runs the same verifier as
//
//	<command...> --fresh-report <file> --report-data-hex <hex> --ark-sha256 <pin>... [--kds-cache <dir>]
//
// on the POST /room/attest answer: REPORT_DATA must be the value sent, debug
// off, and the AMD chain must sign the report. One of the amdParallel slots
// is reserved for these checks (amdSlots).
//
// verify_receipts.py reads the Milan, Genoa and Turin TCB layouts (AB#938).
// The Genoa firmware floors (min_genoa_snp_spl, min_genoa_microcode_spl) have
// no Turin values: while one is set, checkGenoaTCBFloor refuses a Turin report.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type amdVerifierConfig struct {
	Command        []string `json:"command"`
	ARKSHA256      arkPins  `json:"ark_sha256"`
	KDSCache       string   `json:"kds_cache,omitempty"`
	TimeoutSeconds float64  `json:"timeout_seconds,omitempty"`
	// CheckARKCRL adds --check-ark-crl (Wave 3A): the verifier fetches the
	// AMD ARK-signed CRL for the report's product and refuses a revoked ASK
	// or a certificate outside its validity now. Off by default: it needs
	// KDS reachable on every chain check, and a CRL outage refuses.
	CheckARKCRL bool `json:"check_ark_crl,omitempty"`
}

const (
	defaultAMDTimeout = 2 * time.Minute
	amdParallel       = 4 // verifier processes at one time; many miners may join at once
)

var hex64RE = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// arkPins is ark_sha256: a single pin (a JSON string, the original form) or
// a list of pins.
type arkPins []string

func (p *arkPins) UnmarshalJSON(raw []byte) error {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		*p = arkPins{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return errors.New("ark_sha256 must be a string or a list of strings")
	}
	*p = many
	return nil
}

func (c *amdVerifierConfig) validate() error {
	if c == nil {
		return nil
	}
	if len(c.Command) == 0 || c.Command[0] == "" {
		return errors.New("command must name the verifier, e.g. [\"python3\", \"/opt/room-kit/verify_receipts.py\"]")
	}
	if len(c.ARKSHA256) == 0 {
		return errors.New("ark_sha256 must be the SHA-256 (64 hex) of the AMD ARK certificate: an unpinned chain proves nothing")
	}
	for _, pin := range c.ARKSHA256 {
		if !hex64RE.MatchString(pin) {
			return fmt.Errorf("ark_sha256 %q must be the SHA-256 (64 hex) of an AMD ARK certificate", pin)
		}
	}
	return nil
}

// amdSlots limits verifier processes across the broker. Joins and admission
// checks take only amdSlots; a fresh check of a miner hotel (fresh_attest.go)
// takes freshSlot first, or an amdSlots slot when one is free. So at most
// amdParallel verifiers run, and slow joins (a KDS fetch can hold a slot for
// 30 s) cannot starve the fresh checks that keep miner hotels placeable.
var (
	amdSlots  = make(chan struct{}, amdParallel-1)
	freshSlot = make(chan struct{}, 1)
)

// errVerifierBusy is a verifier run that got no slot before its deadline.
var errVerifierBusy = errors.New("AMD chain verifier is busy")

// verifierNoVerdict is a verifier run that printed no PASS or FAIL: it did
// not run, timed out, or crashed. Not an answer about the report.
type verifierNoVerdict struct{ error }

// verifyAMDChain runs the configured verifier on raw, the attestation
// document as served. It returns the verifier's "amd" result.
func (b *broker) verifyAMDChain(ctx context.Context, raw []byte) (map[string]any, error) {
	return b.runAMDVerifier(ctx, raw, []string{"--attestation", "", "--require-sealed"}, 1, amdSlotAcquire)
}

// amdSlotAcquire takes a join or admission verifier slot.
func amdSlotAcquire(ctx context.Context) (func(), error) {
	select {
	case amdSlots <- struct{}{}:
		return func() { <-amdSlots }, nil
	case <-ctx.Done():
		return nil, errVerifierBusy
	}
}

// freshSlotAcquire takes the reserved fresh slot or a shared one, whichever
// is free first, waiting at most wait.
func freshSlotAcquire(wait time.Duration) func(ctx context.Context) (func(), error) {
	return func(ctx context.Context) (func(), error) {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case freshSlot <- struct{}{}:
			return func() { <-freshSlot }, nil
		case amdSlots <- struct{}{}:
			return func() { <-amdSlots }, nil
		case <-t.C:
			return nil, errVerifierBusy
		case <-ctx.Done():
			return nil, errVerifierBusy
		}
	}
}

// runAMDVerifier writes raw to a temporary file and runs the verifier with
// mode, whose element fileAt is replaced by that file's path, then the ARK
// pins and the KDS cache.
func (b *broker) runAMDVerifier(ctx context.Context, raw []byte, mode []string, fileAt int, acquire func(context.Context) (func(), error)) (map[string]any, error) {
	c := b.cfg.AMDVerifier
	timeout := defaultAMDTimeout
	if c.TimeoutSeconds > 0 {
		timeout = time.Duration(c.TimeoutSeconds * float64(time.Second))
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	release, err := acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	f, err := os.CreateTemp(b.cfg.StateDir, "attestation-*.json")
	if err != nil {
		return nil, verifierNoVerdict{fmt.Errorf("AMD chain verifier: %v", err)}
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return nil, verifierNoVerdict{fmt.Errorf("AMD chain verifier: %v", err)}
	}
	f.Close()
	mode = append([]string{}, mode...)
	mode[fileAt] = f.Name()
	args := append(append([]string{}, c.Command[1:]...), mode...)
	for _, pin := range c.ARKSHA256 {
		args = append(args, "--ark-sha256", strings.ToLower(pin))
	}
	if c.KDSCache != "" {
		args = append(args, "--kds-cache", c.KDSCache)
	}
	if c.CheckARKCRL {
		args = append(args, "--check-ark-crl")
	}
	cmd := exec.CommandContext(ctx, c.Command[0], args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	var out struct {
		Verdict     string `json:"verdict"`
		Reason      string `json:"reason"`
		Attestation struct {
			AMD map[string]any `json:"amd"`
		} `json:"attestation"`
	}
	if json.Unmarshal(stdout.Bytes(), &out) != nil || (out.Verdict != "PASS" && out.Verdict != "FAIL") {
		return nil, verifierNoVerdict{fmt.Errorf("AMD chain verifier gave no verdict: %v %s", runErr, lastLine(stderr.String()))}
	}
	switch {
	case out.Verdict == "FAIL":
		return nil, fmt.Errorf("AMD chain: %s", out.Reason)
	case runErr != nil:
		return nil, fmt.Errorf("AMD chain verifier said PASS but exited with %v", runErr)
	case out.Attestation.AMD == nil:
		return nil, errors.New("AMD chain: the verifier did not check the chain")
	}
	return out.Attestation.AMD, nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// loadKDSCertChainFromCache reads {vcek, ask, ark} base64 DER certificates from
// the broker's AMD KDS cache directory for a given base64 SEV-SNP report.
// Used as an offline fallback when a target hotel's POST /room/attest returns
// cert_chain: null (no host auxblob).
func loadKDSCertChainFromCache(kdsCacheDir, reportB64 string) (map[string]string, error) {
	if strings.TrimSpace(kdsCacheDir) == "" {
		return nil, errors.New("amd_verifier.kds_cache is not configured")
	}
	report, err := base64.StdEncoding.DecodeString(reportB64)
	if err != nil || len(report) < snpReportMinLen {
		return nil, errors.New("malformed target SNP report for KDS cache lookup")
	}
	version := binary.LittleEndian.Uint32(report[0:4])
	if version < 3 {
		return nil, fmt.Errorf("SNP report version %d has no CPUID fields for KDS lookup", version)
	}
	fam, mod := report[0x188], report[0x189]
	var prod string
	switch {
	case fam == 0x19 && mod >= 0x10:
		prod = "Genoa"
	case fam == 0x19:
		prod = "Milan"
	case fam == 0x1A && mod <= 0x11:
		prod = "Turin"
	default:
		return nil, fmt.Errorf("unsupported CPUID family 0x%02x model 0x%02x", fam, mod)
	}
	chainPEM, err := os.ReadFile(filepath.Join(kdsCacheDir, prod+"-cert_chain.pem"))
	if err != nil {
		return nil, fmt.Errorf("read KDS cert_chain for %s: %w", prod, err)
	}
	var ders [][]byte
	rest := chainPEM
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			ders = append(ders, blk.Bytes)
		}
	}
	if len(ders) != 2 {
		return nil, fmt.Errorf("KDS cert_chain for %s has %d certs, want 2 (ASK, ARK)", prod, len(ders))
	}
	chipHex := hex.EncodeToString(report[0x1A0:0x1E0])
	tcbHex := hex.EncodeToString(report[0x180:0x188])
	vcekDER, err := os.ReadFile(filepath.Join(kdsCacheDir, fmt.Sprintf("vcek-%s-%s.der", chipHex[:16], tcbHex)))
	if err != nil {
		return nil, fmt.Errorf("read KDS VCEK for chip %s: %w", chipHex[:16], err)
	}
	return map[string]string{
		"vcek": base64.StdEncoding.EncodeToString(vcekDER),
		"ask":  base64.StdEncoding.EncodeToString(ders[0]),
		"ark":  base64.StdEncoding.EncodeToString(ders[1]),
	}, nil
}
