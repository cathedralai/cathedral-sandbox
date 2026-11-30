package vmassign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmidentity"
)

// Premade sealed VM slot proof (AB 1033): the two statements the front's
// receipt key signs, and the proof document that carries them.

const (
	SlotKeySchema              = "cathedral.vm.slot-key/v1"
	SlotKeyPurpose             = "cathedral vm slot key v1"
	AssignmentStatementSchema  = "cathedral.vm.assignment-statement/v1"
	AssignmentStatementPurpose = "cathedral vm assignment v1"
	SlotProofSchema            = "cathedral.vm.slot-proof/v1"
	SlotProofMax               = 32768
	// SlotProofDepth is how deep objects may nest, the proof itself counting as 1. The front's
	// binding carries nested objects, so 3 is not enough. The Python reference uses the same bound.
	SlotProofDepth = 6
)

var slotIDRE = regexp.MustCompile(`^slot-[0-9a-f]{12}$`)

var (
	slotKeyFields = []string{
		"assignment_public_key", "binding_sha256", "hotel", "purpose", "schema", "slot_id",
	}
	assignmentStatementFields = []string{
		"assignment_sha256", "binding_sha256", "hotel", "identity_sha256", "purpose", "schema", "slot_id",
	}
)

// SlotProof is a verified slot proof: the slot, its hotel, the binding it is
// sealed to, and the key set the assignment installs.
type SlotProof struct {
	SlotID            string
	Hotel             string
	BindingSHA256     string
	AssignmentSHA256  string
	AuthorizedKeysB64 string
}

// exactFields reports whether obj has exactly the named fields.
func exactFields(obj map[string]any, names ...string) bool {
	if len(obj) != len(names) {
		return false
	}
	for _, name := range names {
		if _, ok := obj[name]; !ok {
			return false
		}
	}
	return true
}

// checkStatement verifies one receipt-signed statement and returns its fields
// without signature_b64: exactly the bytes the receipt key signed.
func checkStatement(signed vmidentity.Object, fields []string, schema, purpose, bindingHex, hotel string, receiptPublic ed25519.PublicKey) (vmidentity.Object, error) {
	fail := func(msg string) (vmidentity.Object, error) { return nil, errors.New("slot proof: " + msg) }
	names := make([]string, 0, len(fields)+1)
	names = append(names, fields...)
	names = append(names, "signature_b64")
	if !exactFields(signed, names...) {
		return fail("statement field set mismatch")
	}
	if value, _ := vmidentity.String(signed, "schema"); value != schema {
		return fail("statement schema mismatch")
	}
	if value, ok := vmidentity.String(signed, "purpose"); !ok || value != purpose {
		return fail("statement purpose mismatch")
	}
	if value, ok := vmidentity.String(signed, "binding_sha256"); !ok || value != bindingHex {
		return fail("statement binding_sha256 mismatch")
	}
	// The conversion must succeed: a non-string hotel reads as "" and would equal an empty binding hotel.
	if value, ok := vmidentity.String(signed, "hotel"); !ok || value != hotel {
		return fail("statement hotel mismatch")
	}
	slotID, ok := vmidentity.String(signed, "slot_id")
	if !ok || !slotIDRE.MatchString(slotID) {
		return fail("statement slot_id malformed")
	}
	message := make(vmidentity.Object, len(signed)-1)
	for key, value := range signed {
		if key == "signature_b64" {
			continue
		}
		message[key] = value
	}
	messageRaw, err := vmidentity.Canonical(message)
	if err != nil {
		return fail("statement not canonical")
	}
	signatureB64, ok := vmidentity.String(signed, "signature_b64")
	if !ok {
		return fail("statement signature_b64 invalid")
	}
	signature, err := decodeB64(signatureB64)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return fail("statement signature_b64 invalid")
	}
	if !ed25519.Verify(receiptPublic, messageRaw, signature) {
		return fail("statement signature invalid")
	}
	return message, nil
}

// VerifySlotProof is the guest's rule for a premade slot proof. Every check
// must pass. identityRaw must be the bytes the measured cmdline names; that
// check is the caller's (vmidentity.Check today).
func VerifySlotProof(proofRaw, identityRaw []byte) (SlotProof, error) {
	fail := func(msg string) (SlotProof, error) { return SlotProof{}, errors.New("slot proof: " + msg) }
	if len(proofRaw) > SlotProofMax {
		return fail("slot proof too large")
	}
	obj, err := vmidentity.ParseCanonical(proofRaw, SlotProofDepth)
	if err != nil {
		return fail("slot proof is not canonical JSON")
	}
	if !exactFields(obj,
		"assignment_b64", "assignment_signature_b64", "assignment_statement",
		"attestation", "schema", "slot_key_statement",
	) {
		return fail("slot proof field set mismatch")
	}
	if schema, _ := vmidentity.String(obj, "schema"); schema != SlotProofSchema {
		return fail("slot proof schema mismatch")
	}
	attestation, ok := obj["attestation"].(vmidentity.Object)
	if !ok || !exactFields(attestation, "binding", "binding_sha256", "report_b64") {
		return fail("attestation field set mismatch")
	}
	binding, ok := attestation["binding"].(vmidentity.Object)
	if !ok {
		return fail("binding must name a hotel")
	}
	hotel, ok := vmidentity.String(binding, "hotel")
	if !ok {
		return fail("binding must name a hotel")
	}
	receiptB64, ok := vmidentity.String(binding, "receipt_key_ed25519_b64")
	if !ok {
		return fail("binding must carry receipt_key_ed25519_b64")
	}
	receiptPublic, err := decodeB64(receiptB64)
	if err != nil {
		return fail("receipt_key_ed25519_b64 invalid")
	}
	if len(receiptPublic) != 32 {
		return fail("receipt key must be 32 bytes")
	}
	bindingRaw, err := vmidentity.Canonical(binding)
	if err != nil {
		return fail("binding not canonical")
	}
	bindingSum := sha256.Sum256(bindingRaw)
	bindingHex := hex.EncodeToString(bindingSum[:])
	if attestation["binding_sha256"] != bindingHex {
		return fail("attestation binding_sha256 mismatch")
	}
	reportB64, ok := vmidentity.String(attestation, "report_b64")
	if !ok {
		return fail("report_b64 invalid")
	}
	report, err := decodeB64(reportB64)
	if err != nil {
		return fail("report_b64 invalid")
	}
	if len(report) != ReportBytes {
		return fail("report length wrong")
	}
	digest, err := hex.DecodeString(bindingHex)
	if err != nil {
		return fail("binding digest invalid")
	}
	want := append(digest, make([]byte, 32)...)
	if !bytes.Equal(report[reportDataOffset:reportDataOffset+64], want) {
		return fail("report REPORT_DATA mismatch")
	}
	id, err := vmidentity.ParseV2(identityRaw)
	if err != nil {
		return SlotProof{}, err
	}
	slotSigned, ok := obj["slot_key_statement"].(vmidentity.Object)
	if !ok {
		return fail("statement must be a JSON object")
	}
	slotFields, err := checkStatement(slotSigned, slotKeyFields, SlotKeySchema, SlotKeyPurpose, bindingHex, hotel, receiptPublic)
	if err != nil {
		return SlotProof{}, err
	}
	assignmentSigned, ok := obj["assignment_statement"].(vmidentity.Object)
	if !ok {
		return fail("statement must be a JSON object")
	}
	assignmentFields, err := checkStatement(assignmentSigned, assignmentStatementFields, AssignmentStatementSchema, AssignmentStatementPurpose, bindingHex, hotel, receiptPublic)
	if err != nil {
		return SlotProof{}, err
	}
	if slotFields["slot_id"] != assignmentFields["slot_id"] {
		return fail("slot_id mismatch between statements")
	}
	slotKeyHex, ok := vmidentity.String(slotFields, "assignment_public_key")
	if !ok || !hex64RE.MatchString(slotKeyHex) {
		return fail("assignment_public_key invalid")
	}
	slotPublic, _ := hex.DecodeString(slotKeyHex)
	if !bytes.Equal(slotPublic, id.AssignmentPublicKey) {
		return fail("assignment_public_key mismatch with identity")
	}
	if bytes.Equal(slotPublic, receiptPublic) {
		return fail("receipt key and slot key must differ")
	}
	assignmentB64, ok := vmidentity.String(obj, "assignment_b64")
	if !ok {
		return fail("assignment_b64 invalid")
	}
	assignmentRaw, err := decodeB64(assignmentB64)
	if err != nil {
		return fail("assignment_b64 invalid")
	}
	assignmentSignatureB64, ok := vmidentity.String(obj, "assignment_signature_b64")
	if !ok {
		return fail("assignment_signature_b64 invalid")
	}
	assignmentSignature, err := decodeB64(assignmentSignatureB64)
	if err != nil {
		return fail("assignment_signature_b64 invalid")
	}
	assignment, err := VerifyAssignment(identityRaw, assignmentRaw, assignmentSignature)
	if err != nil {
		return SlotProof{}, err
	}
	if assignmentFields["assignment_sha256"] != assignment.SHA256Hex() {
		return fail("assignment_sha256 mismatch")
	}
	if assignmentFields["identity_sha256"] != id.SHA256Hex() {
		return fail("identity_sha256 mismatch")
	}
	slotID, _ := vmidentity.String(slotFields, "slot_id")
	return SlotProof{
		SlotID:            slotID,
		Hotel:             hotel,
		BindingSHA256:     bindingHex,
		AssignmentSHA256:  assignment.SHA256Hex(),
		AuthorizedKeysB64: base64.StdEncoding.EncodeToString(assignment.AuthorizedKeys),
	}, nil
}
