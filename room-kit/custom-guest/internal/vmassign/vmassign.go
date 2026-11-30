// Package vmassign is the Go reference for the premade sealed VM layouts
// (AB 1033): identity v2, the signed assignment, the mailbox assign and
// assign-ack bodies, and the ack and live attest v2 REPORT_DATA. It must agree
// byte for byte with scripts/make_vm_identity_v2_vectors.py, whose docstring
// states each layout; tests/fixtures/vm_identity_v2.json holds the shared
// vectors.
//
// NO BINARY IMPORTS THIS PACKAGE YET. The VM init and the guest tools still
// accept identity v1 only (vmidentity.Parse), and a test here pins that. The
// guest service that uses it is a later change.
//
// The rule the layouts carry: a VM's disk key comes from the chip key for
// (policy, measurement) mixed with HOST_DATA in software, so root in any guest
// of one measurement can derive every disk key of that measurement. A v2
// identity is inside the measurement and names one Ed25519 public key in one
// role: verifying the assignment. A guest installs login keys only through
// VerifyAssignment. It never takes keys from any unsigned source, and the
// assignment key itself is never a login key.
package vmassign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmidentity"
)

const (
	IdentitySchemaV2 = "cathedral.vm.identity/v2"
	// HostDataDomainV2 keeps a v2 launch from reading as a v1 one, whatever the identity bytes.
	HostDataDomainV2 = "cathedral-vm-v2\x00"

	AssignmentSchema = "cathedral.vm.assignment/v1"
	// AssignmentDomain is in front of the assignment bytes the key signs.
	AssignmentDomain  = "cathedral.vm.assignment/v1\x00"
	AuthorizedKeysMax = 8192

	// Mailbox slots (the frame is vmmailbox's: magic, kind, length, sha256).
	AssignOffset  = 192 << 10
	AckOffset     = 256 << 10
	KindAssign    = 4
	KindAck       = 5
	AssignSchema  = "cathedral.vm.assign/v1"
	AckSchema     = "cathedral.vm.assign-ack/v1"
	AssignBodyMax = 16384
	AckBodyMax    = 4096

	AckDomain      = "cathedral-vm-assign-ack/v1\x00"
	ReportDomainV2 = "cathedral-vm-report/v2\x00"
	ReportBytes    = 1184
	// NoAssignmentSHA256 is what a refused ack carries when the guest holds no valid assignment.
	NoAssignmentSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"

	reportDataOffset = 0x50
	fileMax          = 64 << 30 // vmidentity's bound on base_root_data_bytes
)

// State is the ack's state. Its byte, not its text, is in the REPORT_DATA commitment.
type State string

const (
	StateInstalled State = "installed"
	StateRefused   State = "refused"
)

// Byte is the state's byte in the commitment: 0x01 installed, 0x02 refused.
func (s State) Byte() (byte, bool) {
	switch s {
	case StateInstalled:
		return 0x01, true
	case StateRefused:
		return 0x02, true
	}
	return 0, false
}

var (
	vmIDRE  = regexp.MustCompile(`^vm-[0-9a-f]{12}$`)
	hex32RE = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex64RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

	ed25519BlobPrefix = []byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")
	mailboxMagic      = [8]byte{'C', 'V', 'M', 'M', 'B', 'X', '1', 0}
)

// ---- identity v2 ----

// IdentityV2 is a parsed v2 vm-identity.json. Raw keeps the exact bytes.
type IdentityV2 struct {
	Raw                 []byte
	VMID                string
	SaltHex             string
	AssignmentPublicKey ed25519.PublicKey
	BaseRootVerity      string
	BaseRootDataBytes   int64
}

func (id IdentityV2) SHA256() [32]byte { return sha256.Sum256(id.Raw) }

func (id IdentityV2) SHA256Hex() string {
	h := id.SHA256()
	return hex.EncodeToString(h[:])
}

// HostData is sha256("cathedral-vm-v2\0" || sha256(vm-identity.json)).
func (id IdentityV2) HostData() [32]byte {
	h := id.SHA256()
	return sha256.Sum256(append([]byte(HostDataDomainV2), h[:]...))
}

// ParseIdentityV2 accepts exactly a v2 identity. A v1 document, or v1 and v2
// fields mixed, is refused: there is no ssh_public_key in v2. Depth 1 admits
// no nested object; vm_measure.parse_identity_v2 refuses nesting past
// NESTING_MAX and then any field that is not a string or an integer, so both
// accept the same documents.
func ParseIdentityV2(raw []byte) (IdentityV2, error) {
	fail := func(msg string) (IdentityV2, error) { return IdentityV2{}, errors.New("identity: " + msg) }
	if len(raw) == 0 || len(raw) > vmidentity.DocMax {
		return fail("must be 1 to 16384 bytes")
	}
	doc, err := vmidentity.ParseCanonical(raw, 1)
	if err != nil {
		return fail("not canonical JSON")
	}
	if !vmidentity.Fields(doc, "version", "schema", "vm_id", "salt_hex", "assignment_public_key", "base_root_verity", "base_root_data_bytes") {
		return fail("missing or unknown field")
	}
	version, ok := vmidentity.Int(doc, "version")
	schema, _ := vmidentity.String(doc, "schema")
	if !ok || version != 2 || schema != IdentitySchemaV2 {
		return fail("unsupported version or schema")
	}
	id := IdentityV2{Raw: bytes.Clone(raw)}
	if id.VMID, ok = vmidentity.String(doc, "vm_id"); !ok || !vmIDRE.MatchString(id.VMID) {
		return fail("vm_id invalid")
	}
	if id.SaltHex, ok = vmidentity.String(doc, "salt_hex"); !ok || !hex32RE.MatchString(id.SaltHex) {
		return fail("salt_hex invalid")
	}
	// 32 raw bytes as lowercase hex: not an OpenSSH key line, so nothing reads it as a login key.
	key, ok := vmidentity.String(doc, "assignment_public_key")
	if !ok || !hex64RE.MatchString(key) {
		return fail("assignment_public_key invalid")
	}
	public, _ := hex.DecodeString(key)
	id.AssignmentPublicKey = ed25519.PublicKey(public)
	if id.BaseRootVerity, ok = vmidentity.String(doc, "base_root_verity"); !ok || !hex64RE.MatchString(id.BaseRootVerity) {
		return fail("base_root_verity invalid")
	}
	id.BaseRootDataBytes, ok = vmidentity.Int(doc, "base_root_data_bytes")
	if !ok || id.BaseRootDataBytes < 4096 || id.BaseRootDataBytes > fileMax || id.BaseRootDataBytes%4096 != 0 {
		return fail("base_root_data_bytes invalid")
	}
	return id, nil
}

// CheckIdentityV2 is vmidentity.Check for a v2 identity: the bytes must be the
// ones the measured cmdline names. v2 keeps the v1 cmdline byte for byte, so
// vmidentity's cmdline rule applies unchanged. It lives here, not in
// vmidentity, because the VM init links vmidentity and its sha256 is pinned in
// room-kit/vm/vm_initrd_closure.json: any v2 code there changes that binary.
func CheckIdentityV2(identityRaw []byte, procCmdline string) (IdentityV2, error) {
	id, err := ParseIdentityV2(identityRaw)
	if err != nil {
		return IdentityV2{}, err
	}
	named, err := vmidentity.IdentityFromProcCmdline(procCmdline)
	if err != nil {
		return IdentityV2{}, err
	}
	if id.SHA256Hex() != named {
		return IdentityV2{}, errors.New("identity sha256 differs from cathedral.vm")
	}
	return id, nil
}

// ---- authorized_keys ----

// CheckAuthorizedKeys accepts the one canonical file for a key set: 1 to 8192
// bytes, every line "type base64\n" that vmidentity.CheckSSHKey accepts (no
// comment, no options), lines strictly increasing by byte order.
func CheckAuthorizedKeys(raw []byte) ([]string, error) {
	bad := errors.New("authorized_keys: not the canonical key file")
	if len(raw) == 0 || len(raw) > AuthorizedKeysMax || raw[len(raw)-1] != '\n' {
		return nil, bad
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	previous := ""
	for _, line := range lines {
		if vmidentity.CheckSSHKey(line) != nil || line <= previous {
			return nil, bad
		}
		previous = line
	}
	return lines, nil
}

// ---- assignment ----

// Assignment is a parsed canonical assignment. AuthorizedKeys is the exact
// file to install.
type Assignment struct {
	Raw            []byte
	ID             string
	VMID           string
	IdentitySHA256 string
	AuthorizedKeys []byte
}

// SHA256Hex is sha256 of the assignment bytes (no domain): the value the ack,
// the live attest and the verifier name.
func (a Assignment) SHA256Hex() string {
	h := sha256.Sum256(a.Raw)
	return hex.EncodeToString(h[:])
}

// ParseAssignment checks the shape only. VerifyAssignment decides trust.
func ParseAssignment(raw []byte) (Assignment, error) {
	fail := func(msg string) (Assignment, error) { return Assignment{}, errors.New("assignment: " + msg) }
	if len(raw) == 0 || len(raw) > vmidentity.DocMax {
		return fail("must be 1 to 16384 bytes")
	}
	doc, err := vmidentity.ParseCanonical(raw, 1)
	if err != nil {
		return fail("not canonical JSON")
	}
	if !vmidentity.Fields(doc, "assignment_id", "authorized_keys_b64", "identity_sha256", "schema", "vm_id") {
		return fail("missing or unknown field")
	}
	if schema, _ := vmidentity.String(doc, "schema"); schema != AssignmentSchema {
		return fail("unsupported schema")
	}
	a := Assignment{Raw: bytes.Clone(raw)}
	var ok bool
	if a.ID, ok = vmidentity.String(doc, "assignment_id"); !ok || !hex32RE.MatchString(a.ID) {
		return fail("assignment_id invalid")
	}
	if a.IdentitySHA256, ok = vmidentity.String(doc, "identity_sha256"); !ok || !hex64RE.MatchString(a.IdentitySHA256) {
		return fail("identity_sha256 invalid")
	}
	if a.VMID, ok = vmidentity.String(doc, "vm_id"); !ok || !vmIDRE.MatchString(a.VMID) {
		return fail("vm_id invalid")
	}
	keys, _ := vmidentity.String(doc, "authorized_keys_b64")
	if a.AuthorizedKeys, err = decodeB64(keys); err != nil {
		return fail("authorized_keys_b64 invalid")
	}
	if _, err := CheckAuthorizedKeys(a.AuthorizedKeys); err != nil {
		return fail(err.Error())
	}
	return a, nil
}

// AssignmentDocument is the canonical assignment for an identity and a
// canonical key file. The signer builds it; the guest only parses.
func AssignmentDocument(id IdentityV2, assignmentID string, keys []byte) ([]byte, error) {
	raw, err := vmidentity.Canonical(vmidentity.Object{
		"assignment_id": assignmentID, "authorized_keys_b64": base64.StdEncoding.EncodeToString(keys),
		"identity_sha256": id.SHA256Hex(), "schema": AssignmentSchema, "vm_id": id.VMID,
	})
	if err != nil {
		return nil, err
	}
	if _, err := ParseAssignment(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// AssignmentMessage is the bytes the assignment key signs.
func AssignmentMessage(assignmentRaw []byte) []byte {
	return append([]byte(AssignmentDomain), assignmentRaw...)
}

// VerifyAssignment is the guest's rule: these keys may log in to this
// identity. Every check must pass. identityRaw must be the bytes the measured
// cmdline names; that check is the caller's (CheckIdentityV2).
func VerifyAssignment(identityRaw, assignmentRaw, signature []byte) (Assignment, error) {
	fail := func(msg string) (Assignment, error) { return Assignment{}, errors.New("assignment: " + msg) }
	id, err := ParseIdentityV2(identityRaw)
	if err != nil {
		return Assignment{}, err
	}
	a, err := ParseAssignment(assignmentRaw)
	if err != nil {
		return Assignment{}, err
	}
	if a.VMID != id.VMID {
		return fail("names another VM")
	}
	if a.IdentitySHA256 != id.SHA256Hex() {
		return fail("names another identity")
	}
	lines, _ := CheckAuthorizedKeys(a.AuthorizedKeys)
	for _, line := range lines {
		// One key, one role: the assignment key never logs in, as any key type.
		blob, err := base64.StdEncoding.DecodeString(strings.SplitN(line, " ", 2)[1])
		if err != nil || bytes.Contains(blob, id.AssignmentPublicKey) {
			return fail("the assignment key is in authorized_keys")
		}
	}
	if len(signature) != ed25519.SignatureSize || !ed25519.Verify(id.AssignmentPublicKey, AssignmentMessage(assignmentRaw), signature) {
		return fail("the identity's assignment key did not sign it")
	}
	return a, nil
}

// ---- mailbox bodies ----

// RecordHeader is the 45 bytes in front of a body in its mailbox slot.
func RecordHeader(kind byte, body []byte) []byte {
	head := make([]byte, 45)
	copy(head, mailboxMagic[:])
	head[8] = kind
	binary.BigEndian.PutUint32(head[9:13], uint32(len(body)))
	sum := sha256.Sum256(body)
	copy(head[13:], sum[:])
	return head
}

// AssignBody is the assign record's body for a signed assignment.
func AssignBody(assignmentRaw, signature []byte) ([]byte, error) {
	body, err := vmidentity.Canonical(vmidentity.Object{
		"assignment_b64": base64.StdEncoding.EncodeToString(assignmentRaw), "schema": AssignSchema,
		"signature_b64": base64.StdEncoding.EncodeToString(signature),
	})
	if err != nil {
		return nil, err
	}
	if _, _, err := ParseAssignBody(body); err != nil {
		return nil, err
	}
	return body, nil
}

// ParseAssignBody returns the assignment bytes and the signature of an assign
// record body. Shape only: the host wrote it, so VerifyAssignment decides.
func ParseAssignBody(body []byte) (assignmentRaw, signature []byte, err error) {
	bad := errors.New("assign: invalid body")
	if len(body) == 0 || len(body) > AssignBodyMax {
		return nil, nil, bad
	}
	doc, err := vmidentity.ParseCanonical(body, 1)
	if err != nil || !vmidentity.Fields(doc, "assignment_b64", "schema", "signature_b64") {
		return nil, nil, bad
	}
	if schema, _ := vmidentity.String(doc, "schema"); schema != AssignSchema {
		return nil, nil, bad
	}
	assignment, _ := vmidentity.String(doc, "assignment_b64")
	sig, _ := vmidentity.String(doc, "signature_b64")
	if assignmentRaw, err = decodeB64(assignment); err != nil {
		return nil, nil, bad
	}
	if signature, err = decodeB64(sig); err != nil || len(signature) != ed25519.SignatureSize {
		return nil, nil, bad
	}
	if _, err := ParseAssignment(assignmentRaw); err != nil {
		return nil, nil, bad
	}
	return assignmentRaw, signature, nil
}

// HostKeySHA256 is sha256 of the VM's ssh-ed25519 host key wire blob, as hex.
func HostKeySHA256(blob []byte) (string, error) {
	if len(blob) != len(ed25519BlobPrefix)+32 || !bytes.HasPrefix(blob, ed25519BlobPrefix) {
		return "", errors.New("host key must be a wire-format Ed25519 blob")
	}
	h := sha256.Sum256(blob)
	return hex.EncodeToString(h[:]), nil
}

// AckReportData is sha512("cathedral-vm-assign-ack/v1\0" || state byte ||
// assignment sha256 (32 raw) || sha256(host key blob) (32 raw)).
func AckReportData(state State, assignmentSHA256Hex, hostKeySHA256Hex string) ([64]byte, error) {
	b, ok := state.Byte()
	if !ok || !hex64RE.MatchString(assignmentSHA256Hex) || !hex64RE.MatchString(hostKeySHA256Hex) {
		return [64]byte{}, errors.New("ack: invalid state or digest")
	}
	assignment, _ := hex.DecodeString(assignmentSHA256Hex)
	hostKey, _ := hex.DecodeString(hostKeySHA256Hex)
	input := append([]byte(AckDomain), b)
	input = append(input, assignment...)
	return sha512.Sum512(append(input, hostKey...)), nil
}

// LiveReportDataV2 is sha512("cathedral-vm-report/v2\0" || challenge ||
// sha256(host key blob) || assignment sha256 (32 raw)).
func LiveReportDataV2(challenge [32]byte, hostKeyBlob []byte, assignmentSHA256Hex string) ([64]byte, error) {
	hostKeyHex, err := HostKeySHA256(hostKeyBlob)
	if err != nil {
		return [64]byte{}, err
	}
	if !hex64RE.MatchString(assignmentSHA256Hex) {
		return [64]byte{}, errors.New("assignment sha256 invalid")
	}
	hostKey, _ := hex.DecodeString(hostKeyHex)
	assignment, _ := hex.DecodeString(assignmentSHA256Hex)
	input := append([]byte(ReportDomainV2), challenge[:]...)
	input = append(input, hostKey...)
	return sha512.Sum512(append(input, assignment...)), nil
}

// Ack is a parsed assign-ack body.
type Ack struct {
	State            State
	AssignmentSHA256 string
	HostKeySHA256    string
	Report           []byte
}

// AckBody is the ack record's body. report must already carry AckReportData.
func AckBody(state State, assignmentSHA256Hex, hostKeySHA256Hex string, report []byte) ([]byte, error) {
	body, err := vmidentity.Canonical(vmidentity.Object{
		"assignment_sha256": assignmentSHA256Hex, "host_key_sha256": hostKeySHA256Hex,
		"report": base64.StdEncoding.EncodeToString(report), "schema": AckSchema, "state": string(state),
	})
	if err != nil {
		return nil, err
	}
	if _, err := ParseAckBody(body); err != nil {
		return nil, err
	}
	return body, nil
}

// ParseAckBody accepts an ack whose report commits to its own state,
// assignment and host key, so a changed state no longer matches its report.
// It is the layout check only: it does not verify the report's AMD signature,
// measurement, HOST_DATA or REPORT_ID. The verifier does.
func ParseAckBody(body []byte) (Ack, error) {
	bad := errors.New("ack: invalid body")
	if len(body) == 0 || len(body) > AckBodyMax {
		return Ack{}, bad
	}
	doc, err := vmidentity.ParseCanonical(body, 1)
	if err != nil || !vmidentity.Fields(doc, "assignment_sha256", "host_key_sha256", "report", "schema", "state") {
		return Ack{}, bad
	}
	if schema, _ := vmidentity.String(doc, "schema"); schema != AckSchema {
		return Ack{}, bad
	}
	state, _ := vmidentity.String(doc, "state")
	ack := Ack{State: State(state)}
	ack.AssignmentSHA256, _ = vmidentity.String(doc, "assignment_sha256")
	ack.HostKeySHA256, _ = vmidentity.String(doc, "host_key_sha256")
	report, _ := vmidentity.String(doc, "report")
	if ack.Report, err = decodeB64(report); err != nil || len(ack.Report) != ReportBytes {
		return Ack{}, bad
	}
	want, err := AckReportData(ack.State, ack.AssignmentSHA256, ack.HostKeySHA256)
	if err != nil || !bytes.Equal(ack.Report[reportDataOffset:reportDataOffset+64], want[:]) {
		return Ack{}, errors.New("ack: the report does not commit to this state, assignment and host key")
	}
	if ack.State == StateInstalled && ack.AssignmentSHA256 == NoAssignmentSHA256 {
		return Ack{}, errors.New("ack: installed must name an assignment")
	}
	return ack, nil
}

// CheckAckInstalled accepts only an ack that says installed, for this
// assignment, on this host key.
func CheckAckInstalled(body []byte, assignmentSHA256Hex string, hostKeyBlob []byte) (Ack, error) {
	ack, err := ParseAckBody(body)
	if err != nil {
		return Ack{}, err
	}
	hostKey, err := HostKeySHA256(hostKeyBlob)
	if err != nil {
		return Ack{}, err
	}
	if ack.State != StateInstalled || ack.AssignmentSHA256 != assignmentSHA256Hex || ack.HostKeySHA256 != hostKey {
		return Ack{}, errors.New("ack: not installed for this assignment on this host key")
	}
	return ack, nil
}

// decodeB64 accepts padded standard base64 in its one canonical spelling.
func decodeB64(text string) ([]byte, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != text {
		return nil, errors.New("not canonical base64")
	}
	return raw, nil
}
