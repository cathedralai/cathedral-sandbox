package vmassign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmidentity"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmmailbox"
)

type slotConstants struct {
	Offset  int    `json:"offset"`
	Kind    int    `json:"kind"`
	Schema  string `json:"schema"`
	BodyMax int    `json:"body_max"`
}

type vectors struct {
	TestKeys map[string]struct {
		SeedLabel    string `json:"seed_label"`
		SeedHex      string `json:"seed_hex"`
		PublicKeyHex string `json:"public_key_hex"`
	} `json:"test_keys"`
	Constants struct {
		IdentitySchema      string        `json:"identity_schema"`
		HostDataDomainHex   string        `json:"host_data_domain_hex"`
		CmdlineTemplate     string        `json:"cmdline_template"`
		AssignmentSchema    string        `json:"assignment_schema"`
		AssignmentDomainHex string        `json:"assignment_domain_hex"`
		AuthorizedKeysMax   int           `json:"authorized_keys_max"`
		MailboxMagicHex     string        `json:"mailbox_magic_hex"`
		Assign              slotConstants `json:"assign"`
		Ack                 struct {
			slotConstants
			DomainHex          string         `json:"domain_hex"`
			StateBytes         map[string]int `json:"state_bytes"`
			NoAssignmentSHA256 string         `json:"no_assignment_sha256"`
		} `json:"ack"`
		LiveReportDomainHex string `json:"live_report_domain_hex"`
		ReportBytes         int    `json:"report_bytes"`
		ReportDataOffset    int    `json:"report_data_offset"`
	} `json:"constants"`
	Identities map[string]struct {
		VMID                string `json:"vm_id"`
		SaltHex             string `json:"salt_hex"`
		AssignmentKey       string `json:"assignment_key"`
		AssignmentPublicKey string `json:"assignment_public_key"`
		IdentityUTF8        string `json:"identity_utf8"`
		IdentitySHA256      string `json:"identity_sha256"`
		HostDataHex         string `json:"host_data_hex"`
		Cmdline             string `json:"cmdline"`
	} `json:"identities"`
	Assignments map[string]struct {
		Identity              string `json:"identity"`
		AssignmentID          string `json:"assignment_id"`
		AuthorizedKeysUTF8    string `json:"authorized_keys_utf8"`
		AssignmentUTF8        string `json:"assignment_utf8"`
		AssignmentSHA256      string `json:"assignment_sha256"`
		SignedMessageHex      string `json:"signed_message_hex"`
		SignatureHex          string `json:"signature_hex"`
		AssignBodyUTF8        string `json:"assign_body_utf8"`
		AssignRecordHeaderHex string `json:"assign_record_header_hex"`
	} `json:"assignments"`
	Acks map[string]struct {
		State              string `json:"state"`
		StateByte          int    `json:"state_byte"`
		AssignmentSHA256   string `json:"assignment_sha256"`
		HostKeyBlobHex     string `json:"host_key_blob_hex"`
		HostKeySHA256      string `json:"host_key_sha256"`
		ReportDataHex      string `json:"report_data_hex"`
		AckBodyUTF8        string `json:"ack_body_utf8"`
		AckRecordHeaderHex string `json:"ack_record_header_hex"`
	} `json:"acks"`
	LiveAttest []struct {
		ChallengeHex     string `json:"challenge_hex"`
		HostKeyBlobHex   string `json:"host_key_blob_hex"`
		AssignmentSHA256 string `json:"assignment_sha256"`
		ReportDataHex    string `json:"report_data_hex"`
	} `json:"live_attest"`
	Refused struct {
		Identities []struct {
			Name         string `json:"name"`
			IdentityUTF8 string `json:"identity_utf8"`
		} `json:"identities"`
		Assignments []struct {
			Name           string `json:"name"`
			IdentityUTF8   string `json:"identity_utf8"`
			AssignmentUTF8 string `json:"assignment_utf8"`
			SignatureHex   string `json:"signature_hex"`
			SignatureValid bool   `json:"signature_valid"`
		} `json:"assignments"`
		AssignBodies []struct {
			Name           string `json:"name"`
			AssignBodyUTF8 string `json:"assign_body_utf8"`
		} `json:"assign_bodies"`
		Acks []struct {
			Name        string `json:"name"`
			AckBodyUTF8 string `json:"ack_body_utf8"`
		} `json:"acks"`
		AckChecks []struct {
			Name             string `json:"name"`
			AckBodyUTF8      string `json:"ack_body_utf8"`
			AssignmentSHA256 string `json:"assignment_sha256"`
			HostKeyBlobHex   string `json:"host_key_blob_hex"`
		} `json:"ack_checks"`
	} `json:"refused"`
}

func load(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("../../../../tests/fixtures/vm_identity_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	r := v.Refused
	if len(v.Identities) < 2 || len(v.Assignments) < 2 || len(v.Acks) < 3 || len(v.LiveAttest) < 2 ||
		len(r.Identities) < 10 || len(r.Assignments) < 20 || len(r.AssignBodies) < 5 || len(r.Acks) < 8 || len(r.AckChecks) < 4 {
		t.Fatal("fixture lost vectors")
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestConstantsEqualTheVectors(t *testing.T) {
	c := load(t).Constants
	if c.IdentitySchema != vmidentity.SchemaV2 || c.HostDataDomainHex != hex.EncodeToString([]byte(vmidentity.HostDataDomainV2)) ||
		c.AssignmentSchema != AssignmentSchema || c.AssignmentDomainHex != hex.EncodeToString([]byte(AssignmentDomain)) ||
		c.AuthorizedKeysMax != AuthorizedKeysMax || c.MailboxMagicHex != hex.EncodeToString(mailboxMagic[:]) ||
		c.LiveReportDomainHex != hex.EncodeToString([]byte(ReportDomainV2)) || c.ReportBytes != ReportBytes ||
		c.ReportDataOffset != reportDataOffset {
		t.Fatal("identity, assignment or report constants differ from the vectors")
	}
	if c.Assign != (slotConstants{AssignOffset, KindAssign, AssignSchema, AssignBodyMax}) ||
		c.Ack.slotConstants != (slotConstants{AckOffset, KindAck, AckSchema, AckBodyMax}) ||
		c.Ack.DomainHex != hex.EncodeToString([]byte(AckDomain)) || c.Ack.NoAssignmentSHA256 != NoAssignmentSHA256 {
		t.Fatal("mailbox constants differ from the vectors")
	}
	for name, want := range c.Ack.StateBytes {
		if got, ok := State(name).Byte(); !ok || int(got) != want {
			t.Fatalf("state %s: byte differs", name)
		}
	}
	if _, ok := State("pending").Byte(); ok || len(c.Ack.StateBytes) != 2 {
		t.Fatal("there are exactly two states")
	}
	// The cmdline template is v1's: the masks are unchanged.
	if c.CmdlineTemplate != vmidentity.CmdlineTemplateV1 {
		t.Fatal("cmdline template differs from v1")
	}
}

func TestMailboxFrameAndSlots(t *testing.T) {
	body := []byte(`{"a":"b"}`)
	slot, err := vmmailbox.EncodeSlot(vmmailbox.KindStatus, body)
	if err != nil {
		t.Fatal(err)
	}
	if vmmailbox.HeaderBytes != 45 || !bytes.Equal(slot[:45], RecordHeader(byte(vmmailbox.KindStatus), body)) {
		t.Fatal("record header differs from vmmailbox's frame")
	}
	for _, offset := range []int{AssignOffset, AckOffset} {
		if offset%vmmailbox.SlotBytes != 0 || offset+vmmailbox.SlotBytes > vmmailbox.MailboxBytes || offset < vmmailbox.AnswerOffset+vmmailbox.SlotBytes {
			t.Fatalf("slot at %d is not a free mailbox slot", offset)
		}
	}
	if AssignBodyMax > vmmailbox.SlotBytes-45 || AckBodyMax > vmmailbox.SlotBytes-45 {
		t.Fatal("a body bound is over its slot")
	}
	// No runtime effect: today's guest mailbox refuses both new kinds.
	for _, kind := range []vmmailbox.Kind{KindAssign, KindAck} {
		if _, err := vmmailbox.EncodeSlot(kind, body); err == nil {
			t.Fatalf("vmmailbox already takes kind %d", kind)
		}
	}
}

func TestIdentityV2Vectors(t *testing.T) {
	v := load(t)
	for name, want := range v.Identities {
		id, err := vmidentity.ParseV2([]byte(want.IdentityUTF8))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if id.SHA256Hex() != want.IdentitySHA256 || id.VMID != want.VMID || id.SaltHex != want.SaltHex ||
			hex.EncodeToString(id.AssignmentPublicKey) != want.AssignmentPublicKey ||
			want.AssignmentPublicKey != v.TestKeys[want.AssignmentKey].PublicKeyHex {
			t.Fatalf("%s: identity fields differ", name)
		}
		built, err := vmidentity.Canonical(vmidentity.Object{
			"assignment_public_key": want.AssignmentPublicKey, "base_root_data_bytes": id.BaseRootDataBytes,
			"base_root_verity": id.BaseRootVerity, "salt_hex": want.SaltHex, "schema": vmidentity.SchemaV2,
			"version": 2, "vm_id": want.VMID,
		})
		if err != nil || string(built) != want.IdentityUTF8 {
			t.Fatalf("%s: Go does not produce the identity bytes", name)
		}
		hd := id.HostData()
		if hex.EncodeToString(hd[:]) != want.HostDataHex {
			t.Fatalf("%s: HOST_DATA differs", name)
		}
		digest := id.SHA256()
		v1 := sha256.Sum256(append([]byte(vmidentity.HostDataDomain), digest[:]...))
		if v1 == hd {
			t.Fatalf("%s: v1 and v2 HOST_DATA are equal", name)
		}
		line, err := vmidentity.Cmdline(id.SHA256Hex())
		if err != nil || line != want.Cmdline {
			t.Fatalf("%s: cmdline differs", name)
		}
		named, err := vmidentity.IdentityFromProcCmdline("initrd=initrd " + want.Cmdline + "\n")
		if err != nil || named != want.IdentitySHA256 {
			t.Fatalf("%s: the cmdline does not name the identity", name)
		}
		checked, err := vmidentity.CheckV2(id.Raw, "initrd=initrd "+want.Cmdline+"\n")
		if err != nil || checked.SHA256Hex() != want.IdentitySHA256 {
			t.Fatalf("%s: CheckV2 failed: %v", name, err)
		}
	}
}

func TestRefusedIdentities(t *testing.T) {
	for _, c := range load(t).Refused.Identities {
		if _, err := vmidentity.ParseV2([]byte(c.IdentityUTF8)); err == nil {
			t.Errorf("%s: accepted", c.Name)
		}
	}
}

func TestCheckIdentityV2RefusesAnIdentityTheCmdlineDoesNotName(t *testing.T) {
	v := load(t)
	a, b := v.Identities["a"], v.Identities["b"]
	if _, err := vmidentity.CheckV2([]byte(a.IdentityUTF8), "initrd=initrd "+b.Cmdline+"\n"); err == nil {
		t.Fatal("identity a was accepted under identity b's cmdline")
	}
	if _, err := vmidentity.CheckV2([]byte(a.IdentityUTF8), a.Cmdline+"\n"); err == nil {
		t.Fatal("a cmdline without OVMF's prefix was accepted")
	}
}

// vm_measure.NESTING_MAX is 6 and every identity field is a scalar, so a
// nested object is refused at any depth, in Python and here.
func TestIdentityV2RefusesNestedObjects(t *testing.T) {
	good := load(t).Identities["a"].IdentityUTF8
	for _, depth := range []int{2, 7} {
		nested := `"x"` + strings.Repeat(`:{"x"`, depth-2) + `:1` + strings.Repeat(`}`, depth-2)
		raw := strings.Replace(good, `"vm_id":"vm-0123456789ab"`, `"vm_id":"vm-0123456789ab","z":{`+nested+`}`, 1)
		if raw == good {
			t.Fatal("test identity changed shape")
		}
		if _, err := vmidentity.ParseV2([]byte(raw)); err == nil {
			t.Fatalf("an object nested %d deep was accepted", depth)
		}
	}
}

// Parse and Check stay v1 only (as vm_measure.parse_identity), so a caller
// not taught v2 still refuses it; the VM init's CheckV1OrV2 takes both. A v1
// identity reads exactly as before: same fields, same HOST_DATA, same errors.
func TestV1StaysV1AndTheInitTakesV2(t *testing.T) {
	for name, want := range load(t).Identities {
		if _, err := vmidentity.Parse([]byte(want.IdentityUTF8)); err == nil {
			t.Fatalf("%s: vmidentity.Parse accepts a v2 identity", name)
		}
		proc := "initrd=initrd " + want.Cmdline + "\n"
		if _, err := vmidentity.Check([]byte(want.IdentityUTF8), proc); err == nil {
			t.Fatalf("%s: vmidentity.Check accepts a v2 identity", name)
		}
		id, err := vmidentity.CheckV1OrV2([]byte(want.IdentityUTF8), proc)
		hd := id.HostData()
		if err != nil || id.Version != 2 || id.SSHPublicKey != "" || hex.EncodeToString(hd[:]) != want.HostDataHex {
			t.Fatalf("%s: CheckV1OrV2 did not take the v2 identity: %v", name, err)
		}
	}
	raw, err := os.ReadFile("../../../../tests/fixtures/vm_measure_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v1 struct {
		Identities map[string]struct {
			IdentityUTF8 string `json:"identity_utf8"`
			HostDataHex  string `json:"host_data_hex"`
			Cmdline      string `json:"cmdline"`
		} `json:"identities"`
	}
	if err := json.Unmarshal(raw, &v1); err != nil || len(v1.Identities) < 2 {
		t.Fatal("v1 vectors unreadable")
	}
	for name, want := range v1.Identities {
		proc := "initrd=initrd " + want.Cmdline + "\n"
		id, err := vmidentity.Check([]byte(want.IdentityUTF8), proc)
		if err != nil {
			t.Fatalf("v1 %s: %v", name, err)
		}
		if hd := id.HostData(); hex.EncodeToString(hd[:]) != want.HostDataHex || id.Version != 1 {
			t.Fatalf("v1 %s: HOST_DATA or version moved", name)
		}
		either, err := vmidentity.CheckV1OrV2([]byte(want.IdentityUTF8), proc)
		if err != nil || !reflect.DeepEqual(either, id) {
			t.Fatalf("v1 %s: CheckV1OrV2 reads a v1 identity differently", name)
		}
		if _, err := vmidentity.ParseV2([]byte(want.IdentityUTF8)); err == nil {
			t.Fatalf("v1 %s: accepted as v2", name)
		}
		if _, err := vmidentity.CheckV2([]byte(want.IdentityUTF8), proc); err == nil {
			t.Fatalf("v1 %s: CheckV2 accepts a v1 identity", name)
		}
		// A broken v1 document keeps the v1 parser's own error.
		broken := strings.Replace(want.IdentityUTF8, `"version":1`, `"version":3`, 1)
		_, want1 := vmidentity.Check([]byte(broken), proc)
		_, got := vmidentity.CheckV1OrV2([]byte(broken), proc)
		if want1 == nil || got == nil || got.Error() != want1.Error() {
			t.Fatalf("v1 %s: CheckV1OrV2 error %v, Check error %v", name, got, want1)
		}
	}
}

func TestAssignmentVectors(t *testing.T) {
	v := load(t)
	for name, want := range v.Assignments {
		identity := v.Identities[want.Identity]
		id, err := vmidentity.ParseV2([]byte(identity.IdentityUTF8))
		if err != nil {
			t.Fatal(err)
		}
		keys := []byte(want.AuthorizedKeysUTF8)
		built, err := AssignmentDocument(id, want.AssignmentID, keys)
		if err != nil || string(built) != want.AssignmentUTF8 {
			t.Fatalf("%s: Go does not produce the assignment bytes: %v", name, err)
		}
		message := AssignmentMessage(built)
		if hex.EncodeToString(message) != want.SignedMessageHex {
			t.Fatalf("%s: signed message differs", name)
		}
		// Ed25519 is deterministic: the test seed gives the fixture's exact signature.
		private := ed25519.NewKeyFromSeed(unhex(t, v.TestKeys[identity.AssignmentKey].SeedHex))
		signature := ed25519.Sign(private, message)
		if hex.EncodeToString(signature) != want.SignatureHex {
			t.Fatalf("%s: Go does not produce the signature bytes", name)
		}
		a, err := VerifyAssignment([]byte(identity.IdentityUTF8), []byte(want.AssignmentUTF8), signature)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if a.SHA256Hex() != want.AssignmentSHA256 || a.ID != want.AssignmentID || a.VMID != identity.VMID ||
			a.IdentitySHA256 != identity.IdentitySHA256 || !bytes.Equal(a.AuthorizedKeys, keys) {
			t.Fatalf("%s: assignment fields differ", name)
		}
		body, err := AssignBody(built, signature)
		if err != nil || string(body) != want.AssignBodyUTF8 {
			t.Fatalf("%s: Go does not produce the assign body: %v", name, err)
		}
		gotAssignment, gotSignature, err := ParseAssignBody(body)
		if err != nil || !bytes.Equal(gotAssignment, built) || !bytes.Equal(gotSignature, signature) {
			t.Fatalf("%s: assign body does not parse back: %v", name, err)
		}
		if hex.EncodeToString(RecordHeader(KindAssign, body)) != want.AssignRecordHeaderHex {
			t.Fatalf("%s: assign record header differs", name)
		}
		// Good for its own identity only.
		for otherName, other := range v.Identities {
			if otherName == want.Identity {
				continue
			}
			if _, err := VerifyAssignment([]byte(other.IdentityUTF8), built, signature); err == nil {
				t.Fatalf("%s: accepted for identity %s", name, otherName)
			}
		}
	}
}

func TestRefusedAssignments(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range load(t).Refused.Assignments {
		signature, err := hex.DecodeString(c.SignatureHex)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyAssignment([]byte(c.IdentityUTF8), []byte(c.AssignmentUTF8), signature); err == nil {
			t.Errorf("%s: accepted", c.Name)
		}
		// Where the bytes alone check under the identity's key, another rule refused the case.
		valid := false
		if id, err := vmidentity.ParseV2([]byte(c.IdentityUTF8)); err == nil && len(signature) == ed25519.SignatureSize {
			valid = ed25519.Verify(id.AssignmentPublicKey, AssignmentMessage([]byte(c.AssignmentUTF8)), signature)
		}
		if valid != c.SignatureValid {
			t.Errorf("%s: signature_valid is %v here, %v in the vectors", c.Name, valid, c.SignatureValid)
		}
		seen[c.Name] = c.SignatureValid
	}
	for name, wantValid := range map[string]bool{
		"signed by another slot's assignment key":            false,
		"signed by the customer's SSH key":                   false,
		"key list altered after signing: operator key added": false,
		"a v1 identity":                           false,
		"names another identity's sha256":         true,
		"names another VM":                        true,
		"the assignment key as an authorized key": true,
	} {
		if got, ok := seen[name]; !ok || got != wantValid {
			t.Errorf("vector %q is missing or changed", name)
		}
	}
}

func TestEveryChangedByteOfASignedAssignmentIsRefused(t *testing.T) {
	v := load(t)
	want := v.Assignments["a-one-key"]
	identity := []byte(v.Identities["a"].IdentityUTF8)
	signature := unhex(t, want.SignatureHex)
	good := []byte(want.AssignmentUTF8)
	for i := range good {
		changed := bytes.Clone(good)
		changed[i] ^= 1
		if _, err := VerifyAssignment(identity, changed, signature); err == nil {
			t.Fatalf("byte %d changed: accepted", i)
		}
	}
}

func TestRefusedAssignBodies(t *testing.T) {
	v := load(t)
	for _, c := range v.Refused.AssignBodies {
		if _, _, err := ParseAssignBody([]byte(c.AssignBodyUTF8)); err == nil {
			t.Errorf("%s: accepted", c.Name)
		}
	}
	over := v.Assignments["a-one-key"].AssignBodyUTF8 + strings.Repeat(" ", AssignBodyMax)
	if _, _, err := ParseAssignBody([]byte(over)); err == nil {
		t.Error("a body over its bound was accepted")
	}
}

func TestAuthorizedKeysBound(t *testing.T) {
	v := load(t)
	one := v.Assignments["a-one-key"].AuthorizedKeysUTF8
	if _, err := CheckAuthorizedKeys([]byte(one)); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckAuthorizedKeys([]byte(strings.Repeat(one, 200))); err == nil {
		t.Fatal("a key file over 8192 bytes was accepted")
	}
	if _, err := CheckAuthorizedKeys(nil); err == nil {
		t.Fatal("an empty key file was accepted")
	}
}

func TestAckVectors(t *testing.T) {
	v := load(t)
	for name, want := range v.Acks {
		blob := unhex(t, want.HostKeyBlobHex)
		hostKey, err := HostKeySHA256(blob)
		if err != nil || hostKey != want.HostKeySHA256 {
			t.Fatalf("%s: host key sha differs: %v", name, err)
		}
		if b, ok := State(want.State).Byte(); !ok || int(b) != want.StateByte {
			t.Fatalf("%s: state byte differs", name)
		}
		data, err := AckReportData(State(want.State), want.AssignmentSHA256, hostKey)
		if err != nil || hex.EncodeToString(data[:]) != want.ReportDataHex {
			t.Fatalf("%s: REPORT_DATA differs: %v", name, err)
		}
		// The vectors' report is synthetic: zero but for REPORT_DATA.
		report := make([]byte, ReportBytes)
		copy(report[reportDataOffset:], data[:])
		body, err := AckBody(State(want.State), want.AssignmentSHA256, hostKey, report)
		if err != nil || string(body) != want.AckBodyUTF8 {
			t.Fatalf("%s: Go does not produce the ack body: %v", name, err)
		}
		ack, err := ParseAckBody(body)
		if err != nil || string(ack.State) != want.State || ack.AssignmentSHA256 != want.AssignmentSHA256 || !bytes.Equal(ack.Report, report) {
			t.Fatalf("%s: ack does not parse back: %v", name, err)
		}
		if hex.EncodeToString(RecordHeader(KindAck, body)) != want.AckRecordHeaderHex {
			t.Fatalf("%s: ack record header differs", name)
		}
		_, err = CheckAckInstalled(body, want.AssignmentSHA256, blob)
		if (err == nil) != (want.State == "installed") {
			t.Fatalf("%s: installed check gave %v", name, err)
		}
	}
	if v.Acks["installed"].ReportDataHex == v.Acks["refused"].ReportDataHex {
		t.Fatal("the two states share a commitment")
	}
}

func TestRefusedAcks(t *testing.T) {
	v := load(t)
	for _, c := range v.Refused.Acks {
		if _, err := ParseAckBody([]byte(c.AckBodyUTF8)); err == nil {
			t.Errorf("%s: accepted", c.Name)
		}
	}
	for _, c := range v.Refused.AckChecks {
		if _, err := ParseAckBody([]byte(c.AckBodyUTF8)); err != nil {
			t.Errorf("%s: should be well formed: %v", c.Name, err)
		}
		if _, err := CheckAckInstalled([]byte(c.AckBodyUTF8), c.AssignmentSHA256, unhex(t, c.HostKeyBlobHex)); err == nil {
			t.Errorf("%s: accepted", c.Name)
		}
	}
}

func TestLiveAttestV2Vectors(t *testing.T) {
	for i, want := range load(t).LiveAttest {
		var challenge [32]byte
		copy(challenge[:], unhex(t, want.ChallengeHex))
		data, err := LiveReportDataV2(challenge, unhex(t, want.HostKeyBlobHex), want.AssignmentSHA256)
		if err != nil || hex.EncodeToString(data[:]) != want.ReportDataHex {
			t.Fatalf("case %d: REPORT_DATA differs: %v", i, err)
		}
	}
	if _, err := LiveReportDataV2([32]byte{}, []byte("not a host key"), NoAssignmentSHA256); err == nil {
		t.Fatal("a bad host key blob was accepted")
	}
}

func TestTestKeysComeFromTheirPublicLabels(t *testing.T) {
	for name, key := range load(t).TestKeys {
		seed := sha256.Sum256([]byte(key.SeedLabel))
		public := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
		if !strings.Contains(key.SeedLabel, "TEST") || hex.EncodeToString(seed[:]) != key.SeedHex || hex.EncodeToString(public) != key.PublicKeyHex {
			t.Fatalf("%s: not the labelled test key", name)
		}
	}
	// base64 is imported for the next check: canonical spelling only.
	if _, err := decodeB64(strings.TrimRight(base64.StdEncoding.EncodeToString([]byte("ab")), "=")); err == nil {
		t.Fatal("unpadded base64 was accepted")
	}
}
