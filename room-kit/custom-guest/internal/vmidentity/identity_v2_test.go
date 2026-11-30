package vmidentity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The v2 part of tests/fixtures/vm_identity_v2.json (scripts/make_vm_identity_v2_vectors.py).
type v2Vectors struct {
	TestKeys map[string]struct {
		PublicKeyHex string `json:"public_key_hex"`
	} `json:"test_keys"`
	Constants struct {
		IdentitySchema    string `json:"identity_schema"`
		HostDataDomainHex string `json:"host_data_domain_hex"`
		CmdlineTemplate   string `json:"cmdline_template"`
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
	Refused struct {
		Identities []struct {
			Name         string `json:"name"`
			IdentityUTF8 string `json:"identity_utf8"`
		} `json:"identities"`
	} `json:"refused"`
}

func loadV2Vectors(t *testing.T) v2Vectors {
	t.Helper()
	raw, err := os.ReadFile("../../../../tests/fixtures/vm_identity_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var v v2Vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Identities) < 2 || len(v.Refused.Identities) < 10 {
		t.Fatal("fixture lost its v2 identities")
	}
	return v
}

func TestV2ConstantsEqualTheVectors(t *testing.T) {
	c := loadV2Vectors(t).Constants
	if c.IdentitySchema != SchemaV2 || c.HostDataDomainHex != hex.EncodeToString([]byte(HostDataDomainV2)) {
		t.Fatal("v2 schema or HOST_DATA domain differs from the vectors")
	}
	// v2 keeps v1's cmdline: the console and shell masks are unchanged.
	if c.CmdlineTemplate != CmdlineTemplateV1 {
		t.Fatal("v2 cmdline template differs from v1")
	}
}

func TestV2Vectors(t *testing.T) {
	v := loadV2Vectors(t)
	for name, want := range v.Identities {
		id, err := ParseV2([]byte(want.IdentityUTF8))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if id.SHA256Hex() != want.IdentitySHA256 || id.VMID != want.VMID || id.SaltHex != want.SaltHex ||
			hex.EncodeToString(id.AssignmentPublicKey) != want.AssignmentPublicKey ||
			want.AssignmentPublicKey != v.TestKeys[want.AssignmentKey].PublicKeyHex {
			t.Fatalf("%s: identity fields differ", name)
		}
		built, err := Canonical(Object{
			"assignment_public_key": want.AssignmentPublicKey, "base_root_data_bytes": id.BaseRootDataBytes,
			"base_root_verity": id.BaseRootVerity, "salt_hex": want.SaltHex, "schema": SchemaV2,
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
		if v1 := sha256.Sum256(append([]byte(HostDataDomain), digest[:]...)); v1 == hd {
			t.Fatalf("%s: v1 and v2 HOST_DATA are equal", name)
		}
		line, err := Cmdline(id.SHA256Hex())
		if err != nil || line != want.Cmdline {
			t.Fatalf("%s: cmdline differs", name)
		}
		got, err := CheckV2(id.Raw, "initrd=initrd "+want.Cmdline+"\n")
		if err != nil || got.SHA256Hex() != want.IdentitySHA256 {
			t.Fatalf("%s: CheckV2 failed: %v", name, err)
		}
	}
}

func TestV2RefusesTheRefusedVectors(t *testing.T) {
	for _, c := range loadV2Vectors(t).Refused.Identities {
		if _, err := ParseV2([]byte(c.IdentityUTF8)); err == nil {
			t.Errorf("%s: accepted", c.Name)
		}
	}
}

func TestCheckV2RefusesAnIdentityTheCmdlineDoesNotName(t *testing.T) {
	v := loadV2Vectors(t)
	a, b := v.Identities["a"], v.Identities["b"]
	if _, err := CheckV2([]byte(a.IdentityUTF8), "initrd=initrd "+b.Cmdline+"\n"); err == nil {
		t.Fatal("identity a was accepted under identity b's cmdline")
	}
	if _, err := CheckV2([]byte(a.IdentityUTF8), a.Cmdline+"\n"); err == nil {
		t.Fatal("a cmdline without OVMF's prefix was accepted")
	}
}

// vm_measure.NESTING_MAX is 6 and the identity fields are all scalars, so a
// nested object is refused at any depth, in Python and here.
func TestV2RefusesNestedObjects(t *testing.T) {
	good := loadV2Vectors(t).Identities["a"].IdentityUTF8
	for _, depth := range []int{2, 7} {
		nested := `"x"` + strings.Repeat(`:{"x"`, depth-2) + `:1` + strings.Repeat(`}`, depth-2)
		raw := strings.Replace(good, `"vm_id":"vm-0123456789ab"`, `"vm_id":"vm-0123456789ab","z":{`+nested+`}`, 1)
		if raw == good {
			t.Fatal("test identity changed shape")
		}
		if _, err := ParseV2([]byte(raw)); err == nil {
			t.Fatalf("an object nested %d deep was accepted", depth)
		}
	}
}

// The tripwire of this change: the measured guest still takes v1 only, and the
// two parsers accept disjoint sets. Parse and Check stay v1 only for good, as
// vm_measure.parse_identity does; a guest taught v2 calls ParseV2 or CheckV2.
func TestNoRuntimeEffectV1AndV2AreDisjoint(t *testing.T) {
	for name, want := range loadV2Vectors(t).Identities {
		if _, err := Parse([]byte(want.IdentityUTF8)); err == nil {
			t.Fatalf("%s: Parse accepts a v2 identity", name)
		}
		if _, err := Check([]byte(want.IdentityUTF8), "initrd=initrd "+want.Cmdline+"\n"); err == nil {
			t.Fatalf("%s: Check accepts a v2 identity", name)
		}
	}
	for name, want := range loadVectors(t).Identities {
		id, err := Parse([]byte(want.IdentityUTF8))
		if err != nil {
			t.Fatalf("v1 %s: %v", name, err)
		}
		if hd := id.HostData(); hex.EncodeToString(hd[:]) != want.HostDataHex {
			t.Fatalf("v1 %s: HOST_DATA moved", name)
		}
		if _, err := ParseV2([]byte(want.IdentityUTF8)); err == nil {
			t.Fatalf("v1 %s: accepted as v2", name)
		}
		if _, err := CheckV2([]byte(want.IdentityUTF8), "initrd=initrd "+want.Cmdline+"\n"); err == nil {
			t.Fatalf("v1 %s: CheckV2 accepts a v1 identity", name)
		}
	}
}
