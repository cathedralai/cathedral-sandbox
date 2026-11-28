package vmassign

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

type slotProofFixture struct {
	Constants struct {
		Schema                     string `json:"schema"`
		MaxBytes                   int    `json:"max_bytes"`
		MaxDepth                   int    `json:"max_depth"`
		SlotKeySchema              string `json:"slot_key_schema"`
		SlotKeyPurpose             string `json:"slot_key_purpose"`
		AssignmentStatementSchema  string `json:"assignment_statement_schema"`
		AssignmentStatementPurpose string `json:"assignment_statement_purpose"`
	} `json:"constants"`
	Proofs map[string]struct {
		Identity string            `json:"identity"`
		ProofB64 string            `json:"proof_b64"`
		Expect   map[string]string `json:"expect"`
	} `json:"proofs"`
	Refused []struct {
		Name     string `json:"name"`
		Identity string `json:"identity"`
		ProofB64 string `json:"proof_b64"`
	} `json:"refused"`
	Identities map[string]struct {
		IdentityUTF8 string `json:"identity_utf8"`
	} `json:"identities"`
}

func TestVerifySlotProof(t *testing.T) {
	fixtureRaw, err := os.ReadFile("../../../../tests/fixtures/vm_slot_proof_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	identityFixtureRaw, err := os.ReadFile("../../../../tests/fixtures/vm_identity_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture slotProofFixture
	if err := json.Unmarshal(fixtureRaw, &fixture); err != nil {
		t.Fatal(err)
	}
	// The identities live in the main vectors file; the slot proof file names them.
	if err := json.Unmarshal(identityFixtureRaw, &struct {
		Identities any `json:"identities"`
	}{&fixture.Identities}); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Identities) == 0 || len(fixture.Proofs) < 2 || len(fixture.Refused) < 13 {
		t.Fatal("fixture lost vectors")
	}
	if fixture.Constants.Schema != SlotProofSchema {
		t.Errorf("schema: got %q want %q", fixture.Constants.Schema, SlotProofSchema)
	}
	if fixture.Constants.MaxDepth != SlotProofDepth {
		t.Errorf("max_depth: got %d want %d", fixture.Constants.MaxDepth, SlotProofDepth)
	}
	if fixture.Constants.MaxBytes != SlotProofMax {
		t.Errorf("max_bytes: got %d want %d", fixture.Constants.MaxBytes, SlotProofMax)
	}
	if fixture.Constants.SlotKeySchema != SlotKeySchema {
		t.Errorf("slot_key_schema: got %q want %q", fixture.Constants.SlotKeySchema, SlotKeySchema)
	}
	if fixture.Constants.SlotKeyPurpose != SlotKeyPurpose {
		t.Errorf("slot_key_purpose: got %q want %q", fixture.Constants.SlotKeyPurpose, SlotKeyPurpose)
	}
	if fixture.Constants.AssignmentStatementSchema != AssignmentStatementSchema {
		t.Errorf("assignment_statement_schema: got %q want %q", fixture.Constants.AssignmentStatementSchema, AssignmentStatementSchema)
	}
	if fixture.Constants.AssignmentStatementPurpose != AssignmentStatementPurpose {
		t.Errorf("assignment_statement_purpose: got %q want %q", fixture.Constants.AssignmentStatementPurpose, AssignmentStatementPurpose)
	}
	var firstProof, firstIdentity []byte
	for name, entry := range fixture.Proofs {
		t.Run(name, func(t *testing.T) {
			identity, ok := fixture.Identities[entry.Identity]
			if !ok {
				t.Fatalf("unknown identity %q", entry.Identity)
			}
			identityRaw := []byte(identity.IdentityUTF8)
			proofRaw, err := base64.StdEncoding.DecodeString(entry.ProofB64)
			if err != nil {
				t.Fatal(err)
			}
			if firstProof == nil {
				firstProof = proofRaw
				firstIdentity = identityRaw
			}
			proof, err := VerifySlotProof(proofRaw, identityRaw)
			if err != nil {
				t.Fatal(err)
			}
			if proof.SlotID != entry.Expect["slot_id"] {
				t.Errorf("slot_id: got %q want %q", proof.SlotID, entry.Expect["slot_id"])
			}
			if proof.Hotel != entry.Expect["hotel"] {
				t.Errorf("hotel: got %q want %q", proof.Hotel, entry.Expect["hotel"])
			}
			if proof.BindingSHA256 != entry.Expect["binding_sha256"] {
				t.Errorf("binding_sha256: got %q want %q", proof.BindingSHA256, entry.Expect["binding_sha256"])
			}
			if proof.AssignmentSHA256 != entry.Expect["assignment_sha256"] {
				t.Errorf("assignment_sha256: got %q want %q", proof.AssignmentSHA256, entry.Expect["assignment_sha256"])
			}
			if proof.AuthorizedKeysB64 != entry.Expect["authorized_keys_b64"] {
				t.Errorf("authorized_keys_b64: got %q want %q", proof.AuthorizedKeysB64, entry.Expect["authorized_keys_b64"])
			}
		})
	}
	for _, entry := range fixture.Refused {
		t.Run(entry.Name, func(t *testing.T) {
			identity, ok := fixture.Identities[entry.Identity]
			if !ok {
				t.Fatalf("unknown identity %q", entry.Identity)
			}
			proofRaw, err := base64.StdEncoding.DecodeString(entry.ProofB64)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifySlotProof(proofRaw, []byte(identity.IdentityUTF8)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
	t.Run("padded too large", func(t *testing.T) {
		if firstProof == nil {
			t.Skip("no proofs in fixture")
		}
		padded := make([]byte, SlotProofMax+1)
		copy(padded, firstProof)
		for i := len(firstProof); i < len(padded); i++ {
			padded[i] = ' '
		}
		if _, err := VerifySlotProof(padded, firstIdentity); err == nil {
			t.Fatal("expected an error")
		}
	})
}
