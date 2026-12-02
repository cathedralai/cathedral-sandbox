package vmstorage

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmassign"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmmailbox"
)

// The shared vector: the broker embeds the same bytes, and vm-ctl storage writes them to slot 6.
func TestFixtureSharedRecordVector(t *testing.T) {
	raw, err := os.ReadFile("../../../../tests/fixtures/vm_storage_record_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		VMID string `json:"vm_id"`
		Body string `json:"body"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	body := []byte(fx.Body)
	rec, err := ParseRecord(body)
	if err != nil {
		t.Fatalf("ParseRecord refused the vector: %v", err)
	}
	if rec.VMID != fx.VMID || rec.Seq != 1 {
		t.Fatalf("vector fields: vm_id %q seq %d", rec.VMID, rec.Seq)
	}
	again, err := RecordBody(rec)
	if err != nil || !bytes.Equal(again, body) {
		t.Fatalf("RecordBody of the parsed fields differs from the vector (err %v)", err)
	}
	slot, err := EncodeRecord(body)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, vmmailbox.SlotBytes)
	copy(want, vmassign.RecordHeader(6, body))
	copy(want[vmmailbox.HeaderBytes:], body)
	if !bytes.Equal(slot, want) {
		t.Fatal("EncodeRecord differs from the header vm_mailbox frames for kind 6")
	}
	got, err := DecodeRecord(slot)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("DecodeRecord of the slot: %v", err)
	}
}
