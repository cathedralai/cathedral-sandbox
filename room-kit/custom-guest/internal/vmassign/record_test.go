package vmassign

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmmailbox"
)

// vectorSlot is a slot from the shared vectors alone: the fixture's header, its body, zero to the
// end. tests/test_vm_mailbox_assign.py holds vm_mailbox.encode_record (the host's writer) to these
// exact bytes, so decoding them here is decoding what the host writes, not what EncodeRecord
// writes. The same holds the other way for the ack.
func vectorSlot(t *testing.T, headerHex, body string) []byte {
	t.Helper()
	slot := make([]byte, slotBytes)
	copy(slot, unhex(t, headerHex))
	copy(slot[headerBytes:], body)
	return slot
}

func TestRecordVectorsCrossBothWays(t *testing.T) {
	v := load(t)
	for name, want := range v.Assignments {
		slot := vectorSlot(t, want.AssignRecordHeaderHex, want.AssignBodyUTF8)
		body, err := DecodeRecord(slot, KindAssign)
		if err != nil || string(body) != want.AssignBodyUTF8 {
			t.Fatalf("%s: the host's assign record does not decode: %v", name, err)
		}
		assignment, signature, ok := AssignFromSlot(slot)
		if !ok || string(assignment) != want.AssignmentUTF8 || !bytes.Equal(signature, unhex(t, want.SignatureHex)) {
			t.Fatalf("%s: AssignFromSlot differs", name)
		}
		if got, err := EncodeRecord(KindAssign, body); err != nil || !bytes.Equal(got, slot) {
			t.Fatalf("%s: EncodeRecord differs from the vector slot: %v", name, err)
		}
		if _, err := DecodeRecord(slot, KindAck); !errors.Is(err, ErrTorn) {
			t.Fatalf("%s: an assign record read as an ack", name)
		}
	}
	for name, want := range v.Acks {
		// The guest writes kind 5: Go's bytes must be the vector's, which the host test decodes.
		slot, err := EncodeRecord(KindAck, []byte(want.AckBodyUTF8))
		if err != nil || !bytes.Equal(slot, vectorSlot(t, want.AckRecordHeaderHex, want.AckBodyUTF8)) {
			t.Fatalf("%s: EncodeRecord differs from the vector slot: %v", name, err)
		}
		if body, err := DecodeRecord(slot, KindAck); err != nil || string(body) != want.AckBodyUTF8 {
			t.Fatalf("%s: ack does not decode: %v", name, err)
		}
	}
}

// R2 and the crash between the host's two fsyncs: the body is on disk, the header is still zero.
// tests/test_vm_mailbox_assign.py pins that write_assign_record leaves exactly these bytes.
func TestRecordBodyWithoutHeaderIsEmptyNotTorn(t *testing.T) {
	want := load(t).Assignments["a-one-key"]
	slot := vectorSlot(t, want.AssignRecordHeaderHex, want.AssignBodyUTF8)
	copy(slot, make([]byte, headerBytes))
	if body, err := DecodeRecord(slot, KindAssign); body != nil || err != nil {
		t.Fatalf("body without header: got %q, %v; want an empty slot", body, err)
	}
	if _, _, ok := AssignFromSlot(slot); ok {
		t.Fatal("body without header was taken")
	}
	if body, err := DecodeRecord(make([]byte, slotBytes), KindAssign); body != nil || err != nil {
		t.Fatal("a zero slot is not empty")
	}
}

func TestRecordTornAndOversize(t *testing.T) {
	want := load(t).Assignments["a-one-key"]
	good := vectorSlot(t, want.AssignRecordHeaderHex, want.AssignBodyUTF8)
	torn := func(label string, slot []byte) {
		t.Helper()
		if _, err := DecodeRecord(slot, KindAssign); !errors.Is(err, ErrTorn) {
			t.Fatalf("%s: got %v, want ErrTorn", label, err)
		}
		if _, _, ok := AssignFromSlot(slot); ok {
			t.Fatalf("%s: taken", label)
		}
	}
	for i := 0; i < headerBytes+len(want.AssignBodyUTF8); i++ {
		changed := bytes.Clone(good)
		changed[i] ^= 1
		torn("byte flipped", changed)
	}
	// A header cut short by a crash mid-write: its first n bytes, the rest still zero.
	for n := 1; n < headerBytes; n++ {
		partial := bytes.Clone(good)
		copy(partial[n:headerBytes], make([]byte, headerBytes-n))
		if !bytes.Equal(partial, good) {
			torn("partial header", partial)
		}
	}
	over := bytes.Clone(good)
	binary.BigEndian.PutUint32(over[9:13], AssignBodyMax+1)
	torn("length over the bound", over)
	torn("short slot", good[:slotBytes-1])
	if _, err := DecodeRecord(good, byte(vmmailbox.KindAnswer)); !errors.Is(err, ErrTorn) {
		t.Fatal("kind 3 decoded here")
	}
	big := []byte(want.AssignBodyUTF8 + string(make([]byte, AssignBodyMax)))
	if _, err := EncodeRecord(KindAssign, big); err == nil {
		t.Fatal("an oversize body was framed")
	}
	if _, err := EncodeRecord(byte(vmmailbox.KindAnswer), []byte(want.AssignBodyUTF8)); err == nil {
		t.Fatal("kind 3 was framed here")
	}
}

func TestRecordRefusedBodies(t *testing.T) {
	v := load(t)
	for _, c := range v.Refused.AssignBodies {
		if _, err := EncodeRecord(KindAssign, []byte(c.AssignBodyUTF8)); err == nil {
			t.Errorf("%s: framed", c.Name)
		}
		// A well-framed record around a refused body is still not taken.
		slot := make([]byte, slotBytes)
		copy(slot, RecordHeader(KindAssign, []byte(c.AssignBodyUTF8)))
		copy(slot[headerBytes:], c.AssignBodyUTF8)
		if _, _, ok := AssignFromSlot(slot); ok {
			t.Errorf("%s: taken", c.Name)
		}
	}
	for _, c := range v.Refused.Acks {
		if _, err := EncodeRecord(KindAck, []byte(c.AckBodyUTF8)); err == nil {
			t.Errorf("%s: framed", c.Name)
		}
	}
}

// No runtime effect: the VM init's mailbox still takes neither kind, in either direction.
func TestVMMailboxStillRefusesKinds4And5(t *testing.T) {
	want := load(t).Assignments["a-one-key"]
	slot := vectorSlot(t, want.AssignRecordHeaderHex, want.AssignBodyUTF8)
	for _, kind := range []vmmailbox.Kind{KindAssign, KindAck} {
		if body, err := vmmailbox.DecodeSlot(slot, kind); err == nil && body != nil {
			t.Fatalf("vmmailbox decodes kind %d", kind)
		}
	}
}
