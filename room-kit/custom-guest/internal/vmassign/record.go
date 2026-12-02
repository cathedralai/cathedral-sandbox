package vmassign

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// The assign (kind 4) and assign-ack (kind 5) records, spec r6 piece 4, and the storage record
// (kind 6, storage.go). The frame is vmmailbox's for kinds 1 to 3: magic, kind, body length,
// sha256(body), the body, zero to the slot's end. It is its own code here so the VM init's own
// mailbox code (vmmailbox) still refuses kinds 4 to 6.
// The guest service (internal/vmclaim, cathedral-vm assign-wait) does the O_DIRECT read of slot 4
// and write of slot 5. The host side is the last section of room-kit/vm/vm_mailbox.py, on the same
// vectors.

const (
	slotBytes   = 64 << 10 // vmmailbox.SlotBytes
	headerBytes = 45       // vmmailbox.HeaderBytes
)

// ErrTorn is a record whose header or sha256 does not check: a write in progress, or not a record.
var ErrTorn = errors.New("vmassign: torn or invalid record")

func recordMax(kind byte) int {
	switch kind {
	case KindAssign:
		return AssignBodyMax
	case KindAck:
		return AckBodyMax
	case KindStorage:
		return StorageBodyMax
	}
	return 0
}

// EncodeRecord returns the whole 64 KiB slot holding one assign, ack or storage record. It refuses
// a body its parser refuses, so a writer never frames a record the reader drops.
func EncodeRecord(kind byte, body []byte) ([]byte, error) {
	var err error
	switch kind {
	case KindAssign:
		_, _, err = ParseAssignBody(body)
	case KindAck:
		_, err = ParseAckBody(body)
	case KindStorage:
		_, err = ParseStorageBody(body)
	default:
		err = errors.New("vmassign: not an assign, ack or storage record")
	}
	if err != nil {
		return nil, err
	}
	slot := make([]byte, slotBytes)
	copy(slot, RecordHeader(kind, body))
	copy(slot[headerBytes:], body)
	return slot, nil
}

// DecodeRecord returns the body of an assign, ack or storage slot. A nil body and nil error is an empty
// slot: the header is all zero, because nothing was written or the host wrote the body and not
// yet the header (R2). Anything else that does not check is ErrTorn.
func DecodeRecord(slot []byte, kind byte) ([]byte, error) {
	limit := recordMax(kind)
	if limit == 0 || len(slot) != slotBytes {
		return nil, ErrTorn
	}
	if bytes.Equal(slot[:headerBytes], make([]byte, headerBytes)) {
		return nil, nil
	}
	length := int(binary.BigEndian.Uint32(slot[9:13]))
	if !bytes.Equal(slot[:8], mailboxMagic[:]) || slot[8] != kind || length <= 0 || length > limit {
		return nil, ErrTorn
	}
	body := slot[headerBytes : headerBytes+length]
	if sum := sha256.Sum256(body); !bytes.Equal(sum[:], slot[13:headerBytes]) {
		return nil, ErrTorn
	}
	return body, nil
}

// AssignFromSlot is the guest's read of slot 4 while it waits (spec r6 R2): the assignment and
// its signature, or ok false for an empty, torn, oversize or malformed record, which the guest
// ignores and then polls again. It never refuses; trusting the bytes is VerifyAssignment's call.
func AssignFromSlot(slot []byte) (assignmentRaw, signature []byte, ok bool) {
	defer func() {
		if recover() != nil {
			assignmentRaw, signature, ok = nil, nil, false
		}
	}()
	body, err := DecodeRecord(slot, KindAssign)
	if err != nil || body == nil {
		return nil, nil, false
	}
	assignmentRaw, signature, err = ParseAssignBody(body)
	return assignmentRaw, signature, err == nil
}
