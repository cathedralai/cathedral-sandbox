package vmstorage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmassign"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmidentity"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmmailbox"
)

// The storage record (kind 6, AB#1147, storage spec r2 4.2): the host's `vm-ctl.sh storage <id>`
// writes it to mailbox slot 6 for a VM whose /storage is a Hippius folder, and Sync reads it every
// 30 s. It carries the folder and a scoped S3 key for it. Slot 6 is unsigned and the host can read
// the key, so the key reaches only this VM's folder: a sub-token is refused everywhere outside its
// prefix and bucket (step 0 test 4, 29 of 29). The data in the folder is encrypted with a key that
// never leaves the VM.
//
// The frame is that of kinds 4 and 5 (vmassign.RecordHeader: magic, kind, length, sha256(body)).
// It lives here and not in vmassign because the VM initrd links vmassign (cathedral-vm,
// cathedral-vm-attest) and pins each binary's sha256 in room-kit/vm/vm_initrd_closure.json: any
// file added to vmassign, even one holding a single const, changes those bytes and fails the
// bundle build. Nothing in the initrd links this package.

const (
	SlotOffset = 320 << 10 // slot 6, after the ack slot (vmassign.AckOffset)
	RecordKind = 6
	Schema     = "cathedral.vm.storage/v1"
	BodyMax    = 4096
)

// ErrTorn is a slot whose header or sha256 does not check: a write in progress, or not a record.
var ErrTorn = errors.New("vmstorage: torn or invalid record")

var (
	vmIDRE      = regexp.MustCompile(`^vm-[0-9a-f]{12}$`)
	endpointRE  = regexp.MustCompile(`^https://[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+(:[0-9]{1,5})?$`)
	regionRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	bucketRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	accessKeyRE = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
	// No space, quote, '#', ';' or line break: the value goes into an rclone.conf line as is.
	secretKeyRE = regexp.MustCompile(`^[A-Za-z0-9/+=_.~-]{16,256}$`)
	utcSecondRE = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
)

// Secret is a value that must never reach a log, an error or a printed struct. Every fmt verb,
// %#v and JSON print a placeholder; Reveal is the one way to read it.
type Secret string

const redacted = "<redacted>"

func (Secret) String() string               { return redacted }
func (Secret) GoString() string             { return `"` + redacted + `"` }
func (Secret) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, redacted) }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
func (s Secret) Reveal() string             { return string(s) }

// Record is a parsed storage record.
type Record struct {
	VMID            string
	Seq             int64 // strictly increasing per VM; the guest applies a record once
	Endpoint        string
	Region          string
	Bucket          string
	Prefix          string // always "vm/<vm_id>/", with the trailing slash
	AccessKeyID     string
	SecretAccessKey Secret
	ExpiresAt       string // RFC 3339 UTC, whole seconds
}

// RecordBody is the canonical body of a storage record. The host writes it; Go builds it for the
// tests and as the reference for the host's encoder.
func RecordBody(r Record) ([]byte, error) {
	body, err := vmidentity.Canonical(vmidentity.Object{
		"access_key_id": r.AccessKeyID, "bucket": r.Bucket, "endpoint": r.Endpoint, "expires_at": r.ExpiresAt,
		"prefix": r.Prefix, "region": r.Region, "schema": Schema,
		"secret_access_key": r.SecretAccessKey.Reveal(), "seq": r.Seq, "vm_id": r.VMID,
	})
	if err != nil {
		return nil, errors.New("storage record: not encodable")
	}
	if _, err := ParseRecord(body); err != nil {
		return nil, err
	}
	return body, nil
}

// EncodeRecord is the whole 64 KiB slot 6 for a storage body. It refuses a body ParseRecord
// refuses, so a writer never frames a record the reader drops.
func EncodeRecord(body []byte) ([]byte, error) {
	if _, err := ParseRecord(body); err != nil {
		return nil, err
	}
	slot := make([]byte, vmmailbox.SlotBytes)
	copy(slot, vmassign.RecordHeader(RecordKind, body))
	copy(slot[vmmailbox.HeaderBytes:], body)
	return slot, nil
}

// DecodeRecord is the body of slot 6. A nil body and nil error is an empty slot: the header is all
// zero, because nothing was written or the host wrote the body and not yet the header. Anything
// else that does not check is ErrTorn.
func DecodeRecord(slot []byte) ([]byte, error) {
	const head = vmmailbox.HeaderBytes
	if len(slot) != vmmailbox.SlotBytes {
		return nil, ErrTorn
	}
	if bytes.Equal(slot[:head], make([]byte, head)) {
		return nil, nil
	}
	length := int(binary.BigEndian.Uint32(slot[9:13]))
	if length <= 0 || length > BodyMax {
		return nil, ErrTorn
	}
	body := slot[head : head+length]
	// Magic, kind, length and sha256 all at once: the header must be the one this body gets.
	if !bytes.Equal(slot[:head], vmassign.RecordHeader(RecordKind, body)) {
		return nil, ErrTorn
	}
	return body, nil
}

// ParseRecord accepts exactly the schema: a flat canonical object with these ten fields, each in
// its shape. Errors name the field, never its value.
func ParseRecord(body []byte) (Record, error) {
	fail := func(msg string) (Record, error) { return Record{}, errors.New("storage record: " + msg) }
	if len(body) == 0 || len(body) > BodyMax {
		return fail("must be 1 to 4096 bytes")
	}
	doc, err := vmidentity.ParseCanonical(body, 1)
	if err != nil {
		return fail("not canonical JSON")
	}
	if !vmidentity.Fields(doc, "access_key_id", "bucket", "endpoint", "expires_at", "prefix", "region",
		"schema", "secret_access_key", "seq", "vm_id") {
		return fail("missing or unknown field")
	}
	if schema, _ := vmidentity.String(doc, "schema"); schema != Schema {
		return fail("unsupported schema")
	}
	var r Record
	var ok bool
	if r.VMID, ok = vmidentity.String(doc, "vm_id"); !ok || !vmIDRE.MatchString(r.VMID) {
		return fail("vm_id invalid")
	}
	if r.Seq, ok = vmidentity.Int(doc, "seq"); !ok || r.Seq < 1 {
		return fail("seq must be a positive integer")
	}
	if r.Endpoint, ok = vmidentity.String(doc, "endpoint"); !ok || !endpointRE.MatchString(r.Endpoint) {
		return fail("endpoint must be https://host[:port]")
	}
	if r.Region, ok = vmidentity.String(doc, "region"); !ok || !regionRE.MatchString(r.Region) {
		return fail("region invalid")
	}
	if r.Bucket, ok = vmidentity.String(doc, "bucket"); !ok || !bucketRE.MatchString(r.Bucket) {
		return fail("bucket invalid")
	}
	// The folder is this VM's own and ends in "/": rclone then lists "vm/<id>/", the form a
	// sub-token answers; "vm/<id>" without the slash is refused (step 0).
	if r.Prefix, ok = vmidentity.String(doc, "prefix"); !ok || r.Prefix != "vm/"+r.VMID+"/" {
		return fail("prefix must be vm/<vm_id>/")
	}
	if r.AccessKeyID, ok = vmidentity.String(doc, "access_key_id"); !ok || !accessKeyRE.MatchString(r.AccessKeyID) {
		return fail("access_key_id invalid")
	}
	secret, ok := vmidentity.String(doc, "secret_access_key")
	if !ok || !secretKeyRE.MatchString(secret) {
		return fail("secret_access_key invalid")
	}
	r.SecretAccessKey = Secret(secret)
	if r.ExpiresAt, ok = vmidentity.String(doc, "expires_at"); !ok || !utcSecondRE.MatchString(r.ExpiresAt) {
		return fail("expires_at must be RFC 3339 UTC")
	}
	if _, err := time.Parse(time.RFC3339, r.ExpiresAt); err != nil {
		return fail("expires_at must be RFC 3339 UTC")
	}
	return r, nil
}
