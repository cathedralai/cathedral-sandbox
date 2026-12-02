package vmassign

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmidentity"
)

// The storage record (kind 6, AB#1147, storage spec r2 4.2): the host's `vm-ctl.sh storage <id>`
// writes it to slot 6 for a VM whose /storage is a Hippius folder, and the guest's
// cathedral-storage sync (internal/vmstorage) reads it every 30 s. It carries the folder and a
// scoped S3 key for it. Slot 6 is unsigned and the host can read the key, so the key reaches
// only this VM's folder: a sub-token is refused everywhere outside its prefix and bucket (step 0
// test 4, 29 of 29). The data in the folder is encrypted with a key that never leaves the VM.

const (
	StorageOffset  = 320 << 10
	KindStorage    = 6
	StorageSchema  = "cathedral.vm.storage/v1"
	StorageBodyMax = 4096
)

var (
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

// Storage is a parsed storage record.
type Storage struct {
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

// StorageBody is the canonical body of a storage record. The host writes it; Go builds it for
// the tests and as the reference for the host's encoder.
func StorageBody(s Storage) ([]byte, error) {
	body, err := vmidentity.Canonical(vmidentity.Object{
		"access_key_id": s.AccessKeyID, "bucket": s.Bucket, "endpoint": s.Endpoint, "expires_at": s.ExpiresAt,
		"prefix": s.Prefix, "region": s.Region, "schema": StorageSchema,
		"secret_access_key": s.SecretAccessKey.Reveal(), "seq": s.Seq, "vm_id": s.VMID,
	})
	if err != nil {
		return nil, errors.New("storage: not encodable")
	}
	if _, err := ParseStorageBody(body); err != nil {
		return nil, err
	}
	return body, nil
}

// ParseStorageBody accepts exactly the schema: a flat canonical object with these ten fields,
// each in its shape. Errors name the field, never its value.
func ParseStorageBody(body []byte) (Storage, error) {
	fail := func(msg string) (Storage, error) { return Storage{}, errors.New("storage: " + msg) }
	if len(body) == 0 || len(body) > StorageBodyMax {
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
	if schema, _ := vmidentity.String(doc, "schema"); schema != StorageSchema {
		return fail("unsupported schema")
	}
	var s Storage
	var ok bool
	if s.VMID, ok = vmidentity.String(doc, "vm_id"); !ok || !vmIDRE.MatchString(s.VMID) {
		return fail("vm_id invalid")
	}
	if s.Seq, ok = vmidentity.Int(doc, "seq"); !ok || s.Seq < 1 {
		return fail("seq must be a positive integer")
	}
	if s.Endpoint, ok = vmidentity.String(doc, "endpoint"); !ok || !endpointRE.MatchString(s.Endpoint) {
		return fail("endpoint must be https://host[:port]")
	}
	if s.Region, ok = vmidentity.String(doc, "region"); !ok || !regionRE.MatchString(s.Region) {
		return fail("region invalid")
	}
	if s.Bucket, ok = vmidentity.String(doc, "bucket"); !ok || !bucketRE.MatchString(s.Bucket) {
		return fail("bucket invalid")
	}
	// The folder is this VM's own and ends in "/": rclone then lists "vm/<id>/", the form a
	// sub-token answers; "vm/<id>" without the slash is refused (step 0).
	if s.Prefix, ok = vmidentity.String(doc, "prefix"); !ok || s.Prefix != "vm/"+s.VMID+"/" {
		return fail("prefix must be vm/<vm_id>/")
	}
	if s.AccessKeyID, ok = vmidentity.String(doc, "access_key_id"); !ok || !accessKeyRE.MatchString(s.AccessKeyID) {
		return fail("access_key_id invalid")
	}
	secret, ok := vmidentity.String(doc, "secret_access_key")
	if !ok || !secretKeyRE.MatchString(secret) {
		return fail("secret_access_key invalid")
	}
	s.SecretAccessKey = Secret(secret)
	if s.ExpiresAt, ok = vmidentity.String(doc, "expires_at"); !ok || !utcSecondRE.MatchString(s.ExpiresAt) {
		return fail("expires_at must be RFC 3339 UTC")
	}
	if _, err := time.Parse(time.RFC3339, s.ExpiresAt); err != nil {
		return fail("expires_at must be RFC 3339 UTC")
	}
	return s, nil
}
