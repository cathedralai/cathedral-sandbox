package vmassign

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmidentity"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmmailbox"
)

// Not a real key: test values in the shape the record allows.
const testSecret = "test-secret-not-a-real-key-0001"

func sampleStorage() Storage {
	return Storage{
		VMID: "vm-0123456789ab", Seq: 7, Endpoint: "https://s3.hippius.com", Region: "decentralized",
		Bucket: "cathedral-vm-space-1", Prefix: "vm/vm-0123456789ab/", AccessKeyID: "test-access-key-0001",
		SecretAccessKey: Secret(testSecret), ExpiresAt: "2026-12-03T10:00:00Z",
	}
}

func sampleStorageObject() vmidentity.Object {
	s := sampleStorage()
	return vmidentity.Object{
		"access_key_id": s.AccessKeyID, "bucket": s.Bucket, "endpoint": s.Endpoint, "expires_at": s.ExpiresAt,
		"prefix": s.Prefix, "region": s.Region, "schema": StorageSchema, "secret_access_key": testSecret,
		"seq": s.Seq, "vm_id": s.VMID,
	}
}

func TestStorageSlotFollowsTheAckSlot(t *testing.T) {
	if StorageOffset != AckOffset+slotBytes || StorageOffset+slotBytes > vmmailbox.MailboxBytes {
		t.Fatalf("slot 6 at %d does not follow slot 5 inside the 1 MiB disk", StorageOffset)
	}
}

func TestStorageRecordRoundTrip(t *testing.T) {
	want := sampleStorage()
	body, err := StorageBody(want)
	if err != nil {
		t.Fatal(err)
	}
	slot, err := EncodeRecord(KindStorage, body)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeRecord(slot, KindStorage)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("decode: %v", err)
	}
	parsed, err := ParseStorageBody(got)
	if err != nil || parsed != want {
		t.Fatalf("parse: %v", err)
	}
	for _, kind := range []byte{KindAssign, KindAck} {
		if _, err := DecodeRecord(slot, kind); !errors.Is(err, ErrTorn) {
			t.Fatalf("a storage record read as kind %d", kind)
		}
	}
	// No runtime effect on the VM init: its mailbox code refuses kind 6.
	if body, err := vmmailbox.DecodeSlot(slot, vmmailbox.Kind(KindStorage)); err == nil && body != nil {
		t.Fatal("vmmailbox decodes kind 6")
	}
}

// The host's encoder (the `storage` verb of vm_ctl.py, a later PR) must write these exact bytes:
// canonical JSON, the frame of kinds 4 and 5, kind 6.
func TestStorageVector(t *testing.T) {
	const wantBody = `{"access_key_id":"test-access-key-0001","bucket":"cathedral-vm-space-1",` +
		`"endpoint":"https://s3.hippius.com","expires_at":"2026-12-03T10:00:00Z","prefix":"vm/vm-0123456789ab/",` +
		`"region":"decentralized","schema":"cathedral.vm.storage/v1","secret_access_key":"` + testSecret + `",` +
		`"seq":7,"vm_id":"vm-0123456789ab"}`
	body, err := StorageBody(sampleStorage())
	if err != nil || string(body) != wantBody {
		t.Fatalf("body differs: %s (%v)", body, err)
	}
	// Magic, kind 6, length 323, sha256(body). Python's json.dumps(sort_keys=True,
	// separators=(",", ":")) of the same object gives the same bytes.
	const wantHeaderHex = "43564d4d42583100" + "06" + "00000143" +
		"0faf1fb1bd7f73cca335dd34b9762d69b6d59b3d87ddda7458ab60e07f2188fc"
	if got := hex.EncodeToString(RecordHeader(KindStorage, body)); got != wantHeaderHex {
		t.Fatalf("header differs: %s", got)
	}
}

func TestStorageRefusedBodies(t *testing.T) {
	cases := map[string]func(o vmidentity.Object){
		"unknown field":            func(o vmidentity.Object) { o["extra"] = "x" },
		"missing field":            func(o vmidentity.Object) { delete(o, "expires_at") },
		"another schema":           func(o vmidentity.Object) { o["schema"] = "cathedral.vm.storage/v2" },
		"bad vm_id":                func(o vmidentity.Object) { o["vm_id"] = "vm-XYZ" },
		"prefix without the slash": func(o vmidentity.Object) { o["prefix"] = "vm/vm-0123456789ab" },
		"another VM's prefix":      func(o vmidentity.Object) { o["prefix"] = "vm/vm-ffffffffffff/" },
		"prefix with a dot path":   func(o vmidentity.Object) { o["prefix"] = "vm/vm-0123456789ab/../" },
		"seq zero":                 func(o vmidentity.Object) { o["seq"] = int64(0) },
		"seq negative":             func(o vmidentity.Object) { o["seq"] = int64(-1) },
		"seq as text":              func(o vmidentity.Object) { o["seq"] = "7" },
		"plain http":               func(o vmidentity.Object) { o["endpoint"] = "http://s3.hippius.com" },
		"endpoint with a path":     func(o vmidentity.Object) { o["endpoint"] = "https://s3.hippius.com/x" },
		"endpoint without a dot":   func(o vmidentity.Object) { o["endpoint"] = "https://localhost" },
		"bad region":               func(o vmidentity.Object) { o["region"] = "Decentralized" },
		"bad bucket":               func(o vmidentity.Object) { o["bucket"] = "Bucket_A" },
		"access key with a slash":  func(o vmidentity.Object) { o["access_key_id"] = "test/access/key" },
		"short secret":             func(o vmidentity.Object) { o["secret_access_key"] = "short" },
		"secret with a space":      func(o vmidentity.Object) { o["secret_access_key"] = "test secret not real 0001" },
		"secret with a hash":       func(o vmidentity.Object) { o["secret_access_key"] = "test-secret#not-real-0001" },
		"expiry with an offset":    func(o vmidentity.Object) { o["expires_at"] = "2026-12-03T10:00:00+01:00" },
		"expiry with a fraction":   func(o vmidentity.Object) { o["expires_at"] = "2026-12-03T10:00:00.5Z" },
		"expiry not a date":        func(o vmidentity.Object) { o["expires_at"] = "2026-13-40T10:00:00Z" },
		"nested object":            func(o vmidentity.Object) { o["region"] = vmidentity.Object{"a": "b"} },
		"oversize":                 func(o vmidentity.Object) { o["bucket"] = strings.Repeat("a", StorageBodyMax) },
	}
	for name, change := range cases {
		o := sampleStorageObject()
		change(o)
		body, err := vmidentity.Canonical(o)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_, perr := ParseStorageBody(body)
		if perr == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(perr.Error(), testSecret) {
			t.Errorf("%s: the error holds the secret", name)
		}
		if _, err := EncodeRecord(KindStorage, body); err == nil {
			t.Errorf("%s: framed", name)
		}
	}
	// A body that is not canonical (a space) is refused before any field is read.
	good, _ := StorageBody(sampleStorage())
	if _, err := ParseStorageBody(bytes.Replace(good, []byte(`":`), []byte(`": `), 1)); err == nil {
		t.Fatal("a body with a space was accepted")
	}
}

func TestStorageSecretIsNeverPrinted(t *testing.T) {
	s := sampleStorage()
	outs := []string{
		fmt.Sprint(s), fmt.Sprintf("%v %+v %#v %s %q %x %X %d", s, s, s, s.SecretAccessKey, s.SecretAccessKey,
			s.SecretAccessKey, s.SecretAccessKey, s.SecretAccessKey),
		fmt.Sprintf("%v", &s), s.SecretAccessKey.String(), s.SecretAccessKey.GoString(),
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	outs = append(outs, string(raw))
	for _, out := range outs {
		if strings.Contains(out, testSecret) || strings.Contains(out, hex.EncodeToString([]byte(testSecret))) {
			t.Fatalf("printed the secret: %s", out)
		}
	}
	if s.SecretAccessKey.Reveal() != testSecret {
		t.Fatal("Reveal lost the value")
	}
}
