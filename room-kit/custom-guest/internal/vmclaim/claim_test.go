package vmclaim

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmassign"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmidentity"
)

// The shared vectors of PR 842 (tests/fixtures/vm_identity_v2.json), the subset these tests use.
type vectors struct {
	TestKeys map[string]struct {
		SeedHex string `json:"seed_hex"`
	} `json:"test_keys"`
	Identities map[string]struct {
		IdentityUTF8 string `json:"identity_utf8"`
		Cmdline      string `json:"cmdline"`
	} `json:"identities"`
	Assignments map[string]struct {
		Identity              string `json:"identity"`
		AssignmentUTF8        string `json:"assignment_utf8"`
		AssignmentSHA256      string `json:"assignment_sha256"`
		AuthorizedKeysUTF8    string `json:"authorized_keys_utf8"`
		AssignBodyUTF8        string `json:"assign_body_utf8"`
		AssignRecordHeaderHex string `json:"assign_record_header_hex"`
	} `json:"assignments"`
	Acks map[string]struct {
		HostKeyBlobHex string `json:"host_key_blob_hex"`
	} `json:"acks"`
	Refused struct {
		Assignments []struct {
			Name           string `json:"name"`
			IdentityUTF8   string `json:"identity_utf8"`
			AssignmentUTF8 string `json:"assignment_utf8"`
			SignatureHex   string `json:"signature_hex"`
		} `json:"assignments"`
		AssignBodies []struct {
			Name           string `json:"name"`
			AssignBodyUTF8 string `json:"assign_body_utf8"`
		} `json:"assign_bodies"`
	} `json:"refused"`
}

func load(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("../../../../tests/fixtures/vm_identity_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Assignments) < 2 || len(v.Refused.Assignments) < 5 {
		t.Fatalf("vectors unreadable: %v", err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// slotOf frames an assign body as the host writes it.
func slotOf(t *testing.T, body []byte) []byte {
	t.Helper()
	slot, err := vmassign.EncodeRecord(vmassign.KindAssign, body)
	if err != nil {
		t.Fatal(err)
	}
	return slot
}

// rawSlot frames any body with any kind, as a broken or hostile host could.
func rawSlot(kind byte, body []byte) []byte {
	slot := make([]byte, 64<<10)
	copy(slot, vmassign.RecordHeader(kind, body))
	copy(slot[45:], body)
	return slot
}

type fakeBox struct {
	slots  [][]byte // what ReadAssign returns, in order; the last one repeats
	reads  int
	acks   [][]byte
	status []string
	after  int // cancel once this many reads are done (0: never)
	cancel context.CancelFunc
}

func (b *fakeBox) ReadAssign() []byte {
	b.reads++
	if b.after > 0 && b.reads >= b.after {
		b.cancel()
	}
	if len(b.slots) == 0 {
		return nil
	}
	i := min(b.reads-1, len(b.slots)-1)
	return b.slots[i]
}
func (b *fakeBox) WriteAck(slot []byte) error { b.acks = append(b.acks, bytes.Clone(slot)); return nil }
func (b *fakeBox) WriteStatus(s string) error { b.status = append(b.status, s); return nil }

type world struct {
	t      *testing.T
	v      vectors
	root   string
	box    *fakeBox
	logs   []string
	chowns []string
	ctx    context.Context
}

// newWorld is a freshly booted v2 VM of identity a: the init's identity file in /run and the
// user's empty .ssh, as vmroot leaves them.
func newWorld(t *testing.T) *world {
	w := &world{t: t, v: load(t), root: t.TempDir(), box: &fakeBox{}}
	w.ctx, w.box.cancel = context.WithCancel(context.Background())
	if err := os.MkdirAll(filepath.Join(w.root, "run/cathedral"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.root, IdentityPath), []byte(w.v.Identities["a"].IdentityUTF8), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(w.root, "home/cathedral/.ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) config() Config {
	uid := os.Getuid()
	return Config{
		Root: w.root, Cmdline: "initrd=initrd " + w.v.Identities["a"].Cmdline + "\n", Mailbox: w.box,
		Report: func(data [64]byte) ([]byte, error) {
			r := make([]byte, vmassign.ReportBytes)
			copy(r[0x50:0x90], data[:])
			return r, nil
		},
		HostKey: func() ([]byte, error) { return unhex(w.t, w.v.Acks["installed"].HostKeyBlobHex), nil },
		Chown:   func(path string, u, g int) error { w.chowns = append(w.chowns, filepath.Base(path)); return nil },
		RootUID: uid, UserUID: uid, Poll: time.Millisecond,
		Log: func(s string) { w.logs = append(w.logs, s) },
	}
}

func (w *world) run() (Outcome, error) {
	w.t.Helper()
	return Run(w.ctx, w.config())
}

func (w *world) file(name string) []byte {
	raw, err := os.ReadFile(filepath.Join(w.root, name))
	if err != nil {
		return nil
	}
	return raw
}

// newLaunch is a reboot: guest memory (/run) is new, the encrypted root keeps its files.
func (w *world) newLaunch() {
	if err := os.RemoveAll(filepath.Join(w.root, "run/cathedral/claim")); err != nil {
		w.t.Fatal(err)
	}
	w.box = &fakeBox{slots: w.box.slots}
	w.ctx, w.box.cancel = context.WithCancel(context.Background())
}

func (w *world) ack(i int) vmassign.Ack {
	w.t.Helper()
	body, err := vmassign.DecodeRecord(w.box.acks[i], vmassign.KindAck)
	if err != nil || body == nil {
		w.t.Fatalf("ack %d: %v", i, err)
	}
	ack, err := vmassign.ParseAckBody(body)
	if err != nil {
		w.t.Fatal(err)
	}
	return ack
}

// second is another validly signed assignment for identity a: what a front that signed twice makes.
func second(t *testing.T, v vectors) (body []byte, sha string, keys string) {
	t.Helper()
	id, err := vmidentity.ParseV2([]byte(v.Identities["a"].IdentityUTF8))
	if err != nil {
		t.Fatal(err)
	}
	keys = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), bytes.Repeat([]byte{7}, 32)...)) + "\n"
	raw, err := vmassign.AssignmentDocument(id, strings.Repeat("ab", 16), []byte(keys))
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(ed25519.NewKeyFromSeed(unhex(t, v.TestKeys["assignment-a"].SeedHex)), vmassign.AssignmentMessage(raw))
	if _, err := vmassign.VerifyAssignment(id.Raw, raw, signature); err != nil {
		t.Fatal(err)
	}
	if body, err = vmassign.AssignBody(raw, signature); err != nil {
		t.Fatal(err)
	}
	a, _ := vmassign.ParseAssignment(raw)
	return body, a.SHA256Hex(), keys
}

// claimA runs a fresh VM through one empty poll, one torn record and then a-one-key.
func claimA(t *testing.T) *world {
	w := newWorld(t)
	good := slotOf(t, []byte(w.v.Assignments["a-one-key"].AssignBodyUTF8))
	torn := bytes.Clone(good)
	torn[100] ^= 1
	w.box.slots = [][]byte{nil, torn, good}
	out, err := w.run()
	if out != Claimed || err != nil {
		t.Fatalf("claim: %v %v %v", out, err, w.logs)
	}
	return w
}

func TestValidAssignmentInstallsKeysAndAcks(t *testing.T) {
	w := claimA(t)
	want := w.v.Assignments["a-one-key"]
	if got := w.file(KeysPath); string(got) != want.AuthorizedKeysUTF8 {
		t.Fatalf("authorized_keys %q", got)
	}
	if got := w.file(StoredPath); string(got) != want.AssignBodyUTF8 {
		t.Fatalf("stored %q", got)
	}
	for _, name := range []string{KeysPath, StoredPath, ClaimPath, AckPath} {
		if info, err := os.Stat(filepath.Join(w.root, name)); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// chown happened on the temp file, before the key file had its name.
	if len(w.chowns) != 1 || !strings.HasPrefix(w.chowns[0], ".assign-") {
		t.Fatalf("chown %v", w.chowns)
	}
	if !slices.Equal(w.box.status, []string{StatusWaiting, StatusClaimed}) || len(w.box.acks) != 1 {
		t.Fatalf("status %v, %d acks", w.box.status, len(w.box.acks))
	}
	// Note 3: the ack names the installed assignment, so a broker can tell its own from another.
	body, _ := vmassign.DecodeRecord(w.box.acks[0], vmassign.KindAck)
	host := unhex(t, w.v.Acks["installed"].HostKeyBlobHex)
	if _, err := vmassign.CheckAckInstalled(body, want.AssignmentSHA256, host); err != nil {
		t.Fatalf("check_ack_installed for the claimed assignment: %v", err)
	}
	if _, err := vmassign.CheckAckInstalled(body, w.v.Assignments["b-three-keys"].AssignmentSHA256, host); err == nil {
		t.Fatal("the ack passed for another assignment")
	}
	if !bytes.Equal(w.file(AckPath), body) {
		t.Fatal("the guest-memory ack differs from slot 5")
	}
	sha, ack, err := InstalledThisLaunch(w.root, os.Getuid())
	if err != nil || sha != want.AssignmentSHA256 || !bytes.Equal(ack, body) {
		t.Fatalf("InstalledThisLaunch: %v %s", err, sha)
	}
}

func TestSecondValidAssignmentAfterClaimIsRefused(t *testing.T) {
	w := claimA(t)
	keys, stored, acks := w.file(KeysPath), w.file(StoredPath), len(w.box.acks)
	otherBody, otherSHA, _ := second(t, w.v)
	// Same launch, the service restarted (or a second instance): slot 4 now holds another valid one.
	w.box.slots = [][]byte{slotOf(t, otherBody)}
	for range 2 {
		out, err := w.run()
		if out != Claimed || err != nil {
			t.Fatalf("restart: %v %v", out, err)
		}
	}
	if !bytes.Equal(w.file(KeysPath), keys) || !bytes.Equal(w.file(StoredPath), stored) || len(w.box.acks) != acks {
		t.Fatal("a second valid assignment changed the keys, the stored assignment or the ack")
	}
	if !slices.ContainsFunc(w.logs, func(s string) bool { return strings.Contains(s, "DOUBLE SIGNING") && strings.Contains(s, otherSHA) }) {
		t.Fatalf("double signing not logged: %v", w.logs)
	}
}

func TestRestartBetweenFenceAndAckFinishesTheFirst(t *testing.T) {
	w := claimA(t)
	// A crash after the fence and before the ack: the restart acks the fenced assignment, not slot 4's.
	os.Remove(filepath.Join(w.root, AckPath))
	os.Remove(filepath.Join(w.root, KeysPath))
	otherBody, _, _ := second(t, w.v)
	w.box.slots = [][]byte{slotOf(t, otherBody)}
	if out, err := w.run(); out != Claimed || err != nil {
		t.Fatalf("resume: %v %v", out, err)
	}
	want := w.v.Assignments["a-one-key"]
	if string(w.file(KeysPath)) != want.AuthorizedKeysUTF8 || w.ack(len(w.box.acks)-1).AssignmentSHA256 != want.AssignmentSHA256 {
		t.Fatal("the restart did not finish the fenced assignment")
	}
}

func TestRebootKeepsTheClaimAndAcksThisLaunch(t *testing.T) {
	w := claimA(t)
	otherBody, _, _ := second(t, w.v)
	w.box.slots = [][]byte{slotOf(t, otherBody)}
	w.newLaunch()
	if out, err := w.run(); out != Claimed || err != nil {
		t.Fatalf("reboot: %v %v", out, err)
	}
	want := w.v.Assignments["a-one-key"]
	if string(w.file(KeysPath)) != want.AuthorizedKeysUTF8 || len(w.box.acks) != 1 ||
		w.ack(0).State != vmassign.StateInstalled || w.ack(0).AssignmentSHA256 != want.AssignmentSHA256 {
		t.Fatal("a reboot did not ack the stored assignment for this launch")
	}
	if !slices.Equal(w.box.status, []string{StatusClaimed}) || w.box.reads != 1 {
		t.Fatalf("a claimed VM waited again: status %v, reads %d", w.box.status, w.box.reads)
	}
}

func TestRebootWithChangedKeysAcksRefused(t *testing.T) {
	w := claimA(t)
	changed := append(w.file(KeysPath), []byte("ssh-ed25519 AAAA\n")...)
	os.WriteFile(filepath.Join(w.root, KeysPath), changed, 0o600)
	w.newLaunch()
	if out, err := w.run(); out != Refused || err != nil {
		t.Fatalf("reboot: %v %v", out, err)
	}
	if !bytes.Equal(w.file(KeysPath), changed) || w.ack(0).State != vmassign.StateRefused ||
		w.ack(0).AssignmentSHA256 != w.v.Assignments["a-one-key"].AssignmentSHA256 {
		t.Fatal("changed keys were not refused as r5 3.7 says, or were touched")
	}
}

func TestRebootWithKeysModeChangedAcksRefused(t *testing.T) {
	w := claimA(t)
	os.Chmod(filepath.Join(w.root, KeysPath), 0o644)
	w.newLaunch()
	if out, err := w.run(); out != Refused || err != nil || w.ack(0).State != vmassign.StateRefused {
		t.Fatalf("a key file of mode 0644: %v %v", out, err)
	}
}

// Each record a host may leave in slot 4 that is not a valid assignment for this VM: ignored, polled
// again, nothing written, no slot spent (R2). A valid record after them still claims.
func TestInvalidRecordsChangeNothing(t *testing.T) {
	v := load(t)
	good := []byte(v.Assignments["a-one-key"].AssignBodyUTF8)
	goodSlot := slotOf(t, good)
	cases := map[string][]byte{
		"header without body": append(bytes.Clone(goodSlot[:45]), make([]byte, len(goodSlot)-45)...),
		"body without header": append(make([]byte, 45), goodSlot[45:]...),
		"truncated body":      func() []byte { s := bytes.Clone(goodSlot); s[45+len(good)-1] = 0; return s }(),
		"wrong kind":          rawSlot(vmassign.KindAck, good),
		"kind 1 status":       rawSlot(1, good),
		"oversize":            func() []byte { s := bytes.Clone(goodSlot); binary.BigEndian.PutUint32(s[9:13], 16385); return s }(),
		"another identity":    slotOf(t, []byte(v.Assignments["b-three-keys"].AssignBodyUTF8)),
		"garbage":             bytes.Repeat([]byte{0xff}, 64<<10),
	}
	for _, c := range v.Refused.Assignments {
		if c.IdentityUTF8 != v.Identities["a"].IdentityUTF8 {
			continue
		}
		if body, err := vmassign.AssignBody([]byte(c.AssignmentUTF8), unhex(t, c.SignatureHex)); err == nil {
			cases["vector: "+c.Name] = slotOf(t, body)
		}
	}
	for _, c := range v.Refused.AssignBodies {
		cases["vector body: "+c.Name] = rawSlot(vmassign.KindAssign, []byte(c.AssignBodyUTF8))
	}
	if len(cases) < 15 {
		t.Fatalf("only %d cases", len(cases))
	}
	for name, slot := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.box.slots, w.box.after = [][]byte{slot}, 5
			if out, err := w.run(); !errors.Is(err, context.Canceled) || out != Inert {
				t.Fatalf("not ignored: %v %v %v", out, err, w.logs)
			}
			for _, f := range []string{KeysPath, StoredPath, ClaimPath, AckPath} {
				if w.file(f) != nil {
					t.Fatalf("%s written", f)
				}
			}
			if len(w.box.acks) != 0 || !slices.Equal(w.box.status, []string{StatusWaiting}) {
				t.Fatalf("acks %d status %v", len(w.box.acks), w.box.status)
			}
			// The bad record spent nothing: the valid one still claims.
			w.newLaunch()
			w.box.slots = [][]byte{slot, goodSlot}
			if out, err := w.run(); out != Claimed || err != nil || string(w.file(KeysPath)) != v.Assignments["a-one-key"].AuthorizedKeysUTF8 {
				t.Fatalf("the valid record after it: %v %v", out, err)
			}
		})
	}
}

func TestV1VMIsInert(t *testing.T) {
	w := newWorld(t)
	os.Remove(filepath.Join(w.root, IdentityPath)) // the init writes it for v2 identities only
	w.box.slots = [][]byte{slotOf(t, []byte(w.v.Assignments["a-one-key"].AssignBodyUTF8))}
	if out, err := w.run(); out != Inert || err != nil {
		t.Fatalf("%v %v", out, err)
	}
	if w.box.reads != 0 || len(w.box.acks) != 0 || len(w.box.status) != 0 || w.file(KeysPath) != nil {
		t.Fatal("a v1 VM touched the mailbox or the keys")
	}
}

func TestRefusalsBeforeAnyClaim(t *testing.T) {
	cases := map[string]func(w *world){
		"authorized_keys before any assignment": func(w *world) {
			os.WriteFile(filepath.Join(w.root, KeysPath), []byte("ssh-ed25519 AAAA\n"), 0o600)
		},
		"stored assignment invalid": func(w *world) {
			os.MkdirAll(filepath.Join(w.root, filepath.Dir(StoredPath)), 0o700)
			os.WriteFile(filepath.Join(w.root, StoredPath), []byte(`{"x":"y"}`), 0o600)
		},
		"stored assignment readable by others": func(w *world) {
			os.MkdirAll(filepath.Join(w.root, filepath.Dir(StoredPath)), 0o700)
			os.WriteFile(filepath.Join(w.root, StoredPath), []byte(w.v.Assignments["a-one-key"].AssignBodyUTF8), 0o644)
			os.Chmod(filepath.Join(w.root, StoredPath), 0o644)
		},
		"identity not the cmdline's": func(w *world) {
			os.WriteFile(filepath.Join(w.root, IdentityPath), []byte(w.v.Identities["b"].IdentityUTF8), 0o644)
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			setup(w)
			w.box.slots = [][]byte{slotOf(t, []byte(w.v.Assignments["a-one-key"].AssignBodyUTF8))}
			if out, err := w.run(); out != Refused || err != nil {
				t.Fatalf("%v %v", out, err)
			}
			if w.box.reads > 1 || w.file(ClaimPath) != nil || len(w.box.acks) != 1 || w.ack(0).State != vmassign.StateRefused ||
				!slices.Equal(w.box.status, []string{StatusRefused}) {
				t.Fatalf("reads %d acks %d status %v", w.box.reads, len(w.box.acks), w.box.status)
			}
		})
	}
}

// A second instance that lost the fence to another assignment leaves the ack and status alone.
func TestLostFenceTouchesNothing(t *testing.T) {
	w := newWorld(t)
	otherBody, _, _ := second(t, w.v)
	os.MkdirAll(filepath.Join(w.root, filepath.Dir(ClaimPath)), 0o700)
	os.WriteFile(filepath.Join(w.root, ClaimPath), otherBody, 0o600)
	id, _ := vmidentity.ParseV2([]byte(w.v.Identities["a"].IdentityUTF8))
	k := &claim{c: w.config(), id: id}
	body := []byte(w.v.Assignments["a-one-key"].AssignBodyUTF8)
	a, err := k.verifyBody(body)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := finish(k, a.SHA256Hex(), k.install(a, body)); out != Refused || err != nil {
		t.Fatalf("%v %v", out, err)
	}
	if len(w.box.acks) != 0 || len(w.box.status) != 0 || w.file(KeysPath) != nil || !bytes.Equal(w.file(ClaimPath), otherBody) {
		t.Fatal("the losing instance wrote")
	}
}

func TestIgnoredRecordsLogBounded(t *testing.T) {
	w := newWorld(t)
	for i := range 100 {
		s := bytes.Repeat([]byte{0xee}, 64<<10)
		s[0] = byte(i)
		w.box.slots = append(w.box.slots, s)
	}
	w.box.after = 100
	w.run()
	if n := len(w.logs); n > ignoredLogMax+2 {
		t.Fatalf("%d log lines for 100 bad records", n)
	}
}

// Nothing secret or key-shaped reaches the log: no key line, no assignment bytes, no signature, and
// no test seed. Only digests and reasons.
func TestLogsCarryNoKeyMaterial(t *testing.T) {
	w := claimA(t)
	otherBody, _, otherKeys := second(t, w.v)
	w.box.slots = [][]byte{slotOf(t, otherBody)}
	w.run()
	want := w.v.Assignments["a-one-key"]
	var sig struct {
		Signature  string `json:"signature_b64"`
		Assignment string `json:"assignment_b64"`
	}
	json.Unmarshal([]byte(want.AssignBodyUTF8), &sig)
	banned := []string{strings.Fields(want.AuthorizedKeysUTF8)[1], strings.Fields(otherKeys)[1], sig.Signature,
		sig.Assignment[:24], w.v.TestKeys["assignment-a"].SeedHex, "ssh-ed25519 "}
	for _, line := range w.logs {
		for _, b := range banned {
			if strings.Contains(line, b) {
				t.Fatalf("log line carries key material: %q", line)
			}
		}
	}
}
