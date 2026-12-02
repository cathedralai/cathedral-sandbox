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
	"fmt"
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
	// The crash came before the keys, so before the install marker that follows them too.
	os.Remove(filepath.Join(w.root, AckPath))
	os.Remove(filepath.Join(w.root, KeysPath))
	os.Remove(filepath.Join(w.root, InstalledPath))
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

// The PR 876 HOLD at f850124a: a customer deletes authorized_keys to cut off a leaked key and
// reboots. The keys must stay gone, slot 5 must say refused and attest must not say installed.
func TestRebootWithKeysDeletedAcksRefused(t *testing.T) {
	w := claimA(t)
	if err := os.Remove(filepath.Join(w.root, KeysPath)); err != nil {
		t.Fatal(err)
	}
	w.newLaunch()
	if out, err := w.run(); out != Refused || err != nil {
		t.Fatalf("reboot: %v %v %v", out, err, w.logs)
	}
	if w.file(KeysPath) != nil {
		t.Fatal("the deleted authorized_keys came back")
	}
	if len(w.box.acks) != 1 || w.ack(0).State != vmassign.StateRefused ||
		w.ack(0).AssignmentSHA256 != w.v.Assignments["a-one-key"].AssignmentSHA256 {
		t.Fatal("not acked refused for the claimed assignment")
	}
	if _, _, err := InstalledThisLaunch(w.root, os.Getuid()); err == nil {
		t.Fatal("attest would say installed")
	}
}

// The first install is fence, stored copy, keys, install marker, ack. A crash before the marker has
// sent no installed ack, so the next run, a restart or a reboot, finishes the first install. A crash
// after the marker acks the keys as they are.
func TestCrashDuringFirstInstallFinishes(t *testing.T) {
	want := load(t).Assignments["a-one-key"]
	cases := map[string][]string{ // what the crash left unwritten, besides the ack
		"before the keys":   {KeysPath, InstalledPath},
		"before the marker": {InstalledPath},
		"before the ack":    nil,
	}
	for name, unwritten := range cases {
		for _, reboot := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s reboot=%v", name, reboot), func(t *testing.T) {
				w := claimA(t)
				for _, f := range append([]string{AckPath}, unwritten...) {
					if err := os.Remove(filepath.Join(w.root, f)); err != nil {
						t.Fatal(err)
					}
				}
				if reboot {
					w.newLaunch()
				}
				acks := len(w.box.acks)
				if out, err := w.run(); out != Claimed || err != nil {
					t.Fatalf("%v %v %v", out, err, w.logs)
				}
				if string(w.file(KeysPath)) != want.AuthorizedKeysUTF8 ||
					!bytes.Equal(w.file(InstalledPath), installedMarker(want.AssignmentSHA256)) ||
					len(w.box.acks) != acks+1 || w.ack(acks).State != vmassign.StateInstalled ||
					w.ack(acks).AssignmentSHA256 != want.AssignmentSHA256 {
					t.Fatal("the first install was not finished and acked installed")
				}
			})
		}
	}
}

// A marker that is not exactly this assignment's (another one's, torn, empty, not root's private
// regular file) is refused on reboot whether the keys are intact or gone, and nothing is written.
func TestRebootWithBadMarkerRefusesAndWritesNothing(t *testing.T) {
	v := load(t)
	good := installedMarker(v.Assignments["a-one-key"].AssignmentSHA256)
	write := func(b []byte) func(t *testing.T, path string) {
		return func(t *testing.T, path string) {
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	cases := map[string]func(t *testing.T, path string){
		"another assignment's": write(installedMarker(v.Assignments["b-three-keys"].AssignmentSHA256)),
		"empty":                write(nil),
		"torn":                 write(good[:len(good)/2]),
		"no newline":           write(good[:len(good)-1]),
		"longer":               write(append(bytes.Clone(good), 'x')),
		"garbage":              write(bytes.Repeat([]byte{0xff}, len(good))),
		"readable by others": func(t *testing.T, path string) {
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"a link to a good copy": func(t *testing.T, path string) {
			elsewhere := filepath.Join(t.TempDir(), "installed")
			write(good)(t, elsewhere)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(elsewhere, path); err != nil {
				t.Fatal(err)
			}
		},
		"a directory": func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, spoil := range cases {
		for _, keysGone := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s keysGone=%v", name, keysGone), func(t *testing.T) {
				w := claimA(t)
				spoil(t, filepath.Join(w.root, InstalledPath))
				if keysGone {
					if err := os.Remove(filepath.Join(w.root, KeysPath)); err != nil {
						t.Fatal(err)
					}
				}
				keys := w.file(KeysPath)
				w.newLaunch()
				if out, err := w.run(); out != Refused || err != nil {
					t.Fatalf("%v %v %v", out, err, w.logs)
				}
				if !bytes.Equal(w.file(KeysPath), keys) || len(w.box.acks) != 1 || w.ack(0).State != vmassign.StateRefused ||
					w.ack(0).AssignmentSHA256 != v.Assignments["a-one-key"].AssignmentSHA256 {
					t.Fatal("a bad marker was not refused, or the keys were touched")
				}
			})
		}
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
		// Claimed once, then the stored copy and the keys were removed: slot 4 still holds the
		// assignment, and installing it again would undo the removal.
		"install marker without a stored assignment": func(w *world) {
			os.MkdirAll(filepath.Join(w.root, filepath.Dir(InstalledPath)), 0o700)
			os.WriteFile(filepath.Join(w.root, InstalledPath), installedMarker(w.v.Assignments["a-one-key"].AssignmentSHA256), 0o600)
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
