// Package vmclaim is the guest side of the premade VM hand-over (AB 1033, spec r6 2.1 to 2.5, r5
// 3.7): `cathedral-vm assign-wait`. A v2 pool VM boots with no login key. This service polls
// mailbox slot 4 while sshd runs; the first assignment that verifies under the identity's
// assignment key is claimed, its keys installed and an ack written to slot 5. Every later one is
// refused. Pure Go: the mailbox, the chip report, the host key and chown are seams, so the rules
// are tested on any machine; cmd/cathedral-vm wires the real ones.
//
// What it assumes about the host (r6 R2, review note 2): one writer per mailbox (the host's vm-ctl
// lock), and the host writes the slot 4 body first and its header last. It does not depend on
// either for safety: a record is acted on only when its header, sha256, canonical body and
// signature all check, and anything else is ignored and polled again, never refused.
//
// The claim fence (review note 1): the accepted assign body goes first to run/cathedral/claim
// (guest memory, which the host cannot read or write without a new launch), created exclusively,
// then to the encrypted root. A restart of this service in the same launch reads the fence; a
// reboot reads the root. Either way the first valid assignment wins and no other is installed.
// Rolling the encrypted disk back between launches is disk freshness, out of scope (r5 3.1).
//
// The install marker (PR 876 review): after the keys and before the first installed ack, a marker
// naming the assignment's sha256 is made durable on the encrypted root. From then on the keys
// belong to the customer: a later boot that finds them removed or changed acks refused and never
// writes them again, so a customer who deletes authorized_keys to cut off a leaked key stays cut
// off across reboots. No marker means no installed ack was ever sent from this disk, so the
// install is still the first one and may finish.
package vmclaim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmassign"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmidentity"
)

// Paths under Config.Root ("/" in the guest).
const (
	IdentityPath = "run/cathedral/vm-identity.json" // vmroot.WriteAssignRuntime, v2 VMs only
	ClaimPath    = "run/cathedral/claim/assign"     // the fence: the accepted assign body, this launch
	AckPath      = "run/cathedral/claim/ack"        // the ack body this launch wrote
	StoredPath   = "var/lib/cathedral/assignment.json"
	KeysPath     = "home/cathedral/.ssh/authorized_keys"
	// The install marker: installedMarker(sha), durable before the first installed ack.
	InstalledPath = "var/lib/cathedral/installed"
)

// installedMarker is the whole body of the install marker for one assignment. Any other bytes at
// InstalledPath (another assignment's, torn, empty) are refused, never rewritten.
func installedMarker(shaHex string) []byte { return []byte("installed " + shaHex + "\n") }

// Status states written to mailbox slot 0 (vm_state on the host; advisory, as every guest record).
const (
	StatusWaiting = "waiting"
	StatusClaimed = "claimed"
	StatusRefused = "refused"
)

// Outcome is how Run ended. main exits 0 for Inert and Claimed, 3 for Refused (the unit's
// RestartPreventExitStatus), and 1 for an error, which systemd restarts.
type Outcome int

const (
	Inert   Outcome = iota // no v2 identity: a v1 VM, nothing read or written
	Claimed                // an assignment is installed and this launch has its ack
	Refused                // final: no key will be installed by this launch
)

// Mailbox is the guest's view of the mailbox disk.
type Mailbox interface {
	// ReadAssign returns slot 4's 64 KiB, or nil when its header is empty or the read failed.
	ReadAssign() []byte
	// WriteAck writes a whole slot 5 record: the body first, the header last.
	WriteAck(slot []byte) error
	// WriteStatus rewrites slot 0 with state, keeping the init's key id and report.
	WriteStatus(state string) error
}

// Config holds the seams. RootUID and UserUID are the owners the files must have: 0 and 1000 in
// the guest (vmroot's cathedral user), the test's own uid in tests.
type Config struct {
	Root    string
	Cmdline string // /proc/cmdline
	Mailbox Mailbox
	Report  func(data [64]byte) ([]byte, error)
	HostKey func() ([]byte, error) // the ssh-ed25519 host key's wire blob
	Chown   func(path string, uid, gid int) error
	RootUID int
	UserUID int
	Poll    time.Duration
	Log     func(string)
}

const ignoredLogMax = 32

type claim struct {
	c  Config
	id vmidentity.Identity
}

// errLost is a fence held by another assignment, met only by a second instance racing the first:
// it leaves the ack and status to the instance that holds the fence.
var errLost = errors.New("another assignment holds this launch")

type refusal struct{ why string }

func (r refusal) Error() string { return r.why }

// Run is the whole service. It returns when the VM is claimed (now or earlier), refused, or ctx ends.
func Run(ctx context.Context, c Config) (Outcome, error) {
	raw, err := readPrivate(filepath.Join(c.Root, IdentityPath), vmidentity.DocMax, c.RootUID, false)
	if errors.Is(err, fs.ErrNotExist) {
		c.Log("assign-wait: no v2 identity; nothing to do")
		return Inert, nil
	}
	if err != nil {
		return 0, err
	}
	id, err := vmidentity.CheckV2(raw, c.Cmdline)
	if err != nil {
		// Without the measured identity no assignment can be verified, so none is ever installed.
		return finish(&claim{c: c}, "", refusal{"identity: " + err.Error()})
	}
	k := &claim{c: c, id: id}
	// A fence or stored copy that cannot be read cannot say who claimed the VM, so nothing is installed.
	fence, err := readPrivate(filepath.Join(c.Root, ClaimPath), vmassign.AssignBodyMax, c.RootUID, true)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return finish(k, "", refusal{"claim fence unreadable: " + err.Error()})
	}
	stored := fence
	if stored == nil {
		if stored, err = readPrivate(filepath.Join(c.Root, StoredPath), vmassign.AssignBodyMax, c.RootUID, true); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return finish(k, "", refusal{"stored assignment unreadable: " + err.Error()})
		}
	}
	if stored != nil {
		a, err := k.verifyBody(stored)
		if err != nil {
			return finish(k, "", refusal{"stored assignment invalid: " + err.Error()})
		}
		k.noteOther(a)
		if fence != nil && exists(filepath.Join(c.Root, AckPath)) {
			c.Log("assign-wait: claimed earlier in this launch by assignment " + a.SHA256Hex() + "; refusing any other")
			return Claimed, nil
		}
		return finish(k, a.SHA256Hex(), k.install(a, stored))
	}
	if _, err := os.Lstat(filepath.Join(c.Root, KeysPath)); !errors.Is(err, fs.ErrNotExist) {
		return finish(k, "", refusal{"authorized_keys exists before any assignment"})
	}
	// A marker with no stored copy is a disk that was claimed and lost its record: never claimed again.
	if _, err := os.Lstat(filepath.Join(c.Root, InstalledPath)); !errors.Is(err, fs.ErrNotExist) {
		return finish(k, "", refusal{"install marker exists without a stored assignment"})
	}
	if err := c.Mailbox.WriteStatus(StatusWaiting); err != nil {
		c.Log("assign-wait: status waiting not written: " + err.Error())
	}
	c.Log("assign-wait: waiting for the signed assignment in slot 4")
	tick := time.NewTicker(c.Poll)
	defer tick.Stop()
	var ignored [32]byte
	logged := 0
	for {
		if slot := c.Mailbox.ReadAssign(); slot != nil {
			assignment, signature, ok := vmassign.AssignFromSlot(slot)
			var a vmassign.Assignment
			err := errors.New("torn, oversize or malformed record")
			if ok {
				a, err = vmassign.VerifyAssignment(id.Raw, assignment, signature)
			}
			if err == nil {
				body, berr := vmassign.AssignBody(assignment, signature)
				if berr != nil {
					return 0, berr
				}
				c.Log("assign-wait: assignment " + a.SHA256Hex() + " verifies; installing")
				return finish(k, a.SHA256Hex(), k.install(a, body))
			}
			// R2: a partial or invalid record is ignored and polled again. Logged once per distinct
			// slot, digest and reason only, and at most ignoredLogMax times, since the host picks them.
			if sum := sha256.Sum256(slot); sum != ignored && logged < ignoredLogMax {
				ignored, logged = sum, logged+1
				c.Log("assign-wait: ignored slot 4 record " + hex.EncodeToString(sum[:8]) + ": " + err.Error())
			}
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-tick.C:
		}
	}
}

// finish turns install's result into the ack and status. A refusal acks `refused` once, for the
// claimed assignment when there is one; a lost fence touches nothing.
func finish(k *claim, shaHex string, err error) (Outcome, error) {
	var r refusal
	switch {
	case err == nil:
		if err := k.ack(vmassign.StateInstalled, shaHex); err != nil {
			return 0, err
		}
		k.status(StatusClaimed)
		k.c.Log("assign-wait: installed assignment " + shaHex + "; acked")
		return Claimed, nil
	case errors.Is(err, errLost):
		k.c.Log("assign-wait: " + err.Error() + "; leaving it as it is")
		return Refused, nil
	case errors.As(err, &r):
		k.c.Log("assign-wait: refused: " + r.why)
		if shaHex == "" {
			shaHex = vmassign.NoAssignmentSHA256
		}
		if aerr := k.ack(vmassign.StateRefused, shaHex); aerr != nil {
			k.c.Log("assign-wait: refused ack not written: " + aerr.Error())
		}
		k.status(StatusRefused)
		return Refused, nil
	}
	return 0, err
}

func (k *claim) status(state string) {
	if err := k.c.Mailbox.WriteStatus(state); err != nil {
		k.c.Log("assign-wait: status " + state + " not written: " + err.Error())
	}
}

func (k *claim) verifyBody(body []byte) (vmassign.Assignment, error) {
	assignment, signature, err := vmassign.ParseAssignBody(body)
	if err != nil {
		return vmassign.Assignment{}, err
	}
	return vmassign.VerifyAssignment(k.id.Raw, assignment, signature)
}

// noteOther logs a second valid assignment still in slot 4 after a claim: a front that signed
// twice (r5 3.7). The claimed one stays; nothing is written.
func (k *claim) noteOther(claimed vmassign.Assignment) {
	slot := k.c.Mailbox.ReadAssign()
	if slot == nil {
		return
	}
	assignment, signature, ok := vmassign.AssignFromSlot(slot)
	if !ok {
		return
	}
	if a, err := vmassign.VerifyAssignment(k.id.Raw, assignment, signature); err == nil && a.SHA256Hex() != claimed.SHA256Hex() {
		k.c.Log("assign-wait: DOUBLE SIGNING: slot 4 holds valid assignment " + a.SHA256Hex() +
			"; keeping " + claimed.SHA256Hex())
	}
}

// install is idempotent for one assignment: the fence, the stored copy, the keys, then the install
// marker, each made once and otherwise required to equal what this assignment gives. The keys are
// written only while the marker is absent; once it is there they are checked, never written.
func (k *claim) install(a vmassign.Assignment, body []byte) error {
	c := k.c
	if err := os.MkdirAll(filepath.Join(c.Root, filepath.Dir(ClaimPath)), 0o700); err != nil {
		return err
	}
	if err := k.writeOnce(ClaimPath, body, -1, errLost); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(c.Root, filepath.Dir(StoredPath)), 0o700); err != nil {
		return err
	}
	if err := k.writeOnce(StoredPath, body, -1, refusal{"the stored assignment is another one"}); err != nil {
		return err
	}
	differ := refusal{"authorized_keys differs from the assignment"}
	marker := installedMarker(a.SHA256Hex())
	held, err := readPrivate(filepath.Join(c.Root, InstalledPath), len(marker), c.RootUID, true)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// The marker precedes every installed ack, so none was ever sent from this disk: this is still
		// the first install. Keys a crash left behind are kept only if they are exactly the assignment's.
		if err := k.writeOnce(KeysPath, a.AuthorizedKeys, c.UserUID, differ); err != nil {
			return err
		}
		if err := k.writeOnce(InstalledPath, marker, -1, refusal{"the install marker names another assignment"}); err != nil {
			return err
		}
	case err != nil:
		return refusal{"install marker unreadable: " + err.Error()}
	case !bytes.Equal(held, marker):
		return refusal{"install marker is torn or names another assignment"}
	default:
		// Installed before: the customer may have removed or changed the keys since. Either is refused.
		keys, err := os.ReadFile(filepath.Join(c.Root, KeysPath))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return refusal{"authorized_keys was removed after install"}
		case err != nil:
			return refusal{"authorized_keys unreadable after install: " + err.Error()}
		case !bytes.Equal(keys, a.AuthorizedKeys):
			return differ
		}
	}
	// r5 3.7: owner and mode are checked before the ack. A file this service did not make that way
	// (changed after an earlier claim) is a final refusal, not a failure systemd would retry.
	for path, uid := range map[string]int{StoredPath: c.RootUID, KeysPath: c.UserUID, InstalledPath: c.RootUID} {
		if err := checkOwner(filepath.Join(c.Root, path), uid); err != nil {
			return refusal{err.Error()}
		}
	}
	return nil
}

// writeOnce makes name hold data, 0600: a temp file, fsync, chown when uid >= 0 (before it has the
// name, as first boot does), a link that never replaces, then a directory fsync. An existing file
// with other bytes is differ.
func (k *claim) writeOnce(name string, data []byte, uid int, differ error) error {
	path := filepath.Join(k.c.Root, name)
	if old, err := os.ReadFile(path); err == nil {
		if bytes.Equal(old, data) {
			return nil
		}
		return differ
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".assign-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if err == nil && uid >= 0 {
		err = k.c.Chown(tmp.Name(), uid, uid)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return k.writeOnce(name, data, uid, differ)
		}
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ack writes the ack for this launch: REPORT_DATA commits to the state, the assignment's sha256 and
// the host key (vmassign.AckReportData), so the host and the broker can tell their assignment from
// another (review note 3, check_ack_installed). A copy in guest memory is what `cathedral-attest`
// shows the customer's verifier.
func (k *claim) ack(state vmassign.State, shaHex string) error {
	blob, err := k.c.HostKey()
	if err != nil {
		return fmt.Errorf("host key: %w", err)
	}
	hostKey, err := vmassign.HostKeySHA256(blob)
	if err != nil {
		return err
	}
	data, err := vmassign.AckReportData(state, shaHex, hostKey)
	if err != nil {
		return err
	}
	report, err := k.c.Report(data)
	if err != nil {
		return fmt.Errorf("ack report: %w", err)
	}
	body, err := vmassign.AckBody(state, shaHex, hostKey, report)
	if err != nil {
		return err
	}
	slot, err := vmassign.EncodeRecord(vmassign.KindAck, body)
	if err != nil {
		return err
	}
	if err := k.c.Mailbox.WriteAck(slot); err != nil {
		return err
	}
	// Only after slot 5 holds it: a restart that finds this file does not ack again.
	if state == vmassign.StateInstalled {
		return os.WriteFile(filepath.Join(k.c.Root, AckPath), body, 0o600)
	}
	return nil
}

// readPrivate reads a regular file without following a link. It must be owned by uid and, when
// private, have no group or other bits; a file that is not is an error, not a missing file.
func readPrivate(path string, max int, uid int, private bool) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || int(st.Uid) != uid || info.Size() > int64(max) ||
		(private && info.Mode().Perm()&0o077 != 0) || info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s must be a regular file of uid %d, at most %d bytes, writable by its owner only", filepath.Base(path), uid, max)
	}
	buf := make([]byte, info.Size())
	if _, err := f.ReadAt(buf, 0); err != nil && info.Size() > 0 {
		return nil, err
	}
	return buf, nil
}

// checkOwner is r5 3.7's check before the ack: the file is uid's, 0600, a regular file.
func checkOwner(path string, uid int) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || int(st.Uid) != uid || info.Mode().Perm() != 0o600 {
		return fmt.Errorf("%s is not uid %d's 0600 regular file", filepath.Base(path), uid)
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// InstalledThisLaunch returns the sha256 of the assignment this launch installed and the ack body it wrote,
// from guest memory, for the attest tool. A VM not claimed in this launch has neither.
func InstalledThisLaunch(root string, rootUID int) (string, []byte, error) {
	body, err := readPrivate(filepath.Join(root, ClaimPath), vmassign.AssignBodyMax, rootUID, true)
	if err != nil {
		return "", nil, fmt.Errorf("not claimed in this launch: %w", err)
	}
	ack, err := readPrivate(filepath.Join(root, AckPath), vmassign.AckBodyMax, rootUID, true)
	if err != nil {
		return "", nil, fmt.Errorf("no ack in this launch: %w", err)
	}
	assignment, _, err := vmassign.ParseAssignBody(body)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(assignment)
	return hex.EncodeToString(sum[:]), ack, nil
}
