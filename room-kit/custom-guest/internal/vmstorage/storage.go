// Package vmstorage is the guest side of Hippius storage (AB#1147, storage spec r2 section 5):
// `cathedral-storage sync`, the oneshot its timer runs every 30 s, and `export-key`. When a VM's
// disk order does not fit on its host, the broker makes /storage a folder in a Hippius bucket and
// the host writes the folder and a scoped S3 key to mailbox slot 6 (kind 6, vmassign.Storage).
// This package turns that record into an rclone crypt mount at /storage. The mount's key is made
// on the VM and never leaves it. A local VM finds slot 6 empty, and nothing happens.
//
// Pure Go: the slot read, the commands (systemctl, chattr) and the mount check are seams, so the
// rules are tested on any machine. cmd/cathedral-storage wires the real ones.
//
// A record is handled this way:
//   - Slot 6 empty or torn: nothing; the next tick reads it again.
//   - Not in the schema, or for another VM: refused (an error, and the slot stays as it is).
//   - A seq not above the last applied one: nothing new.
//   - A new seq: make the crypt key once, write rclone.conf, restart the mount unit, then save
//     the seq. A crash before the save repeats the same steps, which give the same result.
//   - The first record: before rclone.conf exists (the mount unit's condition), move whatever is
//     in local /storage aside and make the empty folder immutable. A write while the mount is
//     down then fails, instead of landing on the local disk under the mount. Once the mount is
//     up, the moved files go into it.
package vmstorage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmassign"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmclaim"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmidentity"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmrecovery"
)

// Paths under Config.Root ("/" in the guest), and the units' names.
const (
	MountUnit  = "cathedral-storage-mount.service"
	MountPoint = "storage"
	ConfDir    = "etc/cathedral-storage"
	ConfPath   = ConfDir + "/rclone.conf" // the mount unit's ConditionPathExists
	StateDir   = "var/lib/cathedral-storage"
	KeyPath    = StateDir + "/key"
	StatePath  = StateDir + "/state.json"
	// StagePath holds what was in local /storage until the mount takes it.
	StagePath = StateDir + "/local"
	// KeyBytes is the crypt key: rclone's password and password2, 32 random bytes each.
	KeyBytes = 64

	systemctl = "/usr/bin/systemctl"
	chattr    = "/usr/bin/chattr"
	// MountWait bounds the wait for the mount after a restart. The unit is Type=notify, so the
	// restart itself returns once rclone has mounted; this only covers a slow mountinfo.
	MountWait = 30 * time.Second
)

// Config holds the seams. Every field is required.
type Config struct {
	Root string
	// ReadSlot returns mailbox slot 6: nil when its header block is all zero, else the 64 KiB.
	ReadSlot func() ([]byte, error)
	// Random makes the key: crypto/rand in the guest, which reads getrandom(2) on Linux.
	Random  io.Reader
	Run     func(name string, args ...string) error // systemctl and chattr, by absolute path
	Mounted func() (bool, error)                    // whether /storage is the rclone mount now
	// OwnerUID owns the files this tool keeps (0 in the guest); one with another owner is refused.
	OwnerUID         int
	UserUID, UserGID int // the VM user, who owns /storage
	Log              func(string)
	Sleep            func(time.Duration)
}

// state is what the last applied record left. It holds no key.
type state struct {
	Seq      int64  `json:"seq"`
	VMID     string `json:"vm_id"`
	Endpoint string `json:"endpoint"`
	Region   string `json:"region"`
	Bucket   string `json:"bucket"`
	Prefix   string `json:"prefix"`
	// Migrate: local files wait in StagePath for the mount.
	Migrate bool `json:"migrate"`
}

// Sync is one run of `cathedral-storage sync`.
func Sync(cfg Config) error {
	root, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	slot, err := cfg.ReadSlot()
	if err != nil {
		return fmt.Errorf("slot 6: %w", err)
	}
	var body []byte
	if slot != nil {
		if body, err = vmassign.DecodeRecord(slot, vmassign.KindStorage); err != nil {
			// A write in progress, or not a record: read again on the next tick.
			cfg.Log("slot 6 does not check yet; reading it again on the next tick")
			body = nil
		}
	}
	st, err := loadState(root, cfg.OwnerUID)
	if err != nil {
		return err
	}
	if body != nil {
		rec, err := vmassign.ParseStorageBody(body)
		if err != nil {
			return err
		}
		vmID, err := LocalVMID(root, cfg.OwnerUID)
		if err != nil {
			return err
		}
		if rec.VMID != vmID {
			return errors.New("storage: the record names another VM")
		}
		if rec.Seq > st.Seq {
			if st, err = apply(root, cfg, st, rec); err != nil {
				return err
			}
			if st.Migrate {
				return migrate(root, cfg, st, true)
			}
			return nil
		}
	}
	if st.Migrate {
		return migrate(root, cfg, st, false)
	}
	return nil
}

func apply(root *os.Root, cfg Config, st state, rec vmassign.Storage) (state, error) {
	key, err := ensureKey(root, cfg)
	if err != nil {
		return st, err
	}
	defer clear(key)
	first := st.Seq == 0
	if first {
		if err := stageLocal(root, cfg); err != nil {
			return st, err
		}
	}
	conf, err := RenderConfig(rec, key, cfg.Random)
	if err != nil {
		return st, err
	}
	defer clear(conf)
	if err := mkdirPrivate(root, ConfDir); err != nil {
		return st, err
	}
	if err := writeFile(root, ConfPath, conf, 0o600); err != nil {
		return st, err
	}
	if err := cfg.Run(systemctl, "restart", MountUnit); err != nil {
		return st, fmt.Errorf("restart %s: %w", MountUnit, err)
	}
	next := state{Seq: rec.Seq, VMID: rec.VMID, Endpoint: rec.Endpoint, Region: rec.Region,
		Bucket: rec.Bucket, Prefix: rec.Prefix, Migrate: st.Migrate || first}
	if err := saveState(root, next); err != nil {
		return st, err
	}
	cfg.Log(fmt.Sprintf("applied storage record seq %d and restarted %s", rec.Seq, MountUnit))
	return next, nil
}

// ---- the key ----

// ensureKey returns the crypt key, making it on the first call. An existing key is never
// rewritten: one that does not check is an error, because a new key would lose every file.
func ensureKey(root *os.Root, cfg Config) ([]byte, error) {
	key, err := readKey(root, cfg.OwnerUID)
	if !errors.Is(err, fs.ErrNotExist) {
		return key, err
	}
	if err := mkdirPrivate(root, StateDir); err != nil {
		return nil, err
	}
	fresh := make([]byte, KeyBytes)
	defer clear(fresh)
	if _, err := io.ReadFull(cfg.Random, fresh); err != nil {
		return nil, fmt.Errorf("storage key: %w", err)
	}
	if bytes.Equal(fresh[:32], make([]byte, 32)) || bytes.Equal(fresh[32:], make([]byte, 32)) {
		return nil, errors.New("storage key: the random source gave zeros")
	}
	// Write a new file, then link it into place: link never replaces a file, so the key is made
	// once even across a crash, and a reader never sees a half-written key.
	tmp := KeyPath + ".new"
	if err := root.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err := writeNew(root, tmp, fresh, 0o600); err != nil {
		return nil, err
	}
	linkErr := root.Link(tmp, KeyPath)
	if err := root.Remove(tmp); err != nil {
		return nil, err
	}
	if linkErr != nil {
		return nil, fmt.Errorf("storage key: %w", linkErr)
	}
	if err := syncDir(root, StateDir); err != nil {
		return nil, err
	}
	cfg.Log("made the storage key; it stays on this VM (sudo cathedral-storage export-key prints it)")
	return readKey(root, cfg.OwnerUID)
}

func readKey(root *os.Root, owner int) ([]byte, error) {
	raw, err := readPrivate(root, KeyPath, owner, KeyBytes)
	if err != nil {
		return nil, err
	}
	if len(raw) != KeyBytes {
		clear(raw)
		return nil, fmt.Errorf("storage key: /%s is not %d bytes; it is never rewritten", KeyPath, KeyBytes)
	}
	return raw, nil
}

// readPrivate reads a regular file that owner owns and only owner can read, of at most max bytes.
func readPrivate(root *os.Root, name string, owner int, max int64) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	sys, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || int(sys.Uid) != owner || info.Mode().Perm()&0o077 != 0 || info.Size() > max {
		return nil, fmt.Errorf("/%s must be a private regular file of its owner; it is never rewritten", name)
	}
	return io.ReadAll(io.LimitReader(f, max+1))
}

// ---- local /storage before the first mount ----

// stageLocal runs before rclone.conf first exists, so the mount cannot start under it.
func stageLocal(root *os.Root, cfg Config) error {
	info, err := root.Lstat(MountPoint)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := root.Mkdir(MountPoint, 0o755); err != nil {
			return err
		}
		if err := root.Chmod(MountPoint, 0o755); err != nil {
			return err
		}
		if err := root.Lchown(MountPoint, cfg.UserUID, cfg.UserGID); err != nil {
			return err
		}
	case err != nil:
		return err
	case !info.IsDir():
		return errors.New("storage: /storage is not a directory")
	}
	mounted, err := cfg.Mounted()
	if err != nil {
		return err
	}
	if mounted {
		// The local folder is under the mount: an earlier run moved it and made it immutable.
		return nil
	}
	entries, err := readDirNames(root, MountPoint)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		if err := mkdirPrivate(root, StateDir); err != nil {
			return err
		}
		if err := mkdirPrivate(root, StagePath); err != nil {
			return err
		}
		for _, name := range entries {
			target, err := freeName(root, StagePath, name)
			if err != nil {
				return err
			}
			if err := root.Rename(MountPoint+"/"+name, StagePath+"/"+target); err != nil {
				return err
			}
		}
		if err := syncDir(root, StagePath); err != nil {
			return err
		}
		if err := syncDir(root, MountPoint); err != nil {
			return err
		}
		cfg.Log(fmt.Sprintf("moved %d local entries of /storage aside for the mount", len(entries)))
	}
	if err := cfg.Run(chattr, "+i", filepath.Join(cfg.Root, MountPoint)); err != nil {
		return fmt.Errorf("chattr +i /storage: %w", err)
	}
	return nil
}

// freeName is name, or name.N when an earlier partial run already left that name in dir.
func freeName(root *os.Root, dir, name string) (string, error) {
	for n := 0; n < 1000; n++ {
		candidate := name
		if n > 0 {
			candidate = fmt.Sprintf("%s.%d", name, n)
		}
		if _, err := root.Lstat(dir + "/" + candidate); errors.Is(err, fs.ErrNotExist) {
			return candidate, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", errors.New("storage: no free name in the staging folder")
}

// migrate copies the staged files into the mount and removes each one copied. Links, devices
// and pipes cannot live in the bucket; they stay in StagePath and the log says how many.
func migrate(root *os.Root, cfg Config, st state, justRestarted bool) error {
	wait := time.Duration(0)
	if justRestarted {
		wait = MountWait
	}
	up, err := waitMounted(cfg, wait)
	if err != nil {
		return err
	}
	if !up {
		return errors.New("storage: the mount is not up; local files wait in /" + StagePath)
	}
	var dirs []string
	copied, left := 0, 0
	err = fs.WalkDir(root.FS(), StagePath, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && name == StagePath {
				return fs.SkipAll
			}
			return err
		}
		if name == StagePath {
			return nil
		}
		dst := MountPoint + "/" + strings.TrimPrefix(name, StagePath+"/")
		switch {
		case d.IsDir():
			dirs = append(dirs, name)
			if err := root.Mkdir(dst, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
		case d.Type().IsRegular():
			if err := copyInto(root, name, dst); err != nil {
				return err
			}
			copied++
			return root.Remove(name)
		default:
			left++
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("storage: moving local files into the mount: %w", err)
	}
	// Deepest first; a folder that still holds a left entry stays.
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = root.Remove(dirs[i])
	}
	_ = root.Remove(StagePath)
	st.Migrate = false
	if err := saveState(root, st); err != nil {
		return err
	}
	msg := fmt.Sprintf("moved %d local files into the mount", copied)
	if left > 0 {
		msg += fmt.Sprintf("; %d links or special files cannot be stored there and stay in /%s", left, StagePath)
	}
	cfg.Log(msg)
	return nil
}

// copyInto copies one staged file into the mount. A file already there at the same size was
// copied by an earlier run that stopped before removing its source.
func copyInto(root *os.Root, src, dst string) error {
	in, err := root.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if have, err := root.Lstat(dst); err == nil && have.Mode().IsRegular() && have.Size() == info.Size() {
		return nil
	}
	out, err := root.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	// The close is where the mount takes the file; its error is the one that matters.
	if err := out.Close(); err != nil {
		return err
	}
	_ = root.Chtimes(dst, info.ModTime(), info.ModTime())
	return nil
}

func waitMounted(cfg Config, wait time.Duration) (bool, error) {
	for waited := time.Duration(0); ; waited += time.Second {
		up, err := cfg.Mounted()
		if err != nil || up || waited >= wait {
			return up, err
		}
		cfg.Sleep(time.Second)
	}
}

// MountedAt reports whether /proc/self/mountinfo lists an rclone mount at point.
func MountedAt(mountinfo []byte, point string) bool {
	for _, line := range strings.Split(string(mountinfo), "\n") {
		fields := strings.Fields(line)
		for i, f := range fields {
			// Field 5 is the mount point; the file system type follows the " - " separator.
			if f == "-" && i >= 5 && i+1 < len(fields) && fields[4] == point && fields[i+1] == "fuse.rclone" {
				return true
			}
		}
	}
	return false
}

// ---- which VM this is ----

// LocalVMID is this VM's id: from the v2 identity the init writes under /run on every boot,
// else (a v1 VM) from the recovery record the first boot wrote.
func LocalVMID(root *os.Root, owner int) (string, error) {
	raw, err := root.ReadFile(vmclaim.IdentityPath)
	if err == nil {
		id, err := vmidentity.ParseV2(raw)
		if err != nil {
			return "", err
		}
		return id.VMID, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	raw, err = readPrivate(root, strings.TrimPrefix(vmrecovery.Path, "/"), owner, 1024)
	if err != nil {
		return "", fmt.Errorf("storage: no identity to check the record against: %w", err)
	}
	defer clear(raw)
	rec, err := vmrecovery.Parse(raw)
	clear(rec.Key[:])
	if err != nil {
		return "", err
	}
	return rec.VMID, nil
}

// ---- export-key ----

// ExportKey writes the crypt section that opens this VM's folder: with an s3 remote named
// hippius and a key for the folder, a fresh rclone reads /storage's files anywhere.
func ExportKey(rootDir string, owner int, w io.Writer, random io.Reader) error {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer root.Close()
	st, err := loadState(root, owner)
	if err != nil {
		return err
	}
	if st.Seq == 0 {
		return errors.New("storage: no storage record was applied; this VM's /storage is local")
	}
	key, err := readKey(root, owner)
	if err != nil {
		return err
	}
	defer clear(key)
	section, err := CryptSection(st.Bucket, st.Prefix, key, random)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "# The key of /storage on %s. It was made on this VM and Cathedral does not hold it:\n"+
		"# without it nobody, you included, can read the files. Keep a copy somewhere safe.\n"+
		"# To read the files elsewhere, add an rclone s3 remote named hippius for %s\n"+
		"# (region %s, path style) with a key for this folder, then this section.\n%s",
		st.VMID, st.Endpoint, st.Region, section)
	return err
}

// ---- files ----

func loadState(root *os.Root, owner int) (state, error) {
	raw, err := readPrivate(root, StatePath, owner, 4096)
	if errors.Is(err, fs.ErrNotExist) {
		return state{}, nil
	}
	if err != nil {
		return state{}, err
	}
	var st state
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil || st.Seq < 1 || st.Prefix != "vm/"+st.VMID+"/" {
		return state{}, fmt.Errorf("storage: /%s does not check; it is never guessed at", StatePath)
	}
	return st, nil
}

func saveState(root *os.Root, st state) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := mkdirPrivate(root, StateDir); err != nil {
		return err
	}
	return writeFile(root, StatePath, append(raw, '\n'), 0o600)
}

// writeFile replaces name durably: a new file, flushed, renamed over the old, folder flushed.
func writeFile(root *os.Root, name string, data []byte, mode os.FileMode) error {
	tmp := name + ".new"
	if err := root.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := writeNew(root, tmp, data, mode); err != nil {
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		return err
	}
	return syncDir(root, path.Dir(name))
}

func writeNew(root *os.Root, name string, data []byte, mode os.FileMode) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// mkdirPrivate makes name 0700, and any missing parent 0755.
func mkdirPrivate(root *os.Root, name string) error {
	if parent := path.Dir(name); parent != "." {
		if err := root.MkdirAll(parent, 0o755); err != nil {
			return err
		}
	}
	if err := root.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return root.Chmod(name, 0o700)
}

func syncDir(root *os.Root, name string) error {
	d, err := root.Open(name)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func readDirNames(root *os.Root, name string) ([]string, error) {
	d, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.Readdirnames(-1)
}
