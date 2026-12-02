package vmstorage

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmassign"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmclaim"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmidentity"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmrecovery"
)

// Not a real key: test values in the shape the record allows.
const (
	testVM        = "vm-0123456789ab"
	testSecret    = "test-secret-not-a-real-key-0001"
	testAccessKey = "test-access-key-0001"
	testBucket    = "cathedral-vm-space-1"
)

func record(seq int64, vmID, accessKey string) vmassign.Storage {
	return vmassign.Storage{
		VMID: vmID, Seq: seq, Endpoint: "https://s3.hippius.com", Region: "decentralized", Bucket: testBucket,
		Prefix: "vm/" + vmID + "/", AccessKeyID: accessKey, SecretAccessKey: vmassign.Secret(testSecret),
		ExpiresAt: "2026-12-03T10:00:00Z",
	}
}

// counter is a random source whose bytes differ on every read, so a second key would differ.
type counter struct{ next byte }

func (c *counter) Read(p []byte) (int, error) {
	for i := range p {
		c.next++
		if c.next == 0 {
			c.next = 1
		}
		p[i] = c.next
	}
	return len(p), nil
}

type harness struct {
	t              *testing.T
	root           string
	slot           []byte
	mounted        bool
	mountOnRestart bool
	calls          []string
	confAtChattr   bool
	logs           []string
	random         counter
}

// newHarness is a VM root whose recovery record names testVM (a v1 VM: no identity under /run).
func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, root: t.TempDir(), mountOnRestart: true}
	rec, err := vmrecovery.Generate(rand.Reader, testVM, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	h.write(strings.TrimPrefix(vmrecovery.Path, "/"), raw, 0o600)
	return h
}

func (h *harness) path(name string) string { return filepath.Join(h.root, filepath.FromSlash(name)) }

func (h *harness) write(name string, data []byte, mode os.FileMode) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(h.path(name)), 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(h.path(name), data, mode); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Chmod(h.path(name), mode); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) read(name string) []byte {
	h.t.Helper()
	raw, err := os.ReadFile(h.path(name))
	if err != nil {
		h.t.Fatal(err)
	}
	return raw
}

func (h *harness) exists(name string) bool {
	_, err := os.Lstat(h.path(name))
	return err == nil
}

func (h *harness) put(rec vmassign.Storage) {
	h.t.Helper()
	body, err := vmassign.StorageBody(rec)
	if err != nil {
		h.t.Fatal(err)
	}
	if h.slot, err = vmassign.EncodeRecord(vmassign.KindStorage, body); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) run(name string, args ...string) error {
	h.calls = append(h.calls, strings.Join(append([]string{name}, args...), " "))
	switch {
	case name == chattr:
		h.confAtChattr = h.exists(ConfPath)
	case name == systemctl && h.mountOnRestart:
		h.mounted = true
	}
	return nil
}

func (h *harness) cfg() Config {
	return Config{
		Root: h.root, ReadSlot: func() ([]byte, error) { return h.slot, nil }, Random: &h.random, Run: h.run,
		Mounted: func() (bool, error) { return h.mounted, nil }, OwnerUID: os.Getuid(),
		UserUID: os.Getuid(), UserGID: os.Getgid(), Log: func(s string) { h.logs = append(h.logs, s) },
		Sleep: func(time.Duration) {},
	}
}

func (h *harness) sync() error { return Sync(h.cfg()) }

func (h *harness) state() state {
	h.t.Helper()
	var st state
	if err := json.Unmarshal(h.read(StatePath), &st); err != nil {
		h.t.Fatal(err)
	}
	return st
}

var (
	restartCall = systemctl + " restart " + MountUnit
)

func (h *harness) chattrCall() string { return chattr + " +i " + filepath.Join(h.root, MountPoint) }

// reveal is rclone's obscure.Reveal.
func reveal(t *testing.T, obscured string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(obscured)
	if err != nil || len(raw) < aes.BlockSize {
		t.Fatalf("not an obscured value: %v", err)
	}
	block, _ := aes.NewCipher(rcloneObscureKey)
	out := make([]byte, len(raw)-aes.BlockSize)
	cipher.NewCTR(block, raw[:aes.BlockSize]).XORKeyStream(out, raw[aes.BlockSize:])
	return string(out)
}

func confValue(t *testing.T, conf []byte, section, key string) string {
	t.Helper()
	in := false
	for _, line := range strings.Split(string(conf), "\n") {
		if strings.HasPrefix(line, "[") {
			in = line == "["+section+"]"
			continue
		}
		if k, v, ok := strings.Cut(line, " = "); in && ok && k == key {
			return v
		}
	}
	t.Fatalf("no %s in [%s]", key, section)
	return ""
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

// ---- tests ----

func TestEmptySlotDoesNothing(t *testing.T) {
	valid := newHarness(t)
	valid.put(record(1, testVM, testAccessKey))
	torn := bytes.Clone(valid.slot)
	torn[60] ^= 1
	for name, slot := range map[string][]byte{"no header": nil, "zero slot": make([]byte, 64<<10), "torn": torn} {
		h := newHarness(t)
		h.slot = slot
		if err := h.sync(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(h.calls) != 0 || h.exists("etc/cathedral-storage") || h.exists(StateDir) || h.exists(MountPoint) {
			t.Fatalf("%s: a local VM changed: calls %v", name, h.calls)
		}
	}
}

func TestFirstRecordMovesLocalFilesIntoTheMount(t *testing.T) {
	h := newHarness(t)
	h.write("storage/notes.txt", []byte("written before the mount"), 0o640)
	h.write("storage/dir/sub/data.bin", []byte{1, 2, 3}, 0o600)
	old := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(h.path("storage/notes.txt"), old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("notes.txt", h.path("storage/link")); err != nil {
		t.Fatal(err)
	}
	h.put(record(1, testVM, testAccessKey))
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
	// Immutable before the config exists, so the mount cannot start over files not yet moved.
	if want := []string{h.chattrCall(), restartCall}; strings.Join(h.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls %v, want %v", h.calls, want)
	}
	if h.confAtChattr {
		t.Fatal("rclone.conf existed before /storage was made immutable")
	}
	if got := h.read("storage/notes.txt"); string(got) != "written before the mount" {
		t.Fatalf("notes.txt: %q", got)
	}
	if info, _ := os.Stat(h.path("storage/notes.txt")); !info.ModTime().Equal(old) {
		t.Fatalf("mtime not kept: %v", info.ModTime())
	}
	if got := h.read("storage/dir/sub/data.bin"); !bytes.Equal(got, []byte{1, 2, 3}) {
		t.Fatal("data.bin differs")
	}
	// A link cannot live in the bucket: it stays aside, and the log says so.
	if h.exists("storage/link") || !h.exists(StagePath+"/link") || h.exists(StagePath+"/notes.txt") || h.exists(StagePath+"/dir") {
		t.Fatal("staging is not just the link")
	}
	if st := h.state(); st.Seq != 1 || st.Migrate || st.Bucket != testBucket || st.Prefix != "vm/"+testVM+"/" {
		t.Fatalf("state %+v", st)
	}
	if !strings.Contains(strings.Join(h.logs, "\n"), "moved 2 local files into the mount; 1 links") {
		t.Fatalf("logs %q", h.logs)
	}
	if m := mode(t, h.path(ConfPath)); m != 0o600 {
		t.Fatalf("rclone.conf mode %o", m)
	}
	if m := mode(t, h.path(KeyPath)); m != 0o600 || len(h.read(KeyPath)) != KeyBytes {
		t.Fatalf("key mode %o", m)
	}
	for _, dir := range []string{ConfDir, StateDir} {
		if m := mode(t, h.path(dir)); m != 0o700 {
			t.Fatalf("%s mode %o", dir, m)
		}
	}
}

func TestStorageIsMadeWhenMissing(t *testing.T) {
	h := newHarness(t)
	h.put(record(1, testVM, testAccessKey))
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, h.path(MountPoint)); m != 0o755 {
		t.Fatalf("/storage mode %o", m)
	}
	if h.exists(StagePath) {
		t.Fatal("nothing to move, yet a staging folder")
	}
}

func TestMountDownKeepsFilesAsideUntilItIsUp(t *testing.T) {
	h := newHarness(t)
	h.mountOnRestart = false
	h.write("storage/a.txt", []byte("a"), 0o644)
	h.put(record(1, testVM, testAccessKey))
	err := h.sync()
	if err == nil || !strings.Contains(err.Error(), "the mount is not up") {
		t.Fatalf("got %v", err)
	}
	if st := h.state(); st.Seq != 1 || !st.Migrate {
		t.Fatalf("state %+v", st)
	}
	if !h.exists(StagePath+"/a.txt") || h.exists("storage/a.txt") {
		t.Fatal("a.txt is not waiting aside")
	}
	// The next tick, mount up: the files move, with no second restart or chattr.
	h.mounted = true
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
	if string(h.read("storage/a.txt")) != "a" || h.exists(StagePath) || h.state().Migrate {
		t.Fatal("a.txt did not move in")
	}
	if len(h.calls) != 2 {
		t.Fatalf("calls %v", h.calls)
	}
}

func TestStagingNeverOverwrites(t *testing.T) {
	h := newHarness(t)
	h.write(StagePath+"/a.txt", []byte("left by a run that stopped"), 0o644)
	h.write("storage/a.txt", []byte("still local"), 0o644)
	h.put(record(1, testVM, testAccessKey))
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
	if string(h.read("storage/a.txt")) != "left by a run that stopped" || string(h.read("storage/a.txt.1")) != "still local" {
		t.Fatal("a file was lost")
	}
}

func TestKeyIsMadeOnceAndNeverRewritten(t *testing.T) {
	h := newHarness(t)
	h.write(KeyPath+".new", []byte("a crash left this"), 0o600)
	h.put(record(1, testVM, testAccessKey))
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
	key := h.read(KeyPath)
	if h.exists(KeyPath + ".new") {
		t.Fatal("the new key's temporary file stayed")
	}
	h.put(record(2, testVM, "test-access-key-0002"))
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h.read(KeyPath), key) {
		t.Fatal("a second record made a new key")
	}
	// A key that does not check is an error and stays as it is: a new key would lose the files.
	for name, damage := range map[string]func(){
		"readable by others": func() { os.Chmod(h.path(KeyPath), 0o644) },
		"short":              func() { h.write(KeyPath, key[:10], 0o600) },
	} {
		h.write(KeyPath, key, 0o600)
		damage()
		before := h.read(KeyPath)
		h.put(record(h.state().Seq+1, testVM, testAccessKey))
		if err := h.sync(); err == nil || !strings.Contains(err.Error(), "never rewritten") {
			t.Fatalf("%s: got %v", name, err)
		}
		if !bytes.Equal(h.read(KeyPath), before) {
			t.Fatalf("%s: the key was rewritten", name)
		}
	}
}

func TestNewSeqRewritesTheConfigAndRestartsTheMount(t *testing.T) {
	h := newHarness(t)
	h.put(record(1, testVM, testAccessKey))
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
	first := h.read(ConfPath)
	// The same seq again, then a lower one: nothing new.
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
	h.put(record(5, testVM, "test-access-key-0005"))
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
	fifth := h.read(ConfPath)
	h.put(record(4, testVM, "test-access-key-0004"))
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h.read(ConfPath), fifth) || bytes.Equal(first, fifth) {
		t.Fatal("seq 4 after 5 changed the config, or seq 5 did not")
	}
	if confValue(t, fifth, "hippius", "access_key_id") != "test-access-key-0005" {
		t.Fatal("seq 5's key is not in the config")
	}
	restarts := 0
	for _, c := range h.calls {
		if c == restartCall {
			restarts++
		}
	}
	if restarts != 2 || h.state().Seq != 5 {
		t.Fatalf("restarts %d, calls %v", restarts, h.calls)
	}
}

func TestRecordForAnotherVMIsRefused(t *testing.T) {
	h := newHarness(t)
	h.put(record(1, "vm-ffffffffffff", testAccessKey))
	if err := h.sync(); err == nil || !strings.Contains(err.Error(), "another VM") {
		t.Fatalf("got %v", err)
	}
	if len(h.calls) != 0 || h.exists(ConfDir) || h.exists(StateDir) {
		t.Fatal("a record for another VM changed something")
	}
}

func TestV2IdentityNamesTheVM(t *testing.T) {
	h := &harness{t: t, root: t.TempDir(), mountOnRestart: true}
	identity, err := vmidentity.Canonical(vmidentity.Object{
		"version": int64(2), "schema": vmidentity.SchemaV2, "vm_id": "vm-00000000beef",
		"salt_hex": strings.Repeat("1", 32), "assignment_public_key": strings.Repeat("2", 64),
		"base_root_verity": strings.Repeat("3", 64), "base_root_data_bytes": int64(4096),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.write(vmclaim.IdentityPath, identity, 0o644)
	h.put(record(1, testVM, testAccessKey))
	if err := h.sync(); err == nil || !strings.Contains(err.Error(), "another VM") {
		t.Fatalf("got %v", err)
	}
	h.put(record(1, "vm-00000000beef", testAccessKey))
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
}

func TestNoIdentityRefuses(t *testing.T) {
	h := &harness{t: t, root: t.TempDir(), mountOnRestart: true}
	h.put(record(1, testVM, testAccessKey))
	if err := h.sync(); err == nil || !strings.Contains(err.Error(), "no identity") {
		t.Fatalf("got %v", err)
	}
	if len(h.calls) != 0 || h.exists(ConfDir) {
		t.Fatal("changed something")
	}
}

func TestStorageThatIsALinkIsRefused(t *testing.T) {
	h := newHarness(t)
	h.write("elsewhere/precious", []byte("x"), 0o644)
	if err := os.Symlink("elsewhere", h.path(MountPoint)); err != nil {
		t.Fatal(err)
	}
	h.put(record(1, testVM, testAccessKey))
	if err := h.sync(); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("got %v", err)
	}
	if !h.exists("elsewhere/precious") || len(h.calls) != 0 || h.exists(ConfPath) {
		t.Fatal("followed the link")
	}
}

func TestBadStateIsNeverGuessedAt(t *testing.T) {
	h := newHarness(t)
	h.write(StatePath, []byte(`{"seq":1,"surprise":true}`), 0o600)
	h.put(record(2, testVM, testAccessKey))
	if err := h.sync(); err == nil || !strings.Contains(err.Error(), "never guessed") {
		t.Fatalf("got %v", err)
	}
}

func TestConfigShape(t *testing.T) {
	h := newHarness(t)
	h.put(record(1, testVM, testAccessKey))
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
	conf, key := h.read(ConfPath), h.read(KeyPath)
	for section, want := range map[string]map[string]string{
		"hippius": {"type": "s3", "provider": "Other", "endpoint": "https://s3.hippius.com", "region": "decentralized",
			"force_path_style": "true", "no_check_bucket": "true", "list_version": "2",
			"access_key_id": testAccessKey, "secret_access_key": testSecret},
		"storage": {"type": "crypt", "remote": "hippius:" + testBucket + "/vm/" + testVM + "/",
			"filename_encryption": "standard", "directory_name_encryption": "true"},
	} {
		for k, v := range want {
			if got := confValue(t, conf, section, k); got != v {
				t.Errorf("[%s] %s = %q, want %q", section, k, got, v)
			}
		}
	}
	if reveal(t, confValue(t, conf, "storage", "password")) != hex.EncodeToString(key[:32]) ||
		reveal(t, confValue(t, conf, "storage", "password2")) != hex.EncodeToString(key[32:]) {
		t.Fatal("the crypt passwords are not the key's halves")
	}
}

// The vectors of rclone v1.60.1 fs/config/obscure/obscure_test.go (Ubuntu 24.04's rclone).
func TestObscureMatchesRclone(t *testing.T) {
	for _, c := range []struct{ in, iv, want string }{
		{"", "aaaaaaaaaaaaaaaa", "YWFhYWFhYWFhYWFhYWFhYQ"},
		{"potato", "aaaaaaaaaaaaaaaa", "YWFhYWFhYWFhYWFhYWFhYXMaGgIlEQ"},
		{"potato", "bbbbbbbbbbbbbbbb", "YmJiYmJiYmJiYmJiYmJiYp3gcEWbAw"},
	} {
		got, err := Obscure(c.in, strings.NewReader(c.iv))
		if err != nil || got != c.want {
			t.Fatalf("Obscure(%q) = %q, want %q (%v)", c.in, got, c.want, err)
		}
	}
}

func TestMountedAt(t *testing.T) {
	info := []byte("22 1 0:21 / /run rw,nosuid shared:5 - tmpfs tmpfs rw\n" +
		"40 22 0:35 / /storage rw,nosuid,nodev,relatime shared:20 - fuse.rclone storage: rw,user_id=0,group_id=0,allow_other\n")
	if !MountedAt(info, "/storage") {
		t.Fatal("missed the rclone mount")
	}
	for name, line := range map[string]string{
		"local disk":     "30 1 8:1 / /storage rw,relatime shared:1 - ext4 /dev/vda1 rw\n",
		"another path":   "40 22 0:35 / /storage2 rw shared:20 - fuse.rclone storage: rw\n",
		"another fuse":   "40 22 0:35 / /storage rw - fuse.sshfs host: rw\n",
		"no fs type":     "40 22 0:35 / /storage rw -\n",
		"no optional fs": "40 22 0:35 / /storage rw\n",
	} {
		if MountedAt([]byte(line), "/storage") {
			t.Errorf("%s: read as mounted", name)
		}
	}
	if !MountedAt([]byte("40 22 0:35 / /storage rw - fuse.rclone storage: rw\n"), "/storage") {
		t.Fatal("missed a mount line with no optional fields")
	}
}

func TestNothingEverHoldsTheSecret(t *testing.T) {
	h := newHarness(t)
	var outs []string
	h.write("storage/a.txt", []byte("a"), 0o644)
	h.put(record(1, testVM, testAccessKey))
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
	h.put(record(1, "vm-ffffffffffff", testAccessKey))
	if err := h.sync(); err != nil {
		outs = append(outs, err.Error())
	}
	h.put(record(2, testVM, testAccessKey))
	os.Chmod(h.path(KeyPath), 0o644)
	if err := h.sync(); err != nil {
		outs = append(outs, err.Error())
	}
	outs = append(outs, h.logs...)
	outs = append(outs, string(h.read(StatePath)))
	for _, out := range outs {
		if strings.Contains(out, testSecret) || strings.Contains(out, testAccessKey) {
			t.Fatalf("holds the key: %s", out)
		}
	}
	if len(outs) < 4 {
		t.Fatalf("too few outputs checked: %q", outs)
	}
}

func TestExportKeyWithoutARecord(t *testing.T) {
	h := newHarness(t)
	var out bytes.Buffer
	if err := ExportKey(h.root, os.Getuid(), &out, rand.Reader); err == nil || !strings.Contains(err.Error(), "local") {
		t.Fatalf("got %v", err)
	}
}

// export-key alone opens the folder: files written through the VM's config are read back by a
// fresh rclone that has only the exported section and a remote named hippius. A local folder
// stands in for the bucket, so no network and no key are needed. Skipped without rclone.
func TestExportKeyOpensTheFolderInAFreshRclone(t *testing.T) {
	rclone, err := exec.LookPath("rclone")
	if err != nil {
		t.Skip("rclone not on PATH")
	}
	h := newHarness(t)
	h.put(record(1, testVM, testAccessKey))
	if err := h.sync(); err != nil {
		t.Fatal(err)
	}
	conf := h.read(ConfPath)
	work := t.TempDir()
	rc := func(confText string, stdin string, args ...string) string {
		t.Helper()
		confFile := filepath.Join(t.TempDir(), "rclone.conf")
		if err := os.WriteFile(confFile, []byte(confText), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(rclone, append([]string{"--config", confFile}, args...)...)
		cmd.Dir, cmd.Stdin = work, strings.NewReader(stdin)
		cmd.Env = append(os.Environ(), "RCLONE_CACHE_DIR="+t.TempDir())
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("rclone %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	// rclone itself reads the VM's file as meant.
	var dump map[string]map[string]string
	if err := json.Unmarshal([]byte(rc(string(conf), "", "config", "dump")), &dump); err != nil {
		t.Fatal(err)
	}
	if hp := dump["hippius"]; hp["provider"] != "Other" || hp["no_check_bucket"] != "true" ||
		hp["force_path_style"] != "true" || hp["list_version"] != "2" || hp["region"] != "decentralized" ||
		!strings.HasSuffix(dump["storage"]["remote"], "/") {
		t.Fatalf("rclone reads the config differently: %v", dump["storage"])
	}
	key := h.read(KeyPath)
	if got := strings.TrimSpace(rc("", "", "reveal", dump["storage"]["password"])); got != hex.EncodeToString(key[:32]) {
		t.Fatal("rclone reveals another password")
	}
	local := "[hippius]\ntype = local\n\n"
	vmCrypt := string(conf[bytes.Index(conf, []byte("[storage]")):])
	rc(local+vmCrypt, "written on the VM", "rcat", "storage:docs/hello.txt")
	var exported bytes.Buffer
	if err := ExportKey(h.root, os.Getuid(), &exported, rand.Reader); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(exported.Bytes(), []byte(testSecret)) || bytes.Contains(exported.Bytes(), []byte(testAccessKey)) {
		t.Fatal("export-key printed the S3 key")
	}
	if got := rc(local+exported.String(), "", "cat", "storage:docs/hello.txt"); got != "written on the VM" {
		t.Fatalf("a fresh rclone read %q", got)
	}
	names := rc(local, "", "lsf", "-R", "hippius:"+testBucket+"/vm/"+testVM+"/")
	if names == "" || strings.Contains(names, "hello") || strings.Contains(names, "docs") {
		t.Fatalf("names are not encrypted: %q", names)
	}
	if _, err := os.Stat(filepath.Join(work, testBucket, "vm", testVM)); errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the stand-in bucket was not written")
	}
}
