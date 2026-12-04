package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSSH puts a stand-in `ssh` first on PATH. It logs one JSON argv per call
// to log, answers per FAKE_SSH_MODE ("ok", "255", "slow"), and keeps a count
// of calls in flight in FAKE_SSH_LOG.live (the high mark is read back).
func fakeSSH(t *testing.T) (log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "calls.jsonl")
	script := `#!/usr/bin/env python3
import fcntl, json, os, sys, time
log = os.environ["FAKE_SSH_LOG"]
def locked(fn):
    with open(log + ".lock", "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        fn()
args = sys.argv[1:]
locked(lambda: open(log, "a").write(json.dumps(args) + "\n"))
if "-O" in args:
    op = args[args.index("-O") + 1]
    sys.exit(int(os.environ.get("FAKE_SSH_CHECK_EXIT", "0")) if op == "check" else 0)
if "-N" in args:
    if os.environ.get("FAKE_SSH_OPEN_HOLD"):
        import subprocess
        subprocess.Popen(["sleep", os.environ["FAKE_SSH_OPEN_HOLD"]])
    sys.exit(int(os.environ.get("FAKE_SSH_OPEN_EXIT", "0")))
def bump(d):
    def f():
        p = log + ".live"
        cur = int(open(p).read() or 0) if os.path.exists(p) else 0
        cur += d
        open(p, "w").write(str(cur))
        hp = log + ".high"
        hi = int(open(hp).read() or 0) if os.path.exists(hp) else 0
        if cur > hi:
            open(hp, "w").write(str(cur))
    locked(f)
bump(1)
mode = os.environ.get("FAKE_SSH_MODE", "ok")
if mode == "slow":
    time.sleep(0.25)
bump(-1)
if mode == "255":
    sys.stderr.write("Connection closed\n")
    sys.exit(255)
print('{"ok":true}')
`
	bin := filepath.Join(dir, "ssh")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_SSH_LOG", log)
	return log
}

func fakeCalls(t *testing.T, log string) [][]string {
	t.Helper()
	raw, _ := os.ReadFile(log)
	var out [][]string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var a []string
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

func channelHost(t *testing.T, on bool) vmHostConfig {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "vc")
	if err != nil {
		d = t.TempDir()
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	h := vmHostConfig{ID: "h1", SSHTarget: "root@192.0.2.1", SSHKeyFile: "/k/id", KnownHostsFile: "/k/kh",
		SSHControlMaster: on, SSHControlDir: filepath.Join(d, "c")}
	if on {
		// The channel names its socket by these files' contents, so they must be readable.
		h.SSHKeyFile, h.KnownHostsFile = filepath.Join(d, "id"), filepath.Join(d, "kh")
		writeChannelFile(t, h.SSHKeyFile, "key one\n")
		writeChannelFile(t, h.KnownHostsFile, "192.0.2.1 ssh-ed25519 AAAAone\n")
	}
	return h
}

func writeChannelFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// controlPath is the ControlPath= value in argv, or "" when there is none.
func controlPath(argv []string) string {
	for _, a := range argv {
		if strings.HasPrefix(a, "ControlPath=") {
			return strings.TrimPrefix(a, "ControlPath=")
		}
	}
	return ""
}

func has(argv []string, want string) bool {
	for i := 0; i+1 < len(argv); i++ {
		if argv[i] == "-o" && argv[i+1] == want {
			return true
		}
	}
	return false
}

// With the setting off the ssh argv is what it was before this piece.
func TestVMChannelOffKeepsTheOldArgv(t *testing.T) {
	h := channelHost(t, false)
	got, mux := vmSSHBase(h)
	if mux {
		t.Fatal("channel reported on with the setting off")
	}
	want := []string{"-F", "/dev/null", "-i", "/k/id", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=/k/kh", "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ClearAllForwardings=yes"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("argv changed with the channel off:\n got %v\nwant %v", got, want)
	}
	if _, err := os.Stat(h.SSHControlDir); err == nil {
		t.Fatal("the control dir was made with the channel off")
	}
}

func TestVMChannelOnAddsTheMasterOptions(t *testing.T) {
	h := channelHost(t, true)
	got, mux := vmSSHBase(h)
	if !mux {
		t.Fatal("channel not on")
	}
	if !has(got, "ControlMaster=auto") || !has(got, "ControlPersist=600") || !has(got, "ServerAliveInterval=5") || !has(got, "ServerAliveCountMax=2") {
		t.Fatalf("missing master options: %v", got)
	}
	var path string
	for _, a := range got {
		if strings.HasPrefix(a, "ControlPath=") {
			path = strings.TrimPrefix(a, "ControlPath=")
		}
	}
	if filepath.Dir(path) != h.SSHControlDir || len(path) > vmChannelPathMax {
		t.Fatalf("control path %q", path)
	}
	if fi, err := os.Stat(h.SSHControlDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("control dir: %v %v", fi, err)
	}
	// The host's own security options stay.
	for _, o := range []string{"StrictHostKeyChecking=yes", "IdentitiesOnly=yes", "BatchMode=yes", "ClearAllForwardings=yes"} {
		if !has(got, o) {
			t.Fatalf("lost %s", o)
		}
	}
	// A changed key means a new socket, never the old master.
	h2 := h
	h2.SSHKeyFile = filepath.Join(filepath.Dir(h.SSHKeyFile), "rotated")
	writeChannelFile(t, h2.SSHKeyFile, "key two\n")
	other, mux2 := vmSSHBase(h2)
	if !mux2 || controlPath(other) == "" || controlPath(other) == controlPath(got) {
		t.Fatal("a rotated key reused the same control path")
	}
}

// PR 879 HOLD at a3a2f212: the socket was named from the key and known_hosts
// paths only, so after an operator rewrote known_hosts to revoke a host, calls
// kept riding the master opened under the old trust. The next call after a
// rewrite of either file must use a new socket, so the old master is not used.
func TestVMChannelRewrittenHostFilesGetANewMaster(t *testing.T) {
	log := fakeSSH(t)
	h := channelHost(t, true)
	run := func() string {
		t.Helper()
		if _, code, err := (sshVMExecutor{}).Run(context.Background(), h, nil, "status", "vm-abc"); err != nil || code != 0 {
			t.Fatalf("run: %d %v", code, err)
		}
		calls := fakeCalls(t, log)
		p := controlPath(calls[len(calls)-1])
		if p == "" {
			t.Fatalf("no control path: %v", calls[len(calls)-1])
		}
		return p
	}
	first := run()
	if again := run(); again != first {
		t.Fatalf("unchanged files changed the socket: %s then %s", first, again)
	}
	writeChannelFile(t, h.KnownHostsFile, "192.0.2.1 ssh-ed25519 AAAAtwo\n")
	revoked := run()
	if revoked == first {
		t.Fatal("a rewritten known_hosts reused the master opened under the old one")
	}
	writeChannelFile(t, h.SSHKeyFile, "key two\n")
	if rotated := run(); rotated == revoked || rotated == first {
		t.Fatal("a rewritten key file reused an old master")
	}
}

// A key or known_hosts file the broker cannot read names no socket: the host
// falls back to one ssh per call, the exact argv of the setting off.
func TestVMChannelUnreadableHostFileFallsBackToOneSSHPerCall(t *testing.T) {
	for _, which := range []string{"known_hosts", "key"} {
		h := channelHost(t, true)
		h.ID = "unreadable-" + which
		path := h.KnownHostsFile
		if which == "key" {
			path = h.SSHKeyFile
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		plain := h
		plain.SSHControlMaster = false
		off, _ := vmSSHBase(plain)
		got, mux := vmSSHBase(h)
		if mux || !reflect.DeepEqual(got, off) {
			t.Fatalf("%s unreadable: channel still on or argv not the one-ssh-per-call argv: %v", which, got)
		}
	}
}

func TestVMChannelFallsBackToOneSSHPerCallOnAnUnsafeControlDir(t *testing.T) {
	short := func() string { // short enough for the socket path limit, so the check under test is the one that fires
		d, err := os.MkdirTemp("/tmp", "vc")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(d) })
		return d
	}
	loose := filepath.Join(short(), "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(short(), "real")
	_ = os.Mkdir(real, 0o700)
	link := filepath.Join(short(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"group and world readable": loose,
		"symlink":                  link,
		"path too long":            "/tmp/" + strings.Repeat("x", 90),
		// 77 + "/" + 12 + ssh's "." and 16 random characters is 107: past the 104 byte socket limit on macOS.
		"path past the socket limit": "/tmp/" + strings.Repeat("y", 72),
	}
	for name, dir := range cases {
		h := channelHost(t, true)
		h.ID = "fallback-" + strings.ReplaceAll(name, " ", "-")
		h.SSHControlDir = dir
		plain := h
		plain.SSHControlMaster = false
		off, _ := vmSSHBase(plain)
		got, mux := vmSSHBase(h)
		if mux {
			t.Fatalf("%s: channel stayed on", name)
		}
		if !reflect.DeepEqual(got, off) {
			t.Fatalf("%s: fallback argv is not today's one-ssh-per-call argv: %v", name, got)
		}
	}
	// The loose dir was not tightened or used.
	if fi, _ := os.Stat(loose); fi.Mode().Perm() != 0o755 {
		t.Fatalf("the unsafe dir was changed to %v", fi.Mode().Perm())
	}
}

// A call on a host whose control dir is unsafe still runs, one ssh per call, with no mux option and no session queue.
func TestVMChannelUnsafeDirStillRunsTheCall(t *testing.T) {
	log := fakeSSH(t)
	h := channelHost(t, true)
	h.SSHControlDir = "/tmp/" + strings.Repeat("z", 90)
	if _, code, err := (sshVMExecutor{}).Run(context.Background(), h, nil, "status", "vm-abc"); err != nil || code != 0 {
		t.Fatalf("run: %d %v", code, err)
	}
	calls := fakeCalls(t, log)
	if len(calls) != 1 || has(calls[0], "ControlMaster=auto") || containsArg(calls[0], "-O") {
		t.Fatalf("calls %v", calls)
	}
}

// The master stop and the warm-up carry the same host key and identity settings as a normal call.
func TestVMChannelStopAndWarmUseTheSameHostKeySettings(t *testing.T) {
	log := fakeSSH(t)
	t.Setenv("FAKE_SSH_MODE", "255")
	t.Setenv("FAKE_SSH_CHECK_EXIT", "255")
	h := channelHost(t, true)
	_, _, _ = (sshVMExecutor{}).Run(context.Background(), h, nil, "status", "vm-abc")
	_ = warmVMChannel(context.Background(), h)
	calls := fakeCalls(t, log)
	if len(calls) < 4 {
		t.Fatalf("calls %v", calls)
	}
	for _, c := range calls {
		for _, o := range []string{"StrictHostKeyChecking=yes", "UserKnownHostsFile=" + h.KnownHostsFile, "GlobalKnownHostsFile=/dev/null", "IdentitiesOnly=yes", "BatchMode=yes", "ClearAllForwardings=yes"} {
			if !has(c, o) {
				t.Fatalf("%s missing from %v", o, c)
			}
		}
		if !containsArg(c, "-i") || !containsArg(c, h.SSHKeyFile) || c[len(c)-1] != "root@192.0.2.1" && !containsArg(c, "vm-abc") {
			t.Fatalf("identity or target missing: %v", c)
		}
		for _, bad := range []string{"StrictHostKeyChecking=no", "StrictHostKeyChecking=accept-new"} {
			if has(c, bad) {
				t.Fatalf("%s in %v", bad, c)
			}
		}
	}
}

func TestVMChannelConfigValidatesTheDir(t *testing.T) {
	cfg := config{VMHosts: []vmHostConfig{{ID: "h1", SSHTarget: "root@192.0.2.1", SSHKeyFile: "/k", KnownHostsFile: "/kh",
		PublicIP: "192.0.2.1", PortMin: 20000, PortMax: 20100, MaxVCPUs: 4, MaxMemGiB: 8, MaxDiskGiB: 100, SSHControlDir: "relative"}}}
	if err := validateVMConfig(cfg); err == nil || !strings.Contains(err.Error(), "ssh_control_dir") {
		t.Fatalf("relative dir: %v", err)
	}
}

func TestVMChannelCallRunsThroughSSHAndKeepsTheArgCheck(t *testing.T) {
	log := fakeSSH(t)
	h := channelHost(t, true)
	out, code, err := sshVMExecutor{}.Run(context.Background(), h, nil, "status", "vm-abc")
	if err != nil || code != 0 || !strings.Contains(string(out), `"ok"`) {
		t.Fatalf("run: %q %d %v", out, code, err)
	}
	calls := fakeCalls(t, log)
	if len(calls) != 1 || calls[0][len(calls[0])-1] != "vm-abc" || !has(calls[0], "ControlMaster=auto") {
		t.Fatalf("calls %v", calls)
	}
	// The remote command line is checked exactly as before.
	if _, _, err := (sshVMExecutor{}).Run(context.Background(), h, nil, "status", "a;rm -rf /"); err == nil {
		t.Fatal("an unvalidated arg reached ssh")
	}
	if n := len(fakeCalls(t, log)); n != 1 {
		t.Fatalf("ssh ran for a refused arg (%d calls)", n)
	}
}

func TestVMChannelQueuesPastTheSessionCap(t *testing.T) {
	log := fakeSSH(t)
	t.Setenv("FAKE_SSH_MODE", "slow")
	h := channelHost(t, true)
	h.ID = "cap-host"
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if _, code, err := (sshVMExecutor{}).Run(ctx, h, nil, "status", "vm-abc"); err != nil || code != 0 {
				t.Errorf("run: %d %v", code, err)
			}
		}()
	}
	wg.Wait()
	raw, _ := os.ReadFile(log + ".high")
	if strings.TrimSpace(string(raw)) == "" {
		t.Fatal("no high mark")
	}
	hi, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	if hi < 2 || hi > vmChannelMaxSessions {
		t.Fatalf("%d calls in flight at once; want 2 to %d (sshd refuses sessions past 10)", hi, vmChannelMaxSessions)
	}
}

func TestVMChannelOffDoesNotQueueOrReset(t *testing.T) {
	log := fakeSSH(t)
	t.Setenv("FAKE_SSH_MODE", "255")
	h := channelHost(t, false)
	if _, _, err := (sshVMExecutor{}).Run(context.Background(), h, nil, "status", "vm-abc"); err == nil {
		t.Fatal("exit 255 was not an error")
	}
	for _, c := range fakeCalls(t, log) {
		if has(c, "ControlMaster=auto") || containsArg(c, "-O") {
			t.Fatalf("channel option or reset with the setting off: %v", c)
		}
	}
}

func containsArg(argv []string, want string) bool {
	for _, a := range argv {
		if a == want {
			return true
		}
	}
	return false
}

// A failed call (ssh itself exits 255: dead master, rebooted host) stops that
// master, so the next call opens a new one instead of riding the dead one.
func TestVMChannelResetsAMasterThatFailedACall(t *testing.T) {
	log := fakeSSH(t)
	t.Setenv("FAKE_SSH_MODE", "255")
	h := channelHost(t, true)
	if _, _, err := (sshVMExecutor{}).Run(context.Background(), h, nil, "status", "vm-abc"); err == nil {
		t.Fatal("exit 255 was not an error")
	}
	calls := fakeCalls(t, log)
	if len(calls) != 2 || !containsArg(calls[1], "-O") || !containsArg(calls[1], "stop") {
		t.Fatalf("no master stop after a failed call: %v", calls)
	}
}

func TestVMChannelWarmOpensOnlyWhenNeeded(t *testing.T) {
	log := fakeSSH(t)
	off := channelHost(t, false)
	if err := warmVMChannel(context.Background(), off); err != nil || len(fakeCalls(t, log)) != 0 {
		t.Fatalf("warm touched a host with the channel off: %v", fakeCalls(t, log))
	}
	on := channelHost(t, true)
	t.Setenv("FAKE_SSH_CHECK_EXIT", "0") // a master already answers
	if err := warmVMChannel(context.Background(), on); err != nil {
		t.Fatal(err)
	}
	if n := len(fakeCalls(t, log)); n != 1 {
		t.Fatalf("a live master was opened again: %d calls", n)
	}
	t.Setenv("FAKE_SSH_CHECK_EXIT", "255") // none answers
	if err := warmVMChannel(context.Background(), on); err != nil {
		t.Fatal(err)
	}
	calls := fakeCalls(t, log)
	last := calls[len(calls)-1]
	if !has(last, "ControlMaster=yes") || !containsArg(last, "-N") || !containsArg(last, "-f") {
		t.Fatalf("no master opened: %v", last)
	}
	t.Setenv("FAKE_SSH_OPEN_EXIT", "255")
	if err := warmVMChannel(context.Background(), on); err == nil {
		t.Fatal("a failed open was not reported")
	}
}

// -f sends the master to the background. One that keeps the warm-up's stderr
// open must not hold the warm-up goroutine: it returns about a second after
// ssh exits, and exit 0 is an opened master, not an error.
func TestVMChannelWarmDoesNotWaitOnAHeldPipe(t *testing.T) {
	fakeSSH(t)
	t.Setenv("FAKE_SSH_CHECK_EXIT", "255")
	t.Setenv("FAKE_SSH_OPEN_HOLD", "8")
	h := channelHost(t, true)
	done := make(chan error, 1)
	go func() { done <- warmVMChannel(context.Background(), h) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("an opened master read as a failure: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("the warm-up is still waiting on a pipe the background master holds")
	}
}
