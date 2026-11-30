package main

// Persistent broker-to-host channel for vm-ctl calls (pre-made VMs piece 9,
// sbx-11; spec r6 section 7 row 9, Q6). One SSH ControlMaster per VM host:
// every call after the first rides the open connection, so it no longer pays
// the TCP connect, key exchange and login of a fresh ssh. The host side is
// unchanged: the same forced command runs the same vm_ctl.py per call.
//
// Off unless the host entry sets "ssh_control_master": true. With it off the
// ssh argv is exactly what it was.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// vmChannelPersist keeps an idle master this many seconds. A new master is
	// one ordinary ssh login, which is what every call costs today.
	vmChannelPersist = 600
	// vmChannelMaxSessions caps in-flight calls per host. sshd refuses a mux
	// session past MaxSessions (default 10) and ssh reports that as exit 255,
	// which would read as "host unreachable", so the broker queues instead.
	vmChannelMaxSessions = 8
	// vmChannelPathMax bounds the whole ControlPath. A unix socket path holds
	// 104 bytes (macOS) to 108 (Linux), and ssh adds ".", 16 random characters
	// while it connects, so 80 leaves a margin.
	vmChannelPathMax = 80
	// vmChannelNameLen is the hex length of the socket file name.
	vmChannelNameLen = 12
	// vmChannelDirMax is the longest control dir that still fits a name.
	vmChannelDirMax = vmChannelPathMax - vmChannelNameLen - 1
)

var vmChannelSems sync.Map // host id -> chan struct{}

func vmChannelSem(id string) chan struct{} {
	s, _ := vmChannelSems.LoadOrStore(id, make(chan struct{}, vmChannelMaxSessions))
	return s.(chan struct{})
}

// vmChannelDir is the folder of control sockets: only the broker's user may
// enter it, so only the broker can send a command down a master.
func vmChannelDir(h vmHostConfig) string {
	if h.SSHControlDir != "" {
		return h.SSHControlDir
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("vmctl-%d", os.Getuid()))
}

// ensureVMChannelDir creates dir 0700 and refuses one that is a link, is not
// ours, or is open to group or others (a pre-made /tmp dir of another user).
func ensureVMChannelDir(dir string) error {
	if len(dir) > vmChannelDirMax {
		return fmt.Errorf("control dir %s is too long for a unix socket path (max %d bytes)", dir, vmChannelDirMax)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Getuid() || fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("control dir %s must be a real directory owned by the broker, mode 0700", dir)
	}
	return nil
}

// vmChannelPath names the socket by what the master was opened with: the
// target and the key and known_hosts files, by path and by contents, read at
// every call. A rewritten known_hosts (a revoked host key) or a rotated key
// gets a new master and the old one idles out, instead of calls riding a
// connection made under the old trust. A file that cannot be read is an
// error, so the host falls back to one ssh per call and no socket is reused.
func vmChannelPath(h vmHostConfig) (string, error) {
	dir := vmChannelDir(h)
	if err := ensureVMChannelDir(dir); err != nil {
		return "", err
	}
	parts := []string{h.ID, h.SSHTarget, h.SSHKeyFile, h.KnownHostsFile}
	for _, f := range []string{h.SSHKeyFile, h.KnownHostsFile} {
		raw, err := os.ReadFile(f)
		if err != nil {
			return "", fmt.Errorf("read %s for the channel name: %w", f, err)
		}
		fileSum := sha256.Sum256(raw)
		parts = append(parts, hex.EncodeToString(fileSum[:]))
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return filepath.Join(dir, hex.EncodeToString(sum[:])[:vmChannelNameLen]), nil
}

var vmChannelWarned sync.Map // host id -> true once its fallback was logged

// vmSSHBase is the ssh option list up to the "--", the same for a call, a
// check, a stop and a warm-up: the host key checks never differ. With the
// channel off it is the list the executor always used. With it on, a dead
// master is noticed in 10 s (5 s x 2) instead of 30. mux says whether the
// channel is in use: when its control dir is unsafe or too long for a socket
// path, the host falls back to one ssh per call (never a looser dir) and the
// reason is logged once.
func vmSSHBase(h vmHostConfig) (argv []string, mux bool) {
	alive := []string{"-o", "ServerAliveInterval=10"}
	var muxOpts []string
	if h.SSHControlMaster {
		if path, err := vmChannelPath(h); err != nil {
			if _, seen := vmChannelWarned.LoadOrStore(h.ID, true); !seen {
				log.Printf("vms: host %s: ssh channel off, one ssh per call: %v", h.ID, err)
			}
		} else {
			mux = true
			alive = []string{"-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2"}
			muxOpts = []string{"-o", "ControlMaster=auto", "-o", "ControlPath=" + path, "-o", fmt.Sprintf("ControlPersist=%d", vmChannelPersist)}
		}
	}
	argv = []string{
		"-F", "/dev/null", // no user ssh config
		"-i", h.SSHKeyFile,
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=" + h.KnownHostsFile,
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=10",
	}
	argv = append(argv, alive...)
	argv = append(argv, "-o", "ClearAllForwardings=yes")
	return append(argv, muxOpts...), mux
}

// vmChannelAcquire takes one of the host's session slots, or gives up with ctx.
func vmChannelAcquire(ctx context.Context, h vmHostConfig) (release func(), err error) {
	sem := vmChannelSem(h.ID)
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// vmChannelReset asks a master that failed a call to take no new sessions, so
// the next call opens a fresh one (a rebooted host leaves a master that only
// ServerAlive notices). Calls already in flight finish. Best effort.
func vmChannelReset(h vmHostConfig) {
	base, mux := vmSSHBase(h)
	if !mux {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "ssh", append(base, "-O", "stop", "--", h.SSHTarget)...).Run()
}

// warmVMChannel opens the master before the first call needs it (spec r6 R7:
// the first claim after a broker restart must not pay the handshake). It does
// nothing when the channel is off or a master already answers.
func warmVMChannel(ctx context.Context, h vmHostConfig) error {
	if !h.SSHControlMaster {
		return nil
	}
	base, mux := vmSSHBase(h)
	if !mux {
		return nil // unsafe or too long a control dir: one ssh per call
	}
	if exec.CommandContext(ctx, "ssh", append(append([]string{}, base...), "-O", "check", "--", h.SSHTarget)...).Run() == nil {
		return nil
	}
	// -N: no remote command, so the forced command is not started. -f sends the
	// master to the background; one that keeps our stderr open there must not
	// hold this goroutine, so the pipe is closed a second after ssh exits, and
	// exit 0 with the pipe still held (ErrWaitDelay) is an opened master.
	argv := append(append([]string{}, base...), "-o", "ControlMaster=yes", "-f", "-N", "--", h.SSHTarget)
	cmd := exec.CommandContext(ctx, "ssh", argv...)
	cmd.WaitDelay = time.Second
	if out, err := cmd.CombinedOutput(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return fmt.Errorf("open channel: %v: %s", err, strings.TrimSpace(string(out[:min(len(out), 200)])))
	}
	return nil
}

// warmVMChannels opens the channel of every host that asks for one, in the
// background: a host that is down must not hold up the broker's start.
func warmVMChannels(hosts []vmHostConfig) {
	for _, h := range hosts {
		if !h.SSHControlMaster {
			continue
		}
		go func(h vmHostConfig) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := warmVMChannel(ctx, h); err != nil {
				log.Printf("vms: host %s: channel not opened: %v", h.ID, err)
			}
		}(h)
	}
}
