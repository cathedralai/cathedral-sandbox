package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/snp"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmassign"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmattest"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmclaim"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmmailbox"
)

const (
	mailboxSerial = "cathedral-mailbox" // the launcher's serial, as the VM init finds it
	assignPoll    = 10 * time.Millisecond
	directBlock   = 4096
)

// assignWait is `cathedral-vm assign-wait`, run by cathedral-vm-assign.service on a v2 VM only. Exit
// 0: claimed, or not a v2 VM; 3: refused for good (no restart); 1: anything else (systemd restarts).
func assignWait(uid int) int {
	log := func(s string) { fmt.Fprintln(os.Stderr, s) }
	if uid != 0 {
		log("cathedral-vm: root required")
		return 1
	}
	// A v1 VM has no identity file: leave without opening the mailbox.
	if _, err := os.Lstat("/" + vmclaim.IdentityPath); errors.Is(err, fs.ErrNotExist) {
		log("assign-wait: no v2 identity; nothing to do")
		return 0
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		log("assign-wait: " + err.Error())
		return 1
	}
	box, err := openAssignMailbox()
	if err != nil {
		log("assign-wait: mailbox: " + err.Error())
		return 1
	}
	out, err := vmclaim.Run(context.Background(), vmclaim.Config{
		Root: "/", Cmdline: string(cmdline), Mailbox: box, Report: snp.Collect,
		HostKey: func() ([]byte, error) {
			raw, err := vmattest.ReadHostKey()
			if err != nil {
				return nil, err
			}
			return vmattest.HostKeyBlob(raw)
		},
		Chown: os.Lchown, RootUID: 0, UserUID: 1000, Poll: assignPoll, Log: log,
	})
	switch {
	case err != nil:
		log("assign-wait: " + err.Error())
		return 1
	case out == vmclaim.Refused:
		return 3
	}
	return 0
}

// assignMailbox is vmclaim.Mailbox over the mailbox disk opened with O_DIRECT, so every poll reads
// what the host wrote and not a cached page. Every read and write is block aligned.
type assignMailbox struct {
	m      *vmmailbox.Mailbox
	f      *os.File
	keyID  string
	report []byte
}

func openAssignMailbox() (*assignMailbox, error) {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		serial, err := os.ReadFile("/sys/block/" + e.Name() + "/serial")
		if err != nil || !strings.HasPrefix(e.Name(), "vd") || strings.TrimSpace(string(serial)) != mailboxSerial {
			continue
		}
		m, f, err := vmmailbox.OpenDevice("/dev/" + e.Name())
		if err != nil {
			return nil, err
		}
		b := &assignMailbox{m: m, f: f}
		// The status this boot's init wrote: its key id and report stay; only the state changes.
		if doc, ok := m.ReadStatus(); ok {
			b.keyID = doc["key_id"]
			b.report, _ = base64.StdEncoding.DecodeString(doc["report"])
		}
		return b, nil
	}
	return nil, errors.New("no virtio disk with serial " + mailboxSerial)
}

func aligned(n int) []byte {
	raw := make([]byte, n+directBlock)
	skew := int((directBlock - uintptr(unsafe.Pointer(&raw[0]))%directBlock) % directBlock)
	return raw[skew : skew+n : skew+n]
}

// ReadAssign reads slot 4's first block, and the whole slot only when its header is not empty, so
// a waiting VM reads 4 KiB per poll.
func (b *assignMailbox) ReadAssign() []byte {
	head := aligned(directBlock)
	if _, err := b.f.ReadAt(head, vmassign.AssignOffset); err != nil {
		return nil
	}
	if bytes.Equal(head[:vmmailbox.HeaderBytes], make([]byte, vmmailbox.HeaderBytes)) {
		return nil
	}
	slot := aligned(vmmailbox.SlotBytes)
	if _, err := b.f.ReadAt(slot, vmassign.AssignOffset); err != nil {
		return nil
	}
	return slot
}

// WriteAck writes the body with an empty header, flushes, then writes the header block: a reader
// never sees a header over a body that is not complete.
func (b *assignMailbox) WriteAck(slot []byte) error {
	if len(slot) != vmmailbox.SlotBytes {
		return errors.New("ack slot size")
	}
	buf := aligned(vmmailbox.SlotBytes)
	copy(buf, slot)
	clear(buf[:vmmailbox.HeaderBytes])
	if _, err := b.f.WriteAt(buf, vmassign.AckOffset); err != nil {
		return err
	}
	if err := b.f.Sync(); err != nil {
		return err
	}
	copy(buf[:directBlock], slot[:directBlock])
	if _, err := b.f.WriteAt(buf[:directBlock], vmassign.AckOffset); err != nil {
		return err
	}
	return b.f.Sync()
}

func (b *assignMailbox) WriteStatus(state string) error {
	return b.m.WriteStatus(vmmailbox.Status{State: state, KeyID: b.keyID, Report: b.report})
}
