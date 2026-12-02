// Command cathedral-storage is the guest side of Hippius storage (AB#1147): `sync`, which
// cathedral-storage-sync.timer runs every 30 s (units/), and `sudo cathedral-storage export-key`,
// which prints the key of /storage. The rules are internal/vmstorage; this file wires the
// mailbox disk, the commands and /proc.
package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmassign"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmmailbox"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmstorage"
)

const (
	mailboxSerial = "cathedral-mailbox" // the launcher's serial, as the VM init finds it
	directBlock   = 4096
	vmUserID      = 1000 // vmroot's user "cathedral"
)

func main() {
	log := func(s string) { fmt.Fprintln(os.Stderr, "cathedral-storage: "+s) }
	if len(os.Args) != 2 || (os.Args[1] != "sync" && os.Args[1] != "export-key") {
		log("usage: cathedral-storage sync | export-key")
		os.Exit(2)
	}
	if os.Geteuid() != 0 {
		log("root required: sudo cathedral-storage " + os.Args[1])
		os.Exit(1)
	}
	var err error
	if os.Args[1] == "sync" {
		err = vmstorage.Sync(vmstorage.Config{
			Root: "/", ReadSlot: readStorageSlot, Random: rand.Reader, Run: run, Mounted: mounted,
			OwnerUID: 0, UserUID: vmUserID, UserGID: vmUserID, Log: log, Sleep: time.Sleep,
		})
	} else {
		err = vmstorage.ExportKey("/", 0, os.Stdout, rand.Reader)
	}
	if err != nil {
		log(err.Error())
		os.Exit(1)
	}
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	return cmd.Run()
}

func mounted() (bool, error) {
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false, err
	}
	return vmstorage.MountedAt(raw, "/"+vmstorage.MountPoint), nil
}

// readStorageSlot reads slot 6 with O_DIRECT, so every tick sees what the host wrote and not a
// cached page: the first block, and the whole slot only when its header is not empty. A local
// VM's tick is one 4 KiB read. The device scan is a copy of cathedral-vm's openAssignMailbox.
func readStorageSlot() ([]byte, error) {
	device, err := findMailbox()
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Open(device, syscall.O_RDONLY|syscall.O_DIRECT|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), device)
	defer f.Close()
	if size, err := f.Seek(0, io.SeekEnd); err != nil || size != vmmailbox.MailboxBytes {
		return nil, errors.New("the mailbox disk must be exactly 1 MiB")
	}
	head := aligned(directBlock)
	if _, err := f.ReadAt(head, vmassign.StorageOffset); err != nil {
		return nil, err
	}
	if bytes.Equal(head[:vmmailbox.HeaderBytes], make([]byte, vmmailbox.HeaderBytes)) {
		return nil, nil
	}
	slot := aligned(vmmailbox.SlotBytes)
	if _, err := f.ReadAt(slot, vmassign.StorageOffset); err != nil {
		return nil, err
	}
	return slot, nil
}

func findMailbox() (string, error) {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		serial, err := os.ReadFile("/sys/block/" + e.Name() + "/serial")
		if err == nil && strings.HasPrefix(e.Name(), "vd") && strings.TrimSpace(string(serial)) == mailboxSerial {
			return "/dev/" + e.Name(), nil
		}
	}
	return "", errors.New("no virtio disk with serial " + mailboxSerial)
}

// aligned is n bytes at a 4 KiB aligned address, for O_DIRECT (cathedral-vm's helper).
func aligned(n int) []byte {
	raw := make([]byte, n+directBlock)
	skew := int((directBlock - uintptr(unsafe.Pointer(&raw[0]))%directBlock) % directBlock)
	return raw[skew : skew+n : skew+n]
}
