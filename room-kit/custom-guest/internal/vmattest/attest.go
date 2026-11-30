// Package vmattest is the logic of the VM's in-guest attest tool (spec r3 6.4). Pure Go except
// for the report collection, which the caller passes in, so the REPORT_DATA formula and the host
// key parsing are tested on any machine.
//
// REPORT_DATA = sha512("cathedral-vm-report/v1\0" || challenge[32] || sha256(host_key_blob)),
// where host_key_blob is the ssh-ed25519 WIRE BLOB of /etc/ssh/ssh_host_ed25519_key.pub (the
// base64-decoded second field). That is exactly what room-kit/vm/verify_vm.py reads from the SSH
// handshake. It is NOT the dedicated guest's /run/cathedral path or domain.
package vmattest

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"syscall"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmassign"
)

const (
	// HostKeyPath is the VM's persistent host key, made at first boot on the encrypted root.
	HostKeyPath  = "/etc/ssh/ssh_host_ed25519_key.pub"
	reportDomain = "cathedral-vm-report/v1\x00"
	reportBytes  = 1184
)

var blobPrefix = []byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")

// HostKeyBlob parses one ssh-ed25519 public key line (a trailing comment is allowed) and returns
// its wire blob. Anything else is refused.
func HostKeyBlob(line []byte) ([]byte, error) {
	if len(line) == 0 || len(line) > 4096 {
		return nil, errors.New("host key file size invalid")
	}
	parts := strings.Fields(string(line))
	if (len(parts) != 2 && len(parts) != 3) || parts[0] != "ssh-ed25519" {
		return nil, errors.New("host key is not one ssh-ed25519 line")
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(parts[1])
	if err != nil || base64.StdEncoding.EncodeToString(blob) != parts[1] {
		return nil, errors.New("host key encoding invalid")
	}
	if len(blob) != len(blobPrefix)+32 || !bytes.HasPrefix(blob, blobPrefix) {
		return nil, errors.New("host key must be a wire-format Ed25519 blob")
	}
	return blob, nil
}

// ReportData is the 64 bytes the VM puts in REPORT_DATA for this challenge on this host key.
func ReportData(challenge [32]byte, blob []byte) ([64]byte, error) {
	if len(blob) != len(blobPrefix)+32 || !bytes.HasPrefix(blob, blobPrefix) {
		return [64]byte{}, errors.New("host key must be a wire-format Ed25519 blob")
	}
	hash := sha256.Sum256(blob)
	input := append([]byte(reportDomain), challenge[:]...)
	return sha512.Sum512(append(input, hash[:]...)), nil
}

func challengeFrom(arg string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(arg)
	if err != nil || len(raw) != 32 || strings.ToLower(arg) != arg {
		return out, errors.New("challenge must be 32 bytes of lowercase hex")
	}
	copy(out[:], raw)
	return out, nil
}

// Answer is the one JSON object printed on stdout. verify_vm.py reads only report_b64; the other
// members are labels, not evidence. A v1 answer has no v2 members, so its bytes are unchanged.
type Answer struct {
	Schema       string `json:"schema"`
	Verification string `json:"verification"`
	Source       string `json:"source"`
	Report       string `json:"report_b64"`
	// v2 only: the assignment this launch installed and the ack its assign-wait wrote (see RunV2).
	AssignmentSHA256 string `json:"assignment_sha256,omitempty"`
	Ack              string `json:"ack_b64,omitempty"`
}

// Run checks args and the caller's uid, reads the host key, and collects the report. A report of
// the wrong size, or one whose REPORT_DATA is not the requested value, is refused.
func Run(args []string, uid int, readKey func() ([]byte, error), collect func([64]byte) ([]byte, error)) (Answer, error) {
	return run(args, uid, readKey, collect, nil)
}

// RunV2 is Run on a v2 VM (premade, spec r5 3.7): REPORT_DATA is vmassign.LiveReportDataV2, which
// adds the sha256 of the assignment installed in this launch. claimed returns that sha256 and the
// ack body assign-wait wrote, which the answer carries, so a verifier gets the live report and the
// ack over one connection. The answer proves nothing alone: verify_vm v2 must still check the
// chip chain, the sealed policy and the measurement of both reports, require ack REPORT_ID == live
// REPORT_ID, and run verify_attestation on the slot proof's front report (piece 8).
func RunV2(args []string, uid int, readKey func() ([]byte, error), collect func([64]byte) ([]byte, error),
	claimed func() (string, []byte, error)) (Answer, error) {
	if claimed == nil {
		return Answer{}, errors.New("no claim reader")
	}
	return run(args, uid, readKey, collect, claimed)
}

func run(args []string, uid int, readKey func() ([]byte, error), collect func([64]byte) ([]byte, error),
	claimed func() (string, []byte, error)) (Answer, error) {
	if uid != 0 {
		return Answer{}, errors.New("root required")
	}
	if len(args) != 1 {
		return Answer{}, errors.New("usage: cathedral-attest CHALLENGE_HEX")
	}
	challenge, err := challengeFrom(args[0])
	if err != nil {
		return Answer{}, err
	}
	raw, err := readKey()
	if err != nil {
		return Answer{}, err
	}
	blob, err := HostKeyBlob(raw)
	if err != nil {
		return Answer{}, err
	}
	data, err := ReportData(challenge, blob)
	if err != nil {
		return Answer{}, err
	}
	answer := Answer{Schema: "cathedral.vm.guest-report/v1"}
	if claimed != nil {
		sha, ack, err := claimed()
		if err != nil {
			return Answer{}, err
		}
		if data, err = vmassign.LiveReportDataV2(challenge, blob, sha); err != nil {
			return Answer{}, err
		}
		answer = Answer{Schema: "cathedral.vm.guest-report/v2", AssignmentSHA256: sha, Ack: base64.StdEncoding.EncodeToString(ack)}
	}
	report, err := collect(data)
	if err != nil {
		return Answer{}, err
	}
	if len(report) != reportBytes || !bytes.Equal(report[0x50:0x90], data[:]) {
		return Answer{}, errors.New("report does not carry the requested REPORT_DATA")
	}
	answer.Verification, answer.Source, answer.Report = "not_checked", "SNP_GET_REPORT", base64.StdEncoding.EncodeToString(report)
	return answer, nil
}

// ReadHostKey opens HostKeyPath without following links and requires a root-owned regular file
// that no one else can write, so a non-root login cannot swap the key between the read and the
// report. cathedral-attest and assign-wait both read it.
func ReadHostKey() ([]byte, error) {
	fd, err := syscall.Open(HostKeyPath, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), HostKeyPath)
	defer f.Close()
	var meta syscall.Stat_t
	if err = syscall.Fstat(fd, &meta); err != nil {
		return nil, err
	}
	if meta.Mode&syscall.S_IFMT != syscall.S_IFREG || meta.Uid != 0 || meta.Mode&0022 != 0 || meta.Size > 4096 {
		return nil, os.ErrPermission
	}
	buf := make([]byte, meta.Size)
	if _, err = f.ReadAt(buf, 0); err != nil && meta.Size != 0 {
		return nil, err
	}
	return buf, nil
}

// Encode is the stdout bytes of an answer: one JSON object and a newline.
func Encode(a Answer) ([]byte, error) {
	raw, err := json.Marshal(a)
	return append(raw, '\n'), err
}
