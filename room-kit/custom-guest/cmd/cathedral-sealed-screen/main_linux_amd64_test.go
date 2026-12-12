package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/sealedscreen"
)

// offDeps fails the test if setup touches anything while the flag is off.
func offDeps(t *testing.T, flag string, log *bytes.Buffer) deps {
	return deps{
		getenv: func(k string) string {
			if k != sealedscreen.EnvFlag {
				t.Fatalf("read env %s", k)
			}
			return flag
		},
		cmdline: func() (string, error) { t.Fatal("read cmdline while off"); return "", nil },
		collect: func([64]byte) ([]byte, error) { t.Fatal("asked for a report while off"); return nil, nil },
		listen:  func(string) (net.Listener, error) { t.Fatal("opened a port while off"); return nil, nil },
		log:     log,
	}
}

func TestOffByDefaultTouchesNothing(t *testing.T) {
	for _, v := range []string{"", "0"} {
		var log bytes.Buffer
		srv, l, err := setup([]string{"-listen", "0.0.0.0:1"}, offDeps(t, v, &log))
		if err != nil || srv != nil || l != nil {
			t.Fatalf("%q: %v %v %v", v, srv, l, err)
		}
		if !strings.Contains(log.String(), "nothing started") {
			t.Fatalf("log %q", log.String())
		}
	}
}

func TestBadFlagValueRefused(t *testing.T) {
	var log bytes.Buffer
	if _, _, err := setup(nil, offDeps(t, "true", &log)); err == nil {
		t.Fatal("ROOM_SEALED_STREAM=true accepted")
	}
}

func TestOnBindsKeysInReport(t *testing.T) {
	owner := bytes.Repeat([]byte{9}, 32)
	var asked [64]byte
	var log bytes.Buffer
	d := deps{
		getenv: func(string) string { return "1" },
		cmdline: func() (string, error) {
			return "console=ttyS0 cathedral.owner=" + base64.RawURLEncoding.EncodeToString(owner) + "\n", nil
		},
		collect: func(rd [64]byte) ([]byte, error) {
			asked = rd
			r := make([]byte, 1184)
			copy(r[0x50:0x90], rd[:])
			return r, nil
		},
		listen: func(string) (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") },
		log:    &log,
	}
	srv, l, err := setup(nil, d)
	if err != nil || srv == nil {
		t.Fatal(err)
	}
	defer l.Close()
	if !strings.Contains(log.String(), "sealed screen on ") {
		t.Fatalf("log %q", log.String())
	}
	// The binding hash the guest logs is the first half of the REPORT_DATA it asked the chip for.
	fields := strings.Fields(log.String())
	if fields[len(fields)-1] != hex.EncodeToString(asked[:32]) || !bytes.Equal(asked[32:], make([]byte, 32)) {
		t.Fatalf("REPORT_DATA %x does not match the logged binding %s", asked, fields[len(fields)-1])
	}
	// ATTEST carries a binding that names the measured owner key, and it hashes to REPORT_DATA.
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go srv.Serve(l)
	c.Write([]byte{0, 0, 0, 7, '{', '"', 'v', '"', ':', '1', '}'})
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, binary.BigEndian.Uint32(hdr[:]))
	if _, err := io.ReadFull(c, body); err != nil {
		t.Fatal(err)
	}
	var att struct {
		Binding string `json:"binding"`
	}
	json.Unmarshal(body, &att)
	sum := sha256.Sum256([]byte(att.Binding))
	if !bytes.Equal(sum[:], asked[:32]) || !strings.Contains(att.Binding, base64.StdEncoding.EncodeToString(owner)) {
		t.Fatalf("ATTEST binding %s", att.Binding)
	}
}

func TestOnRefusesWithoutReportOrOwner(t *testing.T) {
	var log bytes.Buffer
	base := func() deps {
		return deps{
			getenv: func(string) string { return "1" },
			cmdline: func() (string, error) {
				return "cathedral.owner=" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)), nil
			},
			collect: func([64]byte) ([]byte, error) { return nil, errors.New("no /dev/sev-guest") },
			listen:  func(string) (net.Listener, error) { t.Fatal("listened without a report"); return nil, nil },
			log:     &log,
		}
	}
	if _, _, err := setup(nil, base()); err == nil || !strings.Contains(err.Error(), "never runs without") {
		t.Fatalf("no report: %v", err)
	}
	d := base()
	d.cmdline = func() (string, error) { return "console=ttyS0", nil }
	if _, _, err := setup(nil, d); err == nil {
		t.Fatal("no owner key accepted")
	}
}
