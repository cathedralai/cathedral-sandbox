// cathedral-sealed-screen is the guest end of the sealed desktop screen (SEC-02, Wave 2B).
//
// Off by default. With ROOM_SEALED_STREAM unset or 0 it prints one line and exits 0 without
// reading a key, asking for a report or opening a port, so the existing desktop path (X11 on the
// guest display, xdotool, screenshots, websockify on 6080, cloudflared) is untouched.
//
// With ROOM_SEALED_STREAM=1 it makes a fresh X25519 stream key, reads the owner key from the
// measured kernel argument cathedral.owner, puts both in REPORT_DATA through /dev/sev-guest, and
// serves sealed stream v1 on -listen. Streams open only with an owner-signed grant; see
// internal/sealedscreen and docs/SEALED_SCREEN.md. It needs root (for the report) and never runs
// without a report: there is no dev mode in this binary.
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/sealedscreen"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/snp"
)

type deps struct {
	getenv  func(string) string
	cmdline func() (string, error)
	collect func([64]byte) ([]byte, error)
	listen  func(string) (net.Listener, error)
	log     io.Writer
}

// setup returns nil, nil when the flag is off: the caller exits 0 and nothing else happens.
func setup(args []string, d deps) (*sealedscreen.Server, net.Listener, error) {
	on, err := sealedscreen.Enabled(d.getenv(sealedscreen.EnvFlag))
	if err != nil {
		return nil, nil, err
	}
	if !on {
		fmt.Fprintln(d.log, "sealed screen off ("+sealedscreen.EnvFlag+" is not 1); nothing started")
		return nil, nil, nil
	}
	fs := flag.NewFlagSet("cathedral-sealed-screen", flag.ContinueOnError)
	listen := fs.String("listen", ":8444", "sealed stream address")
	vnc := fs.String("target-vnc", "127.0.0.1:5901", "RFB server for target vnc (view and control); empty disables")
	novnc := fs.String("target-novnc", "127.0.0.1:6080", "websockify for target novnc (control only); empty disables")
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	if fs.NArg() != 0 {
		return nil, nil, errors.New("unexpected arguments")
	}
	line, err := d.cmdline()
	if err != nil {
		return nil, nil, fmt.Errorf("read kernel command line: %w", err)
	}
	owner, err := sealedscreen.OwnerFromCmdline(line)
	if err != nil {
		return nil, nil, err
	}
	static, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	binding, err := sealedscreen.Binding(static.PublicKey().Bytes(), owner)
	if err != nil {
		return nil, nil, err
	}
	report, err := d.collect(sealedscreen.ReportData(binding))
	if err != nil {
		return nil, nil, fmt.Errorf("SEV-SNP report: %w (the sealed screen never runs without one)", err)
	}
	targets := map[string]string{}
	if *vnc != "" {
		targets[sealedscreen.TargetVNC] = *vnc
	}
	if *novnc != "" {
		targets[sealedscreen.TargetNoVNC] = *novnc
	}
	srv, err := sealedscreen.New(sealedscreen.Config{Static: static, Owner: owner, Binding: binding, Report: report,
		Targets: targets, Log: func(s string) { fmt.Fprintln(d.log, s) }})
	if err != nil {
		return nil, nil, err
	}
	l, err := d.listen(*listen)
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(binding)
	fmt.Fprintln(d.log, "sealed screen on "+l.Addr().String()+" binding "+hex.EncodeToString(sum[:]))
	return srv, l, nil
}

func main() {
	srv, l, err := setup(os.Args[1:], deps{
		getenv: os.Getenv,
		cmdline: func() (string, error) {
			b, err := os.ReadFile("/proc/cmdline")
			return string(b), err
		},
		collect: snp.Collect,
		listen:  func(a string) (net.Listener, error) { return net.Listen("tcp", a) },
		log:     os.Stderr,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "cathedral-sealed-screen:", err)
		os.Exit(2)
	}
	if srv == nil {
		return
	}
	if err := srv.Serve(l); err != nil {
		fmt.Fprintln(os.Stderr, "cathedral-sealed-screen:", err)
		os.Exit(1)
	}
}
