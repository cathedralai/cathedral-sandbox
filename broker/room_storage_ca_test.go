package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A Hippius sandbox built from an image with no CA certificates (the node-22
// template, node:22-slim) could not reach storage: rclone failed every request
// with "x509: certificate signed by unknown authority" (live test, 4 Dec 2026).
// The broker writes a pinned CA bundle into the room with each key, and the
// helper points rclone at it when the image has no bundle of its own.

// The pinned bundle verifies the chain s3.hippius.com served on 4 Dec 2026
// (Let's Encrypt YE2, ISRG Root YE cross-signed by ISRG Root X2, X2 by X1),
// at that date so the test does not age out. The helper pins the file's
// sha256.
func TestRoomStorageCABundleVerifiesHippius(t *testing.T) {
	caPEM, err := os.ReadFile("room_storage_cacert.crt")
	if err != nil {
		t.Fatalf("the pinned CA bundle is missing: %v", err)
	}
	if sum := sha256Hex(caPEM); !strings.Contains(roomStorageHelperScript, sum) {
		t.Fatalf("the helper does not pin the CA bundle's sha256 %s", sum)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("no certificate in the CA bundle")
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "hippius-s3-chain-20261204.crt"))
	if err != nil {
		t.Fatal(err)
	}
	var certs []*x509.Certificate
	for {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c)
	}
	if len(certs) != 4 {
		t.Fatalf("want the 4 certificates the endpoint served, got %d", len(certs))
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{DNSName: "s3.hippius.com", Roots: roots, Intermediates: inter,
		CurrentTime: time.Date(2026, 12, 4, 19, 0, 0, 0, time.UTC)}
	if _, err := certs[0].Verify(opts); err != nil {
		t.Fatalf("the pinned bundle does not verify s3.hippius.com: %v", err)
	}
	// Control: with no roots, as in a room with no CA certificates, the same chain fails.
	opts.Roots = x509.NewCertPool()
	if _, err := certs[0].Verify(opts); err == nil {
		t.Fatal("the chain verified with no roots")
	}
}

// The helper sets SSL_CERT_FILE to the bundle the broker wrote only when the
// image has no system bundle, the file passes its sha256 check, and the
// caller set neither SSL_CERT_FILE nor SSL_CERT_DIR. Otherwise it leaves
// rclone's roots alone, and says why when the room has none at all.
func TestRoomStorageHelperGivesRcloneTheCABundleWithoutSystemCerts(t *testing.T) {
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if os.Geteuid() == 0 {
		t.Skip("as root the helper links /root/.config/rclone/rclone.conf")
	}
	if _, err := exec.Command(shell, "-c", "PATH=/usr/bin:/bin:/usr/sbin:/sbin command -v sha256sum").Output(); err != nil {
		t.Skip("no sha256sum")
	}
	caPEM, err := os.ReadFile("room_storage_cacert.crt")
	if err != nil {
		t.Fatalf("the pinned CA bundle is missing: %v", err)
	}
	// A pinned fake rclone that prints the CA file it was given.
	fake := []byte(`#!/bin/sh
case "$1" in
version) echo "rclone v1.66.0";;
obscure) echo obscured;;
*) echo "CA=${SSL_CERT_FILE:-none}";;
esac
`)
	script := strings.Replace(roomStorageHelperScript, roomStorageRcloneSHA256, sha256Hex(fake), 1)
	if script == roomStorageHelperScript {
		t.Fatal("the helper does not carry roomStorageRcloneSHA256")
	}
	const none = "/nonexistent/ca-certificates.crt"
	for _, tc := range []struct {
		name     string
		system   string // "": a system bundle exists; else the path list the helper checks
		bundle   []byte // what the broker wrote to the storage dir; nil: nothing yet
		callerCA string
		want     string // "BUNDLE": the file in the storage dir
		warn     bool
	}{
		{"no system bundle: the checked bundle", none, caPEM, "", "BUNDLE", false},
		{"a system bundle: rclone uses it", "", caPEM, "", "none", false},
		{"the caller's SSL_CERT_FILE stays", none, caPEM, "/custom/ca.pem", "/custom/ca.pem", false},
		{"a bundle that fails its check is not used", none, append(append([]byte{}, caPEM...), '\n'), "", "none", true},
		{"no bundle written yet", none, nil, "", "none", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			bin, dir := filepath.Join(root, "bin"), filepath.Join(root, "storage")
			for _, d := range []string{bin, dir} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			helper := filepath.Join(dir, "cathedral-storage")
			if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "rclone"), fake, 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.bundle != nil {
				if err := os.WriteFile(filepath.Join(dir, "ca-certificates.crt"), tc.bundle, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			system := tc.system
			if system == "" {
				system = filepath.Join(root, "system-ca.crt")
				if err := os.WriteFile(system, []byte("system roots\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(shell, helper, "ls", "storage:")
			cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin:/usr/sbin:/sbin", "CATHEDRAL_STORAGE_DIR=" + dir,
				"CATHEDRAL_STORAGE_SYSTEM_CA=" + none + " " + system}
			if tc.callerCA != "" {
				cmd.Env = append(cmd.Env, "SSL_CERT_FILE="+tc.callerCA)
			}
			var out, errOut strings.Builder
			cmd.Stdout, cmd.Stderr = &out, &errOut
			if err := cmd.Run(); err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					t.Fatalf("helper exit %d: %s", exitErr.ExitCode(), errOut.String())
				}
				t.Fatal(err)
			}
			want := tc.want
			if want == "BUNDLE" {
				want = filepath.Join(dir, "ca-certificates.crt")
			}
			if got := strings.TrimSpace(out.String()); got != "CA="+want {
				t.Fatalf("rclone got %q, want CA=%s (stderr %q)", got, want, errOut.String())
			}
			if warned := strings.Contains(errOut.String(), "no CA certificates"); warned != tc.warn {
				t.Fatalf("warning %v, want %v: %q", warned, tc.warn, errOut.String())
			}
		})
	}
}

// The room's storage block says "attached" only once the room has the
// checked rclone too. Before, it said "attached" as soon as the key was
// written, while the helper in the room still had no client to run.
func TestRoomStorageSaysAttachingUntilTheClientIsInTheRoom(t *testing.T) {
	rt := newRoomStorageTest(t, "g1")
	good := roomStorageRclone.zipSHA256
	t.Cleanup(func() { roomStorageRclone.zipSHA256 = good }) // runs before the fixture's settled check
	roomStorageRclone.zipSHA256 = strings.Repeat("0", 64)    // the client cannot be sent yet
	_, doc := rt.call(t, "key1", "POST", "/v1/sandboxes", roomStorageBody(50, "internet"))
	id, _ := doc["id"].(string)
	waitFor(t, "key written", func() bool { e := rt.entry(id); return e != nil && e.State == vmStorageAttached })
	waitFor(t, "download tried", func() bool { return rt.rclone.count() >= 1 })
	rt.idle(t)
	state := func() (string, string) {
		t.Helper()
		status, got := rt.call(t, "key1", "GET", "/v1/sandboxes/"+id+"/storage", nil)
		sv, _ := got["storage"].(map[string]any)
		if status != 200 {
			t.Fatalf("storage GET %d %v", status, got)
		}
		_, room := rt.call(t, "key1", "GET", "/v1/sandboxes/"+id, nil)
		rv, _ := room["storage"].(map[string]any)
		a, _ := sv["state"].(string)
		b, _ := rv["state"].(string)
		return a, b
	}
	if e := rt.entry(id); e.ClientSent {
		t.Fatalf("client sent with a zip that fails its check: %+v", e)
	}
	if route, room := state(); route != "attaching" || room != "attaching" {
		t.Fatalf("key in, no client: storage route %q, room answer %q, want attaching", route, room)
	}
	roomStorageRclone.zipSHA256 = good
	rt.b.roomStorageTick(context.Background(), map[string]bool{})
	rt.settled(t)
	if route, room := state(); route != "attached" || room != "attached" {
		t.Fatalf("key and client in: storage route %q, room answer %q, want attached", route, room)
	}
}
