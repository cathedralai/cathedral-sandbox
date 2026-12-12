package sealedscreen

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"
)

var greeting = []byte("RFB 003.008\n\x01\x01SCREEN-PIXELS-SECRET-7f3a")

// RFB client bytes: handshake, then a mix of watch messages and input messages.
func rfbHandshake() []byte {
	return append([]byte("RFB 003.008\n"), 0x01, 0x01) // security None, ClientInit shared
}

func setEncodings() []byte {
	b := []byte{2, 0, 0, 2}
	b = binary.BigEndian.AppendUint32(b, 0)
	return binary.BigEndian.AppendUint32(b, 0xFFFFFF21)
}

func fbUpdateRequest() []byte { return []byte{3, 1, 0, 0, 0, 0, 0x04, 0x00, 0x03, 0x00} }
func keyEvent() []byte        { return []byte{4, 1, 0, 0, 0, 0, 0xff, 0x0d} } // Return down
func pointerEvent() []byte    { return []byte{5, 1, 0, 10, 0, 20} }           // left click at 10,20
func cutText(s string) []byte {
	b := []byte{6, 0, 0, 0}
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}
func setDesktopSize() []byte {
	return append([]byte{251, 0, 0x04, 0x00, 0x03, 0x00, 1, 0}, make([]byte, 16)...)
}

func TestCiphertextOnlyThroughRelay(t *testing.T) {
	rfb := newFakeRFB(t, greeting)
	b := startBox(t, map[string]string{TargetVNC: rfb.l.Addr().String()})
	relay := newRelay(t, b.addr)

	tc := dialStream(t, relay.l.Addr().String(), TargetVNC, b.grant(t, TargetVNC, ModeControl, 0))
	if !tc.ok() {
		t.Fatalf("control grant refused: %v", tc.reply)
	}
	got := tc.readN(t, len(greeting))
	if !bytes.Equal(got, greeting) {
		t.Fatalf("client got %q", got)
	}
	secretPaste := "TYPED-PASSWORD-hunter2"
	msg := append(append(rfbHandshake(), keyEvent()...), cutText(secretPaste)...)
	tc.write(t, msg)
	waitFor(t, func() bool { return bytes.Contains(rfb.received(), []byte(secretPaste)) })
	if !bytes.Equal(rfb.received(), msg) {
		t.Fatalf("control stream altered input: %q", rfb.received())
	}
	tc.c.Close()

	wire := relay.bytes()
	if len(wire) == 0 {
		t.Fatal("relay carried nothing")
	}
	for _, plain := range [][]byte{[]byte("RFB 003.008"), []byte("SCREEN-PIXELS-SECRET"), []byte(secretPaste),
		[]byte(`"target"`), []byte(`"ticket"`), []byte(`"mode"`), []byte("grant_id")} {
		if bytes.Contains(wire, plain) {
			t.Fatalf("relay saw plaintext %q", plain)
		}
	}
}

func TestViewOnlyDropsInput(t *testing.T) {
	rfb := newFakeRFB(t, greeting)
	b := startBox(t, map[string]string{TargetVNC: rfb.l.Addr().String()})
	tc := dialStream(t, b.addr, TargetVNC, b.grant(t, TargetVNC, ModeView, 0))
	if !tc.ok() {
		t.Fatalf("view grant refused: %v", tc.reply)
	}
	tc.readN(t, len(greeting))

	var want []byte
	send := func(p []byte, forwarded bool) {
		tc.write(t, p)
		if forwarded {
			want = append(want, p...)
		}
	}
	send(rfbHandshake(), true)
	send(setEncodings(), true)
	send(fbUpdateRequest(), true)
	send(keyEvent(), false)
	send(pointerEvent(), false)
	send(cutText("rm -rf / # pasted by a viewer"), false)
	send(setDesktopSize(), false)
	// One frame that splits an input message across the boundary with a watch message.
	mixed := append(append(fbUpdateRequest(), keyEvent()...), pointerEvent()[:3]...)
	tc.write(t, mixed)
	want = append(want, fbUpdateRequest()...)
	tc.write(t, append(pointerEvent()[3:], fbUpdateRequest()...))
	want = append(want, fbUpdateRequest()...)

	waitFor(t, func() bool { return len(rfb.received()) >= len(want) })
	time.Sleep(100 * time.Millisecond)
	if got := rfb.received(); !bytes.Equal(got, want) {
		t.Fatalf("server received %x\nwant %x", got, want)
	}
	tc.c.Close()
	waitFor(t, func() bool { return b.srv.Dropped() == 6 })
}

func TestViewFilterByteByByteMatchesWhole(t *testing.T) {
	in := bytes.Join([][]byte{[]byte("RFB 003.008\n"), {2}, bytes.Repeat([]byte{7}, 16), {0},
		setEncodings(), keyEvent(), fbUpdateRequest(), cutText("abc"), pointerEvent(), fbUpdateRequest()}, nil)
	whole := &viewFilter{}
	all, err := whole.Feed(in)
	if err != nil {
		t.Fatal(err)
	}
	split := &viewFilter{}
	var parts []byte
	for i := range in {
		out, err := split.Feed(in[i : i+1])
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, out...)
	}
	if !bytes.Equal(all, parts) || whole.dropped != 3 || split.dropped != 3 {
		t.Fatalf("split %x whole %x dropped %d/%d", parts, all, split.dropped, whole.dropped)
	}
	if bytes.Contains(all, keyEvent()) || bytes.Contains(all, pointerEvent()) {
		t.Fatal("input passed the filter")
	}
}

func TestViewFilterFailsClosed(t *testing.T) {
	cases := map[string][]byte{
		"rfb 3.3":        []byte("RFB 003.003\n"),
		"not rfb":        []byte("GET / HTTP/1.1\r\n"),
		"security tight": append([]byte("RFB 003.008\n"), 16),
		"qemu extension": append(rfbHandshake(), 255, 0, 0, 0),
		"unknown type":   append(rfbHandshake(), 99),
		"huge clipboard": append(rfbHandshake(), 6, 0, 0, 0, 0x10, 0, 0, 0),
	}
	for name, in := range cases {
		if _, err := (&viewFilter{}).Feed(in); err == nil {
			t.Errorf("%s: filter did not close", name)
		}
	}
}

func TestViewStreamClosedOnUnknownMessage(t *testing.T) {
	rfb := newFakeRFB(t, greeting)
	b := startBox(t, map[string]string{TargetVNC: rfb.l.Addr().String()})
	tc := dialStream(t, b.addr, TargetVNC, b.grant(t, TargetVNC, ModeView, 0))
	tc.readN(t, len(greeting))
	tc.write(t, append(rfbHandshake(), 255, 1, 2, 3))
	if !tc.closedWithin(2 * time.Second) {
		t.Fatal("stream stayed open after an unparseable message")
	}
	if bytes.Contains(rfb.received(), []byte{255}) {
		t.Fatal("unknown message reached the server")
	}
}

func TestRevocationDisconnectsImmediately(t *testing.T) {
	rfb := newFakeRFB(t, greeting)
	b := startBox(t, map[string]string{TargetVNC: rfb.l.Addr().String()})
	old := dialStream(t, b.addr, TargetVNC, b.grant(t, TargetVNC, ModeView, 0))
	keep := dialStream(t, b.addr, TargetVNC, b.grant(t, TargetVNC, ModeControl, 1))
	if !old.ok() || !keep.ok() {
		t.Fatal("grants refused")
	}
	old.readN(t, len(greeting))
	keep.readN(t, len(greeting))
	waitFor(t, func() bool { return b.srv.LiveStreams() == 2 })

	start := time.Now()
	rv := dialStream(t, b.addr, TargetRevoke, b.revocation(t, 1))
	if !rv.ok() || rv.reply["revocation_counter"].(float64) != 1 {
		t.Fatalf("revocation refused: %v", rv.reply)
	}
	if !old.closedWithin(time.Second) {
		t.Fatal("revoked stream still open")
	}
	select {
	case <-rfb.gone:
	case <-time.After(time.Second):
		t.Fatal("upstream screen socket of the revoked stream still open")
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("revocation took %v", took)
	}
	if keep.closedWithin(200 * time.Millisecond) {
		t.Fatal("stream at the new epoch was closed too")
	}
	if b.srv.LiveStreams() != 1 {
		t.Fatalf("live streams %d", b.srv.LiveStreams())
	}
	// A fresh grant below the counter does not open.
	if again := dialStream(t, b.addr, TargetVNC, b.grant(t, TargetVNC, ModeView, 0)); again.ok() {
		t.Fatal("grant below the revocation counter opened a stream")
	}
	// The counter never goes down.
	if low := dialStream(t, b.addr, TargetRevoke, b.revocation(t, 0)); !low.ok() || low.reply["revocation_counter"].(float64) != 1 {
		t.Fatalf("lower revocation changed the counter: %v", low.reply)
	}
	if b.srv.RevocationCounter() != 1 {
		t.Fatal("counter went down")
	}
}

func TestRevocationNegatives(t *testing.T) {
	b := startBox(t, map[string]string{})
	_, cathedral, _ := ed25519.GenerateKey(rand.Reader)
	mk := func(priv ed25519.PrivateKey, domain string, rv Revocation) string {
		body, _ := json.Marshal(rv)
		return SignToken(priv, domain, body)
	}
	base := func() Revocation {
		return Revocation{V: 1, Kind: "revoke", Box: base64.StdEncoding.EncodeToString(b.staticPub), Epoch: 5,
			Exp: time.Now().Add(time.Minute).Unix(), Nonce: nextNonce()}
	}
	other := base()
	other.Box = base64.StdEncoding.EncodeToString(make([]byte, 32))
	long := base()
	long.Exp = time.Now().Add(time.Hour).Unix()
	cases := map[string]string{
		"cathedral key": mk(cathedral, RevokeDomain, base()),
		"grant domain":  mk(b.ownerPriv, GrantDomain, base()),
		"other box":     mk(b.ownerPriv, RevokeDomain, other),
		"too long":      mk(b.ownerPriv, RevokeDomain, long),
		"empty":         "",
		"garbage":       "x.y",
	}
	for name, tok := range cases {
		if r := dialStream(t, b.addr, TargetRevoke, tok); r.ok() {
			t.Errorf("%s: revocation accepted", name)
		}
	}
	if b.srv.RevocationCounter() != 0 {
		t.Fatal("refused revocation moved the counter")
	}
	tok := mk(b.ownerPriv, RevokeDomain, base())
	if r := dialStream(t, b.addr, TargetRevoke, tok); !r.ok() {
		t.Fatal("good revocation refused")
	}
	if r := dialStream(t, b.addr, TargetRevoke, tok); r.ok() {
		t.Fatal("revocation replay accepted")
	}
}

func TestGrantNegatives(t *testing.T) {
	rfb := newFakeRFB(t, greeting)
	b := startBox(t, map[string]string{TargetVNC: rfb.l.Addr().String(), TargetNoVNC: rfb.l.Addr().String()})
	_, cathedral, _ := ed25519.GenerateKey(rand.Reader)
	boxB64 := base64.StdEncoding.EncodeToString(b.staticPub)
	mod := func(f func(*Grant)) string {
		g := b.grantBody(TargetVNC, ModeControl, 0)
		f(&g)
		return b.grantWith(t, b.ownerPriv, GrantDomain, g)
	}
	cases := map[string]struct{ target, token string }{
		"cathedral key, not owner": {TargetVNC, b.grantWith(t, cathedral, GrantDomain, b.grantBody(TargetVNC, ModeControl, 0))},
		"revoke domain signature":  {TargetVNC, b.grantWith(t, b.ownerPriv, RevokeDomain, b.grantBody(TargetVNC, ModeControl, 0))},
		"other box":                {TargetVNC, mod(func(g *Grant) { g.Box = base64.StdEncoding.EncodeToString(make([]byte, 32)) })},
		"box spelled urlsafe":      {TargetVNC, mod(func(g *Grant) { g.Box = base64.RawURLEncoding.EncodeToString(b.staticPub) })},
		"other target":             {TargetVNC, mod(func(g *Grant) { g.Target = TargetNoVNC })},
		"expired":                  {TargetVNC, mod(func(g *Grant) { g.Exp = time.Now().Add(-time.Second).Unix() })},
		"too long":                 {TargetVNC, mod(func(g *Grant) { g.Exp = time.Now().Add(13 * time.Hour).Unix() })},
		"mode admin":               {TargetVNC, mod(func(g *Grant) { g.Mode = "admin" })},
		"no nonce":                 {TargetVNC, mod(func(g *Grant) { g.Nonce = "" })},
		"no grant id":              {TargetVNC, mod(func(g *Grant) { g.GrantID = "" })},
		"version 2":                {TargetVNC, mod(func(g *Grant) { g.V = 2 })},
		"kind revoke":              {TargetVNC, mod(func(g *Grant) { g.Kind = "revoke" })},
		"view on websockify":       {TargetNoVNC, b.grant(t, TargetNoVNC, ModeView, 0)},
		"unknown target":           {"cdp", b.grant(t, "cdp", ModeControl, 0)},
		"empty grant":              {TargetVNC, ""},
		"unsigned body":            {TargetVNC, base64.RawURLEncoding.EncodeToString([]byte(`{"v":1}`)) + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 64))},
	}
	// An extra field signed by the owner is still refused (strict body).
	extra, _ := json.Marshal(map[string]any{"v": 1, "kind": "grant", "box": boxB64, "target": TargetVNC, "mode": "control",
		"grant_id": "g", "epoch": 0, "exp": time.Now().Add(time.Hour).Unix(), "nonce": "n", "admin": true})
	cases["unknown field"] = struct{ target, token string }{TargetVNC, SignToken(b.ownerPriv, GrantDomain, extra)}
	for name, c := range cases {
		if tc := dialStream(t, b.addr, c.target, c.token); tc.ok() {
			t.Errorf("%s: stream opened", name)
		}
	}
	if len(rfb.received()) != 0 || b.srv.LiveStreams() != 0 {
		t.Fatal("a refused grant reached the screen")
	}
	// Replay: the same grant opens once.
	tok := b.grant(t, TargetVNC, ModeControl, 0)
	if first := dialStream(t, b.addr, TargetVNC, tok); !first.ok() {
		t.Fatal("good grant refused")
	}
	if second := dialStream(t, b.addr, TargetVNC, tok); second.ok() {
		t.Fatal("grant replay opened a second stream")
	}
	// A control grant may open the websockify target.
	if ws := dialStream(t, b.addr, TargetNoVNC, b.grant(t, TargetNoVNC, ModeControl, 0)); !ws.ok() {
		t.Fatalf("control grant on websockify refused: %v", ws.reply)
	}
}

func TestStreamClosesAtGrantExpiry(t *testing.T) {
	rfb := newFakeRFB(t, greeting)
	b := startBox(t, map[string]string{TargetVNC: rfb.l.Addr().String()})
	g := b.grantBody(TargetVNC, ModeView, 0)
	g.Exp = time.Now().Add(2 * time.Second).Unix()
	tc := dialStream(t, b.addr, TargetVNC, b.grantWith(t, b.ownerPriv, GrantDomain, g))
	if !tc.ok() {
		t.Fatal("grant refused")
	}
	tc.readN(t, len(greeting))
	if !tc.closedWithin(4 * time.Second) {
		t.Fatal("stream outlived its grant")
	}
}

func TestBindingAndConfig(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	static, _ := ecdh.X25519().GenerateKey(rand.Reader)
	binding, err := Binding(static.PublicKey().Bytes(), pub)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"sealed_screen":{"max_grant_ttl_s":43200,"owner_ed25519_b64":"` + base64.StdEncoding.EncodeToString(pub) +
		`","schema":"sealed-screen-grants/v1"},"sealed_stream":{"schema":"sealed-stream/v1","x25519_public_b64":"` +
		base64.StdEncoding.EncodeToString(static.PublicKey().Bytes()) + `"}}`
	if string(binding) != want {
		t.Fatalf("binding\n%s\nwant\n%s", binding, want)
	}
	rd := ReportData(binding)
	if !bytes.Equal(rd[32:], make([]byte, 32)) {
		t.Fatal("second half of REPORT_DATA must be zero")
	}
	good := Config{Static: static, Owner: pub, Binding: binding, Report: fakeReport(binding)}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	otherOwner, _, _ := ed25519.GenerateKey(rand.Reader)
	otherBinding, _ := Binding(static.PublicKey().Bytes(), otherOwner)
	bad := map[string]Config{
		"report for another binding": {Static: static, Owner: pub, Binding: binding, Report: fakeReport(otherBinding)},
		"binding for another owner":  {Static: static, Owner: pub, Binding: otherBinding, Report: fakeReport(otherBinding)},
		"public target":              {Static: static, Owner: pub, Binding: binding, Report: fakeReport(binding), Targets: map[string]string{TargetVNC: "0.0.0.0:5901"}},
		"hostname target":            {Static: static, Owner: pub, Binding: binding, Report: fakeReport(binding), Targets: map[string]string{TargetVNC: "localhost:5901"}},
		"cdp target":                 {Static: static, Owner: pub, Binding: binding, Report: fakeReport(binding), Targets: map[string]string{"cdp": "127.0.0.1:9222"}},
		"short owner":                {Static: static, Owner: pub[:31], Binding: binding},
	}
	for name, cfg := range bad {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOwnerFromCmdline(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	tok := base64.RawURLEncoding.EncodeToString(key)
	got, err := OwnerFromCmdline("console=ttyS0 cathedral.owner=" + tok + " quiet\n")
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("got %x %v", got, err)
	}
	for _, line := range []string{
		"console=ttyS0",
		"cathedral.owner=" + tok + " cathedral.owner=" + tok,
		"cathedral.owner=" + tok + "=",
		"cathedral.owner=" + base64.StdEncoding.EncodeToString(key),
		"cathedral.owner=" + base64.RawURLEncoding.EncodeToString(key[:31]),
		"cathedral.owner",
	} {
		if _, err := OwnerFromCmdline(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

func TestEnabledFlag(t *testing.T) {
	for v, want := range map[string]bool{"": false, "0": false, "1": true} {
		if got, err := Enabled(v); err != nil || got != want {
			t.Errorf("%q: %v %v", v, got, err)
		}
	}
	for _, v := range []string{"true", "yes", "on", " 1", "2"} {
		if _, err := Enabled(v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in 5 s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
