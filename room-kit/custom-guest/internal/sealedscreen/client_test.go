package sealedscreen

// Test-only initiator for sealed stream v1 and helpers. It skips report verification on purpose
// (the reports here are fakes); real clients are tee/web/sealed-stream.js and
// tee/client/sealed_stream.py in cathedral-desktop, which verify the report first.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"sync"
	"testing"
	"time"
)

type testClient struct {
	c          net.Conn
	send, recv *cipherState
	reply      map[string]any
}

func (hs *handshake) writeMessage1(rs *ecdh.PublicKey, payload []byte) ([]byte, error) {
	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	hs.e = e
	eb := e.PublicKey().Bytes()
	hs.mixHash(eb)
	es, err := e.ECDH(rs)
	if err != nil {
		return nil, err
	}
	hs.mixKey(es)
	ct, err := hs.cs.encryptWithAd(hs.h, payload)
	if err != nil {
		return nil, err
	}
	hs.mixHash(ct)
	return append(eb, ct...), nil
}

func (hs *handshake) readMessage2(msg []byte) ([]byte, error) {
	re, err := ecdh.X25519().NewPublicKey(msg[:32])
	if err != nil {
		return nil, err
	}
	hs.mixHash(msg[:32])
	ee, err := hs.e.ECDH(re)
	if err != nil {
		return nil, err
	}
	hs.mixKey(ee)
	pt, err := hs.cs.decryptWithAd(hs.h, msg[32:])
	if err != nil {
		return nil, err
	}
	hs.mixHash(msg[32:])
	return pt, nil
}

// dialStream runs HELLO, ATTEST and NK as the initiator and returns the client with the box's reply.
func dialStream(t *testing.T, addr, target, ticket string) *testClient {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := writeFrame(c, []byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	raw, err := readFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	var att attestMsg
	if err := json.Unmarshal(raw, &att); err != nil {
		t.Fatal(err)
	}
	staticRaw, _ := base64.RawURLEncoding.DecodeString(att.Static)
	report, _ := base64.RawURLEncoding.DecodeString(att.Report)
	// The client-side binding checks a real verifier makes (minus the chip signature).
	var binding map[string]map[string]any
	if err := json.Unmarshal([]byte(att.Binding), &binding); err != nil {
		t.Fatal(err)
	}
	if binding["sealed_stream"]["x25519_public_b64"] != base64.StdEncoding.EncodeToString(staticRaw) {
		t.Fatal("binding does not name the presented static key")
	}
	rd := ReportData([]byte(att.Binding))
	if !bytes.Equal(report[0x50:0x90], rd[:]) {
		t.Fatal("REPORT_DATA does not commit to the binding")
	}
	rs, err := ecdh.X25519().NewPublicKey(staticRaw)
	if err != nil {
		t.Fatal(err)
	}
	repSum := sha256.Sum256(report)
	hs := &handshake{cs: &cipherState{}}
	hs.h = make([]byte, 32)
	copy(hs.h, protocolName)
	hs.ck = append([]byte(nil), hs.h...)
	hs.mixHash(append([]byte(prologueLabel), repSum[:]...))
	hs.mixHash(staticRaw)
	open, _ := json.Marshal(openMsg{Target: target, Ticket: ticket})
	m1, err := hs.writeMessage1(rs, open)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(c, m1); err != nil {
		t.Fatal(err)
	}
	m2, err := readFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := hs.readMessage2(m2)
	if err != nil {
		t.Fatal(err)
	}
	var reply map[string]any
	if err := json.Unmarshal(pt, &reply); err != nil {
		t.Fatal(err)
	}
	k1, k2 := hkdf2(hs.ck, nil)
	c.SetDeadline(time.Time{})
	return &testClient{c: c, send: newCipherState(k1), recv: newCipherState(k2), reply: reply}
}

func (tc *testClient) ok() bool { v, _ := tc.reply["ok"].(bool); return v }

func (tc *testClient) write(t *testing.T, pt []byte) {
	t.Helper()
	ct, err := tc.send.encrypt(pt)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(tc.c, ct); err != nil {
		t.Fatal(err)
	}
}

// readN reads at least n plaintext bytes from the stream.
func (tc *testClient) readN(t *testing.T, n int) []byte {
	t.Helper()
	tc.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var out []byte
	for len(out) < n {
		ct, err := readFrame(tc.c)
		if err != nil {
			t.Fatalf("read after %d bytes: %v", len(out), err)
		}
		pt, err := tc.recv.decrypt(ct)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pt...)
	}
	return out
}

// closedWithin reports whether the box closed the stream within d.
func (tc *testClient) closedWithin(d time.Duration) bool {
	tc.c.SetReadDeadline(time.Now().Add(d))
	for {
		_, err := readFrame(tc.c)
		if err == nil {
			continue
		}
		var ne net.Error
		if ok := asNetErr(err, &ne); ok && ne.Timeout() {
			return false
		}
		return true
	}
}

func asNetErr(err error, target *net.Error) bool {
	ne, ok := err.(net.Error)
	if ok {
		*target = ne
	}
	return ok
}

// fakeRFB is a loopback screen: it sends the server greeting and records what reaches it.
type fakeRFB struct {
	l     net.Listener
	mu    sync.Mutex
	got   []byte
	conns []net.Conn
	gone  chan struct{} // one value per upstream connection that closed
}

func newFakeRFB(t *testing.T, greeting []byte) *fakeRFB {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRFB{l: l, gone: make(chan struct{}, 16)}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns = append(f.conns, c)
			f.mu.Unlock()
			go func() {
				c.Write(greeting)
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					f.mu.Lock()
					f.got = append(f.got, buf[:n]...)
					f.mu.Unlock()
					if err != nil {
						f.gone <- struct{}{}
						return
					}
				}
			}()
		}
	}()
	return f
}

func (f *fakeRFB) received() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.got...)
}

// recordingRelay stands where the host, broker or tunnel stands, and keeps every byte it carries.
type recordingRelay struct {
	l   net.Listener
	mu  sync.Mutex
	log []byte
}

func newRelay(t *testing.T, to string) *recordingRelay {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &recordingRelay{l: l}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", to)
			if err != nil {
				c.Close()
				continue
			}
			cp := func(dst, src net.Conn) {
				buf := make([]byte, 4096)
				for {
					n, err := src.Read(buf)
					if n > 0 {
						r.mu.Lock()
						r.log = append(r.log, buf[:n]...)
						r.mu.Unlock()
						dst.Write(buf[:n])
					}
					if err != nil {
						dst.Close()
						src.Close()
						return
					}
				}
			}
			go cp(up, c)
			go cp(c, up)
		}
	}()
	return r
}

func (r *recordingRelay) bytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.log...)
}

// box is a running terminator with a fake report and a known owner key.
type box struct {
	srv       *Server
	addr      string
	staticPub []byte
	ownerPriv ed25519.PrivateKey
	now       time.Time
}

func fakeReport(binding []byte) []byte {
	r := make([]byte, 1184)
	rd := ReportData(binding)
	copy(r[0x50:0x90], rd[:])
	copy(r[0x90:0xC0], bytes.Repeat([]byte{0xAB}, 48)) // a measurement-shaped field
	return r
}

func startBox(t *testing.T, targets map[string]string) *box {
	return startBoxWith(t, targets, nil)
}

func startBoxWith(t *testing.T, targets map[string]string, tune func(*Config)) *box {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	static, _ := ecdh.X25519().GenerateKey(rand.Reader)
	binding, err := Binding(static.PublicKey().Bytes(), pub)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Static: static, Owner: pub, Binding: binding, Report: fakeReport(binding), Targets: targets}
	if tune != nil {
		tune(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go srv.Serve(l)
	return &box{srv: srv, addr: l.Addr().String(), staticPub: static.PublicKey().Bytes(), ownerPriv: priv, now: time.Now()}
}

var nonceCounter struct {
	sync.Mutex
	n int
}

func nextNonce() string {
	nonceCounter.Lock()
	defer nonceCounter.Unlock()
	nonceCounter.n++
	b := make([]byte, 12)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (b *box) grantWith(t *testing.T, priv ed25519.PrivateKey, domain string, g Grant) string {
	t.Helper()
	body, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	return SignToken(priv, domain, body)
}

func (b *box) grant(t *testing.T, target string, mode Mode, epoch uint64) string {
	return b.grantWith(t, b.ownerPriv, GrantDomain, b.grantBody(target, mode, epoch))
}

func (b *box) grantBody(target string, mode Mode, epoch uint64) Grant {
	return Grant{V: 1, Kind: "grant", Box: base64.StdEncoding.EncodeToString(b.staticPub), Target: target,
		Mode: mode, GrantID: "g-" + nextNonce(), Epoch: epoch, Exp: time.Now().Add(time.Hour).Unix(), Nonce: nextNonce()}
}

func (b *box) revocation(t *testing.T, epoch uint64) string {
	t.Helper()
	body, _ := json.Marshal(Revocation{V: 1, Kind: "revoke", Box: base64.StdEncoding.EncodeToString(b.staticPub),
		Epoch: epoch, Exp: time.Now().Add(time.Minute).Unix(), Nonce: nextNonce()})
	return SignToken(b.ownerPriv, RevokeDomain, body)
}
