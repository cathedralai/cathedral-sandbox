package sealedscreen

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// Task 12d D: fixes from the review of the sealed screen draft.

// sessionRFB is a loopback screen that keeps what each connection sent, one record per session.
type sessionRFB struct {
	l    net.Listener
	mu   sync.Mutex
	got  [][]byte
	open []bool
}

func newSessionRFB(t *testing.T) *sessionRFB {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &sessionRFB{l: l}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			i := len(s.got)
			s.got = append(s.got, nil)
			s.open = append(s.open, true)
			s.mu.Unlock()
			go func() {
				c.Write(greeting)
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					s.mu.Lock()
					s.got[i] = append(s.got[i], buf[:n]...)
					if err != nil {
						s.open[i] = false
					}
					s.mu.Unlock()
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return s
}

func (s *sessionRFB) session(i int) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i >= len(s.got) {
		return nil, false
	}
	return append([]byte(nil), s.got[i]...), s.open[i]
}

func TestViewGrantAlwaysAsksForASharedSession(t *testing.T) {
	rfb := newSessionRFB(t)
	b := startBox(t, map[string]string{TargetVNC: rfb.l.Addr().String()})

	control := dialStream(t, b.addr, TargetVNC, b.grant(t, TargetVNC, ModeControl, 0))
	if !control.ok() {
		t.Fatalf("control grant refused: %v", control.reply)
	}
	control.readN(t, len(greeting))
	control.write(t, rfbHandshake()) // shared 1
	waitFor(t, func() bool { got, _ := rfb.session(0); return len(got) >= 14 })

	view := dialStream(t, b.addr, TargetVNC, b.grant(t, TargetVNC, ModeView, 0))
	if !view.ok() {
		t.Fatalf("view grant refused: %v", view.reply)
	}
	view.readN(t, len(greeting))
	exclusive := append([]byte("RFB 003.008\n"), 0x01, 0x00) // security None, ClientInit shared-flag 0
	view.write(t, exclusive)
	waitFor(t, func() bool { got, _ := rfb.session(1); return len(got) >= 14 })

	got, _ := rfb.session(1)
	if got[13] != 1 {
		t.Fatalf("the screen got shared-flag %d from a view grant, want 1", got[13])
	}
	if !bytes.Equal(got[:13], exclusive[:13]) {
		t.Fatalf("the view filter changed more than the shared-flag: %x", got)
	}
	// The second session is live, and the first one still is.
	if b.srv.LiveStreams() != 2 {
		t.Fatalf("live streams %d, want 2", b.srv.LiveStreams())
	}
	if control.closedWithin(200 * time.Millisecond) {
		t.Fatal("the control session closed when a viewer joined")
	}
	if _, open := rfb.session(0); !open {
		t.Fatal("the control session's screen socket closed")
	}
}

func TestViewFilterForcesSharedAfterVNCAuth(t *testing.T) {
	var f viewFilter
	in := append(append([]byte("RFB 003.008\n"), 0x02), bytes.Repeat([]byte{0xAA}, 16)...)
	in = append(in, 0x00)
	out, err := f.Feed(in)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]byte("RFB 003.008\n"), 0x02), bytes.Repeat([]byte{0xAA}, 16)...)
	want = append(want, 0x01)
	if !bytes.Equal(out, want) {
		t.Fatalf("got %x\nwant %x", out, want)
	}
	// Byte by byte gives the same.
	var g viewFilter
	var split []byte
	for _, c := range in {
		o, err := g.Feed([]byte{c})
		if err != nil {
			t.Fatal(err)
		}
		split = append(split, o...)
	}
	if !bytes.Equal(split, want) {
		t.Fatalf("byte by byte got %x", split)
	}
}

func idleConns(t *testing.T, addr string, n int) []net.Conn {
	t.Helper()
	var conns []net.Conn
	for i := 0; i < n; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		conns = append(conns, c)
	}
	return conns
}

func TestIdleConnectionsCannotStarveARevocation(t *testing.T) {
	rfb := newFakeRFB(t, greeting)
	b := startBox(t, map[string]string{TargetVNC: rfb.l.Addr().String()})
	idle := idleConns(t, b.addr, 32)
	waitFor(t, func() bool { return b.srv.Pending() == 32 })

	start := time.Now()
	rv := dialStream(t, b.addr, TargetRevoke, b.revocation(t, 1))
	if !rv.ok() || rv.reply["revocation_counter"].(float64) != 1 {
		t.Fatalf("revocation refused with 32 idle connections: %v", rv.reply)
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("revocation took %v", took)
	}
	if b.srv.RevocationCounter() != 1 {
		t.Fatal("counter not raised")
	}
	// The oldest idle connection made room: the box closed it.
	idle[0].SetReadDeadline(time.Now().Add(time.Second))
	if _, err := idle[0].Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("oldest idle connection not cut: %v", err)
	}
	if b.srv.Pending() > 32 {
		t.Fatalf("pending %d above the cap", b.srv.Pending())
	}
}

func TestLiveStreamsDoNotTakeTheSlotsARevocationNeeds(t *testing.T) {
	rfb := newFakeRFB(t, greeting)
	b := startBoxWith(t, map[string]string{TargetVNC: rfb.l.Addr().String()}, func(c *Config) { c.MaxSessions = 2 })
	for i := 0; i < 2; i++ {
		s := dialStream(t, b.addr, TargetVNC, b.grant(t, TargetVNC, ModeView, 0))
		if !s.ok() {
			t.Fatalf("stream %d refused: %v", i, s.reply)
		}
		s.readN(t, len(greeting))
	}
	waitFor(t, func() bool { return b.srv.LiveStreams() == 2 })
	if third := dialStream(t, b.addr, TargetVNC, b.grant(t, TargetVNC, ModeView, 0)); third.ok() {
		t.Fatal("a third stream opened past MaxSessions")
	}
	rv := dialStream(t, b.addr, TargetRevoke, b.revocation(t, 1))
	if !rv.ok() {
		t.Fatalf("revocation refused with every stream slot taken: %v", rv.reply)
	}
	waitFor(t, func() bool { return b.srv.LiveStreams() == 0 })
}

func TestAnIdleConnectionIsCutAtTheHandshakeDeadline(t *testing.T) {
	rfb := newFakeRFB(t, greeting)
	b := startBoxWith(t, map[string]string{TargetVNC: rfb.l.Addr().String()},
		func(c *Config) { c.HandshakeTimeout = 200 * time.Millisecond })
	c := idleConns(t, b.addr, 1)[0]
	start := time.Now()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("idle connection not closed: %v", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("closed after %v, want about 200 ms", took)
	}
	waitFor(t, func() bool { return b.srv.Pending() == 0 })
}

func TestDefaultsAreFiveSecondsAndThirtyTwo(t *testing.T) {
	b := startBox(t, nil)
	if b.srv.cfg.HandshakeTimeout != 5*time.Second || b.srv.cfg.MaxHandshakes != 32 || b.srv.cfg.MaxSessions != 32 {
		t.Fatalf("defaults %v %d %d", b.srv.cfg.HandshakeTimeout, b.srv.cfg.MaxHandshakes, b.srv.cfg.MaxSessions)
	}
}
