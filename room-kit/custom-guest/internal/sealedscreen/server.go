package sealedscreen

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Targets a grant may name. revoke is not a screen: its "ticket" is a signed revocation.
const (
	TargetVNC    = "vnc"    // raw RFB, 127.0.0.1:5901 by default; view and control
	TargetNoVNC  = "novnc"  // websockify, 127.0.0.1:6080 by default; control only
	TargetRevoke = "revoke" // raises the revocation counter; no screen bytes
)

// Config is everything the terminator needs. Static, Owner and Binding are fixed for the boot.
type Config struct {
	Static      *ecdh.PrivateKey
	Owner       []byte            // owner Ed25519 public key (32 bytes)
	Binding     []byte            // canonical JSON committed in REPORT_DATA
	Report      []byte            // SEV-SNP report over ReportData(Binding); nil only in dev mode
	Targets     map[string]string // TargetVNC and/or TargetNoVNC to loopback addresses
	MaxSessions int               // handshakes plus live streams; 0 means 32
	Now         func() time.Time  // nil means time.Now
	Log         func(string)      // nil means silent; never given grant or screen bytes
}

// Server terminates sealed screen streams.
type Server struct {
	cfg       Config
	staticPub []byte
	guard     *guard
	slots     chan struct{}
	stats     struct {
		mu      sync.Mutex
		dropped int
	}
}

type hello struct {
	V int `json:"v"`
}

type attestMsg struct {
	V       int    `json:"v"`
	Static  string `json:"static"`
	Binding string `json:"binding"`
	Report  string `json:"report"`
	Dev     bool   `json:"dev,omitempty"`
}

// openMsg keeps boxd's field names, so existing clients send a grant where they sent a ticket.
type openMsg struct {
	Target string `json:"target"`
	Ticket string `json:"ticket"`
}

// New checks the configuration. It refuses a binding that does not name these keys.
func New(cfg Config) (*Server, error) {
	if cfg.Static == nil || len(cfg.Owner) != 32 {
		return nil, errors.New("static key and 32-byte owner key required")
	}
	staticPub := cfg.Static.PublicKey().Bytes()
	want, err := Binding(staticPub, cfg.Owner)
	if err != nil || string(want) != string(cfg.Binding) {
		return nil, errors.New("binding does not name this stream key and owner key")
	}
	if cfg.Report != nil {
		rd := ReportData(cfg.Binding)
		if len(cfg.Report) < 0x90 || string(cfg.Report[0x50:0x90]) != string(rd[:]) {
			return nil, errors.New("report does not carry the binding in REPORT_DATA")
		}
	}
	for name, addr := range cfg.Targets {
		if name != TargetVNC && name != TargetNoVNC {
			return nil, errors.New("unknown target " + name)
		}
		host, _, err := net.SplitHostPort(addr)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("targets must be loopback ip:port inside the guest")
		}
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 32
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = func(string) {}
	}
	return &Server{cfg: cfg, staticPub: staticPub, guard: newGuard(cfg.Now), slots: make(chan struct{}, cfg.MaxSessions)}, nil
}

// Serve accepts until the listener closes.
func (s *Server) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		select {
		case s.slots <- struct{}{}:
			go func() {
				defer func() { <-s.slots }()
				s.handle(c)
			}()
		default:
			c.Close() // full: refuse before any work
		}
	}
}

// Dropped is the number of input messages view-only streams have dropped (for tests and logs).
func (s *Server) Dropped() int {
	s.stats.mu.Lock()
	defer s.stats.mu.Unlock()
	return s.stats.dropped
}

// RevocationCounter is the current minimum epoch.
func (s *Server) RevocationCounter() uint64 {
	s.guard.mu.Lock()
	defer s.guard.mu.Unlock()
	return s.guard.minEpoch
}

// LiveStreams is the number of open screen streams.
func (s *Server) LiveStreams() int { return s.guard.liveCount() }

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(s.cfg.Now().Add(20 * time.Second))
	raw, err := readFrame(c)
	if err != nil {
		return
	}
	var h hello
	if json.Unmarshal(raw, &h) != nil || h.V != 1 {
		writeFrame(c, []byte(`{"error":"bad hello"}`))
		return
	}
	enc := base64.RawURLEncoding.EncodeToString
	att, _ := json.Marshal(attestMsg{V: 1, Static: enc(s.staticPub), Binding: string(s.cfg.Binding),
		Report: enc(s.cfg.Report), Dev: s.cfg.Report == nil})
	if writeFrame(c, att) != nil {
		return
	}
	repSum := sha256.Sum256(s.cfg.Report)
	hs := newHandshake(append([]byte(prologueLabel), repSum[:]...), s.cfg.Static)
	msg1, err := readFrame(c)
	if err != nil {
		return
	}
	payload, err := hs.readMessage1(msg1)
	if err != nil {
		writeFrame(c, []byte(`{"error":"handshake"}`))
		return
	}
	var open openMsg
	if json.Unmarshal(payload, &open) != nil {
		s.refuse(c, hs, "bad open")
		return
	}
	if open.Target == TargetRevoke {
		counter, err := s.guard.revoke(s.cfg.Owner, s.staticPub, open.Ticket)
		if err != nil {
			s.cfg.Log("REVOKE refused: " + err.Error())
			s.refuse(c, hs, "revocation refused")
			return
		}
		s.cfg.Log("REVOKE ok")
		reply, _ := json.Marshal(map[string]any{"ok": true, "revocation_counter": counter})
		if msg2, err := hs.writeMessage2(reply); err == nil {
			writeFrame(c, msg2)
		}
		return
	}
	addr, ok := s.cfg.Targets[open.Target]
	if !ok {
		s.refuse(c, hs, "unknown target")
		return
	}
	cl := &closer{c: c}
	grant, sess, err := s.guard.admit(s.cfg.Owner, s.staticPub, open.Ticket, open.Target, cl.close)
	if err != nil {
		s.cfg.Log("GRANT refused: " + err.Error())
		s.refuse(c, hs, "grant refused")
		return
	}
	defer s.guard.release(sess)
	if grant.Mode == ModeView && open.Target != TargetVNC {
		s.refuse(c, hs, "view grants open target vnc only")
		return
	}
	up, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		s.refuse(c, hs, "target not listening")
		return
	}
	if !cl.setUp(up) { // revoked between admit and dial
		return
	}
	defer cl.close()
	msg2, err := hs.writeMessage2([]byte(`{"ok":true}`))
	if err != nil || writeFrame(c, msg2) != nil {
		return
	}
	send, recv := hs.split()
	c.SetDeadline(time.Time{})
	expiry := time.AfterFunc(time.Unix(grant.Exp, 0).Sub(s.cfg.Now()), cl.close)
	defer expiry.Stop()
	s.cfg.Log("STREAM " + open.Target + " " + string(grant.Mode))
	var filter *viewFilter
	if grant.Mode == ModeView {
		filter = &viewFilter{}
	}
	s.pipe(c, up, send, recv, filter, cl)
	if filter != nil {
		s.stats.mu.Lock()
		s.stats.dropped += filter.dropped
		s.stats.mu.Unlock()
	}
}

// refuse completes the handshake with an authenticated refusal, so the client knows the guest
// (not a relay) said no.
func (s *Server) refuse(c net.Conn, hs *handshake, why string) {
	reply, _ := json.Marshal(map[string]any{"ok": false, "error": why})
	if msg2, err := hs.writeMessage2(reply); err == nil {
		writeFrame(c, msg2)
	}
}

// closer closes the client and upstream sockets once, from any goroutine (revocation, expiry,
// either half of the pipe).
type closer struct {
	mu     sync.Mutex
	c, up  net.Conn
	closed bool
}

func (k *closer) setUp(up net.Conn) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		up.Close()
		return false
	}
	k.up = up
	return true
}

func (k *closer) close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return
	}
	k.closed = true
	k.c.Close()
	if k.up != nil {
		k.up.Close()
	}
}

func (s *Server) pipe(c, up net.Conn, send, recv *cipherState, filter *viewFilter, cl *closer) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cl.close()
		buf := make([]byte, maxData)
		for {
			n, err := up.Read(buf)
			if n > 0 {
				ct, err2 := send.encrypt(buf[:n])
				if err2 != nil || writeFrame(c, ct) != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() { cl.close(); <-done }()
	for {
		ct, err := readFrame(c)
		if err != nil {
			return
		}
		pt, err := recv.decrypt(ct)
		if err != nil {
			s.cfg.Log("STREAM auth failure, closing")
			return
		}
		if filter != nil {
			if pt, err = filter.Feed(pt); err != nil {
				s.cfg.Log("STREAM view filter closed the stream")
				return
			}
		}
		if len(pt) > 0 {
			if _, err := up.Write(pt); err != nil {
				return
			}
		}
	}
}

func readFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxFrame {
		return nil, errors.New("frame too large")
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(r, buf)
	return buf, err
}

func writeFrame(w io.Writer, b []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	_, err := w.Write(append(hdr[:], b...))
	return err
}
