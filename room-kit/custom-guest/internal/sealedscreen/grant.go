package sealedscreen

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	// GrantDomain and RevokeDomain separate the two signed messages, so neither can stand in for
	// the other and neither can be confused with the owner's launch signature.
	GrantDomain  = "cathedral-sealed-screen-grant/v1\x00"
	RevokeDomain = "cathedral-sealed-screen-revoke/v1\x00"
	// MaxGrantTTL is the longest a grant may live. The stream closes when its grant expires.
	MaxGrantTTL = 12 * time.Hour
	// MaxRevokeTTL bounds how long a signed revocation may be replayed (harmlessly) to this guest.
	MaxRevokeTTL = 10 * time.Minute
	maxTokenLen  = 4096
	maxIDLen     = 128
)

// Mode is what a grant allows.
type Mode string

const (
	ModeView    Mode = "view"
	ModeControl Mode = "control"
)

// Grant is the signed body of a view or control grant.
//
//	token = base64url(body) "." base64url(Ed25519(owner, GrantDomain || body))
//
// box is this guest's sealed stream key (standard base64, as the binding spells it): the key is
// fresh at every boot, so a grant opens one guest for one boot and nothing else. epoch must be at
// least the guest's revocation counter. nonce makes each grant single use.
type Grant struct {
	V       int    `json:"v"`
	Kind    string `json:"kind"`
	Box     string `json:"box"`
	Target  string `json:"target"`
	Mode    Mode   `json:"mode"`
	GrantID string `json:"grant_id"`
	Epoch   uint64 `json:"epoch"`
	Exp     int64  `json:"exp"`
	Nonce   string `json:"nonce"`
}

// Revocation is the signed body of a revocation. It raises the revocation counter to epoch.
type Revocation struct {
	V     int    `json:"v"`
	Kind  string `json:"kind"`
	Box   string `json:"box"`
	Epoch uint64 `json:"epoch"`
	Exp   int64  `json:"exp"`
	Nonce string `json:"nonce"`
}

// SignToken makes a token for body with the owner's private key. Used by tests and by owner tools.
func SignToken(priv ed25519.PrivateKey, domain string, body []byte) string {
	sig := ed25519.Sign(priv, append([]byte(domain), body...))
	return base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// openToken checks the signature and returns the body and its identity (sha256 of the body).
func openToken(owner []byte, domain, token string) ([]byte, [32]byte, error) {
	var none [32]byte
	if len(token) == 0 || len(token) > maxTokenLen {
		return nil, none, errors.New("token size")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, none, errors.New("token shape")
	}
	body, err1 := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	sig, err2 := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize || len(owner) != ed25519.PublicKeySize {
		return nil, none, errors.New("token encoding")
	}
	if !ed25519.Verify(ed25519.PublicKey(owner), append([]byte(domain), body...), sig) {
		return nil, none, errors.New("signature invalid")
	}
	return body, sha256.Sum256(body), nil
}

func strictDecode(body []byte, dst any) error {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

func validID(s string) bool {
	if s == "" || len(s) > maxIDLen {
		return false
	}
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// guard holds the revocation counter, used tokens and live sessions. The counter is in memory
// only: it lives exactly as long as the stream key it guards, because every grant names this
// boot's key and a reboot makes a new key that no old grant names.
type guard struct {
	mu       sync.Mutex
	minEpoch uint64
	used     map[[32]byte]int64
	live     map[*session]struct{}
	now      func() time.Time
}

type session struct {
	epoch uint64
	close func()
}

func newGuard(now func() time.Time) *guard {
	return &guard{used: map[[32]byte]int64{}, live: map[*session]struct{}{}, now: now}
}

// use marks a token identity used until exp; a second use is refused.
func (g *guard) useLocked(id [32]byte, exp int64, now int64) bool {
	for k, e := range g.used {
		if e < now {
			delete(g.used, k)
		}
	}
	if _, dup := g.used[id]; dup {
		return false
	}
	g.used[id] = exp
	return true
}

// admit checks a grant against this box and target and, if it holds, registers a live session
// whose close func runs on revocation. The caller must call release when the stream ends.
func (g *guard) admit(owner, staticPub []byte, token, target string, closeFn func()) (Grant, *session, error) {
	body, id, err := openToken(owner, GrantDomain, token)
	if err != nil {
		return Grant{}, nil, err
	}
	var gr Grant
	if err := strictDecode(body, &gr); err != nil {
		return Grant{}, nil, errors.New("grant body invalid")
	}
	if gr.V != 1 || gr.Kind != "grant" {
		return Grant{}, nil, errors.New("grant version")
	}
	if gr.Box != base64.StdEncoding.EncodeToString(staticPub) {
		return Grant{}, nil, errors.New("grant for another box")
	}
	if gr.Target != target {
		return Grant{}, nil, errors.New("grant for another target")
	}
	if gr.Mode != ModeView && gr.Mode != ModeControl {
		return Grant{}, nil, errors.New("grant mode")
	}
	if !validID(gr.GrantID) || !validID(gr.Nonce) {
		return Grant{}, nil, errors.New("grant id or nonce invalid")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now().Unix()
	if gr.Exp <= now || gr.Exp > now+int64(MaxGrantTTL.Seconds()) {
		return Grant{}, nil, errors.New("grant expired or too long")
	}
	if gr.Epoch < g.minEpoch {
		return Grant{}, nil, errors.New("grant revoked")
	}
	if !g.useLocked(id, gr.Exp, now) {
		return Grant{}, nil, errors.New("grant replay")
	}
	s := &session{epoch: gr.Epoch, close: closeFn}
	g.live[s] = struct{}{}
	return gr, s, nil
}

func (g *guard) release(s *session) {
	g.mu.Lock()
	delete(g.live, s)
	g.mu.Unlock()
}

// revoke checks a signed revocation, raises the counter (never lowers it) and closes every live
// session below the new counter. It returns the counter after the call.
func (g *guard) revoke(owner, staticPub []byte, token string) (uint64, error) {
	body, id, err := openToken(owner, RevokeDomain, token)
	if err != nil {
		return 0, err
	}
	var rv Revocation
	if err := strictDecode(body, &rv); err != nil {
		return 0, errors.New("revocation body invalid")
	}
	if rv.V != 1 || rv.Kind != "revoke" || !validID(rv.Nonce) {
		return 0, errors.New("revocation shape")
	}
	if rv.Box != base64.StdEncoding.EncodeToString(staticPub) {
		return 0, errors.New("revocation for another box")
	}
	var toClose []func()
	g.mu.Lock()
	now := g.now().Unix()
	if rv.Exp <= now || rv.Exp > now+int64(MaxRevokeTTL.Seconds()) {
		g.mu.Unlock()
		return 0, errors.New("revocation expired or too long")
	}
	if !g.useLocked(id, rv.Exp, now) {
		g.mu.Unlock()
		return 0, errors.New("revocation replay")
	}
	if rv.Epoch > g.minEpoch {
		g.minEpoch = rv.Epoch
	}
	for s := range g.live {
		if s.epoch < g.minEpoch {
			toClose = append(toClose, s.close)
			delete(g.live, s)
		}
	}
	counter := g.minEpoch
	g.mu.Unlock()
	for _, f := range toClose {
		f()
	}
	return counter, nil
}

func (g *guard) liveCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.live)
}
