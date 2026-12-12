package sealedscreen

// Noise_NK_25519_AESGCM_SHA256, responder side, per the Noise spec revision 34. This is the same
// construction as cathedral-desktop tee/boxd/main.go (sealed stream v1, tee/SEALED-STREAM.md), so
// the browser client tee/web/sealed-stream.js and the native client tee/client/sealed_stream.py
// speak to this terminator unchanged. Standard library only.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const (
	protocolName  = "Noise_NK_25519_AESGCM_SHA256"
	prologueLabel = "sealed-stream/v1"
	maxFrame      = 1 << 20 // wire limit for any frame
	maxData       = 64 << 10
	rekeyEvery    = 1 << 20 // frames per key per direction
)

type cipherState struct {
	k      []byte
	n      uint64
	aead   cipher.AEAD
	frames uint64
}

func newCipherState(k []byte) *cipherState {
	cs := &cipherState{}
	cs.initKey(k)
	return cs
}

func (cs *cipherState) initKey(k []byte) {
	cs.k = append([]byte(nil), k...)
	block, err := aes.NewCipher(cs.k)
	if err != nil {
		panic(err)
	}
	cs.aead, err = cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	cs.n = 0
}

func (cs *cipherState) nonce() []byte {
	var nb [12]byte
	binary.BigEndian.PutUint64(nb[4:], cs.n)
	return nb[:]
}

func (cs *cipherState) encryptWithAd(ad, pt []byte) ([]byte, error) {
	if cs.aead == nil {
		return pt, nil
	}
	if cs.n == ^uint64(0) {
		return nil, errors.New("nonce exhausted")
	}
	ct := cs.aead.Seal(nil, cs.nonce(), pt, ad)
	cs.n++
	return ct, nil
}

func (cs *cipherState) decryptWithAd(ad, ct []byte) ([]byte, error) {
	if cs.aead == nil {
		return ct, nil
	}
	if cs.n == ^uint64(0) {
		return nil, errors.New("nonce exhausted")
	}
	pt, err := cs.aead.Open(nil, cs.nonce(), ct, ad)
	if err != nil {
		return nil, err
	}
	cs.n++
	return pt, nil
}

func (cs *cipherState) rekey() {
	// REKEY(k) = ENCRYPT(k, maxnonce, zerolen, zeros[32])[:32]
	var nb [12]byte
	binary.BigEndian.PutUint64(nb[4:], ^uint64(0))
	nk := cs.aead.Seal(nil, nb[:], make([]byte, 32), nil)[:32]
	cs.initKey(nk)
}

func (cs *cipherState) encrypt(pt []byte) ([]byte, error) {
	if len(pt) > maxData {
		return nil, errors.New("frame over maxData")
	}
	ct, err := cs.encryptWithAd(nil, pt)
	if err != nil {
		return nil, err
	}
	cs.frames++
	if cs.frames%rekeyEvery == 0 {
		cs.rekey()
	}
	return ct, nil
}

func (cs *cipherState) decrypt(ct []byte) ([]byte, error) {
	pt, err := cs.decryptWithAd(nil, ct)
	if err != nil {
		return nil, err
	}
	cs.frames++
	if cs.frames%rekeyEvery == 0 {
		cs.rekey()
	}
	return pt, nil
}

type handshake struct {
	ck []byte
	h  []byte
	cs *cipherState
	s  *ecdh.PrivateKey
	e  *ecdh.PrivateKey
	re *ecdh.PublicKey
}

func newHandshake(prologue []byte, s *ecdh.PrivateKey) *handshake {
	hs := &handshake{s: s, cs: &cipherState{}}
	hs.h = make([]byte, 32)
	copy(hs.h, protocolName) // the name is 28 bytes: padded, not hashed
	hs.ck = append([]byte(nil), hs.h...)
	hs.mixHash(prologue)
	hs.mixHash(s.PublicKey().Bytes()) // NK pre-message: <- s
	return hs
}

func (hs *handshake) mixHash(data []byte) {
	sum := sha256.Sum256(append(append([]byte(nil), hs.h...), data...))
	hs.h = sum[:]
}

func (hs *handshake) mixKey(ikm []byte) {
	ck, k := hkdf2(hs.ck, ikm)
	hs.ck = ck
	hs.cs.initKey(k)
}

// readMessage1 handles "-> e, es" and returns the decrypted payload (target and grant).
func (hs *handshake) readMessage1(msg []byte) ([]byte, error) {
	if len(msg) < 32 {
		return nil, errors.New("short message 1")
	}
	re, err := ecdh.X25519().NewPublicKey(msg[:32])
	if err != nil {
		return nil, err
	}
	hs.re = re
	hs.mixHash(msg[:32])
	es, err := hs.s.ECDH(re)
	if err != nil {
		return nil, err
	}
	hs.mixKey(es)
	pt, err := hs.cs.decryptWithAd(hs.h, msg[32:])
	if err != nil {
		return nil, err
	}
	hs.mixHash(msg[32:])
	return pt, nil
}

// writeMessage2 handles "<- e, ee" with a payload; after it the transport keys are ready.
func (hs *handshake) writeMessage2(payload []byte) ([]byte, error) {
	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	hs.e = e
	eb := e.PublicKey().Bytes()
	hs.mixHash(eb)
	ee, err := e.ECDH(hs.re)
	if err != nil {
		return nil, err
	}
	hs.mixKey(ee)
	ct, err := hs.cs.encryptWithAd(hs.h, payload)
	if err != nil {
		return nil, err
	}
	hs.mixHash(ct)
	return append(eb, ct...), nil
}

// split returns (responder send, responder receive): the initiator's send key is the first output.
func (hs *handshake) split() (*cipherState, *cipherState) {
	k1, k2 := hkdf2(hs.ck, nil)
	return newCipherState(k2), newCipherState(k1)
}

func hkdf2(ck, ikm []byte) ([]byte, []byte) {
	temp := hmacSHA256(ck, ikm)
	out1 := hmacSHA256(temp, []byte{0x01})
	out2 := hmacSHA256(temp, append(append([]byte(nil), out1...), 0x02))
	return out1, out2
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}
