// The broker's side of the hippius-signer service (storage spec r5 3.1).
//
// Every Hippius management call is btauth/1, signed by the gamma_pay hotkey
// (sr25519). The broker runs as thinbroker with NoNewPrivileges and never
// holds that key: a separate service (broker/hippius_signer/) holds it, pins
// the receiver, counts paid calls against a daily cap and answers the five
// X-Bittensor-* headers over a unix socket. One request per connection, one
// JSON line each way:
//
//	{"op":"sign","method":"POST","target":"/api/objectstore/sub-tokens/","body_sha256":"<hex>"}
//	{"op":"status"}
//
// The broker checks what comes back: the hotkey is the one in its config,
// the receiver is the pin, the signature has the sr25519 length. A signer
// that is down, refuses or is over its cap is a typed error
// (errHippiusSigner...), so the caller never sends the request and the gate
// (vm_storage.go) can close. A paid answer carries cap_state ("ok", "warn"
// from 80%, "reached"); warn, reached and a cap refusal go to onCap, so the
// OPS-ALERT lands in the broker's log, where alerts are read, and not only in
// the signer's own journal.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"time"
)

// hippiusReceiver is the Hippius service hotkey every signature names
// (router suppliers.py:32, step 0). The signer pins it too.
const hippiusReceiver = "5G1Qj93Fy22grpiGKq6BEvqqmS2HVRs3jaEdMhq9absQzs6g"

const (
	hippiusSignerTimeout = 5 * time.Second
	hippiusSignerAnswer  = 4096
)

var (
	errHippiusSigner        = errors.New("hippius signer")
	errHippiusSignerDown    = fmt.Errorf("%w: not answering", errHippiusSigner)
	errHippiusSignerCap     = fmt.Errorf("%w: daily cap on paid calls reached", errHippiusSigner)
	errHippiusSignerRefused = fmt.Errorf("%w: refused", errHippiusSigner)
)

var (
	hippiusSignerCodeRe = regexp.MustCompile(`^[a-z_]{1,32}$`)
	hippiusNonceRe      = regexp.MustCompile(`^[0-9]{1,20}$`)
	hippiusSigRe        = regexp.MustCompile(`^0x[0-9a-f]{128}$`) // sr25519: 64 bytes
	hippiusSHA256Re     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// hippiusSignerStatus is the signer's status answer.
type hippiusSignerStatus struct {
	Hotkey         string `json:"hotkey"`
	Receiver       string `json:"receiver"`
	Day            string `json:"day"`
	PaidCallsToday int    `json:"paid_calls_today"`
	Cap            int    `json:"cap"`
}

// hippiusSigner signs one API request: target is the path with its query,
// exactly as sent.
type hippiusSigner interface {
	sign(ctx context.Context, method, target, bodySHA256 string) (http.Header, error)
	status(ctx context.Context) (hippiusSignerStatus, error)
}

// unixHippiusSigner talks to the signer's socket. hotkey is the public ss58
// from the config: an answer naming another key is refused. onCap, when set,
// hears "warn" and "reached" (with the counts) and "refused" (a cap refusal,
// counts 0). It must not block.
type unixHippiusSigner struct {
	path   string
	hotkey string
	onCap  func(state string, paid, cap int)
}

func (u unixHippiusSigner) roundTrip(ctx context.Context, req map[string]string) (map[string]json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, hippiusSignerTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", u.path)
	if err != nil {
		return nil, errHippiusSignerDown
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	line, _ := json.Marshal(req)
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return nil, errHippiusSignerDown
	}
	raw, err := bufio.NewReader(&limitedConn{conn, hippiusSignerAnswer}).ReadBytes('\n')
	if err != nil {
		return nil, errHippiusSignerDown
	}
	var ans map[string]json.RawMessage
	if json.Unmarshal(raw, &ans) != nil {
		return nil, fmt.Errorf("%w (unreadable answer)", errHippiusSignerRefused)
	}
	var ok bool
	if json.Unmarshal(ans["ok"], &ok) != nil || !ok {
		var code string
		_ = json.Unmarshal(ans["error"], &code)
		switch {
		case code == "cap_reached":
			return nil, errHippiusSignerCap
		case hippiusSignerCodeRe.MatchString(code):
			return nil, fmt.Errorf("%w (%s)", errHippiusSignerRefused, code)
		}
		return nil, errHippiusSignerRefused
	}
	return ans, nil
}

func (u unixHippiusSigner) sign(ctx context.Context, method, target, bodySHA256 string) (http.Header, error) {
	ans, err := u.roundTrip(ctx, map[string]string{"op": "sign", "method": method, "target": target, "body_sha256": bodySHA256})
	if err != nil {
		if errors.Is(err, errHippiusSignerCap) && u.onCap != nil {
			u.onCap("refused", 0, 0)
		}
		return nil, err
	}
	var hs map[string]string
	if json.Unmarshal(ans["headers"], &hs) != nil {
		return nil, fmt.Errorf("%w (no headers)", errHippiusSignerRefused)
	}
	h, err := checkHippiusSignedHeaders(hs, u.hotkey)
	if err != nil {
		return nil, err
	}
	var state string
	var paid, limit int
	_ = json.Unmarshal(ans["cap_state"], &state)
	_ = json.Unmarshal(ans["paid_calls_today"], &paid)
	_ = json.Unmarshal(ans["cap"], &limit)
	if (state == "warn" || state == "reached") && u.onCap != nil {
		u.onCap(state, paid, limit)
	}
	return h, nil
}

func (u unixHippiusSigner) status(ctx context.Context) (hippiusSignerStatus, error) {
	ans, err := u.roundTrip(ctx, map[string]string{"op": "status"})
	if err != nil {
		return hippiusSignerStatus{}, err
	}
	var st hippiusSignerStatus
	raw, _ := json.Marshal(ans)
	if json.Unmarshal(raw, &st) != nil || st.Hotkey != u.hotkey || st.Receiver != hippiusReceiver || st.Cap < 1 {
		return hippiusSignerStatus{}, fmt.Errorf("%w (status names another key or receiver)", errHippiusSignerRefused)
	}
	return st, nil
}

// checkHippiusSignedHeaders takes exactly the five btauth/1 headers, for our
// hotkey and the pinned receiver.
func checkHippiusSignedHeaders(hs map[string]string, hotkey string) (http.Header, error) {
	if len(hs) != 5 || hs["X-Bittensor-Version"] != "1" || hs["X-Bittensor-Hotkey"] != hotkey ||
		hs["X-Bittensor-Receiver"] != hippiusReceiver || !hippiusNonceRe.MatchString(hs["X-Bittensor-Nonce"]) ||
		!hippiusSigRe.MatchString(hs["X-Bittensor-Signature"]) {
		return nil, fmt.Errorf("%w (headers not for this hotkey and receiver)", errHippiusSignerRefused)
	}
	h := http.Header{}
	for k, v := range hs {
		h.Set(k, v)
	}
	return h, nil
}

// limitedConn reads at most n bytes: a signer that never sends a newline
// cannot make the broker buffer without end.
type limitedConn struct {
	c net.Conn
	n int
}

func (l *limitedConn) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errors.New("answer too long")
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	k, err := l.c.Read(p)
	l.n -= k
	return k, err
}
