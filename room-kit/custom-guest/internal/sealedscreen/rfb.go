package sealedscreen

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// viewFilter reads the viewer-to-server half of an RFB (RFC 6143) session and passes on only what
// a viewer needs to watch: the handshake, pixel format, encodings and update requests. Key,
// pointer, clipboard and resize messages are dropped here, inside the guest, so a view grant
// cannot type or click even if the viewer's own code is changed. Anything the filter does not
// know closes the stream (fail closed): an unknown message type cannot be skipped safely, because
// its length is unknown.
//
// Input may arrive split or joined at any byte; Feed keeps what it has not finished parsing.
type viewFilter struct {
	state   int
	buf     []byte
	dropped int // whole input messages dropped
}

const (
	rfbVersion = iota
	rfbSecurity
	rfbVNCAuth
	rfbClientInit
	rfbMessages
)

const maxCutText = 1 << 20

// Feed consumes p and returns the bytes to forward to the RFB server.
func (f *viewFilter) Feed(p []byte) ([]byte, error) {
	f.buf = append(f.buf, p...)
	var out []byte
	for {
		n, forward, err := f.step()
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return out, nil
		}
		if forward {
			out = append(out, f.buf[:n]...)
		}
		f.buf = f.buf[n:]
	}
}

// step returns how many bytes of buf make one complete unit and whether to forward it; 0 means
// more bytes are needed.
func (f *viewFilter) step() (int, bool, error) {
	switch f.state {
	case rfbVersion:
		if len(f.buf) < 12 {
			return 0, false, nil
		}
		v := string(f.buf[:12])
		if v != "RFB 003.008\n" && v != "RFB 003.007\n" {
			// 3.3 lets the server choose security without a client byte; refuse it rather than guess.
			return 0, false, errors.New("view filter: RFB version not 3.7 or 3.8")
		}
		f.state = rfbSecurity
		return 12, true, nil
	case rfbSecurity:
		if len(f.buf) < 1 {
			return 0, false, nil
		}
		switch f.buf[0] {
		case 1: // None
			f.state = rfbClientInit
		case 2: // VNC authentication: a 16-byte response follows
			f.state = rfbVNCAuth
		default:
			return 0, false, fmt.Errorf("view filter: security type %d not supported", f.buf[0])
		}
		return 1, true, nil
	case rfbVNCAuth:
		if len(f.buf) < 16 {
			return 0, false, nil
		}
		f.state = rfbClientInit
		return 16, true, nil
	case rfbClientInit:
		if len(f.buf) < 1 {
			return 0, false, nil
		}
		// Shared-flag: always 1 for a viewer. A 0 asks the RFB server to end every other session,
		// so a view grant could push the controller and the other viewers out.
		f.buf[0] = 1
		f.state = rfbMessages
		return 1, true, nil
	}
	if len(f.buf) < 1 {
		return 0, false, nil
	}
	// Normal client messages (RFC 6143 7.5 and the common extensions noVNC sends).
	switch f.buf[0] {
	case 0: // SetPixelFormat
		return f.fixed(20, true)
	case 2: // SetEncodings: type, pad, u16 count, count * s32
		if len(f.buf) < 4 {
			return 0, false, nil
		}
		return f.fixed(4+4*int(binary.BigEndian.Uint16(f.buf[2:4])), true)
	case 3: // FramebufferUpdateRequest
		return f.fixed(10, true)
	case 150: // EnableContinuousUpdates
		return f.fixed(10, true)
	case 248: // ClientFence: type, 3 pad, u32 flags, u8 length, payload (at most 64)
		if len(f.buf) < 9 {
			return 0, false, nil
		}
		if f.buf[8] > 64 {
			return 0, false, errors.New("view filter: fence payload too long")
		}
		return f.fixed(9+int(f.buf[8]), true)
	case 4: // KeyEvent
		return f.drop(8)
	case 5: // PointerEvent
		return f.drop(6)
	case 6: // ClientCutText: type, 3 pad, u32 length, text
		if len(f.buf) < 8 {
			return 0, false, nil
		}
		n := binary.BigEndian.Uint32(f.buf[4:8])
		if n > maxCutText {
			return 0, false, errors.New("view filter: clipboard message too long")
		}
		return f.drop(8 + int(n))
	case 251: // SetDesktopSize: type, pad, w, h, u8 screens, pad, screens * 16
		if len(f.buf) < 8 {
			return 0, false, nil
		}
		return f.drop(8 + 16*int(f.buf[6]))
	}
	return 0, false, fmt.Errorf("view filter: client message type %d refused", f.buf[0])
}

func (f *viewFilter) fixed(n int, forward bool) (int, bool, error) {
	if len(f.buf) < n {
		return 0, false, nil
	}
	return n, forward, nil
}

func (f *viewFilter) drop(n int) (int, bool, error) {
	if len(f.buf) < n {
		return 0, false, nil
	}
	f.dropped++
	return n, false, nil
}
