package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestGetJSONReusesConnection verifies that repeated sync-loop style getJSON
// calls (compact Content-Length JSON without trailing newline as room_receipts
// emits, large JSON with trailing newline, and non-200 error answers) drain the
// response body to io.EOF and reuse one keep-alive socket instead of tearing
// down and reopening a tunnel connection on every poll.
func TestGetJSONReusesConnection(t *testing.T) {
	var newConns atomic.Int64
	var mode atomic.Int32 // 0: compact JSON (exact Content-Length), 1: trailing newline, 2: 503

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 0:
			body := `{"pad":"` + strings.Repeat("a", 1024) + `"}`
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write([]byte(body))
		case 1:
			body := `{"pad":"` + strings.Repeat("b", 1024) + `"}` + "\n"
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			_, _ = w.Write([]byte(body))
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"busy","message":"try again"}}` + "\n"))
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	h := newHotel(hotelConfig{ID: "tun-test", API: srv.URL, Health: srv.URL}, "test-key")
	defer h.closeIdle()

	for _, m := range []int32{0, 0, 0, 1, 1, 1} {
		mode.Store(m)
		var doc map[string]string
		if err := h.getJSON(context.Background(), srv.URL, "/v1/sandboxes", nil, &doc); err != nil {
			t.Fatalf("mode %d: unexpected error: %v", m, err)
		}
	}

	mode.Store(2)
	for i := 0; i < 4; i++ {
		var doc map[string]string
		if err := h.getJSON(context.Background(), srv.URL, "/v1/sandboxes", nil, &doc); err == nil {
			t.Fatalf("error call %d: expected HTTP 503 error", i)
		}
	}

	mode.Store(0)
	var doc map[string]string
	if err := h.getJSON(context.Background(), srv.URL, "/v1/sandboxes", nil, &doc); err != nil {
		t.Fatalf("recovery call: unexpected error: %v", err)
	}

	if got := newConns.Load(); got != 1 {
		t.Fatalf("expected 1 reused TCP connection across 11 getJSON calls, got %d new connections", got)
	}
}

// TestGetJSONReusesTLSConnection verifies that guest-TLS polls also reuse one
// TLS connection instead of opening a fresh handshake on every sync tick.
func TestGetJSONReusesTLSConnection(t *testing.T) {
	var newConns atomic.Int64
	body := `{"status":"ok","pad":"` + strings.Repeat("z", 1024) + `"}`

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write([]byte(body))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()

	h := newHotel(hotelConfig{ID: "tun-tls", API: srv.URL, Health: srv.URL}, "test-key")
	defer h.closeIdle()
	h.ctl.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test server self-signed cert

	for i := 0; i < 6; i++ {
		var doc map[string]string
		if err := h.getJSON(context.Background(), srv.URL, "/room/health", nil, &doc); err != nil {
			t.Fatalf("tls call %d: unexpected error: %v", i, err)
		}
	}

	if got := newConns.Load(); got != 1 {
		t.Fatalf("expected 1 reused TLS connection across 6 getJSON calls, got %d new connections", got)
	}
}

// TestDoHeadersMaxKnownLengthReusesConnection verifies that bounded reads with
// a known Content-Length leave the response body at EOF so the connection stays
// in the hotel's keep-alive pool.
func TestDoHeadersMaxKnownLengthReusesConnection(t *testing.T) {
	var newConns atomic.Int64
	payload := `{"ok":true,"data":"` + strings.Repeat("x", 2048) + `"}`

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = w.Write([]byte(payload))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	h := newHotel(hotelConfig{ID: "tun-data", API: srv.URL, Health: srv.URL}, "test-key")
	defer h.closeIdle()

	for i := 0; i < 5; i++ {
		status, _, out, release, err := h.doHeadersMax(
			context.Background(), srv.URL, "GET", "/v1/sandboxes", nil, nil,
			5*time.Second, nil, answerRead{maxBytes: 1 << 20},
		)
		release()
		if err != nil || status != 200 || string(out) != payload {
			t.Fatalf("call %d: status=%d err=%v len=%d", i, status, err, len(out))
		}
	}

	if got := newConns.Load(); got != 1 {
		t.Fatalf("expected 1 reused TCP connection across 5 doHeadersMax calls, got %d", got)
	}
}

// TestNewHotelTransportDialerAndCloseIdle verifies that hotel transports carry
// an explicit DialContext (bounded dial timeout + keepalive) and closeIdle
// tears down cached idle sockets immediately.
func TestNewHotelTransportDialerAndCloseIdle(t *testing.T) {
	var closed atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	h := newHotel(hotelConfig{ID: "tun-idle", API: srv.URL, Health: srv.URL}, "test-key")
	for name, client := range map[string]*http.Client{"client": h.client, "ctl": h.ctl} {
		tr, ok := client.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("%s transport is not *http.Transport", name)
		}
		if tr.DialContext == nil {
			t.Fatalf("%s transport missing explicit DialContext timeout/keepalive", name)
		}
	}

	var doc map[string]any
	if err := h.getJSON(context.Background(), srv.URL, "/room/health", nil, &doc); err != nil {
		t.Fatalf("getJSON: %v", err)
	}
	h.closeIdle()

	deadline := time.Now().Add(2 * time.Second)
	for closed.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if closed.Load() == 0 {
		t.Fatal("expected closeIdle to close cached idle connection immediately")
	}
}
