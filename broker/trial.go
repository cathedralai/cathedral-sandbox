package main

// Trial mode (-trial): the swap script's spare-port trial of a new binary.
//
// The trial runs the new binary on a copy of the live state, next to the live
// broker, to prove it loads the config and earns admission on the live hotels.
// Before this flag it ran every loop, so it acted on systems the live broker
// shares: on 2 Dec two trials deleted a pool VM over ssh. In trial mode the
// broker writes nothing outside its own state copy:
//
//   - The hotel HTTP calls (doHeadersMax, installCall, the terminal and guest
//     port sockets) refuse every method but GET and HEAD, plus POST
//     /room/attest, and refuse the GETs that change room state (trialRefusedGET).
//   - The VM ssh runner refuses every call (trialVMExecutor); no ssh starts.
//   - The Cloudflare ACME client refuses every call (acme_dns.go cf).
//   - Every loop that writes is not started (trialSkips at the top of each).
//   - The hotel key install runs every read-only step and sends no key
//     (trialInstallCheck replaces the POST).
//   - The broker serves reads only: any other method answers 503 trial_mode.
//
// What still runs: config load, state load and saves into the copy, the HTTP
// server, the sync loop's GET health, quota and list, the guest TLS pin,
// admission (GET /room/attestation) and the fresh attest of miner hotels.
//
// The trial must listen on loopback (trialListenOK). On start it logs
// trialLogLine and healthz answers "trial": true with "trial_refused", the
// count of calls the gates refused.
//
// POST /room/attest is the one write allowed. It changes no guest state
// (room-kit/room_receipts.py): handle_attest (5676) takes one slot in the
// caller's in-memory rate bucket (attest_slot), and Ledger.attest (2835) reads
// a fresh report through a configfs-tsm entry that _read_tsm_aux (543) makes
// and removes in a finally. No receipt is signed, no room is touched.
//
// The flag is a process setting: main sets it before the config loads and
// nothing changes it later. No broker test runs in parallel (t.Parallel), so
// a test may set it and put it back.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
)

// trialLogLine is the line the swap script's trial verdict requires in the
// trial log. Change it only together with broker_swap_config.sh.
const trialLogLine = "TRIAL MODE: no outside writes"

var trialMode atomic.Bool

// errTrialRefused is the error every refused outside call returns. Callers
// take their normal failure path; nothing reaches the outside system.
var errTrialRefused = errors.New("trial mode: outside write refused")

var trialState struct {
	refused atomic.Int64 // calls refused at a choke point
	mu      sync.Mutex
	logged  map[string]bool // first refusal or skip of each kind is logged
}

// trialLogOnce logs msg the first time key is seen.
func trialLogOnce(key, msg string) {
	trialState.mu.Lock()
	defer trialState.mu.Unlock()
	if trialState.logged == nil {
		trialState.logged = map[string]bool{}
	}
	if trialState.logged[key] {
		return
	}
	trialState.logged[key] = true
	log.Print(msg)
}

// trialSkips reports whether loop must not run: true in trial mode. The first
// skip of each loop is logged.
func trialSkips(loop string) bool {
	if !trialMode.Load() {
		return false
	}
	trialLogOnce("skip "+loop, "trial: "+loop+" not started")
	return true
}

// trialRefuse counts and logs (once per kind and target) a refused outside
// call and returns errTrialRefused.
func trialRefuse(kind, method, target string) error {
	trialState.refused.Add(1)
	trialLogOnce(kind+" "+method+" "+target, fmt.Sprintf("trial: refused %s %s %s", kind, method, target))
	return errTrialRefused
}

// trialRefusedGET matches the hotel GET routes that change room state
// (cathedral/sandbox_provider.py): read_file and list_directory push the
// room's idle deadline (_touch), terminal_read drains the terminal's output.
var trialRefusedGET = regexp.MustCompile(`^/v1/sandboxes/[^/]+/(files|entries|terminals/[^/]+/output)$`)

// trialHotelCall is the hotel call gate: nil outside trial mode, and in trial
// mode for GET and HEAD (but trialRefusedGET) and POST /room/attest.
func trialHotelCall(hotelID, method, path string) error {
	if !trialMode.Load() {
		return nil
	}
	m := strings.ToUpper(method)
	switch {
	case (m == "GET" || m == "HEAD") && !strings.Contains(path, ";") && !trialRefusedGET.MatchString(path):
		// A raw ';' is refused: the hotel routes on urlparse(path).path, which
		// drops a ";params" tail, so "files;x" would reach read_file. The
		// broker's own paths never hold one (url.PathEscape encodes it).
		return nil
	case m == "POST" && path == "/room/attest":
		return nil
	}
	return trialRefuse("hotel "+hotelID, m, path)
}

// trialVMExecutor is the VM runner in trial mode: it refuses every call, so
// no ssh process starts. An error is an unknown outcome to the caller
// (vmExecutor), the same as a host that does not answer.
type trialVMExecutor struct{}

func (trialVMExecutor) Run(_ context.Context, h vmHostConfig, _ []byte, args ...string) ([]byte, int, error) {
	verb := ""
	if len(args) > 0 {
		verb = args[0]
	}
	return nil, 0, trialRefuse("vm host "+h.ID, "ssh", verb)
}

// trialListenOK checks that a trial broker listens on loopback only: no
// customer and no hotel may reach it.
func trialListenOK(listen string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(listen))
	if err != nil {
		return fmt.Errorf("trial: listen %q: %v", listen, err)
	}
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("trial: listen %q is not a loopback address; a trial broker must not be reachable", listen)
}
