package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// setTrial turns trial mode on for the rest of the test (trial.go). No
// broker test runs in parallel, so the process flag is safe to flip here.
func setTrial(t *testing.T) {
	t.Helper()
	reset := func(on bool) {
		trialMode.Store(on)
		trialState.refused.Store(0)
		trialState.mu.Lock()
		trialState.logged = nil
		trialState.mu.Unlock()
	}
	reset(true)
	t.Cleanup(func() { reset(false) })
}

// trialHotel is a fake hotel that records every call it gets.
type trialHotel struct {
	srv   *httptest.Server
	mu    sync.Mutex
	calls []string // "METHOD /path"
}

func newTrialHotel(t *testing.T) *trialHotel {
	t.Helper()
	f := &trialHotel{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.calls = append(f.calls, r.Method+" "+r.URL.Path)
		f.mu.Unlock()
		switch r.URL.Path {
		case "/room/health":
			writeJSON(w, 200, map[string]any{"slots": 4})
		case "/v1/quota":
			writeJSON(w, 200, map[string]any{"usage": map[string]float64{}})
		case "/v1/sandboxes":
			if r.Method == "GET" {
				writeJSON(w, 200, map[string]any{"sandboxes": []any{}})
				return
			}
			writeJSON(w, 202, map[string]any{"id": "sbx_1", "state": "running"})
		default:
			writeJSON(w, 200, map[string]any{})
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *trialHotel) all() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// writes is every call but GET and HEAD.
func (f *trialHotel) writes() []string {
	var out []string
	for _, c := range f.all() {
		if !strings.HasPrefix(c, "GET ") && !strings.HasPrefix(c, "HEAD ") {
			out = append(out, c)
		}
	}
	return out
}

func (f *trialHotel) reset() {
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
}

// sshRuns is the calls the fake ssh (vm_channel_test.go fakeSSH) logged.
func sshRuns(t *testing.T, logFile string) []string {
	t.Helper()
	raw, err := os.ReadFile(logFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

// Gate 1, the hotel calls: in trial mode only GET and HEAD (but the GETs that
// change room state) and POST /room/attest reach the hotel.
func TestTrialHotelCallsRefuseEveryWrite(t *testing.T) {
	f := newTrialHotel(t)
	h := newHotel(hotelConfig{ID: "h1", API: f.srv.URL, Health: f.srv.URL}, "hotel-key")
	ctx := context.Background()

	// Control: outside trial mode a write reaches the fake hotel.
	if _, _, _, err := h.do(ctx, "DELETE", "/v1/sandboxes/r0", nil, nil, 5*time.Second); err != nil || len(f.writes()) != 1 {
		t.Fatalf("control: err %v, writes %v", err, f.writes())
	}
	f.reset()

	setTrial(t)
	refused := []struct{ method, path string }{
		{"POST", "/v1/sandboxes"}, {"DELETE", "/v1/sandboxes"}, {"DELETE", "/v1/sandboxes/r1"},
		{"PATCH", "/v1/sandboxes/r1"}, {"POST", "/v1/sandboxes/r1/exec"}, {"POST", "/v1/sandboxes/r1/heartbeat"},
		{"POST", "/v1/sandboxes/r1/freeze"}, {"POST", "/v1/images/prefetch"}, {"PUT", "/v1/secrets/s1"},
		{"DELETE", "/v1/sandboxes/r1/exec/result"}, {"POST", "/room/escape-nonce"}, {"POST", "/room/hotel-key"},
		{"GET", "/v1/sandboxes/r1/files"}, {"GET", "/v1/sandboxes/r1/entries"}, {"GET", "/v1/sandboxes/r1/terminals/t1/output"},
		// The hotel drops a ";params" tail before it routes (urlparse).
		{"GET", "/v1/sandboxes/r1/files;x"}, {"GET", "/v1/sandboxes/r1/terminals/t1/output;x"}, {"HEAD", "/v1/sandboxes/r1/entries;x"},
	}
	for _, c := range refused {
		if _, _, _, err := h.do(ctx, c.method, c.path, nil, []byte("{}"), 5*time.Second); !errors.Is(err, errTrialRefused) {
			t.Errorf("%s %s: err %v, want the trial refusal", c.method, c.path, err)
		}
	}
	g := &guestState{cfg: guestConfig{ID: "g1"}}
	if _, _, _, err := h.doGuest(ctx, g, "POST", "/v1/sandboxes/r1/exec", nil, []byte("{}"), 5*time.Second); !errors.Is(err, errTrialRefused) {
		t.Errorf("doGuest POST exec: err %v", err)
	}
	// The key install has its own client path (installCall).
	if _, _, err := h.installCall(ctx, "POST", "/room/hotel-key", []byte("{}")); !errors.Is(err, errTrialRefused) {
		t.Errorf("installCall POST /room/hotel-key: err %v", err)
	}

	allowed := []string{"GET /room/health", "GET /v1/sandboxes", "HEAD /v1/sandboxes/r1", "GET /v1/sandboxes/r1/tar",
		"GET /room/attestation", "POST /room/attest"}
	for _, c := range allowed {
		m, p, _ := strings.Cut(c, " ")
		if _, _, _, err := h.doBase(ctx, f.srv.URL, m, p, nil, nil, 5*time.Second); err != nil {
			t.Errorf("%s: err %v", c, err)
		}
	}
	if got := f.all(); !slices.Equal(got, allowed) {
		t.Fatalf("the hotel got %v, want only %v", got, allowed)
	}
	if n := trialState.refused.Load(); n != int64(len(refused)+2) {
		t.Fatalf("refused count %d, want %d", n, len(refused)+2)
	}
}

// Gate 2, the VM ssh runner: no ssh process starts in trial mode, not even
// a channel warm-up at load.
func TestTrialVMRunnerStartsNoSSH(t *testing.T) {
	sshLog := fakeSSH(t)
	c := vmConfig(t, true, t.TempDir())
	ctx := context.Background()

	// Control: the real runner reaches the fake ssh, so the test can see one.
	if _, _, err := (sshVMExecutor{}).Run(ctx, c.VMHosts[0], nil, "capacity"); err != nil {
		t.Fatal(err)
	}
	if len(sshRuns(t, sshLog)) != 1 {
		t.Fatal("control: the fake ssh did not run")
	}
	if err := os.Remove(sshLog); err != nil {
		t.Fatal(err)
	}

	setTrial(t)
	for i := range c.VMHosts {
		c.VMHosts[i].SSHControlMaster = true // outside trial mode the load warms a channel (ssh -M)
	}
	b, err := loadBroker(writeConfig(t, c))
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"capacity"}, {"create", "vm1"}, {"delete", "vm1"}} {
		if _, _, err := b.vms.exec.Run(ctx, c.VMHosts[0], nil, args...); !errors.Is(err, errTrialRefused) {
			t.Fatalf("%v: err %v, want the trial refusal", args, err)
		}
	}
	time.Sleep(300 * time.Millisecond) // a warm-up runs in the background
	if runs := sshRuns(t, sshLog); len(runs) != 0 {
		t.Fatalf("ssh ran in trial mode: %v", runs)
	}
}

// Gate 3, Cloudflare: the ACME DNS client sends nothing in trial mode.
func TestTrialCloudflareRefused(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		writeJSON(w, 200, map[string]any{"success": true, "result": []any{}})
	}))
	t.Cleanup(srv.Close)
	st := &acmeDNSState{client: srv.Client()}
	ctx := context.Background()
	if err := st.cf(ctx, "token", "GET", srv.URL+"/zones/z/dns_records", nil, nil); err != nil || calls.Load() != 1 {
		t.Fatalf("control: err %v, calls %d", err, calls.Load())
	}
	setTrial(t)
	for _, m := range []string{"GET", "POST", "DELETE"} {
		if err := st.cf(ctx, "token", m, srv.URL+"/zones/z/dns_records", map[string]any{"type": "TXT"}, nil); !errors.Is(err, errTrialRefused) {
			t.Fatalf("%s: err %v, want the trial refusal", m, err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("Cloudflare got %d calls in trial mode", n-1)
	}
}

// Gate 4, the key install is a check. The guest already holds this hotel's
// key (the live broker installed it): the keyed list answers 200, no key is
// sent, and the hotel is admitted.
func TestTrialKeyInstallCheckGuestHoldsKey(t *testing.T) {
	logs := captureLogs(t)
	signerFile, signer, _ := installSeedFile(t, 0o600)
	tc := newChainState(t, t.TempDir())
	g := newInstallGuest(t, "ct", signer)
	g.mu.Lock()
	g.key = installHotelKeyValue
	g.mu.Unlock()
	h := installHotel(t, tc, signerFile, g)
	setTrial(t)
	ctx := context.Background()
	tc.b.syncHotel(ctx, h)
	tc.b.syncHotel(ctx, h)
	g.mu.Lock()
	posts := g.posts
	g.mu.Unlock()
	if posts != 0 {
		t.Fatalf("%d install POSTs reached the guest in trial mode", posts)
	}
	if !isAdmitted(tc, h) || installErr(tc, h) != "" {
		t.Fatalf("admitted %t, install error %q", isAdmitted(tc, h), installErr(tc, h))
	}
	if !strings.Contains(logs.String(), "no install sent") || strings.Contains(logs.String(), installHotelKeyValue) {
		t.Fatalf("log: %s", logs.String())
	}
}

// The guest holds this hotel's key, but the new config's install signer is
// not in the guest's binding. A restart would refuse the install
// (install_signer_not_in_binding) and leave the hotel out, so the trial must
// too: the read-only checks run before the keyed GET.
func TestTrialKeyInstallCheckKeepsTheInstallChecks(t *testing.T) {
	signerFile, _, _ := installSeedFile(t, 0o600)
	_, otherSigner, _ := installSeedFile(t, 0o600)
	tc := newChainState(t, t.TempDir())
	g := newInstallGuest(t, "ct", otherSigner) // the kit pins another signer
	g.mu.Lock()
	g.key = installHotelKeyValue
	g.mu.Unlock()
	h := installHotel(t, tc, signerFile, g)
	setTrial(t)
	ctx := context.Background()
	tc.b.syncHotel(ctx, h)
	tc.b.syncHotel(ctx, h)
	g.mu.Lock()
	posts := g.posts
	g.mu.Unlock()
	if posts != 0 {
		t.Fatalf("%d install POSTs reached the guest", posts)
	}
	if isAdmitted(tc, h) {
		t.Fatal("trial admitted a hotel whose install a restart would refuse")
	}
	if e := installErr(tc, h); e != "install_signer_not_in_binding" {
		t.Fatalf("install error %q, want install_signer_not_in_binding", e)
	}
}

// The guest holds no key (a reboot the live broker has not installed into,
// or a key change): the keyed list answers 401, no key is sent, and the
// hotel stays out with "trial_install_needed" for the verdict.
func TestTrialKeyInstallCheckGuestWithoutKey(t *testing.T) {
	signerFile, signer, _ := installSeedFile(t, 0o600)
	tc := newChainState(t, t.TempDir())
	g := newInstallGuest(t, "ct", signer)
	h := installHotel(t, tc, signerFile, g)
	setTrial(t)
	ctx := context.Background()
	tc.b.syncHotel(ctx, h)
	tc.b.syncHotel(ctx, h)
	if g.installed() != "" {
		t.Fatal("a key was installed in trial mode")
	}
	g.mu.Lock()
	posts := g.posts
	g.mu.Unlock()
	if posts != 0 {
		t.Fatalf("%d install POSTs reached the guest", posts)
	}
	if isAdmitted(tc, h) {
		t.Fatal("admitted without a key in the guest")
	}
	if e := installErr(tc, h); e != "trial_install_needed" {
		t.Fatalf("install error %q, want trial_install_needed", e)
	}
	tc.b.mu.Lock()
	doc := h.installDoc()
	tc.b.mu.Unlock()
	if doc["error"] != "trial_install_needed" || doc["installed"] != false {
		t.Fatalf("install doc %v", doc)
	}
}

// trialBroker loads a broker in trial mode with one fake hotel and two VM hosts.
func trialBroker(t *testing.T, f *trialHotel) *broker {
	t.Helper()
	c := vmConfig(t, true, t.TempDir())
	key := filepath.Join(t.TempDir(), "hotel.key")
	if err := os.WriteFile(key, []byte("hotel-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.Hotels = []hotelConfig{{ID: "h1", Name: "h1", API: f.srv.URL, Health: f.srv.URL, KeyFile: key, Concurrency: 16, Sealed: true, SealedAdmission: sealedAdmissionOff}}
	c.HostProbeSeconds = 10 // the first probe runs at start
	c.PrewarmCatalog = true
	b, err := loadBroker(writeConfig(t, c))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The loops that write are not started: each returns at once (the loops
// would otherwise run until ctx ends) with its skip line, and nothing reaches
// a hotel or a choke point.
func TestTrialWritingLoopsNotStarted(t *testing.T) {
	logs := captureLogs(t)
	f := newTrialHotel(t)
	setTrial(t)
	b := trialBroker(t, f)
	h := b.hotelByID("h1")
	g := &guestState{cfg: guestConfig{ID: "g1"}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rm := &room{hid: "r1", id: "h1.r1", h: h, guest: "g1"}
	loops := []struct {
		name string
		run  func()
	}{
		{"ready-rooms pool", func() { b.runPool(ctx) }},
		{"orphan reap", func() {
			if b.reapPass(h, "g1", "batch1", nil, time.Second) {
				t.Error("reapPass reported a reap")
			}
		}},
		{"in-flight reap", func() { b.finishReap(h, rm, false) }},
		{"catalog prewarm", func() { b.prewarmHotel(h) }},
		{"guest prefetch replay", func() { b.replayGuestPrefetch(h) }},
		{"claim revoke worker", func() {
			b.revokeWorker(rm, &roomRevoke{wake: make(chan struct{}, 1)}, make(chan struct{}), currentRevokeBounds())
		}},
		{"cancelled-claim delete", func() { b.deleteCancelledClaim(h, "r1") }},
		{"native exec resume", func() { b.resumeNativeExecs() }},
		{"allowance freeze", func() {
			if code := freezeRoom(ctx, h, g, "r1"); code != "unavailable" {
				t.Errorf("freezeRoom: %q", code)
			}
		}},
		{"alerts", func() { b.alerts.run(ctx) }},
		{"host probes", func() { b.runHostProbes(ctx) }},
		{"VM pool keeper", func() { b.runVMPoolKeeper(ctx) }},
		{"VM history replay", func() { b.vms.replay(ctx) }},
		{"VM reservation loop", func() { b.vms.resvLoop(ctx) }},
		{"VM reservation open attest", func() { b.vms.resvOpenAttestLoop(ctx) }},
		{"Hippius storage loop", func() { b.vms.storageLoop(ctx) }},
	}
	for _, l := range loops {
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() {
				// Without its gate a loop runs into state this broker does not
				// have (no reservation journal, no Hippius block) and panics.
				if r := recover(); r != nil {
					t.Errorf("%s: ran past its gate: %v", l.name, r)
				}
			}()
			l.run()
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: still running in trial mode", l.name)
		}
		if !strings.Contains(logs.String(), "trial: "+l.name+" not started") {
			t.Errorf("%s: no skip line", l.name)
		}
	}
	if calls := f.all(); len(calls) != 0 {
		t.Fatalf("the hotel got calls from a loop that should not run: %v", calls)
	}
	if n := trialState.refused.Load(); n != 0 {
		t.Fatalf("%d writes reached a choke point from a loop that should not run", n)
	}
}

// Requests to a trial broker only read: a write route answers 503 before it
// reaches any handler, and healthz names the mode.
func TestTrialBrokerServesReadsOnly(t *testing.T) {
	f := newTrialHotel(t)
	setTrial(t)
	b := trialBroker(t, f)
	for _, c := range []struct{ method, path string }{
		{"POST", "/v1/sandboxes"}, {"DELETE", "/v1/sandboxes/h1.r1"}, {"PATCH", "/v1/broker/hotels/h1"}, {"POST", "/v1/vms"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(c.method, c.path, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer operator-key")
		b.ServeHTTP(rec, req)
		if rec.Code != 503 || errCodeOf(rec.Body.Bytes()) != "trial_mode" {
			t.Fatalf("%s %s: %d %s", c.method, c.path, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || doc["trial"] != true || doc["status"] != "ok" {
		t.Fatalf("healthz %d %s", rec.Code, rec.Body.String())
	}
	if len(f.writes()) != 0 {
		t.Fatalf("hotel writes: %v", f.writes())
	}
}

func TestTrialHealthzUnchangedOutsideTrial(t *testing.T) {
	b := trialBroker(t, newTrialHotel(t))
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if strings.TrimSpace(rec.Body.String()) != `{"status":"ok"}` {
		t.Fatalf("healthz %s", rec.Body.String())
	}
}

func TestTrialListenMustBeLoopback(t *testing.T) {
	for listen, ok := range map[string]bool{
		"127.0.0.1:18999": true, "[::1]:18999": true, "localhost:18999": true, "127.0.0.2:1": true,
		":18999": false, "0.0.0.0:18999": false, "[::]:18999": false, "203.0.113.9:18999": false, "18999": false,
	} {
		if err := trialListenOK(listen); (err == nil) != ok {
			t.Errorf("%q: err %v, want ok=%t", listen, err, ok)
		}
	}
}

// freeLoopbackAddr is a loopback address with a port free a moment ago.
func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

// trialMainConfig writes the config the end-to-end runs use: one fake hotel
// that comes up (catalog prewarm and prefetch replay follow), two VM hosts
// probed every second over ssh, and the given listen address.
func trialMainConfig(t *testing.T, f *trialHotel, listen string) string {
	t.Helper()
	c := vmConfig(t, true, t.TempDir())
	key := filepath.Join(t.TempDir(), "hotel.key")
	if err := os.WriteFile(key, []byte("hotel-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.Hotels = []hotelConfig{{ID: "h1", Name: "h1", API: f.srv.URL, Health: f.srv.URL, KeyFile: key, Concurrency: 16, Sealed: true, SealedAdmission: sealedAdmissionOff}}
	c.HostProbeSeconds = 10 // the first probe runs at start
	c.PrewarmCatalog = true
	c.Listen = listen
	return writeConfig(t, c)
}

// mainChild is main() run in a child process (TestMain).
type mainChild struct {
	out  *lockedBuffer
	done chan struct{} // closed when the child has exited; err is set then
	err  error
	cmd  *exec.Cmd
}

func (c *mainChild) stop() {
	_ = c.cmd.Process.Kill()
	<-c.done
}

// runMain runs main() with args in a child process, killed at cleanup.
func runMain(t *testing.T, args string) *mainChild {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "BROKER_TEST_MAIN_ARGS="+args)
	c := &mainChild{out: &lockedBuffer{}, done: make(chan struct{}), cmd: cmd}
	cmd.Stdout, cmd.Stderr = c.out, c.out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		c.err = cmd.Wait()
		close(c.done)
	}()
	t.Cleanup(c.stop)
	return c
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// healthz polls a broker's healthz until it answers or the wait ends.
func healthz(addr string, wait time.Duration) (map[string]any, error) {
	end := time.Now().Add(wait)
	var last error
	for time.Now().Before(end) {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			var doc map[string]any
			err = json.NewDecoder(resp.Body).Decode(&doc)
			resp.Body.Close()
			if err == nil {
				return doc, nil
			}
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	return nil, fmt.Errorf("no healthz answer: %v", last)
}

// waitSyncs waits until the fake hotel has seen n room lists.
func waitSyncs(t *testing.T, f *trialHotel, n int) {
	t.Helper()
	end := time.Now().Add(15 * time.Second)
	for time.Now().Before(end) {
		lists := 0
		for _, c := range f.all() {
			if c == "GET /v1/sandboxes" {
				lists++
			}
		}
		if lists >= n {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("the hotel saw fewer than %d syncs: %v", n, f.all())
}

// End to end on the real entry point: main -trial writes nothing outside its
// state dir. The control run (no -trial, same config) shows the fakes see a
// hotel write and an ssh when the broker does make them.
func TestTrialMainWritesNothingOutside(t *testing.T) {
	sshLog := fakeSSH(t)

	// Control.
	f := newTrialHotel(t)
	addr := freeLoopbackAddr(t)
	c := runMain(t, "-config "+trialMainConfig(t, f, addr))
	out := c.out
	if _, err := healthz(addr, 15*time.Second); err != nil {
		t.Fatalf("control broker: %v\n%s", err, out.String())
	}
	waitSyncs(t, f, 3)
	time.Sleep(time.Second)
	if len(f.writes()) == 0 || len(sshRuns(t, sshLog)) == 0 {
		t.Fatalf("control: hotel writes %v, ssh runs %d: the fakes cannot see a write", f.writes(), len(sshRuns(t, sshLog)))
	}
	c.stop()
	if err := os.Remove(sshLog); err != nil {
		t.Fatal(err)
	}

	// Trial.
	f = newTrialHotel(t)
	addr = freeLoopbackAddr(t)
	c = runMain(t, "-trial -config "+trialMainConfig(t, f, addr))
	out = c.out
	doc, err := healthz(addr, 15*time.Second)
	if err != nil {
		t.Fatalf("trial broker: %v\n%s", err, out.String())
	}
	if doc["trial"] != true {
		t.Fatalf("healthz %v", doc)
	}
	waitSyncs(t, f, 3)
	time.Sleep(time.Second) // a host probe tick and the come-up pulls would have run by now
	if w := f.writes(); len(w) != 0 {
		t.Fatalf("hotel writes in trial mode: %v", w)
	}
	if runs := sshRuns(t, sshLog); len(runs) != 0 {
		t.Fatalf("ssh ran in trial mode: %v", runs)
	}
	doc, err = healthz(addr, 5*time.Second)
	if err != nil || doc["trial_refused"] != float64(0) {
		t.Fatalf("healthz %v err %v: a started loop reached a choke point", doc, err)
	}
	log := out.String()
	for _, want := range []string{trialLogLine, "trial: ready-rooms pool not started", "trial: native exec resume not started",
		"trial: alerts not started", "trial: host probes not started", "trial: VM history replay not started",
		"trial: catalog prewarm not started", "trial: guest prefetch replay not started"} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %q", want)
		}
	}
	// The swap script stops the trial with SIGTERM and waits for it: the
	// stop path must not wait on a loop that never started.
	if err := c.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.done:
		if c.err != nil {
			t.Errorf("trial broker exit after SIGTERM: %v", c.err)
		}
	case <-time.After(15 * time.Second):
		t.Error("trial broker still running 15 s after SIGTERM")
	}
	if t.Failed() {
		t.Log(out.String())
	}
}

func TestTrialMainRefusesNonLoopbackListen(t *testing.T) {
	f := newTrialHotel(t)
	_, port, _ := net.SplitHostPort(freeLoopbackAddr(t))
	c := runMain(t, "-trial -config "+trialMainConfig(t, f, "0.0.0.0:"+port))
	out := c.out
	select {
	case <-c.done:
		if c.err == nil || !strings.Contains(out.String(), "not a loopback address") {
			t.Fatalf("exit %v, log:\n%s", c.err, out.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("a trial broker on 0.0.0.0 kept running:\n%s", out.String())
	}
	sc := bufio.NewScanner(strings.NewReader(out.String()))
	for sc.Scan() {
		if strings.Contains(sc.Text(), trialLogLine) {
			t.Fatal("the TRIAL MODE line was logged before the listen check")
		}
	}
	if len(f.all()) != 0 {
		t.Fatalf("the hotel got calls: %v", f.all())
	}
}

// The room sockets (terminal, guest port) are a GET that carries writes both
// ways after the handshake: a trial broker opens neither, and the hotel sees
// no handshake.
func TestTrialOpensNoRoomSocket(t *testing.T) {
	term := &termWSHotel{serve: echoBytes}
	_, troom, tsrv := termWSChain(t, term)
	port := &portWSHotel{}
	_, proom, psrv := portWSChain(t, port)
	setTrial(t) // after the rooms are made: a create is a write
	_, _, resp := termWSDial(t, tsrv, "/v1/sandboxes/"+troom+"/terminals/t1/ws", nil, "")
	if doc := termErrBody(t, resp); resp.StatusCode != 503 || errCode(doc) != "trial_mode" {
		t.Fatalf("terminal socket: %d %v", resp.StatusCode, doc)
	}
	_, _, resp = portWSDial(t, psrv, "/v1/sandboxes/"+proom+"/ports/8080/ws", nil, "")
	if doc := termErrBody(t, resp); resp.StatusCode != 503 || errCode(doc) != "trial_mode" {
		t.Fatalf("guest port socket: %d %v", resp.StatusCode, doc)
	}
	port.mu.Lock()
	portSeen := len(port.got)
	port.mu.Unlock()
	if n := len(term.headers()); n != 0 || portSeen != 0 {
		t.Fatalf("the hotels saw %d terminal and %d port handshakes", n, portSeen)
	}
}
