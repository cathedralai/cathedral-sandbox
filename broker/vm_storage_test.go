package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- harness: a broker with a hippius block, a fake Hippius and a host that takes slot 6 ----

// fakeHippiusAPI is the management API: sub-tokens, buckets, master keys
// and the balance. Every request must be signed.
type fakeHippiusAPI struct {
	t           *testing.T
	mu          sync.Mutex
	tokens      []*fakeHippiusToken
	n           int
	down        bool          // every call answers 503
	lostCreates int           // the next sub-token creates mint, then drop the connection
	delay       time.Duration // before each sub-token create answers
	failMints   int           // the next master mints answer 502
	held, hold  chan struct{} // set: a sub-token create signals held, waits for hold, then mints
	balance     string
	masters     []string
	masterGone  []string
	bucketsMade []string
	calls       int
	failRevokes int // the next sub-token revokes answer 502
	balanceGets int
}

type fakeHippiusToken struct {
	ID, Name, Bucket, Prefix, Status, ExpiresAt string
	IPs                                         []string
}

func (f *fakeHippiusAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !hippiusSignedHeader(r.Header) {
		f.t.Errorf("unsigned %s %s", r.Method, r.URL)
	}
	f.mu.Lock()
	f.calls++
	if f.down {
		f.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && p == "/api/objectstore/sub-tokens/":
		var body hippiusSubTokenCreate
		_ = json.NewDecoder(r.Body).Decode(&body)
		if f.hold != nil {
			held, hold := f.held, f.hold
			f.mu.Unlock()
			held <- struct{}{}
			<-hold
			f.mu.Lock()
		}
		f.n++
		n := f.n
		tok := &fakeHippiusToken{ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", n), Name: body.Name, Bucket: body.BucketNames[0],
			Prefix: body.AllowedPrefixes[0], Status: "active", ExpiresAt: body.ExpiresAt, IPs: body.IPAllowlist}
		f.tokens = append(f.tokens, tok)
		lost := f.lostCreates > 0
		if lost {
			f.lostCreates--
		}
		delay := f.delay
		f.mu.Unlock()
		time.Sleep(delay)
		if lost {
			hippiusDropConn(f.t, w)
			return
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"id":%q,"accessKeyId":"hip_sub%06d","secret":"sub-secret-%024d"}`, tok.ID, n, n)
		return
	case r.Method == http.MethodGet && p == "/api/objectstore/sub-tokens/":
		out := []map[string]string{}
		for _, t := range f.tokens {
			if t.Status == "active" {
				out = append(out, map[string]string{"id": t.ID, "name": t.Name, "status": t.Status, "expires_at": t.ExpiresAt})
			}
		}
		json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/objectstore/sub-tokens/") && strings.HasSuffix(p, "/revoke/"):
		if f.failRevokes > 0 {
			f.failRevokes--
			w.WriteHeader(http.StatusBadGateway)
			break
		}
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/api/objectstore/sub-tokens/"), "/revoke/")
		for _, t := range f.tokens {
			if t.ID == id {
				t.Status = "revoked"
				io := `{"status":"revoked"}`
				w.Write([]byte(io))
				f.mu.Unlock()
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodPost && p == "/api/objectstore/buckets/":
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.bucketsMade = append(f.bucketsMade, body["name"])
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodPost && p == "/api/objectstore/master-tokens/":
		if f.failMints > 0 {
			f.failMints--
			w.WriteHeader(http.StatusBadGateway)
			break
		}
		f.n++
		id := fmt.Sprintf("00000000-0000-4000-9000-%012d", f.n)
		f.masters = append(f.masters, id)
		w.WriteHeader(http.StatusCreated)
		// The fake S3 takes one key pair, so every master key is that pair.
		fmt.Fprintf(w, `{"id":%q,"accessKeyId":%q,"secret":%q}`, id, hippiusTestAKID, hippiusTestSecret)
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/api/objectstore/master-tokens/"):
		f.masterGone = append(f.masterGone, strings.TrimSuffix(strings.TrimPrefix(p, "/api/objectstore/master-tokens/"), "/revoke/"))
		w.Write([]byte(`{"status":"revoked"}`))
	case r.Method == http.MethodGet && p == "/api/billing/gamma/balance":
		f.balanceGets++
		fmt.Fprintf(w, `{"hotkey":%q,"remaining_usd":%q}`, hippiusTestHotkey, f.balance)
	default:
		f.t.Errorf("fake Hippius: unexpected %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusNotFound)
	}
	f.mu.Unlock()
}

// active are the active token ids whose name starts with prefix.
func (f *fakeHippiusAPI) active(prefix string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, t := range f.tokens {
		if t.Status == "active" && strings.HasPrefix(t.Name, prefix) {
			out = append(out, t.ID)
		}
	}
	return out
}

func (f *fakeHippiusAPI) minted() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.tokens)
}

func (f *fakeHippiusAPI) token(id string) *fakeHippiusToken {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.tokens {
		if t.ID == id {
			c := *t
			return &c
		}
	}
	return nil
}

// storageExec is vm-ctl for the storage tests: `storage` takes the body
// and answers as the real verb; `create` may be refused by the host ledger.
type storageExec struct {
	next        vmExecutor
	mu          sync.Mutex
	bodies      map[string][][]byte
	failStorage bool
	refuse      func(host string, disk int) string // a ledger resource, or "" to take the create
	creates     []string                           // "<host> <disk>"
}

func (e *storageExec) Run(ctx context.Context, h vmHostConfig, stdin []byte, args ...string) ([]byte, int, error) {
	switch args[0] {
	case "storage":
		e.mu.Lock()
		e.bodies[args[1]] = append(e.bodies[args[1]], append([]byte(nil), stdin...))
		fail := e.failStorage
		e.mu.Unlock()
		var doc struct {
			Seq  int64  `json:"seq"`
			VMID string `json:"vm_id"`
		}
		if fail || json.Unmarshal(stdin, &doc) != nil || doc.VMID != args[1] {
			return []byte(`{"error":"invalid_storage","detail":"refused"}` + "\n"), 2, nil
		}
		return []byte(fmt.Sprintf(`{"name":%q,"seq":%d,"written":true}`+"\n", args[1], doc.Seq)), 0, nil
	case "create":
		disk := 0
		for i, a := range args {
			if a == "--disk-gib" && i+1 < len(args) {
				disk, _ = strconv.Atoi(args[i+1])
			}
		}
		e.mu.Lock()
		e.creates = append(e.creates, fmt.Sprintf("%s %d", h.ID, disk))
		refuse := e.refuse
		e.mu.Unlock()
		if refuse != nil {
			if res := refuse(h.ID, disk); res == "lost" {
				return nil, 0, errors.New("ssh timeout")
			} else if res != "" {
				return []byte(`{"error":"host_capacity","resource":"` + res + `"}` + "\n"), vmExitConflict, nil
			}
		}
	}
	return e.next.Run(ctx, h, stdin, args...)
}

func (e *storageExec) delivered(id string) [][]byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([][]byte(nil), e.bodies[id]...)
}

func (e *storageExec) createCalls() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.creates...)
}

type storageTest struct {
	*vmTestBroker
	api    *fakeHippiusAPI
	s3     *fakeHippiusS3
	exec   *storageExec
	signer *fakeHippiusSigner
	mu     sync.Mutex
	posts  []string
}

// storageConfig is vmConfig with a hippius block and every host's disk at disk GiB.
func storageConfig(t *testing.T, dir string, disk int) config {
	t.Helper()
	c := vmConfig(t, true, dir)
	for i := range c.VMHosts {
		c.VMHosts[i].MaxDiskGiB = disk
	}
	c.Hippius = &hippiusConfig{HotkeySS58: hippiusTestHotkey, SignerSocket: "/run/hippius-signer/sign.sock"}
	return c
}

func newStorageTest(t *testing.T, disk int) *storageTest {
	t.Helper()
	return loadStorageTest(t, writeConfig(t, storageConfig(t, t.TempDir(), disk)))
}

func loadStorageTest(t *testing.T, cfgPath string) *storageTest {
	t.Helper()
	return attachStorage(t, loadVMTestBroker(t, cfgPath))
}

// attachStorage points a loaded broker's Hippius client at fakes.
func attachStorage(t *testing.T, tb *vmTestBroker) *storageTest {
	t.Helper()
	api := &fakeHippiusAPI{t: t, balance: "5.000000000"}
	apiSrv := httptest.NewServer(api)
	t.Cleanup(apiSrv.Close)
	s3, s3Srv := newFakeHippiusS3(t)
	sig := &fakeHippiusSigner{}
	st := &storageTest{vmTestBroker: tb, api: api, s3: s3, signer: sig}
	s := tb.b.vms
	st.exec = &storageExec{next: s.exec, bodies: map[string][][]byte{}}
	s.exec = st.exec
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st != nil && s.st.err == nil {
		c := newHippiusClientWith(apiSrv.URL, s3Srv.URL, hippiusRegion, hippiusTestHotkey, sig, hippiusTestCred())
		c.backoffBase, c.backoffCap = time.Millisecond, 2*time.Millisecond
		c.now = func() time.Time { return tb.now }
		s.st.client = c
		s.st.masterErr = nil
		s.st.cfg.CoreChatID, s.st.cfg.TopupChatID = "core-chat", "fred-chat"
		s.st.post = func(chat, text string) {
			st.mu.Lock()
			st.posts = append(st.posts, chat+": "+text)
			st.mu.Unlock()
		}
		s.st.masterCheck, s.st.masterPollEvery = 50*time.Millisecond, time.Millisecond
	}
	return st
}

// open turns the fallback on with one open space, a live signer and a balance over the floor.
func (st *storageTest) open(t *testing.T) {
	t.Helper()
	s := st.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.buckets.FallbackOn = true
	if len(s.st.buckets.Buckets) == 0 {
		s.st.buckets.Buckets = []hippiusBucket{{Name: hippiusTestBucket, Open: true, Created: st.now.Unix()}}
	}
	s.st.signer = hippiusSignerStatus{Hotkey: hippiusTestHotkey, Receiver: hippiusReceiver, Day: "2027-01-15", Cap: 500}
	s.st.signerOK, s.st.signerAt = true, st.now.Unix()
	s.st.balanceOK, s.st.balanceUSD, s.st.balanceAt = true, 5, st.now.Unix()
	if err := s.saveBucketsLocked(); err != nil {
		t.Fatal(err)
	}
}

func (st *storageTest) entry(id string) *vmStorage {
	s := st.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.st.entries[id]; e != nil {
		c := *e
		return &c
	}
	return nil
}

func (st *storageTest) postsNow() []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return append([]string(nil), st.posts...)
}

// storageIdle waits until no ensure or teardown runs.
func (st *storageTest) storageIdle(t *testing.T) {
	t.Helper()
	s := st.b.vms
	waitFor(t, "storage idle", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.st.busy) == 0
	})
}

// fallbackCreate orders a 100 GiB VM that only the fallback can place (hosts at 50 GiB).
func (st *storageTest) fallbackCreate(t *testing.T, extra map[string]any) map[string]any {
	t.Helper()
	body := map[string]any{"disk_gib": 100}
	for k, v := range extra {
		body[k] = v
	}
	return st.create(t, body)
}

// ---- state (spec 10, vm_storage_test.go) ----

func TestVMStorageMissingFilesAreEmpty(t *testing.T) {
	st := newStorageTest(t, 50)
	s := st.b.vms
	if s.st == nil || s.st.err != nil || len(s.st.entries) != 0 || len(s.st.buckets.Buckets) != 0 || s.st.buckets.FallbackOn {
		t.Fatalf("fresh state: %+v", s.st)
	}
	for _, f := range []string{vmStorageFile, hippiusBucketsFile, hippiusMasterFile} {
		if _, err := os.Stat(filepath.Join(s.dir, f)); !os.IsNotExist(err) {
			t.Errorf("%s written at start", f)
		}
	}
	// The switch is off by default: a disk-short create answers as today.
	if st2, doc := st.call(t, "operator-key", "POST", "/v1/broker/vms", map[string]any{"account": "acct-1", "vcpus": 2, "mem_gib": 4, "disk_gib": 100, "ssh_public_key": testED25519Key()}); st2 != 409 || vmErrCode(doc) != "no_vm_capacity" {
		t.Fatalf("switch off by default: %d %v", st2, doc)
	}
}

func TestVMStorageUnreadableFileFencesWithoutStoppingTheStart(t *testing.T) {
	for _, tc := range []struct{ file, body string }{
		{vmStorageFile, `{"version":1,"vms":[],"extra":true}`},
		{vmStorageFile, `{"version":1,"vms":[{"vm":"vm-0123456789ab","kind":"hippius","bucket":"cathedral-vm-pool-1","prefix":"vm/other/","seq":0,"created":1,"ordered_disk_gib":100,"state":"attached"}]}`},
		{hippiusBucketsFile, `{"version":1,"fallback_on":true,"buckets":[],"post_day":"","balance_days":[],"surprise":1}`},
		{hippiusTopupsFile, "not json\n"},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		st := loadStorageTest(t, writeConfig(t, storageConfig(t, dir, 50)))
		s := st.b.vms
		if s.st == nil || s.st.err == nil {
			t.Fatalf("%s: not fenced", tc.file)
		}
		if ok, why := s.storageGateLocked(); ok || why != "state not loaded" {
			t.Fatalf("%s: gate %v %q", tc.file, ok, why)
		}
		// Local VMs still work; the bad file is never overwritten.
		st.create(t, nil)
		s.storageTick(context.Background())
		if raw, _ := os.ReadFile(filepath.Join(dir, tc.file)); string(raw) != tc.body {
			t.Fatalf("%s overwritten: %s", tc.file, raw)
		}
		if code, doc := st.call(t, "operator-key", "POST", "/v1/broker/storage/fallback", map[string]any{"on": true}); code != 503 {
			t.Fatalf("%s: admin route while fenced: %d %v", tc.file, code, doc)
		}
		if st.api.calls != 0 {
			t.Fatalf("%s: %d Hippius calls while fenced", tc.file, st.api.calls)
		}
	}
}

func TestVMStorageLocalVMsKeepVMsJSONByteIdentical(t *testing.T) {
	run := func(hippius bool) []byte {
		dir := t.TempDir()
		c := storageConfig(t, dir, 200)
		if !hippius {
			c.Hippius = nil
		}
		tb := loadVMTestBroker(t, writeConfig(t, c))
		n := 0
		tb.b.vms.newID = func() string { n++; return fmt.Sprintf("vm-%012x", n) }
		if hippius {
			st := attachStorage(t, tb)
			st.open(t)
		}
		doc := tb.create(t, map[string]any{"disk_gib": 40})
		if _, ok := doc["storage"]; ok {
			t.Fatalf("a local VM has a storage label: %v", doc)
		}
		raw, err := os.ReadFile(filepath.Join(dir, vmsFile))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	with, without := run(true), run(false)
	if !bytes.Equal(with, without) {
		t.Fatalf("vms.json differs with the hippius block:\n%s\n%s", with, without)
	}
	if bytes.Contains(with, []byte("storage")) {
		t.Fatal("vms.json names storage")
	}
}

func TestVMStoragePickFewestFoldersAmongOpen(t *testing.T) {
	st := newStorageTest(t, 50)
	s := st.b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.buckets.Buckets = []hippiusBucket{{Name: "cathedral-vm-a1", Open: true}, {Name: "cathedral-vm-b1", Open: true}, {Name: "cathedral-vm-c1", Open: false}}
	add := func(id, b string) { s.st.entries[id] = &vmStorage{VM: id, Bucket: b} }
	add("vm-000000000001", "cathedral-vm-a1")
	add("vm-000000000002", "cathedral-vm-a1")
	add("vm-000000000003", "cathedral-vm-b1")
	if got := s.pickBucketLocked(""); got != "cathedral-vm-b1" {
		t.Fatalf("fewest: %s", got)
	}
	add("vm-000000000004", "cathedral-vm-b1")
	if got := s.pickBucketLocked(""); got != "cathedral-vm-a1" {
		t.Fatalf("tie by name: %s", got)
	}
	if got := s.pickBucketLocked("cathedral-vm-b1"); got != "cathedral-vm-b1" {
		t.Fatalf("pin: %s", got)
	}
	if got := s.pickBucketLocked("cathedral-vm-c1"); got != "cathedral-vm-a1" {
		t.Fatalf("a closed pin: %s", got)
	}
	for i := range s.st.buckets.Buckets {
		s.st.buckets.Buckets[i].Open = false
	}
	if got := s.pickBucketLocked(""); got != "" {
		t.Fatalf("none open: %s", got)
	}
}

func TestVMStorageHostDiskCountsTheBootDisk(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, storageConfig(t, dir, 50))
	st := loadStorageTest(t, cfg)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	local := st.create(t, map[string]any{"disk_gib": 10})["id"].(string)
	s := st.b.vms
	s.mu.Lock()
	host := s.recs[id].Host
	sameHost := s.recs[local].Host == host
	if got := s.hostDiskLocked(s.recs[id]); got != 20 {
		t.Fatalf("Hippius VM counts %d, want the boot disk", got)
	}
	if got := s.hostDiskLocked(s.recs[local]); got != 10 {
		t.Fatalf("local VM counts %d", got)
	}
	_, _, disk, _ := s.hostUseLocked(host, "")
	s.mu.Unlock()
	want := 20
	if sameHost {
		want = 30
	}
	if disk != want {
		t.Fatalf("host disk %d, want %d", disk, want)
	}

	// vm-storage.json unreadable at the next start: every VM counts its ordered size.
	if err := os.WriteFile(filepath.Join(dir, vmStorageFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	st2 := loadStorageTest(t, cfg)
	s2 := st2.b.vms
	s2.mu.Lock()
	defer s2.mu.Unlock()
	if s2.recs[id].Storage != nil || s2.hostDiskLocked(s2.recs[id]) != 100 {
		t.Fatalf("fenced: Hippius VM counts %d, want its ordered 100", s2.hostDiskLocked(s2.recs[id]))
	}
}

// The slot 6 body is canonical and byte-identical to the shared vector
// (tests/fixtures/vm_storage_record_v1.json, which vm-ctl and the guest's
// ParseRecord check too).
func TestVMStorageRecordBodyMatchesTheSharedVector(t *testing.T) {
	const want = `{"access_key_id":"hip_EXAMPLEKEYID0001","bucket":"cathedral-vm-pool-1","endpoint":"https://s3.hippius.com","expires_at":"2026-12-09T12:00:00Z","prefix":"vm/vm-0123456789ab/","region":"decentralized","schema":"cathedral.vm.storage/v1","secret_access_key":"example-secret-key-not-real-0000","seq":1,"vm_id":"vm-0123456789ab"}`
	exp := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC).Unix()
	body, err := vmStorageRecordBody("vm-0123456789ab", 1, "https://s3.hippius.com", "decentralized", "cathedral-vm-pool-1", "vm/vm-0123456789ab/", "hip_EXAMPLEKEYID0001", "example-secret-key-not-real-0000", exp)
	if err != nil || string(body) != want {
		t.Fatalf("body %s %v", body, err)
	}
	if raw, err := os.ReadFile(filepath.Join("..", "tests", "fixtures", "vm_storage_record_v1.json")); err == nil {
		var fx struct {
			Body string `json:"body"`
		}
		if json.Unmarshal(raw, &fx) != nil || fx.Body != want {
			t.Fatalf("the shared fixture differs from the broker's bytes")
		}
	}
	// Each field the guest would refuse is refused here, by name, never by value.
	for name, b := range map[string]func() ([]byte, error){
		"seq": func() ([]byte, error) {
			return vmStorageRecordBody("vm-0123456789ab", 0, "https://s3.hippius.com", "r", "cathedral-vm-pool-1", "vm/vm-0123456789ab/", "hip_EXAMPLEKEYID0001", "example-secret-key-not-real-0000", exp)
		},
		"prefix": func() ([]byte, error) {
			return vmStorageRecordBody("vm-0123456789ab", 1, "https://s3.hippius.com", "r", "cathedral-vm-pool-1", "vm/x/", "hip_EXAMPLEKEYID0001", "example-secret-key-not-real-0000", exp)
		},
		"endpoint": func() ([]byte, error) {
			return vmStorageRecordBody("vm-0123456789ab", 1, "http://s3.hippius.com", "r", "cathedral-vm-pool-1", "vm/vm-0123456789ab/", "hip_EXAMPLEKEYID0001", "example-secret-key-not-real-0000", exp)
		},
		"secret_access_key": func() ([]byte, error) {
			return vmStorageRecordBody("vm-0123456789ab", 1, "https://s3.hippius.com", "r", "cathedral-vm-pool-1", "vm/vm-0123456789ab/", "hip_EXAMPLEKEYID0001", "bad secret with spaces <x>", exp)
		},
	} {
		_, err := b()
		if err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "spaces") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
