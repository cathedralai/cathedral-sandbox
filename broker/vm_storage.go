// VM storage on Hippius: state, config and the gate (AB#1145; storage spec
// r5, docs/VM_HIPPIUS_STORAGE_SPEC.md, sections 1, 2.1 and 2.3).
//
// When every VM host is short of disk and of nothing else, a VM gets a 20 GiB
// boot disk and a Hippius folder for /storage (vm_storage_fallback.go). This
// file holds what the broker keeps about those folders:
//
//   - state_dir/vm-storage.json: one entry per Hippius VM (bucket, folder,
//     token ids, slot 6 seq, the ordered disk size). Its own file, because
//     vms.json decodes with DisallowUnknownFields: an older broker still
//     starts on vms.json, and local VMs never get an entry.
//   - state_dir/hippius-buckets.json: the spaces, the switch (fallback_on,
//     off until an operator turns it on), the day of the last Core post and
//     the balance samples. Not in config.json: a live write there makes every
//     reload 409.
//
// Either file unreadable at start: OPS-ALERT, the gate stays shut, no Hippius
// call is made, every VM counts its ordered disk on its host (an over-count,
// which is safe) and neither file is ever overwritten.
//
// rec.DiskGiB is always the ordered size (spec 2.3, B2): the API compares the
// broker's (vcpus, mem_gib, disk_gib) with the ordered row. hostDiskLocked is
// the one place a Hippius VM counts its boot disk instead.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const (
	vmStorageFile      = "vm-storage.json"
	hippiusBucketsFile = "hippius-buckets.json"
	hippiusMasterFile  = "hippius-master.json"
	hippiusTopupsFile  = "hippius-topups.jsonl"

	vmStorageKindHippius = "hippius"
	vmStorageAttaching   = "attaching"
	vmStorageAttached    = "attached"
	vmStorageDeleting    = "deleting"

	vmStorageRetrySeconds   = 10 * 60   // RetryAt after a failed mint or delivery (4.1), doubling per failure in a row
	vmStorageRetryMax       = 6 * 3600  // ... up to this: a long Hippius outage spends few of the signer's daily calls
	vmStorageTokenMaxLife   = 7 * 86400 // a token lapses at most 7 days out (4.4)
	vmStorageRenewAhead     = 2 * 86400 // renew under now + 2 days ...
	vmStorageRenewSlack     = 43200     // ... or under paid_through + 1 day - 12 h
	vmStorageLowTokenAlert  = 6 * 3600  // a paid VM's token under 6 h: OPS-ALERT (8)
	vmStorageDeleteAlert    = 86400     // a teardown still open after 24 h: OPS-ALERT (8)
	vmStorageMaxHostCalls   = 3         // host create calls per fallback request (2.2)
	vmStorageDeleteDeadline = 30 * time.Second
	vmStorageSignerFresh    = 30 * 60 // a signer status older than this closes the gate
	vmStorageBalanceDays    = 8
	hippiusMasterLife       = 7 * 86400
	hippiusMasterRenewUnder = 2 * 86400
	hippiusMasterAlertUnder = 86400
	hippiusMasterRevokeLag  = 60 // seconds after the switch (the revoke lags about 42 s)
	hippiusMasterCheckFor   = 120 * time.Second
)

var (
	hippiusRegionRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	hippiusSpaceNameRe = regexp.MustCompile(`^cathedral-vm-[a-z0-9-]{2,39}[a-z0-9]$`)
)

// hippiusConfig is the config file's "hippius" block (spec 1.2). Restart
// only (reload.go). It holds no key and no key path: the signing key lives
// with hippius-signer, the master S3 key in state_dir/hippius-master.json.
type hippiusConfig struct {
	APIURL          string  `json:"api_url,omitempty"`
	S3Endpoint      string  `json:"s3_endpoint,omitempty"`
	S3Region        string  `json:"s3_region,omitempty"`
	BootDiskGiB     int     `json:"boot_disk_gib,omitempty"`
	HotkeySS58      string  `json:"hotkey_ss58"`
	SignerSocket    string  `json:"signer_socket,omitempty"`
	CoreChatID      string  `json:"core_chat_id,omitempty"`
	TopupChatID     string  `json:"topup_chat_id,omitempty"`
	TopupMaxUSD     float64 `json:"topup_max_usd,omitempty"`
	BalanceFloorUSD float64 `json:"balance_floor_usd,omitempty"`
}

// withDefaults fills what the block may leave out.
func (h hippiusConfig) withDefaults() hippiusConfig {
	if h.APIURL == "" {
		h.APIURL = hippiusAPIBase
	}
	if h.S3Endpoint == "" {
		h.S3Endpoint = hippiusS3Base
	}
	if h.S3Region == "" {
		h.S3Region = hippiusRegion
	}
	if h.BootDiskGiB == 0 {
		h.BootDiskGiB = 20
	}
	if h.SignerSocket == "" {
		h.SignerSocket = "/run/hippius-signer/sign.sock"
	}
	if h.TopupMaxUSD == 0 {
		h.TopupMaxUSD = 20 // router service.py:25
	}
	if h.BalanceFloorUSD == 0 {
		h.BalanceFloorUSD = 1
	}
	return h
}

func validateHippiusConfig(c config) error {
	if c.Hippius == nil {
		return nil
	}
	if !c.VMsEnabled {
		return errors.New("config: hippius needs vms_enabled")
	}
	h := c.Hippius.withDefaults()
	for _, b := range []string{h.APIURL, h.S3Endpoint} {
		if err := checkHippiusBase(b); err != nil {
			return fmt.Errorf("config: hippius: %w", err)
		}
	}
	switch {
	case !hippiusRegionRe.MatchString(h.S3Region):
		return errors.New("config: hippius: s3_region must be lowercase letters, digits and -")
	case h.BootDiskGiB < vmMinDiskGiB || h.BootDiskGiB > 4096:
		return fmt.Errorf("config: hippius: boot_disk_gib must be %d to 4096", vmMinDiskGiB)
	case !ss58RE.MatchString(h.HotkeySS58):
		return errors.New("config: hippius: hotkey_ss58 must be the signer's public ss58 address")
	case !filepath.IsAbs(h.SignerSocket):
		return errors.New("config: hippius: signer_socket must be an absolute path")
	case h.TopupMaxUSD <= 0 || h.TopupMaxUSD > 1000 || math.IsNaN(h.TopupMaxUSD):
		return errors.New("config: hippius: topup_max_usd must be over 0 and at most 1000")
	case h.BalanceFloorUSD < 0 || h.BalanceFloorUSD > 1000 || math.IsNaN(h.BalanceFloorUSD):
		return errors.New("config: hippius: balance_floor_usd must be 0 to 1000")
	}
	return nil
}

// vmStorage is one Hippius VM's entry in vm-storage.json (spec 1.1). Token
// ids only: a minted secret lives in memory until the host write returns.
type vmStorage struct {
	VM               string `json:"vm"`
	Kind             string `json:"kind"`
	Bucket           string `json:"bucket"`
	Prefix           string `json:"prefix"`
	TokenID          string `json:"token_id,omitempty"`           // the delivered token
	ExpiresAt        int64  `json:"expires_at,omitempty"`         // its expiry
	PendingTokenID   string `json:"pending_token_id,omitempty"`   // minted, not yet delivered
	PendingExpiresAt int64  `json:"pending_expires_at,omitempty"` // its expiry
	PrevTokenID      string `json:"prev_token_id,omitempty"`      // the one before, revoked at the next delivery
	Seq              int64  `json:"seq"`                          // last slot 6 seq used
	Created          int64  `json:"created"`
	OrderedDiskGiB   int    `json:"ordered_disk_gib"`
	State            string `json:"state"`
	RetryAt          int64  `json:"retry_at,omitempty"`
	DeletingSince    int64  `json:"deleting_since,omitempty"` // for the 24 h OPS-ALERT

	// A sandbox's folder (room_storage.go): VM is then the broker room id.
	// Memory only: a sandbox entry is saved in sandbox-storage.json, never
	// in vm-storage.json, so an older broker still reads vm-storage.json.
	Room         bool   `json:"-"`
	Guest        string `json:"-"`
	LocalDiskGiB int    `json:"-"`
	ClientSent   bool   `json:"-"` // the rclone binary is in the room
	NetAdded     bool   `json:"-"` // the broker added the S3 endpoint to the room's network (storage_network)
}

type vmStorageDoc struct {
	Version int          `json:"version"`
	VMs     []*vmStorage `json:"vms"`
}

type hippiusBucket struct {
	Name    string `json:"name"`
	Open    bool   `json:"open"`
	Created int64  `json:"created"`
}

type hippiusBalanceDay struct {
	Day string  `json:"day"`
	USD float64 `json:"usd"`
}

type hippiusBucketsDoc struct {
	Version     int                 `json:"version"`
	FallbackOn  bool                `json:"fallback_on"`
	Buckets     []hippiusBucket     `json:"buckets"`
	PostDay     string              `json:"post_day"`
	BalanceDays []hippiusBalanceDay `json:"balance_days"`
}

// vmStorageState is the broker's Hippius state. Every field is guarded by
// vmStore.mu; the client and its master key have their own lock.
type vmStorageState struct {
	cfg     hippiusConfig
	entries map[string]*vmStorage
	buckets hippiusBucketsDoc
	err     error           // a state file did not read: fenced, never overwritten
	busy    map[string]bool // storageBusy: an ensure or a revoke runs for this VM
	client  *hippiusClient
	// masterErr: hippius-master.json exists but did not read. No mint, no
	// rotation, gate shut: an operator looks before a key is replaced.
	masterErr  error
	masterDead bool // an S3 call answered the master key dead; rotate
	masterPath string

	// Memory only, refreshed by the storage loop.
	signer     hippiusSignerStatus
	signerOK   bool
	signerAt   int64
	balanceUSD float64
	balanceOK  bool
	balanceAt  int64
	sizes      map[string]map[string]int64 // bucket -> folder -> bytes
	sizesAt    map[string]int64
	alertedDay map[string]string       // one alert of a kind per UTC day
	alertedAt  map[string]int64        // the last alert of a kind, for the hourly ones
	retry      map[string]storageRetry // failures in a row of a paid kind of work: "deliver/<vm>", "teardown/<vm>", "master"
	swept      map[string]bool         // deleting VMs whose tokens are all revoked: the teardown lists them no more

	topup *hippiusTopup // the open top-up request, from hippius-topups.jsonl

	// Sandboxes (room_storage.go). roomErr: sandbox-storage.json did not read
	// at start; the sandbox fallback stays shut and the file is never
	// overwritten, VMs are not affected. roomGuests: the guests whose
	// disk-short sandboxes may take the fallback (empty: none). roomFile: the
	// file exists, so every save writes it.
	roomErr    error
	roomGuests []string
	roomOn     bool // the sandbox switch (room_storage.go), apart from FallbackOn
	roomFile   bool
	// roomsSeen: a sandbox folder has existed since start. Read without
	// s.mu, so a room answer of a broker with none never takes the lock.
	roomsSeen atomic.Bool

	// Snapshots (snapshot_store.go, snapshot_restore.go). Atomics let the hot
	// snapshot save and same-hotel fork paths skip s.mu when off.
	snap          *snapshotStoreState
	snapOn        atomic.Bool
	snapRestoreOn atomic.Bool

	post            func(chat, text string) // Core and top-up posts (b.alerts.send)
	saveHook        func(file string) error // tests: fail a save before it writes
	loopEvery       time.Duration
	kick            chan struct{} // a tick now: the switch turned on, so the gate's inputs are read at once
	masterCheck     time.Duration // how long a new master key may take to reach a space; tests shorten it
	masterPollEvery time.Duration
}

// storageRetry backs off one kind of paid Hippius work after failures in a
// row, so a long outage does not spend the signer's shared daily cap on
// retries (spec 3.1) and starve renewals.
type storageRetry struct {
	fails int
	at    int64 // no try before this
}

// backoffLocked notes one more failure of key and answers when to try
// again: 10 min, doubling, at most 6 h. Memory only: a restart starts again
// at 10 min. Caller holds s.mu.
func (st *vmStorageState) backoffLocked(key string, now int64) int64 {
	r := st.retry[key]
	r.at = now + min(int64(vmStorageRetrySeconds)<<min(r.fails, 6), vmStorageRetryMax)
	r.fails++
	st.retry[key] = r
	return r.at
}

// loadStorageAtStart reads both state files and builds the client. It never
// stops the start: a file that does not read fences the fallback (spec 1.1).
// Caller is loadVMs, after vms.json and the pool state.
func (s *vmStore) loadStorageAtStart(cfg *hippiusConfig, post func(chat, text string)) {
	if cfg == nil {
		return
	}
	h := cfg.withDefaults()
	st := &vmStorageState{cfg: h, entries: map[string]*vmStorage{}, busy: map[string]bool{},
		sizes: map[string]map[string]int64{}, sizesAt: map[string]int64{}, alertedDay: map[string]string{},
		alertedAt: map[string]int64{}, retry: map[string]storageRetry{}, swept: map[string]bool{}, kick: make(chan struct{}, 1), post: post, loopEvery: 10 * time.Minute, masterPath: filepath.Join(s.dir, hippiusMasterFile)}
	st.buckets = hippiusBucketsDoc{Version: 1, Buckets: []hippiusBucket{}, BalanceDays: []hippiusBalanceDay{}}
	s.st = st
	fence := func(file string, err error) {
		st.err = fmt.Errorf("%s: %w", file, err)
		s.opsAlert(fmt.Sprintf("VM STORAGE NOT LOADED: %v; the Hippius fallback stays off, no Hippius call is made and every VM counts its ordered disk until the file is fixed and the broker restarts. Local VMs are not affected.", st.err))
	}
	entries, err := readVMStorageDoc(filepath.Join(s.dir, vmStorageFile))
	if err != nil {
		fence(vmStorageFile, err)
		return
	}
	buckets, err := readHippiusBucketsDoc(filepath.Join(s.dir, hippiusBucketsFile))
	if err != nil {
		fence(hippiusBucketsFile, err)
		return
	}
	st.buckets = buckets
	topup, err := readTopups(filepath.Join(s.dir, hippiusTopupsFile))
	if err != nil {
		fence(hippiusTopupsFile, err)
		return
	}
	st.topup = topup
	s.loadRoomStorage()     // sandbox folders: its own file and fence (room_storage.go)
	s.loadSnapshotStore()   // shared snapshot catalog: its own file and fence (snapshot_store.go)
	orphans := 0
	for id, e := range entries {
		st.entries[id] = e
		if rec := s.recs[id]; rec != nil {
			rec.Storage = e
		} else if e.State != vmStorageDeleting {
			e.State, e.DeletingSince = vmStorageDeleting, s.now().Unix()
			orphans++
		}
	}
	if orphans > 0 {
		if err := s.saveStorageLocked(); err != nil {
			log.Printf("vms: %s not saved after %d entries without a VM went to deleting: %v", vmStorageFile, orphans, err)
		}
	}
	s.dropUnclaimedStorageLocked()
	// The signer's cap news goes to the broker's log. In a goroutine: the
	// signer is called from Hippius calls, which never hold s.mu, but the
	// note takes it.
	signer := unixHippiusSigner{path: h.SignerSocket, hotkey: h.HotkeySS58,
		onCap: func(state string, paid, limit int) { go s.storageSignerCapNote(state, paid, limit) }}
	client, err := newHippiusClient(h.APIURL, h.S3Endpoint, h.S3Region, h.HotkeySS58, signer)
	if err != nil { // validateHippiusConfig checked the same
		fence("hippius config", err)
		return
	}
	st.client = client
	if _, err := os.Lstat(st.masterPath); err == nil {
		cred, err := loadHippiusCredential(st.masterPath)
		if err != nil {
			st.masterErr = err
			s.opsAlert(fmt.Sprintf("HIPPIUS MASTER KEY NOT LOADED: %v; the Hippius fallback stays off and no new master key is minted until an operator fixes or removes the file", err))
		} else {
			client.setMaster(&cred)
		}
	}
	log.Printf("vms: Hippius storage: %d entries, %d spaces, fallback %v", len(st.entries), len(st.buckets.Buckets), st.buckets.FallbackOn)
}

func readVMStorageDoc(path string) (map[string]*vmStorage, error) {
	out := map[string]*vmStorage{}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	var doc vmStorageDoc
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil || dec.More() {
		return nil, errors.New("not a version 1 vm-storage document")
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf("version %d", doc.Version)
	}
	for _, e := range doc.VMs {
		if e == nil || !vmIDRE.MatchString(e.VM) || out[e.VM] != nil {
			return nil, errors.New("bad or duplicate vm")
		}
		if err := e.check(); err != nil {
			return nil, fmt.Errorf("%s: %w", e.VM, err)
		}
		out[e.VM] = e
	}
	return out, nil
}

func (e *vmStorage) check() error {
	switch {
	case e.Kind != vmStorageKindHippius:
		return errors.New("kind must be hippius")
	case !hippiusBucketRe.MatchString(e.Bucket):
		return errors.New("bad bucket")
	case e.Prefix != "vm/"+e.VM+"/":
		return errors.New("prefix must be vm/<id>/")
	case e.State != vmStorageAttaching && e.State != vmStorageAttached && e.State != vmStorageDeleting:
		return errors.New("bad state")
	case e.Seq < 0 || e.OrderedDiskGiB < vmMinDiskGiB || e.OrderedDiskGiB > vmMaxDiskGiB:
		return errors.New("bad seq or ordered size")
	}
	for _, id := range []string{e.TokenID, e.PendingTokenID, e.PrevTokenID} {
		if id != "" && !hippiusTokenIDRe.MatchString(id) {
			return errors.New("bad token id")
		}
	}
	return nil
}

func readHippiusBucketsDoc(path string) (hippiusBucketsDoc, error) {
	doc := hippiusBucketsDoc{Version: 1, Buckets: []hippiusBucket{}, BalanceDays: []hippiusBalanceDay{}}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return doc, nil
	}
	if err != nil {
		return doc, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil || dec.More() {
		return doc, errors.New("not a version 1 hippius-buckets document")
	}
	if doc.Version != 1 {
		return doc, fmt.Errorf("version %d", doc.Version)
	}
	seen := map[string]bool{}
	for _, b := range doc.Buckets {
		if !hippiusBucketRe.MatchString(b.Name) || seen[b.Name] {
			return doc, errors.New("bad or duplicate bucket")
		}
		seen[b.Name] = true
	}
	if doc.Buckets == nil {
		doc.Buckets = []hippiusBucket{}
	}
	if doc.BalanceDays == nil {
		doc.BalanceDays = []hippiusBalanceDay{}
	}
	return doc, nil
}

// saveStorageLocked writes vm-storage.json. Never while fenced: a file that
// did not read is never overwritten. Caller holds s.mu.
func (s *vmStore) saveStorageLocked() error {
	st := s.st
	if st == nil || st.err != nil {
		return errors.New("vm storage state is not loaded")
	}
	if st.saveHook != nil {
		if err := st.saveHook(vmStorageFile); err != nil {
			return err
		}
	}
	doc := vmStorageDoc{Version: 1, VMs: []*vmStorage{}}
	rooms := false
	for _, e := range st.entries {
		if e.Room {
			rooms = true
			continue
		}
		doc.VMs = append(doc.VMs, e)
	}
	sort.Slice(doc.VMs, func(i, j int) bool { return doc.VMs[i].VM < doc.VMs[j].VM })
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileDurable(filepath.Join(s.dir, vmStorageFile), raw); err != nil {
		return err
	}
	if rooms || st.roomFile {
		return s.saveRoomStorageLocked()
	}
	return nil
}

// saveBucketsLocked writes hippius-buckets.json. Caller holds s.mu.
func (s *vmStore) saveBucketsLocked() error {
	st := s.st
	if st == nil || st.err != nil {
		return errors.New("vm storage state is not loaded")
	}
	if st.saveHook != nil {
		if err := st.saveHook(hippiusBucketsFile); err != nil {
			return err
		}
	}
	raw, err := json.MarshalIndent(st.buckets, "", "  ")
	if err != nil {
		return err
	}
	return writeFileDurable(filepath.Join(s.dir, hippiusBucketsFile), raw)
}

// hostDiskLocked is what one VM's disk holds on its host: the boot disk for a
// Hippius VM, else the ordered size. With vm-storage.json unreadable no
// record has Storage, so every VM counts its full size. Caller holds s.mu.
func (s *vmStore) hostDiskLocked(r *vmRecord) int {
	if r.Storage != nil && s.st != nil {
		return s.st.cfg.BootDiskGiB
	}
	return r.DiskGiB
}

// pickBucketLocked is the space for a new folder: the pinned one if open,
// else the open one with the fewest folders, ties by name. "" when none is
// open. Caller holds s.mu.
func (s *vmStore) pickBucketLocked(pin string) string {
	st := s.st
	count := map[string]int{}
	for _, e := range st.entries {
		count[e.Bucket]++
	}
	best := ""
	for _, b := range st.buckets.Buckets {
		if !b.Open {
			continue
		}
		if b.Name == pin {
			return pin
		}
		if best == "" || count[b.Name] < count[best] || (count[b.Name] == count[best] && b.Name < best) {
			best = b.Name
		}
	}
	return best
}

// storageGateLocked is spec 2.1 without the request: config set, both state
// files loaded, the switch on, the signer answering and under its cap, the
// master key live, an open space and the balance at or over the floor. It
// answers why not, for the log. Caller holds s.mu.
func (s *vmStore) storageGateLocked() (bool, string) {
	if st := s.st; st != nil && st.err == nil && !st.buckets.FallbackOn {
		return false, "switch off"
	}
	return s.storageHealthLocked()
}

// storageHealthLocked is the gate without the VM switch: config and state
// loaded, master key, signer under its cap, an open space, balance over the
// floor. The sandbox fallback asks this under its own switch
// (room_storage.go roomStorageGateLocked). Caller holds s.mu.
func (s *vmStore) storageHealthLocked() (bool, string) {
	st := s.st
	now := s.now().Unix()
	switch {
	case st == nil:
		return false, "no hippius config"
	case st.err != nil:
		return false, "state not loaded"
	case st.client == nil || st.masterErr != nil:
		return false, "master key file unreadable"
	case !st.signerOK || now-st.signerAt > vmStorageSignerFresh:
		return false, "signer not answering"
	case st.signer.PaidCallsToday >= st.signer.Cap:
		return false, "signer at its daily cap"
	case st.masterDead:
		return false, "master key dead"
	}
	if mk := st.client.masterKey(); mk == nil || mk.ExpiresAt <= now {
		return false, "no live master key"
	}
	if s.pickBucketLocked("") == "" {
		return false, "no open space"
	}
	if !st.balanceOK || st.balanceUSD < st.cfg.BalanceFloorUSD {
		return false, "balance unknown or under the floor"
	}
	return true, ""
}

// storageFallbackLocked is the gate for one request (spec 2.1): the gate,
// an ordered disk over the boot disk, and never a pool: account. Caller
// holds s.mu.
func (s *vmStore) storageFallbackLocked(account string, disk int) bool {
	if s.st == nil || disk <= s.st.cfg.BootDiskGiB || strings.HasPrefix(account, "pool:") {
		return false
	}
	ok, why := s.storageGateLocked()
	if !ok {
		log.Printf("vms: Hippius fallback not taken: %s", why)
	}
	return ok
}

// newStorageEntryLocked attaches a fresh entry to rec (not saved). Caller
// holds s.mu and has passed the gate.
func (s *vmStore) newStorageEntryLocked(rec *vmRecord, ordered int, bucket string) *vmStorage {
	if bucket == "" {
		bucket = s.pickBucketLocked("")
	}
	e := &vmStorage{VM: rec.ID, Kind: vmStorageKindHippius, Bucket: bucket, Prefix: "vm/" + rec.ID + "/",
		Created: s.now().Unix(), OrderedDiskGiB: ordered, State: vmStorageAttaching}
	s.st.entries[rec.ID] = e
	rec.Storage = e
	return e
}

// dropStorageEntryLocked forgets an entry that never reached Hippius (a
// refused create, a failed save). Caller holds s.mu.
func (s *vmStore) dropStorageEntryLocked(id string) {
	if s.st == nil {
		return
	}
	delete(s.st.entries, id)
	if rec := s.recs[id]; rec != nil {
		rec.Storage = nil
	}
}

// markStorageDeletingLocked: the VM is going; its tokens are swept and its
// folder emptied by the teardown (spec 4.5). Saved; a failed save is logged
// and the loop saves again. Caller holds s.mu.
func (s *vmStore) markStorageDeletingLocked(id string) bool {
	if s.st == nil || s.st.err != nil {
		return false
	}
	e := s.st.entries[id]
	if e == nil {
		return false
	}
	if e.State != vmStorageDeleting {
		e.State, e.DeletingSince = vmStorageDeleting, s.now().Unix()
		if err := s.saveStorageLocked(); err != nil {
			log.Printf("vms: %s not saved after marking %s deleting: %v", vmStorageFile, id, err)
		}
	}
	return true
}

// storageView is the label for the console: kind and state only. Bucket,
// prefix and token ids never leave the broker (spec 7).
func storageView(e *vmStorage) map[string]any {
	return map[string]any{"kind": e.Kind, "state": e.State}
}

// utcDay and nyDay name days for the alert and post dedupe.
func utcDay(t time.Time) string { return t.UTC().Format("2006-01-02") }

var nyZone = func() *time.Location {
	if loc, err := time.LoadLocation("America/New_York"); err == nil {
		return loc
	}
	return time.FixedZone("EST", -5*3600)
}()

func nyDay(t time.Time) string { return t.In(nyZone).Format("2006-01-02") }

// alertOncePerDayLocked raises an OPS-ALERT of one kind at most once a UTC
// day. Caller holds s.mu.
func (s *vmStore) alertOncePerDayLocked(kind, msg string) {
	day := utcDay(s.now())
	if s.st.alertedDay[kind] == day {
		return
	}
	s.st.alertedDay[kind] = day
	s.opsAlert(msg)
}

// poolClaimStoragePickLocked is the claim's fallback (spec 4.2): no pool VM
// of the ordered shape, the gate open, and a local VM would not place either
// (full size fails and eviction finds no host). Then a boot-disk pool VM of
// the same vCPU and memory is picked, and its entry (attaching, the ordered
// size) is written at the pick, before the claim's authorize, which does not
// mint. "" when none. Caller holds s.mu.
func (s *vmStore) poolClaimStoragePickLocked(c vmPoolClaim, account string, vcpus, mem, disk int) (id, slot string) {
	if !s.storageFallbackLocked(account, disk) {
		return "", ""
	}
	if _, _, ok := s.placeLocked("", vcpus, mem, disk); ok {
		return "", ""
	}
	if s.poolEvict {
		if host, _, _ := s.poolEvictPickLocked("", vcpus, mem, disk, "", nil); host != "" {
			return "", ""
		}
	}
	// The entry (the ordered size) is saved before the claim line: a claim on
	// record always has it, so a repeat after a crash never hands a 100 GiB
	// order over as a local 20 GiB VM. A crash between the two saves leaves an
	// entry on a ready pool VM, which the next start drops (dropUnclaimedStorageLocked).
	made := ""
	id, slot = s.poolClaimPickThenLocked(c, vcpus, mem, s.st.cfg.BootDiskGiB, func(vm string) bool {
		s.newStorageEntryLocked(s.recs[vm], disk, "")
		if err := s.saveStorageLocked(); err != nil {
			s.dropStorageEntryLocked(vm)
			log.Printf("vms: claim of %s not started: %s not saved: %v", vm, vmStorageFile, err)
			return false
		}
		made = vm
		return true
	})
	if id == "" && made != "" {
		// The claim's own save failed: the VM stays ready, without the entry.
		s.dropStorageEntryLocked(made)
		if err := s.saveStorageLocked(); err != nil {
			log.Printf("vms: %s not saved after the claim of %s did not start: %v; the next start drops the entry", vmStorageFile, made, err)
		}
	}
	return id, slot
}

// dropUnclaimedStorageLocked forgets each attaching entry whose pool VM is
// still ready: the broker stopped between the entry's save and the claim's.
// Nothing reached Hippius for it, since a claim never mints before its 201.
// Run at start, by loadStorageAtStart.
func (s *vmStore) dropUnclaimedStorageLocked() {
	dropped := 0
	for id, e := range s.st.entries {
		if pr := s.poolRecs[id]; pr != nil && pr.State == vmPoolReady && e.State == vmStorageAttaching {
			s.dropStorageEntryLocked(id)
			dropped++
		}
	}
	if dropped == 0 {
		return
	}
	log.Printf("vms: %d storage entries of unclaimed pool VMs dropped", dropped)
	if err := s.saveStorageLocked(); err != nil {
		log.Printf("vms: %s not saved after dropping %d unclaimed entries: %v; the next start drops them again", vmStorageFile, dropped, err)
	}
}
