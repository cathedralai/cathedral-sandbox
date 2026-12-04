// Customer VMs on VM hosts (AB#991). Operator key only; off by default.
//
//	POST   /v1/broker/vms                  {"account", "vcpus", "mem_gib", "disk_gib", "ssh_public_key", optional "host", optional "request_id"}
//	GET    /v1/broker/vms                  every VM, merged with its host's list (each names its create request_id, if any)
//	GET    /v1/broker/vms/{id}             one VM, merged with its host's status
//	POST   /v1/broker/vms/{id}/authorize   {"paid_through": <unix seconds>, "generation": n}
//	POST   /v1/broker/vms/{id}/start       optional {"generation": n}
//	POST   /v1/broker/vms/{id}/stop        {"generation": n}
//	POST   /v1/broker/vms/{id}/reboot      optional {"generation": n}
//	POST   /v1/broker/vms/{id}/rebundle    {"generation", "expect_revision", "op_id", "to"} (stopped VM; vm_rebundle.go)
//	POST   /v1/broker/vms/{id}/rewrap      {"generation", "answer": {...}} (running VM; the answer on stdin; vm_rewrap.go)
//	DELETE /v1/broker/vms/{id}             {"confirm": "<id>"}
//	GET    /v1/broker/vms/{id}/runs/{n}    the closed run n: started_at, stopped_at (vm_history.go)
//
// The broker runs vm-ctl.sh on the VM host over SSH. The host's
// authorized_keys line for the broker key forces `vm-ctl.sh --from-broker`,
// which parses SSH_ORIGINAL_COMMAND, so the broker only sends validated
// tokens (ids, integers, fixed flags) as argv and the customer key on stdin.
// Each host command prints one JSON line.
//
// Credit (polariscomputer#2290 rules 3, 5, 6): the host enforces
// paid_through on its own. The broker keeps the generation of the current
// run. A stopped VM accepts an authorization only for generation+1, a
// running one only for its own; paid_through never goes down within one
// generation (a new run may be funded for less). start needs the
// generation+1 authorization installed on the host first, records
// starting in that generation, and is running once the host confirms; a
// start whose answer was lost may be repeated. stop names its generation,
// so a late Stop of an older run never stops a newer one, and answers the
// host's stopped_at, the settlement evidence. start, stop and reboot pass
// --generation to the host. Nothing here deletes a disk except DELETE with the id
// repeated in the body.
//
// State: state_dir/vms.json, written with writeFileDurable (drains.go). An
// operation records its intent before the host call; a host call that
// timed out or could not connect leaves that intent and answers 502, since a
// timeout is never taken as success or as failure.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	vmsFile    = "vms.json"
	vmsBodyMax = 16 << 10

	// Sane maxima for one VM and one host, whatever a host entry says.
	vmMaxVCPUs   = 64
	vmMaxMemGiB  = 512
	vmMinDiskGiB = 10
	vmMaxDiskGiB = 2048

	vmStateCreating = "creating" // create sent, host answer not confirmed
	vmStateStopped  = "stopped"
	vmStateStarting = "starting" // start sent in a new generation, host answer not confirmed
	vmStateRunning  = "running"

	// Exit codes of vm-ctl.sh the broker maps to 409.
	vmExitStale  = 3 // authorize: older generation or lower paid_through; start/stop/reboot: not the host's generation
	vmExitUnpaid = 4 // start: now >= paid_through
	// Exit 5 is also "no such VM" or "exists" (502 as before); only its host_capacity refusal is a 409.
	vmExitConflict = 5 // create/start: {"error":"host_capacity","resource":...} from the host ledger (AB#999)

	vmHostAnswerMax = 256 << 10
)

// vmHostConfig is one VM host in the config file's vm_hosts.
type vmHostConfig struct {
	ID             string `json:"id"`
	SSHTarget      string `json:"ssh_target"` // user@host
	SSHKeyFile     string `json:"ssh_key_file"`
	KnownHostsFile string `json:"known_hosts_file"`
	PublicIP       string `json:"public_ip"`
	PortMin        int    `json:"port_min"`
	PortMax        int    `json:"port_max"`
	MaxVCPUs       int    `json:"max_vcpus"`
	MaxMemGiB      int    `json:"max_mem_gib"`
	MaxDiskGiB     int    `json:"max_disk_gib"`
	// Sealed is the host's class: only a sealed host may hold a VM. SNPVMRuntime
	// says the host runs VMs as SEV-SNP guests. Both default to false, so a host
	// entry that does not state them takes no VM (AB#999, no unsealed VMs).
	Sealed       bool `json:"sealed"`
	SNPVMRuntime bool `json:"snp_vm_runtime"`
	// SSHControlMaster keeps one ssh connection open to the host and sends each
	// call down it (vm_channel.go). Off by default. SSHControlDir is where its
	// socket lives; "" means a 0700 folder under the temp dir.
	SSHControlMaster bool   `json:"ssh_control_master,omitempty"`
	SSHControlDir    string `json:"ssh_control_dir,omitempty"`
}

// takesVMs is the one gate for a new VM: sealed class and an SNP VM runtime.
func (h vmHostConfig) takesVMs() bool { return h.Sealed && h.SNPVMRuntime }

var (
	vmHostIDRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	vmSSHTargetRE  = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}@[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	vmIDRE         = regexp.MustCompile(`^vm-[0-9a-f]{12}$`)
	vmAccountRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	vmKeyCommentRE = regexp.MustCompile(`^[A-Za-z0-9@._+:=-]{1,100}$`)
	vmRequestIDRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
)

// vmKeyTypes are the SSH public key types a customer may give.
var vmKeyTypes = map[string]bool{
	"ssh-ed25519":                        true,
	"ssh-rsa":                            true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

func validateVMConfig(c config) error {
	if c.VMReservationJournal && !c.VMsEnabled {
		return errors.New("config: vm_reservation_journal needs vms_enabled")
	}
	if c.VMReservationOpenAttest {
		if !c.VMsEnabled {
			return errors.New("config: vm_reservation_open_attest needs vms_enabled")
		}
		if !c.VMReservationJournal {
			return errors.New("config: vm_reservation_open_attest needs vm_reservation_journal")
		}
		if strings.TrimSpace(c.VMReservationOpenAttestReaderRelease) == "" {
			return errors.New("config: vm_reservation_open_attest needs vm_reservation_open_attest_reader_release")
		}
	}
	if c.VMsEnabled {
		if c.StateDir == "" {
			return errors.New("config: vms_enabled needs state_dir (vms.json)")
		}
		if c.OperatorKeySHA256 == "" {
			return errors.New("config: vms_enabled needs operator_key_sha256 (the VM routes are operator only)")
		}
		if len(c.VMHosts) == 0 {
			return errors.New("config: vms_enabled needs at least one vm_hosts entry")
		}
	}
	seen := map[string]bool{}
	for i, h := range c.VMHosts {
		where := fmt.Sprintf("config: vm_hosts[%d]", i)
		if !vmHostIDRE.MatchString(h.ID) {
			return fmt.Errorf("%s: id must match %s", where, vmHostIDRE)
		}
		if seen[h.ID] {
			return fmt.Errorf("%s: duplicate id %q", where, h.ID)
		}
		seen[h.ID] = true
		if !vmSSHTargetRE.MatchString(h.SSHTarget) {
			return fmt.Errorf("%s: ssh_target must be user@host", where)
		}
		if !filepath.IsAbs(h.SSHKeyFile) || !filepath.IsAbs(h.KnownHostsFile) {
			return fmt.Errorf("%s: ssh_key_file and known_hosts_file must be absolute paths", where)
		}
		if h.SSHControlDir != "" && (!filepath.IsAbs(h.SSHControlDir) || len(h.SSHControlDir) > vmChannelDirMax) {
			return fmt.Errorf("%s: ssh_control_dir must be an absolute path of at most %d bytes", where, vmChannelDirMax)
		}
		if net.ParseIP(h.PublicIP) == nil {
			return fmt.Errorf("%s: public_ip must be an IP address", where)
		}
		if h.PortMin < 1024 || h.PortMax > 65535 || h.PortMin > h.PortMax {
			return fmt.Errorf("%s: need 1024 <= port_min <= port_max <= 65535", where)
		}
		if h.MaxVCPUs < 1 || h.MaxVCPUs > 1024 || h.MaxMemGiB < 1 || h.MaxMemGiB > 16384 || h.MaxDiskGiB < vmMinDiskGiB || h.MaxDiskGiB > 1<<20 {
			return fmt.Errorf("%s: max_vcpus, max_mem_gib and max_disk_gib must be positive and sane", where)
		}
	}
	if c.HostProbeSeconds != 0 {
		if !c.VMsEnabled {
			return errors.New("config: host_probe_seconds needs vms_enabled (it reads the vm_hosts)")
		}
		if c.HostProbeSeconds < 10 || c.HostProbeSeconds > 3600 {
			return errors.New("config: host_probe_seconds must be 0 (off) or 10 to 3600")
		}
	}
	if c.VMCapsFromLedger && c.HostProbeSeconds == 0 {
		return errors.New("config: vm_caps_from_ledger needs host_probe_seconds (it reads the host ledger)")
	}
	if c.HostRoomGuard && c.HostProbeSeconds == 0 {
		return errors.New("config: host_room_guard needs host_probe_seconds (it reads the host memory watch)")
	}
	if err := validateHippiusConfig(c); err != nil {
		return err
	}
	return validateVMPoolConfig(c)
}

// vmRecord is one VM in vms.json. Times are unix seconds.
type vmRecord struct {
	ID      string `json:"id"`
	Account string `json:"account"`
	Host    string `json:"host"`
	SSHPort int    `json:"ssh_port"`
	VCPUs   int    `json:"vcpus"`
	MemGiB  int    `json:"mem_gib"`
	DiskGiB int    `json:"disk_gib"`
	// Generation is the run the VM is in (0: never started). start bumps it.
	Generation uint64 `json:"generation"`
	// AuthorizedGeneration and PaidThrough are the last authorization the
	// host accepted.
	AuthorizedGeneration uint64 `json:"authorized_generation"`
	PaidThrough          int64  `json:"paid_through"`
	DesiredState         string `json:"desired_state"`
	CreatedAt            int64  `json:"created_at"`
	StoppedAt            int64  `json:"stopped_at,omitempty"` // the host's effective stop time
	// LegacyStoppedAt: a stopped_at an older broker kept for this run that the
	// host's close record did not match. Kept for audit; the run is disputed.
	LegacyStoppedAt int64 `json:"legacy_stopped_at,omitempty"`
	// Ran: the host confirmed this generation running (start answer or GET
	// reconcile). A run that never ran may be closed at now when the host
	// never held it; one that ran keeps its host stop time only.
	Ran bool `json:"ran,omitempty"`
	// LastError: the last host call whose outcome is unknown (timeout,
	// connection). Cleared by the next confirmed call.
	LastError string `json:"last_error,omitempty"`
	// RequestID is the optional create idempotency key (Idempotency-Key header
	// or request_id body field); RequestHash is the sha256 of the create body
	// it came with. Both are saved with the record, so they survive a restart.
	RequestID   string `json:"request_id,omitempty"`
	RequestHash string `json:"request_hash,omitempty"`
	// Storage is the VM's Hippius folder (vm_storage.go), from vm-storage.json:
	// memory only, so vms.json keeps its shape. nil: local disk.
	Storage *vmStorage `json:"-"`
}

type vmsFileDoc struct {
	Version int        `json:"version"`
	VMs     []vmRecord `json:"vms"`
}

// vmExecutor runs one vm-ctl.sh subcommand on a host. exitCode is the
// remote command's exit status; err is set when the outcome is unknown
// (could not run ssh, ssh failed (255), timeout).
type vmExecutor interface {
	Run(ctx context.Context, h vmHostConfig, stdin []byte, args ...string) (stdout []byte, exitCode int, err error)
}

type vmStore struct {
	mu    sync.Mutex
	dir   string
	hosts map[string]vmHostConfig
	order []string // host ids in config order
	recs  map[string]*vmRecord
	busy  map[string]bool // a host call in flight for this VM
	exec  vmExecutor
	now   func() time.Time

	// Run history (vm_history.go): receipts and tombstones from vm-runs.jsonl,
	// the host's closed answers from vm-history.jsonl. Guarded by mu.
	receipts map[vmRunKey]vmRunLine
	tombs    map[string]vmRunLine
	hist     map[vmRunKey]vmHistoryLine
	pool     map[string]vmPoolVM // vm-pool.jsonl (vm_pool_history.go): pool VMs only
	poolErr  error               // vm-pool.jsonl did not read: pool writes and run answers refused
	alert    func(text string)   // an OPS-ALERT (log and ops chat); nil in a bare store
	// Premade pool (vm_pool_state.go, vm_pool_keeper.go): poolRecs is
	// vm-pool-state.json; poolRecsErr: it did not read at start. poolActive: a
	// prep, renew or retire of this VM runs now; poolFilling: a prep for this
	// vm_pool entry runs now (both memory only). Guarded by mu.
	poolRecs        map[string]*vmPoolRec
	poolRecsErr     error
	poolTargets     []vmPoolTarget                  // vm_pool, read at start
	poolFront       string                          // vm_pool_front, read at start
	poolClaims      bool                            // vm_pool_claims, read at start: the claim route exists
	poolClaimBirth  bool                            // vm_pool_claim_birth, read at start: a claim writes its journal birth
	poolBundleCheck bool                            // vm_pool_bundle_check, read at start (R6)
	poolBundles     func() (vmPoolBundleSet, error) // the allowed bundle set's source (vm_pool_bundles.go)
	poolActive      map[string]bool
	poolFilling     map[int]bool
	// poolPrepAfter: no prep for this vm_pool entry before this unix time (after a failed one).
	poolPrepAfter map[int]int64
	poolPoll      time.Duration // between ready checks; tests shorten it
	poolPolls     int           // ready checks before a prep gives up
	poolSaveHook  func() error  // tests: fail a vm-pool-state.json save before it writes
	// Holds and eviction (vm_pool_evict.go, piece 15b). poolEvict: vm_pool_evict,
	// read at start. poolHolds: the open holds of vm-pool-state.json by request
	// id, empty while poolEvict is off. poolHoldWait: a create waits on this
	// hold now. poolEvictPause: no eviction on this host before this unix time.
	// poolEvictWait: how long a create waits for its victims; tests shorten it.
	// The last three are memory only. Guarded by mu.
	poolEvict      bool
	ledgerMemCap   func(host string) (int, bool) // vm_caps.go; nil: static max_mem_gib only
	poolHolds      map[string]*vmPoolHold
	poolHoldWait   map[string]bool
	poolEvictPause map[string]int64
	poolEvictWait  time.Duration
	// Front breaker (vm_pool_claim_route.go): after the front fails a
	// signature, no claim picks a VM before poolFrontOpenUntil; then one claim
	// at a time is the trial (poolFrontTrial). poolFrontCool: the last
	// cool-down in seconds, 0 when closed. Memory only: a restart closes it.
	// Guarded by mu.
	poolFrontOpenUntil int64
	poolFrontCool      int64
	poolFrontTrial     bool
	// Intents of vm-runs.jsonl: a close is open until its receipt exists, an
	// authorize until its answer (authRes: accepted) or a receipt.
	closeIntents map[vmRunKey]vmRunLine
	closeRefused map[vmRunKey]bool
	authIntents  map[vmRunKey]vmRunLine
	authRes      map[vmRunKey]bool
	authAccepted map[vmRunKey]bool // sticky: an authorize the host accepted stays outstanding until its receipt
	// closeRefusing: the host refused this close, but its refusal line is not
	// on disk yet. Memory only, never reloaded from the journal (refuseCloseLocked).
	closeRefusing map[vmRunKey]bool
	dirty         map[string]bool // journals with an append that may have half happened

	newID      func() string                        // newVMID; a test makes it repeat an id
	resv       *vmResvJournal                       // nil unless vm_reservation_journal is on (vm_reservations_wiring.go)
	rl         resvLive                             // live recovery state of the journal (vm_reservations_recovery.go)
	oa         *resvOpenAttestLive                  // nil unless vm_reservation_open_attest is on (vm_reservations_open_attest.go)
	appendHook func(file string, line []byte) error // tests: fail an append before it writes
	saveHook   func() error                         // tests: fail a vms.json save before it writes

	resolveHook func() // tests: run just before a resolution is appended (vm_reservations_routes.go)

	// Hippius storage (vm_storage.go): nil unless the config has a hippius block.
	st *vmStorageState
}

func (b *broker) loadVMs() error {
	if !b.cfg.VMsEnabled {
		return nil
	}
	s := &vmStore{dir: b.cfg.StateDir, hosts: map[string]vmHostConfig{}, recs: map[string]*vmRecord{}, busy: map[string]bool{}, exec: sshVMExecutor{}, now: time.Now, newID: newVMID}
	for _, h := range b.cfg.VMHosts {
		for _, f := range []string{h.SSHKeyFile, h.KnownHostsFile} {
			if _, err := os.Stat(f); err != nil {
				return fmt.Errorf("vm host %s: %w", h.ID, err)
			}
		}
		s.hosts[h.ID] = h
		s.order = append(s.order, h.ID)
	}
	if trialMode.Load() {
		s.exec = trialVMExecutor{} // no ssh at all, not even a channel warm-up (trial.go)
	} else {
		warmVMChannels(b.cfg.VMHosts) // only hosts with ssh_control_master; in the background
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, vmsFile))
	switch {
	case os.IsNotExist(err):
	case err != nil:
		return fmt.Errorf("%s: %w", vmsFile, err)
	default:
		var doc vmsFileDoc
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&doc); err != nil {
			return fmt.Errorf("%s: %w", vmsFile, err) // never start with VMs forgotten
		}
		for i := range doc.VMs {
			r := doc.VMs[i]
			if !vmIDRE.MatchString(r.ID) || s.recs[r.ID] != nil {
				return fmt.Errorf("%s: bad or duplicate id %q", vmsFile, r.ID)
			}
			if _, ok := s.hosts[r.Host]; !ok {
				// Kept: its disk is still on that host. Calls answer 409.
				log.Printf("vms: %s is on host %q, which is not in vm_hosts; its routes answer 409 until the host is back", r.ID, r.Host)
			}
			s.recs[r.ID] = &r
		}
	}
	s.alert = func(text string) {
		if b.alerts == nil {
			log.Printf("[OPS-ALERT] %s", text)
			return
		}
		b.alerts.send("OPS-ALERT", b.alerts.opsChat, text, nil, nil)
	}
	if err := s.loadRuns(); err != nil {
		return err // never start with run history forgotten
	}
	// The premade pool: a change to vm_pool needs a restart, like vm_hosts.
	s.poolTargets, s.poolFront = append([]vmPoolTarget(nil), b.cfg.VMPool...), b.cfg.VMPoolFront
	s.poolClaims = b.cfg.VMPoolClaims
	s.poolEvict, s.poolEvictWait = b.cfg.VMPoolEvict, vmPoolEvictWait // read by the load just below
	if b.cfg.VMCapsFromLedger {
		s.ledgerMemCap = b.ledgerVMMemGiB
	}
	s.poolClaimBirth = b.cfg.VMPoolClaimBirth
	s.poolBundleCheck, s.poolBundles = b.cfg.VMPoolBundleCheck, vmPoolConfigBundles(b.cfg.VMPoolBundles)
	if b.cfg.VMPoolBundlesFile != "" {
		s.poolBundles = s.vmPoolSignedBundles(b.cfg.VMPoolBundlesFile, pinsFor(&b.cfg))
	}
	s.poolPoll, s.poolPolls = 5*time.Second, 60
	s.loadPoolStateAtStart() // never stops the start (vm_pool_state.go)
	if b.cfg.Hippius != nil {
		// Never stops the start either: an unreadable file fences the fallback (vm_storage.go).
		s.loadStorageAtStart(b.cfg.Hippius, func(chat, text string) {
			if b.alerts == nil {
				log.Printf("[STORAGE] %s", text)
				return
			}
			b.alerts.send("STORAGE", chat, text, nil, nil)
		})
		if s.st.cfg.CoreChatID == "" && b.alerts != nil {
			s.st.cfg.CoreChatID = b.alerts.opsChat
		}
		// No default for topup_chat_id: a top-up request names amounts, so it
		// goes to Fred's own chat or nowhere, never to Core (spec 6).
	}
	if b.cfg.VMReservationJournal {
		// An unreadable journal does not stop the broker: creates answer 503
		// until it is readable again, deletes keep working (vm_reservations_wiring.go).
		j, err := openVMResvJournal(s.dir, resvOptions{})
		if err != nil {
			log.Printf("vms: reservation journal is not readable: %v", err)
		}
		s.resv = j
		s.rl = resvLive{pend: map[string]*resvPending{}, seen: map[string]bool{}, every: 30 * time.Second, kick: make(chan struct{}, 1)}
		if err == nil {
			s.resvRecover() // startup recovery: before replay and the listeners, no host call (vm_reservations_startup.go)
		}
	}
	if b.cfg.VMReservationOpenAttest {
		if s.resv == nil {
			return fmt.Errorf("vm_reservation_open_attest needs a readable reservation journal")
		}
		s.oa = &resvOpenAttestLive{
			readerRelease: strings.TrimSpace(b.cfg.VMReservationOpenAttestReaderRelease),
			lastPass:      map[string]time.Time{},
		}
	}
	b.vms = s
	if s.oa != nil {
		log.Printf("vms: open attest pass writer armed (reader release %q)", s.oa.readerRelease)
	}
	log.Printf("vms: on, %d host(s), %d VM(s) from %s", len(s.hosts), len(s.recs), vmsFile)
	return nil
}

// saveLocked writes vms.json. Caller holds s.mu.
func (s *vmStore) saveLocked() error {
	if s.saveHook != nil {
		if err := s.saveHook(); err != nil {
			return err
		}
	}
	doc := vmsFileDoc{Version: 1, VMs: []vmRecord{}}
	for _, r := range s.recs {
		doc.VMs = append(doc.VMs, *r)
	}
	sort.Slice(doc.VMs, func(i, j int) bool { return doc.VMs[i].ID < doc.VMs[j].ID })
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	return writeFileDurable(filepath.Join(s.dir, vmsFile), raw)
}

// ---------------------------------------------------------------- routing

func (b *broker) handleVMs(w http.ResponseWriter, r *http.Request, rest string) {
	if b.vms == nil {
		// Same answer as any route the broker does not have.
		writeErr(w, 404, "route_not_found", "central booking does not route "+r.Method+" "+r.URL.Path)
		return
	}
	if !b.isOperator(r) {
		writeErr(w, 401, "unauthorized", "operator key required")
		return
	}
	if rest == "" {
		switch r.Method {
		case "GET":
			b.listVMs(w, r)
		case "POST":
			b.createVM(w, r)
		default:
			writeErr(w, 405, "method_not_allowed", "GET or POST")
		}
		return
	}
	// Only with vm_pool_claims on; off, /claim answers as today (no such VM).
	if rest == "/claim" && b.vms.poolClaims {
		if r.Method != "POST" {
			writeErr(w, 405, "method_not_allowed", "POST")
			return
		}
		b.claimVM(w, r)
		return
	}
	if rest == "/admission" {
		if r.Method != "GET" {
			writeErr(w, 405, "method_not_allowed", "GET")
			return
		}
		b.vmAdmission(w, r)
		return
	}
	id, action, _ := strings.Cut(strings.TrimPrefix(rest, "/"), "/")
	if !vmIDRE.MatchString(id) {
		writeErr(w, 404, "vm_not_found", "no such VM")
		return
	}
	if gen, ok := strings.CutPrefix(action, "runs/"); ok && r.Method == "GET" && !strings.Contains(gen, "/") {
		b.getVMRun(w, r, id, gen)
		return
	}
	if strings.Contains(action, "/") {
		writeErr(w, 404, "vm_not_found", "no such VM")
		return
	}
	// Pool VMs change only through the keeper and the claim (r5 4.0), which call
	// the handlers in process and never pass here. Reads stay open.
	if r.Method != "GET" {
		b.vms.mu.Lock()
		fenced := b.vms.poolFencedLocked(id)
		b.vms.mu.Unlock()
		if fenced {
			writeErr(w, 409, "vm_in_pool", "a pool VM leaves the pool only by a claim or a retire; the operator routes do not change it")
			return
		}
	}
	switch {
	case action == "" && r.Method == "GET":
		b.getVM(w, r, id)
	case action == "" && r.Method == "DELETE":
		b.deleteVM(w, r, id)
	case action == "authorize" && r.Method == "POST":
		b.authorizeVM(w, r, id)
	case action == "start" && r.Method == "POST":
		b.startVM(w, r, id)
	case action == "stop" && r.Method == "POST":
		b.stopVM(w, r, id)
	case action == "reboot" && r.Method == "POST":
		b.rebootVM(w, r, id)
	case action == "rebundle" && r.Method == "POST":
		b.rebundleVM(w, r, id)
	case action == "rewrap" && r.Method == "POST":
		b.rewrapVM(w, r, id)
	default:
		writeErr(w, 404, "route_not_found", "no such VM route")
	}
}

// readVMBody decodes a JSON body strictly. An empty body is {} when
// optional.
func readVMBody(w http.ResponseWriter, r *http.Request, v any, optional bool) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, vmsBodyMax))
	if err != nil {
		writeErr(w, 413, "body_too_large", "body too large")
		return false
	}
	if optional && len(bytes.TrimSpace(raw)) == 0 {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.More() {
		writeErr(w, 400, "invalid_json", "body must be one JSON object with only the known fields")
		return false
	}
	return true
}

// ---------------------------------------------------------------- host calls

// vmCallErr is a host call that did not succeed.
type vmCallErr struct {
	status  int
	code    string
	msg     string
	unknown bool // the outcome on the host is unknown (timeout, connection)
}

func (e *vmCallErr) write(w http.ResponseWriter) { writeErr(w, e.status, e.code, e.msg) }

// call runs one subcommand and decodes its JSON line. Never puts stderr or
// the host's output in an error the client sees.
func (s *vmStore) call(ctx context.Context, h vmHostConfig, timeout time.Duration, stdin []byte, args ...string) (map[string]any, *vmCallErr) {
	doc, _, cerr := s.callOut(ctx, h, timeout, stdin, args...)
	return doc, cerr
}

// callOut is call that also answers the host's raw output, for a caller that
// must tell one refusal from another (hostCancel). The output never reaches a
// client.
func (s *vmStore) callOut(ctx context.Context, h vmHostConfig, timeout time.Duration, stdin []byte, args ...string) (map[string]any, []byte, *vmCallErr) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, code, err := s.exec.Run(ctx, h, stdin, args...)
	if err != nil {
		log.Printf("vms: host %s: %s: %v", h.ID, args[0], err)
		return nil, out, &vmCallErr{502, "vm_host_unreachable", "the VM host did not answer; the outcome is unknown", true}
	}
	switch code {
	case 0:
	case vmExitStale:
		if c := vmRefusalCode(out); c != "" { // history_open, history_unknown
			return nil, out, &vmCallErr{409, c, "the host has no closed history for this run (" + c + ")", false}
		}
		return nil, out, &vmCallErr{409, "stale_authorization", "the host holds a newer generation or a later paid_through", false}
	case vmExitUnpaid:
		return nil, out, &vmCallErr{409, "not_paid", "the host has no paid_through after now for this VM", false}
	case vmExitConflict:
		if res, ok := vmCapacityRefusal(out); ok {
			msg := "the VM host has no room for this VM"
			if res != "" {
				msg += " (" + res + ")"
			}
			return nil, out, &vmCallErr{409, "no_vm_capacity", msg, false}
		}
		log.Printf("vms: host %s: %s: exit %d", h.ID, args[0], code)
		return nil, out, &vmCallErr{502, "vm_host_refused", fmt.Sprintf("the VM host refused %s (exit %d)", args[0], code), false}
	default:
		log.Printf("vms: host %s: %s: exit %d", h.ID, args[0], code)
		return nil, out, &vmCallErr{502, "vm_host_refused", fmt.Sprintf("the VM host refused %s (exit %d)", args[0], code), false}
	}
	doc, cerr := vmHostDoc(h, args[0], out)
	return doc, out, cerr
}

// vmHostDoc decodes the JSON line of a host answer that exited 0.
func vmHostDoc(h vmHostConfig, verb string, out []byte) (map[string]any, *vmCallErr) {
	var doc map[string]any
	line := bytes.TrimSpace(out)
	if i := bytes.LastIndexByte(line, '\n'); i >= 0 {
		line = line[i+1:]
	}
	if err := json.Unmarshal(line, &doc); err != nil || doc == nil {
		log.Printf("vms: host %s: %s: answer is not one JSON object", h.ID, verb)
		return nil, &vmCallErr{502, "vm_host_bad_answer", "the VM host's answer is not one JSON object", true}
	}
	return doc, nil
}

// vmCapacityResources are the host ledger's resource names (room-kit/vm/vm_capacity.py
// RESOURCES). Only these reach the client, in the 409 message.
var vmCapacityResources = map[string]bool{
	"memory": true, "disk": true, "asid": true, "asid_unaccounted": true, "vcpu": true,
	"kit_unaccounted": true, "vm_unaccounted": true, "custom_guest_host": true,
}

// vmCapacityRefusal reads a host exit 5: ok when it is the ledger's
// host_capacity refusal, with its resource when that is a known name.
func vmCapacityRefusal(out []byte) (resource string, ok bool) {
	line := bytes.TrimSpace(out)
	if i := bytes.LastIndexByte(line, '\n'); i >= 0 {
		line = line[i+1:]
	}
	var doc struct {
		Error    string `json:"error"`
		Resource string `json:"resource"`
	}
	if json.Unmarshal(line, &doc) != nil || doc.Error != "host_capacity" {
		return "", false
	}
	if !vmCapacityResources[doc.Resource] {
		return "", true
	}
	return doc.Resource, true
}

// vmCapacityResourceOf is the ledger resource of a host's no_vm_capacity
// refusal (call builds the message from vmCapacityRefusal), or "".
func vmCapacityResourceOf(e *vmCallErr) string {
	if e == nil || e.code != "no_vm_capacity" {
		return ""
	}
	for res := range vmCapacityResources {
		if strings.HasSuffix(e.msg, " ("+res+")") {
			return res
		}
	}
	return ""
}

// sshVMExecutor runs `ssh ... <target> <args...>`. The host's forced
// command takes SSH_ORIGINAL_COMMAND, the args joined by spaces, so every
// arg is a validated token without spaces or shell characters.
type sshVMExecutor struct{}

func (sshVMExecutor) Run(ctx context.Context, h vmHostConfig, stdin []byte, args ...string) ([]byte, int, error) {
	for _, a := range args {
		if !vmArgRE.MatchString(a) {
			return nil, 0, fmt.Errorf("refused arg %q", a)
		}
	}
	argv, mux := vmSSHBase(h)
	if mux {
		release, err := vmChannelAcquire(ctx, h)
		if err != nil {
			return nil, 0, err
		}
		defer release()
	}
	argv = append(argv, "-T", "--", h.SSHTarget)
	argv = append(argv, args...)
	cmd := exec.CommandContext(ctx, "ssh", argv...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr limitedBuffer
	stdout.max, stderr.max = vmHostAnswerMax, 4<<10
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	// A host answer that arrived wins over a deadline that passed afterwards:
	// a known refusal (exit 3, 4) must roll back, not read as "unknown".
	if err == nil {
		return stdout.Bytes(), 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.Exited() {
		if code := ee.ExitCode(); code != 255 { // 255: ssh itself failed
			return stdout.Bytes(), code, nil
		}
	}
	if mux {
		vmChannelReset(h) // a master that failed a call may be dead: the next call opens a fresh one
	}
	if ctx.Err() != nil {
		return nil, 0, ctx.Err()
	}
	if ee != nil {
		return nil, 0, fmt.Errorf("ssh exit %d: %s", ee.ExitCode(), strings.TrimSpace(stderr.String()))
	}
	return nil, 0, err
}

// vmArgRE: what may go on the remote command line.
var vmArgRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$|^--[a-z][a-z-]{0,31}$`)

// limitedBuffer keeps the first max bytes and drops the rest.
type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.Len(); room > 0 {
		if len(p) > room {
			l.Buffer.Write(p[:room])
		} else {
			l.Buffer.Write(p)
		}
	}
	return len(p), nil
}

// ---------------------------------------------------------------- validation

// normalizeSSHKey checks a customer public key: one line, an allowed type,
// a blob whose own type matches, an optional plain comment. It answers the
// key rebuilt from its parts, so nothing else reaches the host.
func normalizeSSHKey(k string) (string, error) {
	k = strings.TrimSpace(k)
	if k == "" || len(k) > 8192 {
		return "", errors.New("ssh_public_key must be one key line up to 8 KiB")
	}
	for _, c := range k {
		if c < 0x20 || c > 0x7e {
			return "", errors.New("ssh_public_key must be one printable ASCII line")
		}
	}
	parts := strings.Fields(k)
	if len(parts) < 2 || len(parts) > 3 {
		return "", errors.New("ssh_public_key must be \"<type> <base64> [comment]\"")
	}
	typ, b64 := parts[0], parts[1]
	if !vmKeyTypes[typ] {
		return "", errors.New("ssh_public_key type must be ssh-ed25519, ecdsa-sha2-*, sk-*, or ssh-rsa")
	}
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(blob) < 4 {
		return "", errors.New("ssh_public_key blob is not base64")
	}
	n := binary.BigEndian.Uint32(blob[:4])
	if uint64(n) > uint64(len(blob)-4) || string(blob[4:4+n]) != typ {
		return "", errors.New("ssh_public_key blob does not match its type")
	}
	if typ == "ssh-ed25519" && len(blob) != 4+11+4+32 {
		return "", errors.New("ssh_public_key is not a valid ed25519 key")
	}
	if typ == "ssh-rsa" && len(blob) < 256 { // well under 2048 bits
		return "", errors.New("ssh_public_key RSA key is too short")
	}
	out := typ + " " + b64
	if len(parts) == 3 {
		if !vmKeyCommentRE.MatchString(parts[2]) {
			return "", errors.New("ssh_public_key comment may hold only letters, digits and @._+:=-")
		}
		out += " " + parts[2]
	}
	return out, nil
}

func newVMID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "vm-" + hex.EncodeToString(b[:])
}

// ---------------------------------------------------------------- views

func (s *vmStore) view(r *vmRecord) map[string]any {
	v := map[string]any{
		"id": r.ID, "account": r.Account, "host": r.Host, "ssh_port": r.SSHPort,
		"vcpus": r.VCPUs, "mem_gib": r.MemGiB, "disk_gib": r.DiskGiB,
		"generation": r.Generation, "authorized_generation": r.AuthorizedGeneration,
		"paid_through": r.PaidThrough, "desired_state": r.DesiredState,
		"created_at": r.CreatedAt, "stopped_at": r.StoppedAt,
	}
	if h, ok := s.hosts[r.Host]; ok {
		v["public_ip"] = h.PublicIP
	}
	if r.LastError != "" {
		v["last_error"] = r.LastError
	}
	// The create's Idempotency-Key, so the API can tell exactly which of its
	// creates a listed VM answers (polariscomputer #2345). The broker does not
	// check where it came from; the API sends only its derived vmc- id.
	if r.RequestID != "" {
		v["request_id"] = r.RequestID
	}
	if st := s.resvCreateState(r); st != "" { // only with the journal on
		v["state"] = st
	}
	if r.Storage != nil {
		v["storage"] = storageView(r.Storage) // kind and state only (storage spec 7)
	}
	return v
}

func (b *broker) listVMs(w http.ResponseWriter, r *http.Request) {
	s := b.vms
	s.mu.Lock()
	out := []map[string]any{}
	used := map[string]bool{}
	for _, rec := range s.recs {
		out = append(out, s.view(rec))
		used[rec.Host] = true
	}
	s.mu.Unlock()
	s.resvAddReservedAt(out...) // journal on only
	sort.Slice(out, func(i, j int) bool { return out[i]["id"].(string) < out[j]["id"].(string) })

	// One list per host with VMs, in parallel.
	type hostList struct {
		byName map[string]any
		err    string
	}
	lists := map[string]*hostList{}
	var wg sync.WaitGroup
	var lmu sync.Mutex
	for id := range used {
		h, ok := s.hosts[id]
		if !ok {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			hl := &hostList{byName: map[string]any{}}
			doc, cerr := s.call(r.Context(), h, 15*time.Second, nil, "list")
			if cerr != nil {
				hl.err = cerr.code
			} else if vms, ok := doc["vms"].([]any); ok {
				for _, x := range vms {
					if m, ok := x.(map[string]any); ok {
						if name, ok := m["name"].(string); ok {
							hl.byName[name] = m
						}
					}
				}
			}
			lmu.Lock()
			lists[h.ID] = hl
			lmu.Unlock()
		}()
	}
	wg.Wait()
	for _, v := range out {
		hl := lists[v["host"].(string)]
		switch {
		case hl == nil:
			v["host_status_error"] = "vm_host_not_configured"
		case hl.err != "":
			v["host_status_error"] = hl.err
		case hl.byName[v["id"].(string)] != nil:
			v["host_status"] = hl.byName[v["id"].(string)]
		default:
			v["host_status_error"] = "not_on_host"
		}
	}
	writeJSON(w, 200, map[string]any{"vms": out})
}

func (b *broker) getVM(w http.ResponseWriter, r *http.Request, id string) {
	s := b.vms
	s.reconcileRuns(r.Context(), id) // receipts and history still pending (B1, B2)
	s.mu.Lock()
	rec := s.recs[id]
	if rec == nil {
		s.mu.Unlock()
		writeErr(w, 404, "vm_not_found", "no such VM")
		return
	}
	v := s.view(rec)
	h, ok := s.hosts[rec.Host]
	s.mu.Unlock()
	if !ok {
		v["host_status_error"] = "vm_host_not_configured"
	} else if doc, cerr := s.call(r.Context(), h, 15*time.Second, nil, "status", id); cerr != nil {
		v["host_status_error"] = cerr.code
	} else {
		v["host_status"] = doc
		if s.reconcileStarting(id, doc) {
			s.mu.Lock()
			v2 := s.view(rec)
			s.mu.Unlock()
			v2["host_status"] = doc
			v = v2
		}
	}
	s.resvAddReservedAt(v) // journal on only
	writeJSON(w, 200, v)
}

// reconcileStarting moves a VM whose start answer was lost from starting
// to running once the host's status says it runs in that generation.
//
// It moves it to stopped when the host is stopped (or only created) and
// its generation is another one or closed: that run never runs again. The
// generation stays consumed and stopped_at stays unset, so a Stop of it
// still asks the host for a receipt.
func (s *vmStore) reconcileStarting(id string, doc map[string]any) bool {
	gen, ok := doc["generation"].(float64)
	state, _ := doc["state"].(string)
	closed, _ := doc["closed"].(bool)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := s.recs[id]
	if rec == nil || s.busy[id] || rec.DesiredState != vmStateStarting {
		return false
	}
	same := float64(rec.Generation) == gen
	switch {
	case state == vmStateRunning && same:
		rec.DesiredState, rec.LastError, rec.Ran = vmStateRunning, "", true
	case (state == vmStateStopped || state == "created") && (!same || closed):
		rec.DesiredState = vmStateStopped
	default:
		return false
	}
	if err := s.saveLocked(); err != nil {
		log.Printf("vms: %s not saved after reconciling %s to %s: %v", vmsFile, id, rec.DesiredState, err)
	}
	return true
}

// ---------------------------------------------------------------- create

func (b *broker) createVM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Account      string `json:"account"`
		VCPUs        int    `json:"vcpus"`
		MemGiB       int    `json:"mem_gib"`
		DiskGiB      int    `json:"disk_gib"`
		SSHPublicKey string `json:"ssh_public_key"`
		Host         string `json:"host"`
		RequestID    string `json:"request_id"`
	}
	if !readVMBody(w, r, &req, false) {
		return
	}
	// Optional idempotency key: the Idempotency-Key header (as the compat
	// create takes it, compat.go compatIdemLimit) and/or request_id. Both must
	// agree when both are sent.
	reqID := req.RequestID
	if h := r.Header.Get("Idempotency-Key"); h != "" {
		if reqID != "" && reqID != h {
			writeErr(w, 400, "invalid_request_id", "Idempotency-Key and request_id differ")
			return
		}
		reqID = h
	}
	if reqID != "" && !vmRequestIDRE.MatchString(reqID) {
		writeErr(w, 400, "invalid_request_id", "request id must be 1 to 128 of letters, digits and _.:-")
		return
	}
	if !vmAccountRE.MatchString(req.Account) {
		writeErr(w, 400, "invalid_account", "account must be 1 to 128 of letters, digits and _.:-")
		return
	}
	if req.VCPUs < 1 || req.VCPUs > vmMaxVCPUs || req.MemGiB < 1 || req.MemGiB > vmMaxMemGiB || req.DiskGiB < vmMinDiskGiB || req.DiskGiB > vmMaxDiskGiB {
		writeErr(w, 400, "invalid_size", fmt.Sprintf("need vcpus 1-%d, mem_gib 1-%d, disk_gib %d-%d", vmMaxVCPUs, vmMaxMemGiB, vmMinDiskGiB, vmMaxDiskGiB))
		return
	}
	key, err := normalizeSSHKey(req.SSHPublicKey)
	if err != nil {
		writeErr(w, 400, "invalid_ssh_public_key", err.Error())
		return
	}
	s := b.vms
	if req.Host != "" {
		if _, ok := s.hosts[req.Host]; !ok {
			writeErr(w, 400, "unknown_vm_host", "no such VM host")
			return
		}
	}

	// No unsealed VMs, ever (AB#999): refuse unless some candidate host is
	// sealed and has the SNP VM runtime. placeLocked skips the others.
	eligible := false
	for _, id := range s.order {
		if (req.Host == "" || id == req.Host) && s.hosts[id].takesVMs() {
			eligible = true
		}
	}
	if !eligible {
		writeErr(w, 409, "vm_runtime_not_sealed", "VM create refused: the host is not sealed or has no SEV-SNP VM runtime (AB#999)")
		return
	}

	reqHash := ""
	if reqID != "" {
		sum := sha256.Sum256([]byte(strings.Join([]string{req.Account, strconv.Itoa(req.VCPUs), strconv.Itoa(req.MemGiB),
			strconv.Itoa(req.DiskGiB), key, req.Host}, "\x00")))
		reqHash = hex.EncodeToString(sum[:])
	}

	// replay answers a create whose request id was used before and reports
	// whether it did. Caller holds s.mu.
	replay := func() bool {
		if reqID == "" {
			return false
		}
		for _, old := range s.recs {
			if old.RequestID != reqID {
				continue
			}
			if old.RequestHash != reqHash {
				writeErr(w, 409, "idempotency_key_reused", "this request id was used for a different create")
				return true
			}
			// busy is shared with start, stop, authorize, reboot and delete, so
			// only a VM still in creating means this create is in flight; any
			// other busy VM was already created and the replay returns it.
			if old.DesiredState == vmStateCreating && s.busy[old.ID] {
				writeErr(w, 409, "vm_busy", "the create for this request id is still in flight")
				return true
			}
			switch s.resvCreateState(old) { // journal on: a creating record nobody is working on is held
			case "refused_pending":
				writeErr(w, 409, "vm_create_refused_pending", "the host refused this create and the broker is still recording it; delete the VM or retry shortly")
				return true
			case "unresolved":
				writeErr(w, 409, "vm_create_unresolved", "the outcome of this create is not known; delete the VM to clear it")
				return true
			}
			writeJSON(w, 200, s.view(old)) // a replay: the same VM, no second host call, no second hold
			return true
		}
		// A claim cut short between its journal birth and vms.json: the record still names the
		// pool, so the scan above finds no owner. A create here would birth a second VM for the
		// request id (PR 885 L1). The claim's repeat finishes the hand-over.
		for id, pr := range s.poolRecs {
			if pr.Claim != nil && pr.Claim.RequestID == reqID {
				if pending, _ := s.poolHandOverPendingLocked(id); pending {
					writeErr(w, 409, "request_id_in_use", "a claim holds this request id; repeat the claim to get it")
					return true
				}
			}
		}
		return false
	}
	s.mu.Lock()
	if replay() {
		s.mu.Unlock()
		return
	}
	if s.resv != nil {
		// A replay appends nothing, so it is answered above whatever the journal
		// state. A new create needs the journal; ask it without s.mu, then look
		// again for the request id, which another create may have taken meanwhile.
		s.mu.Unlock()
		status, code, msg := s.resvCreateGate()
		s.mu.Lock()
		if status != 0 {
			s.mu.Unlock()
			writeErr(w, status, code, msg)
			return
		}
		if replay() {
			s.mu.Unlock()
			return
		}
	}
	// The create: at most vmStorageMaxHostCalls host calls (storage spec 2.2).
	// (B) A host ledger that refuses on disk alone is skipped and the VM is
	// placed again, at full size first. (A) When no host takes the full size,
	// even after eviction, and the same VM fits at the boot disk, disk was the
	// only short resource: with the gate open (2.1) the VM gets the boot disk
	// and a Hippius folder. The record keeps the ordered size (2.3). With the
	// gate shut every answer is today's.
	q := vmCreateReq{account: req.Account, vcpus: req.VCPUs, mem: req.MemGiB, disk: req.DiskGiB, key: key, host: req.Host, reqID: reqID, reqHash: reqHash}
	skipFull, skipBoot := map[string]bool{}, map[string]bool{}
	storage := false
	var lastRefusal *vmCallErr
	for calls := 0; ; {
		var h vmHostConfig
		var port int
		var ok, held bool
		if !storage {
			h, port, ok = s.placeForLocked(req.Host, req.VCPUs, req.MemGiB, req.DiskGiB, "", skipFull)
			if !ok && calls == 0 && s.poolEvict && reqID != "" && !strings.HasPrefix(req.Account, "pool:") {
				// Evict ready pool VMs for room; never for a pool: account. It may release
				// s.mu meanwhile; then a create with this request id may have been
				// recorded, and that is the answer.
				var unlocked bool
				var refuse *vmCallErr
				h, port, held, unlocked, refuse = b.vmPoolPlaceUnderHoldLocked(r.Context(), reqID, reqHash, req.Account, req.Host, req.VCPUs, req.MemGiB, req.DiskGiB)
				if unlocked && replay() {
					s.mu.Unlock()
					return
				}
				if refuse != nil {
					s.mu.Unlock()
					refuse.write(w)
					return
				}
				ok = held
			}
			// Never while this request holds pool VMs for eviction: their room is
			// coming, so the wait running out answers 409 as before, not Hippius.
			if !ok && s.poolHolds[reqID] == nil && s.storageFallbackLocked(req.Account, req.DiskGiB) {
				if _, _, fits := s.placeForLocked(req.Host, req.VCPUs, req.MemGiB, s.st.cfg.BootDiskGiB, "", skipBoot); fits {
					storage = true
				}
			}
		}
		if storage {
			h, port, ok = s.placeForLocked(req.Host, req.VCPUs, req.MemGiB, s.st.cfg.BootDiskGiB, "", skipBoot)
		}
		if !ok {
			s.mu.Unlock()
			if lastRefusal != nil {
				lastRefusal.write(w) // the host ledger's own refusal, as today
				return
			}
			writeErr(w, 409, "no_vm_capacity", "no VM host has the capacity and a free SSH port")
			return
		}
		calls++
		refused := b.createAttempt(w, r, q, h, port, held, storage)
		if refused == nil {
			s.mu.Unlock()
			return // answered
		}
		// The ledger refused on disk alone; record and entry are gone. Another
		// host only while the fallback could still apply.
		if calls >= vmStorageMaxHostCalls || !s.storageFallbackLocked(req.Account, req.DiskGiB) {
			s.mu.Unlock()
			refused.write(w)
			return
		}
		lastRefusal = refused
		if storage {
			skipBoot[h.ID] = true
		} else {
			skipFull[h.ID] = true
		}
	}
}

// vmCreateReq is one checked create request.
type vmCreateReq struct {
	account                   string
	vcpus, mem, disk          int // disk: the ordered size
	key, host, reqID, reqHash string
}

// createAttempt records and creates one VM on h. storage: the VM gets the
// boot disk on the host and a Hippius folder; rec.DiskGiB stays the ordered
// size (spec 2.3). Called with s.mu held, returns with s.mu held. It answers
// the request, except when the host ledger refused on disk alone and its
// refusal is on the journal: then the record and the entry are gone and the
// refusal is returned for the caller to answer or to try another host.
func (b *broker) createAttempt(w http.ResponseWriter, r *http.Request, q vmCreateReq, h vmHostConfig, port int, held, storage bool) *vmCallErr {
	s := b.vms
	id := s.newID()
	for s.recs[id] != nil || s.idUsedLocked(id) { // never an id a receipt or tombstone names (B4)
		id = s.newID()
	}
	if s.resv != nil {
		s.rl.seen[id] = true // from here on the journal may name it (idUsedLocked)
	}
	rec := &vmRecord{ID: id, Account: q.account, Host: h.ID, SSHPort: port, VCPUs: q.vcpus, MemGiB: q.mem, DiskGiB: q.disk,
		DesiredState: vmStateCreating, CreatedAt: s.now().Unix(), RequestID: q.reqID, RequestHash: q.reqHash}
	hostDisk := q.disk
	if storage {
		// The entry is on rec before rec counts on its host, and saved before
		// vms.json: the count and the place agree, and a restart finds both.
		s.newStorageEntryLocked(rec, q.disk, "")
		hostDisk = s.st.cfg.BootDiskGiB
		if err := s.saveStorageLocked(); err != nil {
			s.dropStorageEntryLocked(id)
			rec.Storage = nil
			log.Printf("vms: %s not saved: %v", vmStorageFile, err)
			writeErr(w, 500, "state_not_saved", "the VM could not be recorded; nothing was sent to the host")
			return nil
		}
	}
	s.recs[id] = rec // holds the port and the capacity while the host works
	if err := s.saveLocked(); err != nil {
		delete(s.recs, id)
		if storage {
			s.dropStorageEntryLocked(id)
			rec.Storage = nil
			_ = s.saveStorageLocked()
		}
		log.Printf("vms: %s not saved: %v", vmsFile, err)
		writeErr(w, 500, "state_not_saved", "the VM could not be recorded; nothing was sent to the host")
		return nil
	}
	if s.poolEvict && q.reqID != "" && s.poolHolds[q.reqID] != nil {
		// The record holds the room now, so the hold goes. A save that fails
		// leaves it on disk, where the next start drops it (a record holds its
		// request id) and the keeper's next save writes it out.
		delete(s.poolHolds, q.reqID)
		if err := s.savePoolStateLocked(); err != nil {
			log.Printf("vms: %s not saved after create %s took its hold: %v", vmPoolStateFile, id, err)
		}
	}
	s.busy[id] = true
	createdAt := rec.CreatedAt
	s.mu.Unlock()

	// The birth is durable before the host is asked (record saved, then the
	// reserved line, then the host call). Outside s.mu: the journal does file I/O.
	// The birth carries the ordered size, as the record does.
	if err := s.resvAppendReserved(id, q.account, h.ID, q.vcpus, q.mem, q.disk, createdAt, q.reqID); err != nil {
		defer s.resvKick()
		observed := s.now().Unix()
		s.mu.Lock()
		delete(s.busy, id)
		delete(s.recs, id)
		if serr := s.saveLocked(); serr != nil {
			// vms.json still holds the record; memory must say the same, or a
			// restart would bring back a VM the host never saw. The entry stays with it.
			s.recs[id] = rec
			s.rl.pend[id] = &resvPending{kind: "abort", account: q.account, at: observed, createdAt: createdAt, keepRecord: true}
			log.Printf("vms: %s not saved after the journal refused the create of %s: %v", vmsFile, id, serr)
			writeErr(w, 500, "state_not_saved", "the VM was not sent to the host and the broker could not clear its record; delete it to clear the record, and repeat the delete if it fails")
			return nil
		}
		if storage {
			s.dropStorageEntryLocked(id)
			rec.Storage = nil
			_ = s.saveStorageLocked()
		}
		s.rl.pend[id] = &resvPending{kind: "abort", account: q.account, at: observed, createdAt: createdAt}
		log.Printf("vms: reserved line for %s not written: %v", id, err)
		writeErr(w, 503, "reservation_journal_unavailable", "the VM was not created")
		return nil
	}

	doc, cerr := s.call(r.Context(), h, 3*time.Minute, []byte(q.key+"\n"), "create", id,
		"--vcpus", strconv.Itoa(q.vcpus), "--mem-gib", strconv.Itoa(q.mem),
		"--disk-gib", strconv.Itoa(hostDisk), "--ssh-port", strconv.Itoa(port))
	// With the journal on, the host's refusal is released and an unknown outcome
	// is raised as an issue; a line that cannot be written is queued (queue).
	var queue *resvPending
	if s.resv != nil && cerr != nil {
		observed := s.now().Unix()
		if !cerr.unknown {
			if s.resvAppendCreateRefused(id, q.account, observed) != nil {
				queue = &resvPending{kind: "refused", account: q.account, at: observed}
			}
		} else if s.resvRaiseUnknownCreate(id, q.account, createdAt, q.reqID) != nil {
			queue = &resvPending{kind: "unknown", account: q.account, at: observed, createdAt: createdAt, requestID: q.reqID}
		}
	}

	defer s.resvKick()
	s.mu.Lock()
	delete(s.busy, id)
	if held && cerr != nil && cerr.code == "no_vm_capacity" {
		// The host ledger refused room the broker placed under the hold: there the
		// ledger is the stricter number. The create is refused below and its hold
		// was released at the record; no eviction on this host for a while, so
		// no second round of victims.
		s.poolEvictPause[h.ID] = s.now().Unix() + vmPoolEvictPause
		s.opsAlert(fmt.Sprintf("vms: the host ledger of %s refused create %s (request %s) that the broker placed under its hold; no eviction on %s for %d s", h.ID, id, q.reqID, h.ID, vmPoolEvictPause))
	}
	if queue != nil {
		s.rl.pend[id] = queue
	}
	switch {
	case cerr != nil && !cerr.unknown && (queue == nil):
		delete(s.recs, id) // the host refused: nothing there
		if err := s.saveLocked(); err != nil {
			log.Printf("vms: %s not saved after a refused create of %s: %v", vmsFile, id, err)
		}
		if storage {
			s.dropStorageEntryLocked(id) // record and entry go (spec 2.2)
			rec.Storage = nil
			if err := s.saveStorageLocked(); err != nil {
				log.Printf("vms: %s not saved after a refused create of %s: %v", vmStorageFile, id, err)
			}
		}
		if vmCapacityResourceOf(cerr) == "disk" {
			return cerr // the caller answers it or tries another host
		}
		cerr.write(w)
		return nil
	case cerr != nil && !cerr.unknown:
		cerr.write(w) // the record stays until the refusal is on the journal; replays answer 409
		return nil
	case cerr != nil:
		// Kept as creating, so the port stays held; DELETE clears it (and its entry).
		rec.LastError = "create: " + cerr.code
		_ = s.saveLocked()
		cerr.write(w)
		return nil
	}
	rec.DesiredState, rec.LastError = vmStateStopped, ""
	if err := s.saveLocked(); err != nil {
		if s.resv != nil {
			s.rl.unsaved = true // memory says stopped, so replays answer 200; the reconcile pass saves again
		}
		log.Printf("vms: %s not saved after create of %s: %v", vmsFile, id, err)
		writeErr(w, 500, "state_not_saved", "the host created the VM but the broker could not record it")
		return nil
	}
	if storage {
		s.storageFirstPostLocked(id, q.disk, s.fullHostsLocked(q))
	}
	// The host's answer as GET gives it: a sealed VM's launch values and identity_document,
	// which the customer needs to recompute the measurement (spec r2 6.3). For a Hippius
	// VM its disk_gib there is the boot disk; the top-level disk_gib is the ordered size.
	v := s.view(rec)
	v["host_status"] = doc
	writeJSON(w, 201, v)
	return nil
}

// vmAdmission answers GET /v1/broker/vms/admission?vcpus=&mem_gib=&disk_gib=:
// would a create of this size be placed right now. It runs the same placement
// as create and changes nothing. The answer is advisory: it holds no place, so
// a create a moment later can still be refused, and the host's own ledger has
// the last word. Proven-stopped VMs free vCPU/memory in that placement (disk
// and SSH port still count), matching create.
func (b *broker) vmAdmission(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	num := func(name string) (int, bool) {
		v, err := strconv.Atoi(q.Get(name))
		return v, err == nil
	}
	vcpus, okC := num("vcpus")
	mem, okM := num("mem_gib")
	disk, okD := num("disk_gib")
	if !okC || !okM || !okD || vcpus < 1 || vcpus > vmMaxVCPUs || mem < 1 || mem > vmMaxMemGiB || disk < vmMinDiskGiB || disk > vmMaxDiskGiB {
		writeErr(w, 400, "invalid_size", fmt.Sprintf("need vcpus 1-%d, mem_gib 1-%d, disk_gib %d-%d", vmMaxVCPUs, vmMaxMemGiB, vmMinDiskGiB, vmMaxDiskGiB))
		return
	}
	s := b.vms
	s.mu.Lock()
	_, _, ok := s.placeLocked("", vcpus, mem, disk)
	if !ok && s.poolEvict {
		// Room that evicting ready pool VMs would make (vm_pool_evict.go), by the
		// broker's count; advisory like the rest of this answer: the create also
		// reads the host ledger.
		host, _, _ := s.poolEvictPickLocked("", vcpus, mem, disk, "", nil)
		ok = host != ""
	}
	storage := false
	if !ok && s.st != nil && disk > s.st.cfg.BootDiskGiB {
		// The create's rule after eviction (storage spec 2.3): the same VM at the
		// boot disk, with the gate open. The ordered size is echoed.
		if open, _ := s.storageGateLocked(); open {
			_, _, storage = s.placeLocked("", vcpus, mem, s.st.cfg.BootDiskGiB)
			ok = storage
		}
	}
	now := s.now().Unix()
	s.mu.Unlock()
	doc := map[string]any{"vcpus": vcpus, "mem_gib": mem, "disk_gib": disk,
		"admissible": ok, "basis": "broker_placement", "checked_at": now}
	if storage {
		doc["storage"] = vmStorageKindHippius
	}
	writeJSON(w, 200, doc)
}

// holdsComputeLocked: does this VM hold a vCPU and memory reservation on its
// host? Everything holds unless it is proven stopped: desired state stopped
// and either never started (generation 0) or a receipt in vm-runs.jsonl for
// exactly its current generation. A Stop that was sent but has no receipt, a
// record with an empty or unknown state and every record while the journal
// cannot be trusted all hold: the broker never frees what it cannot prove.
// It reads saved state only, never s.busy (a Start sets busy before it is
// admitted). journalOK is settleLocked(vmRunsFile) == nil, read once by the
// caller. Caller holds s.mu.
func (s *vmStore) holdsComputeLocked(r *vmRecord, journalOK bool) bool {
	if r.DesiredState != vmStateStopped {
		return true
	}
	if !journalOK {
		return true
	}
	if r.Generation == 0 {
		return false
	}
	_, ok := s.receipts[vmRunKey{r.ID, r.Generation}]
	return !ok
}

// hostUseLocked sums what the VMs of one host hold, leaving out the VM
// except (empty: none). vCPU and memory count for VMs that hold compute;
// disk and the SSH port count for every VM, stopped or not: its disk is
// there. Caller holds s.mu.
func (s *vmStore) hostUseLocked(host, except string) (vcpus, mem, disk int, ports map[int]bool) {
	journalOK := s.settleLocked(vmRunsFile) == nil
	ports = map[int]bool{}
	for _, r := range s.recs {
		if r.Host != host || r.ID == except {
			continue
		}
		if s.resv != nil && s.tombstonedLocked(r) {
			continue // deleted on the host; only the record is left to clear
		}
		disk += s.hostDiskLocked(r) // the boot disk for a Hippius VM (storage spec 2.3)
		ports[r.SSHPort] = true
		if s.holdsComputeLocked(r, journalOK) {
			vcpus, mem = vcpus+r.VCPUs, mem+r.MemGiB
		}
	}
	return vcpus, mem, disk, ports
}

// placeLocked picks a host with room and its lowest free SSH port. A VM
// that is proven stopped holds only its disk and its port
// (holdsComputeLocked); a start takes its vCPU and memory again under the
// same lock (startVM). Caller holds s.mu.

func (s *vmStore) placeLocked(want string, vcpus, mem, disk int) (vmHostConfig, int, bool) {
	return s.placeForLocked(want, vcpus, mem, disk, "", nil)
}

// placeForLocked is placeLocked for the create that owns the hold of request
// id holder ("" for every other admission). With vm_pool_evict on, each open
// hold counts on its host like a VM that holds compute (vm_pool_evict.go),
// and one free SSH port per hold stays back; the holder's own hold is the
// room it may take. Off: no hold is read, as before 15b. skip: hosts whose
// ledger already refused this request on disk (storage spec 2.2). Caller
// holds s.mu.
func (s *vmStore) placeForLocked(want string, vcpus, mem, disk int, holder string, skip map[string]bool) (vmHostConfig, int, bool) {
	for _, id := range s.order {
		if (want != "" && id != want) || skip[id] {
			continue
		}
		h := s.hosts[id]
		if !h.takesVMs() {
			continue
		}
		usedC, usedM, usedD, ports := s.hostUseLocked(id, "")
		keep := 0 // free SSH ports kept back for the open holds of other creates
		if s.poolEvict {
			heldC, heldM, heldD, n := s.poolHeldLocked(id, holder)
			usedC, usedM, usedD, keep = usedC+heldC, usedM+heldM, usedD+heldD, n
		}
		if usedC+vcpus > h.MaxVCPUs || usedM+mem > s.memCapLocked(id, h) || usedD+disk > h.MaxDiskGiB {
			continue
		}
		for p := h.PortMin; p <= h.PortMax; p++ {
			if !ports[p] {
				if keep > 0 {
					keep--
					continue
				}
				return h, p, true
			}
		}
	}
	return vmHostConfig{}, 0, false
}

// ---------------------------------------------------------------- operations

// begin takes the VM for one host call. On false it has answered.
func (s *vmStore) begin(w http.ResponseWriter, id string) (*vmRecord, vmHostConfig, bool) {
	rec := s.recs[id]
	if rec == nil {
		writeErr(w, 404, "vm_not_found", "no such VM")
		return nil, vmHostConfig{}, false
	}
	h, ok := s.hosts[rec.Host]
	if !ok {
		writeErr(w, 409, "vm_host_not_configured", "the VM's host is not in vm_hosts")
		return nil, vmHostConfig{}, false
	}
	if s.busy[id] {
		writeErr(w, 409, "vm_busy", "another operation on this VM is in flight")
		return nil, vmHostConfig{}, false
	}
	s.busy[id] = true
	return rec, h, true
}

func (b *broker) authorizeVM(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		PaidThrough *int64  `json:"paid_through"`
		Generation  *uint64 `json:"generation"`
	}
	if !readVMBody(w, r, &req, false) {
		return
	}
	s := b.vms
	now := s.now().Unix()
	if req.PaidThrough == nil || req.Generation == nil || *req.Generation < 1 {
		writeErr(w, 400, "invalid_authorization", "need paid_through (unix seconds) and generation >= 1")
		return
	}
	pt, gen := *req.PaidThrough, *req.Generation
	if pt <= now || pt > now+366*24*3600 {
		writeErr(w, 400, "invalid_paid_through", "paid_through must be unix seconds after now and within a year")
		return
	}
	s.mu.Lock()
	rec, h, ok := s.begin(w, id)
	if !ok {
		s.mu.Unlock()
		return
	}
	var refuse string
	code := "stale_authorization"
	switch {
	case rec.DesiredState == vmStateCreating:
		refuse = "the VM is not created yet"
	case s.receiptMissingLocked(rec) || s.openIntentLocked(id):
		code, refuse = "receipt_missing", "a close or authorize of this VM has no receipt yet; repeat the stop, or wait for the replay"
	case (rec.DesiredState == vmStateRunning || rec.DesiredState == vmStateStarting) && gen != rec.Generation:
		refuse = fmt.Sprintf("a running VM takes only its own generation %d", rec.Generation)
	case rec.DesiredState == vmStateStopped && rec.Generation > 0 && rec.StoppedAt == 0:
		// A stop whose answer was lost: the run may still be closing at the host.
		// Its receipt comes first, so the next run never makes it look stale.
		refuse = fmt.Sprintf("the stop of generation %d has no receipt yet; repeat that stop first", rec.Generation)
	case rec.DesiredState == vmStateStopped && gen != rec.Generation+1:
		// Stop ended the run's authorizations (#2290 rule 5); a start needs the next one.
		refuse = fmt.Sprintf("a stopped VM takes only generation %d", rec.Generation+1)
	case gen < rec.AuthorizedGeneration:
		refuse = "generation never goes down"
	case gen == rec.AuthorizedGeneration && pt < rec.PaidThrough:
		// Within one run only: a new run may be funded for a shorter window
		// than the settled run before it.
		refuse = "paid_through never goes down within a generation"
	}
	if refuse == "" {
		code, refuse = s.closedInJournalLocked(id, gen)
	}
	if refuse != "" {
		delete(s.busy, id)
		s.mu.Unlock()
		writeErr(w, 409, code, refuse)
		return
	}
	// Intent first for a generation the broker has not recorded yet: a lost
	// reply must never leave an open generation on the host that no line names.
	// A refresh of the tracked generation has no intent (cancelling it would
	// close a run that is live).
	fresh := false
	if gen > rec.AuthorizedGeneration {
		var err error
		if fresh, err = s.appendAuthIntentLocked(id, rec.Account, rec.Host, gen); err != nil {
			delete(s.busy, id)
			s.mu.Unlock()
			writeErr(w, 500, "state_not_saved", "the authorization could not be recorded; nothing was sent to the host")
			return
		}
	}
	s.mu.Unlock()

	_, cerr := s.call(r.Context(), h, time.Minute, nil, "authorize", id, strconv.FormatInt(pt, 10), strconv.FormatUint(gen, 10))

	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.busy, id)
	if cerr != nil {
		if cerr.unknown {
			rec.LastError = "authorize: " + cerr.code // the intent stays open: replay fences it
			_ = s.saveLocked()
		} else if err := s.resolveAuthLocked(id, gen, false, fresh); err != nil {
			log.Printf("vms: refused authorize of %s generation %d not resolved: %v", id, gen, err)
		}
		cerr.write(w)
		return
	}
	if err := s.resolveAuthLocked(id, gen, true, fresh); err != nil {
		writeErr(w, 500, "state_not_saved", "the host took the authorization but the broker could not record it; repeat it")
		return
	}
	rec.AuthorizedGeneration, rec.PaidThrough, rec.LastError = gen, pt, ""
	if err := s.saveLocked(); err != nil {
		log.Printf("vms: %s not saved after authorize of %s: %v", vmsFile, id, err)
		writeErr(w, 500, "state_not_saved", "the host took the authorization but the broker could not record it; repeat it")
		return
	}
	writeJSON(w, 200, s.view(rec))
	// After the 200 and outside the VM's busy mark (storage spec 4.3, 4.4): a
	// Hippius call never delays the answer or makes a start answer vm_busy. A
	// claim's own authorize (attaching, account still pool:) never mints.
	if e := rec.Storage; e != nil && !storageUnhandedLocked(e, rec) {
		go s.storageEnsure(context.Background(), id, vmStorageByAuthorize)
	}
}

// startVM starts a stopped VM in the next generation, or repeats a start
// whose host answer was lost (state starting, same generation).
func (b *broker) startVM(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Generation *uint64 `json:"generation"`
	}
	if !readVMBody(w, r, &req, true) {
		return
	}
	s := b.vms
	s.mu.Lock()
	rec, h, ok := s.begin(w, id)
	if !ok {
		s.mu.Unlock()
		return
	}
	gen := rec.Generation + 1
	if rec.DesiredState == vmStateStarting {
		gen = rec.Generation // a retry: host start is idempotent for this generation
	}
	var code, refuse string
	switch {
	case rec.DesiredState != vmStateStopped && rec.DesiredState != vmStateStarting:
		code, refuse = "vm_not_stopped", "only a stopped VM starts (state "+rec.DesiredState+")"
	case req.Generation != nil && *req.Generation != gen:
		code, refuse = "stale_generation", fmt.Sprintf("the generation to start is %d", gen)
	case s.receiptMissingLocked(rec) || s.openIntentLocked(id):
		code, refuse = "receipt_missing", "a close or authorize of this VM has no receipt yet; repeat the stop, or wait for the replay"
	case rec.AuthorizedGeneration != gen || rec.PaidThrough <= s.now().Unix():
		code, refuse = "not_authorized", fmt.Sprintf("authorize generation %d with a paid_through after now first", gen)
	}
	if refuse == "" {
		// Under the same lock as the start intent below: a generation the
		// journal closed never starts, whatever vms.json still says.
		code, refuse = s.closedInJournalLocked(id, gen)
	}
	if refuse != "" {
		delete(s.busy, id)
		s.mu.Unlock()
		writeErr(w, 409, code, refuse)
		return
	}
	// A stopped VM gave its vCPU and memory back (holdsComputeLocked), so a
	// start takes them again here, in the same lock as the save of the
	// starting state below: of two starts for the last room one is refused.
	// The sum leaves this VM out and adds it once, so a retry, which already
	// holds its room as starting, is not counted twice.
	if usedC, usedM, _, _ := s.hostUseLocked(rec.Host, id); usedC+rec.VCPUs > h.MaxVCPUs || usedM+rec.MemGiB > s.memCapLocked(rec.Host, h) {
		delete(s.busy, id)
		s.mu.Unlock()
		writeErr(w, 409, "no_vm_capacity", "the VM host has no room to start this VM (broker_compute)")
		return
	}
	retry := rec.DesiredState == vmStateStarting
	// Intent first: a start whose answer is lost stays starting in the new
	// generation, and a repeated start finishes it.
	prev := *rec
	if !retry {
		prev.LastError = ""
		rec.Generation, rec.DesiredState, rec.StoppedAt, rec.Ran = gen, vmStateStarting, 0, false
		if err := s.saveLocked(); err != nil {
			*rec = prev
			delete(s.busy, id)
			s.mu.Unlock()
			log.Printf("vms: %s not saved before start of %s: %v", vmsFile, id, err)
			writeErr(w, 500, "state_not_saved", "the start could not be recorded; nothing was sent to the host")
			return
		}
	}
	s.mu.Unlock()

	doc, cerr := s.call(r.Context(), h, 2*time.Minute, nil, "start", id, "--generation", strconv.FormatUint(gen, 10))

	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.busy, id)
	if cerr != nil {
		switch {
		case !retry && !cerr.unknown:
			*rec = prev // the host refused the first attempt: stopped, the previous run's stopped_at and the authorization kept
		default:
			// Unknown outcome, or a refused retry: the first attempt may
			// have run, so the generation stays. GET reconciles from host
			// status, or a Stop of this generation settles it.
			rec.LastError = "start: " + cerr.code
		}
		if err := s.saveLocked(); err != nil {
			log.Printf("vms: %s not saved after a failed start of %s: %v", vmsFile, id, err)
		}
		if cerr.code == "stale_authorization" { // host exit 3: not its authorized generation
			cerr = &vmCallErr{409, "stale_generation", "the host's current generation is not this one", false}
		}
		cerr.write(w)
		return
	}
	rec.DesiredState, rec.LastError, rec.Ran = vmStateRunning, "", true
	if err := s.saveLocked(); err != nil {
		log.Printf("vms: %s not saved after start of %s: %v", vmsFile, id, err)
	}
	// The host's start answer is its status of the generation it started (vm-ctl start returns
	// status), so the caller need not read the host again. Same shape as GET's host_status.
	v := s.view(rec)
	v["host_status"] = doc
	writeJSON(w, 200, v)
}

// stopVM stops the run of the given generation. On a stopped VM, a Stop of
// generation+1 cancels that run before it started (cancelVMRun). A Stop for
// any other generation (a late billing outbox delivery) is refused without
// a host call; a repeated Stop of a stopped run answers its stored
// stopped_at.
func (b *broker) stopVM(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Generation *uint64 `json:"generation"`
	}
	if !readVMBody(w, r, &req, true) {
		return
	}
	if req.Generation == nil || *req.Generation < 1 {
		writeErr(w, 400, "generation_required", "the body must be {\"generation\": n}, the run to stop")
		return
	}
	gen := *req.Generation
	s := b.vms
	s.mu.Lock()
	rec, h, ok := s.begin(w, id)
	if !ok {
		s.mu.Unlock()
		return
	}
	if rec.DesiredState == vmStateStopped && gen == rec.Generation+1 {
		s.mu.Unlock()
		b.cancelVMRun(w, r, rec, h, gen)
		return
	}
	var code, refuse string
	switch {
	case rec.DesiredState == vmStateCreating:
		code, refuse = "vm_not_created", "the VM is not created yet"
	case gen != rec.Generation:
		code, refuse = "stale_generation", fmt.Sprintf("the current generation is %d", rec.Generation)
	}
	if refuse != "" {
		delete(s.busy, id)
		s.mu.Unlock()
		writeErr(w, 409, code, refuse)
		return
	}
	if rec.DesiredState == vmStateStopped && rec.StoppedAt != 0 {
		// The stored receipt, answered only once it is on disk: the save
		// after the host's stop may have failed.
		// A receipt a failed append left on disk is acknowledged only once the
		// journal is settled (fsynced) again.
		if err := s.settleLocked(vmRunsFile); err != nil {
			delete(s.busy, id)
			s.mu.Unlock()
			log.Printf("vms: %s not settled for the stop of %s: %v", vmRunsFile, id, err)
			writeErr(w, 500, "state_not_saved", "the receipt could not be made durable; repeat the stop")
			return
		}
		if _, have := s.receipts[vmRunKey{id, gen}]; !have {
			// Closed on record with no B1 receipt (a crash, or an older
			// broker): the host's close record makes it, if it agrees.
			stored := rec.StoppedAt
			if err := s.appendCloseIntentLocked(id, rec.Account, rec.Host, gen); err != nil {
				delete(s.busy, id)
				s.mu.Unlock()
				writeErr(w, 500, "state_not_saved", "the close could not be recorded; nothing was sent to the host")
				return
			}
			s.mu.Unlock()
			at, cerr := s.hostCancel(r.Context(), h, id, gen)
			s.mu.Lock()
			if cerr != nil {
				delete(s.busy, id)
				s.mu.Unlock()
				cerr.write(w)
				return
			}
			if at != stored {
				// A legacy time: the host's close is the receipt, marked disputed;
				// the old time stays in the record for audit (B5 answers 409).
				log.Printf("vms: %s generation %d: host close at %d, vms.json says %d; receipt written as disputed", id, gen, at, stored)
				s.finishClose(r.Context(), w, rec, gen, at, vmReceiptCancel, true, func(r *vmRecord) { r.LegacyStoppedAt, r.StoppedAt = stored, at }, false)
				return
			}
			s.finishClose(r.Context(), w, rec, gen, at, vmReceiptCancel, false, func(*vmRecord) {}, false)
			return
		}
		err := s.saveLocked()
		delete(s.busy, id)
		v := s.view(rec)
		s.mu.Unlock()
		if err != nil {
			log.Printf("vms: %s not saved for the stop receipt of %s: %v", vmsFile, id, err)
			writeErr(w, 500, "state_not_saved", "the host stopped the VM but the broker could not record stopped_at; repeat the stop")
			return
		}
		writeJSON(w, 200, v)
		return
	}
	// Close intent first (vm-runs.jsonl), then the stop intent in vms.json.
	held := s.closeRefusing[vmRunKey{id, gen}]
	if err := s.appendCloseIntentLocked(id, rec.Account, rec.Host, gen); err != nil {
		delete(s.busy, id)
		s.mu.Unlock()
		writeErr(w, 500, "state_not_saved", "the stop could not be recorded; nothing was sent to the host")
		return
	}
	// Intent first: once asked to stop, the run takes no more authorizations.
	prev := rec.DesiredState
	rec.DesiredState = vmStateStopped
	if err := s.saveLocked(); err != nil {
		rec.DesiredState = prev
		if held {
			s.closeRefusing[vmRunKey{id, gen}] = true // nothing was sent: the host's refusal still stands
		}
		delete(s.busy, id)
		s.mu.Unlock()
		log.Printf("vms: %s not saved before stop of %s: %v", vmsFile, id, err)
		writeErr(w, 500, "state_not_saved", "the stop could not be recorded; nothing was sent to the host")
		return
	}
	s.mu.Unlock()

	doc, cerr := s.call(r.Context(), h, 2*time.Minute, nil, "stop", id, "--generation", strconv.FormatUint(gen, 10))
	kind := vmReceiptStop
	if cerr != nil && cerr.code == "stale_authorization" {
		// A lost start (or one GET settled to stopped) that was never confirmed
		// running, and whose generation the host does not hold. The host's own
		// close record settles it (B0), never broker time. A run that ran keeps
		// the refusal: its real stop is the host's stop answer.
		s.mu.Lock()
		neverRan := (prev == vmStateStopped || prev == vmStateStarting) && !rec.Ran
		s.mu.Unlock()
		if neverRan {
			var at int64
			if at, cerr = s.hostCancel(r.Context(), h, id, gen); cerr == nil {
				doc, kind = map[string]any{"stopped_at": float64(at)}, vmReceiptCancel
			}
		}
	}

	s.mu.Lock()
	if cerr != nil {
		defer s.mu.Unlock()
		delete(s.busy, id)
		if cerr.unknown {
			rec.LastError = "stop: " + cerr.code // stays stopped in intent; repeat the stop
		} else {
			rec.DesiredState = prev // the host refused this generation's stop
			if err := s.refuseCloseLocked(id, gen); err != nil {
				// Held in memory, never cancelled by this broker; a repeated
				// stop gets the same refusal and records it.
				_ = s.saveLocked()
				writeErr(w, 500, "state_not_saved", "the host refused this stop but the broker could not record the refusal; repeat the stop")
				return
			}
		}
		_ = s.saveLocked()
		if cerr.code == "stale_authorization" {
			cerr = &vmCallErr{409, "stale_generation", "the host's current generation is not this one", false}
		}
		cerr.write(w)
		return
	}
	at, ok := vmUnixField(doc["stopped_at"])
	if !ok {
		defer s.mu.Unlock()
		delete(s.busy, id)
		rec.LastError = "stop: no stopped_at"
		_ = s.saveLocked()
		writeErr(w, 502, "vm_host_bad_answer", "the host's stop answer has no stopped_at")
		return
	}
	// B1: the receipt is durable before vms.json shows the stop and before the 200.
	s.finishClose(r.Context(), w, rec, gen, at, kind, false, func(r *vmRecord) { r.StoppedAt, r.LastError = at, "" }, false)
}

// cancelVMRun closes the next run of a stopped VM before it started (its
// authorization delivered, or its reply lost). The generation is consumed:
// a late start or authorize of it is refused since the next is gen+1. The
// host closes it and answers stopped_at; when the host refuses the stop
// (exit 3, it never got that authorization) the host's cancel closes the
// generation and its close record is used (B0), never broker time. A host
// that does not answer changes nothing and the cancel may be repeated.
// Caller holds the VM busy (begin), not s.mu.
func (b *broker) cancelVMRun(w http.ResponseWriter, r *http.Request, rec *vmRecord, h vmHostConfig, gen uint64) {
	s := b.vms
	id := rec.ID
	s.mu.Lock()
	if err := s.appendCloseIntentLocked(id, rec.Account, rec.Host, gen); err != nil {
		delete(s.busy, id)
		s.mu.Unlock()
		writeErr(w, 500, "state_not_saved", "the cancel could not be recorded; nothing was sent to the host")
		return
	}
	s.mu.Unlock()
	doc, cerr := s.call(r.Context(), h, 2*time.Minute, nil, "stop", id, "--generation", strconv.FormatUint(gen, 10))
	var at int64
	switch {
	case cerr != nil && cerr.code == "stale_authorization":
		at, cerr = s.hostCancel(r.Context(), h, id, gen)
	case cerr == nil:
		var ok bool
		if at, ok = vmUnixField(doc["stopped_at"]); !ok {
			cerr = &vmCallErr{502, "vm_host_bad_answer", "the host's stop answer has no stopped_at", false}
		}
	}
	s.mu.Lock()
	if cerr != nil {
		delete(s.busy, id)
		s.mu.Unlock()
		cerr.write(w)
		return
	}
	s.finishClose(r.Context(), w, rec, gen, at, vmReceiptCancel, false, func(r *vmRecord) {
		r.Generation, r.StoppedAt, r.LastError = gen, at, ""
	}, true)
}

// vmUnixField reads a time as unix seconds (a number) or RFC 3339.
func vmUnixField(v any) (int64, bool) {
	switch t := v.(type) {
	case float64:
		if t > 0 && t < 1e11 {
			return int64(t), true
		}
	case string:
		if n, err := strconv.ParseInt(t, 10, 64); err == nil && n > 0 && n < 1e11 {
			return n, true
		}
		if ts, err := time.Parse(time.RFC3339, t); err == nil {
			return ts.Unix(), true
		}
	}
	return 0, false
}

func (b *broker) rebootVM(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Generation *uint64 `json:"generation"`
	}
	if !readVMBody(w, r, &req, true) {
		return
	}
	s := b.vms
	s.mu.Lock()
	rec, h, ok := s.begin(w, id)
	if !ok {
		s.mu.Unlock()
		return
	}
	var code, refuse string
	switch {
	case rec.DesiredState != vmStateRunning:
		code, refuse = "vm_not_running", "only a running VM reboots"
	case req.Generation != nil && *req.Generation != rec.Generation:
		code, refuse = "stale_generation", fmt.Sprintf("the current generation is %d", rec.Generation)
	}
	if refuse != "" {
		delete(s.busy, id)
		s.mu.Unlock()
		writeErr(w, 409, code, refuse)
		return
	}
	gen := rec.Generation
	s.mu.Unlock()

	_, cerr := s.call(r.Context(), h, 2*time.Minute, nil, "reboot", id, "--generation", strconv.FormatUint(gen, 10))

	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.busy, id)
	if cerr != nil {
		if cerr.code == "stale_authorization" {
			cerr = &vmCallErr{409, "stale_generation", "the host's current generation is not this one", false}
		}
		cerr.write(w)
		return
	}
	writeJSON(w, 200, s.view(rec))
}

func (b *broker) deleteVM(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Confirm string `json:"confirm"`
	}
	if !readVMBody(w, r, &req, true) {
		return
	}
	if req.Confirm != id {
		writeErr(w, 400, "confirm_required", "the body must be {\"confirm\": \"<id>\"}: delete removes the disk")
		return
	}
	s := b.vms
	s.mu.Lock()
	_, h, ok := s.begin(w, id)
	if !ok {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	cerr := s.deleteSteps(r.Context(), id, h)
	s.mu.Lock()
	delete(s.busy, id)
	s.mu.Unlock()
	if cerr != nil {
		cerr.write(w)
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "deleted": true})
}
