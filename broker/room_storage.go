// Sandbox storage on Hippius: the VM fallback, pointed at sandboxes (Core
// 20877).
//
// A sandbox create that no hotel can place only because of its disk
// (diskOnly in createOne) takes the Hippius fallback when the sandbox switch
// is on (its own, apart from the VM switch), the guest is listed on it, and
// the rest of the VM gate holds (storageHealthLocked: signer, cap, master
// key, an open space, balance): the room is placed again, on a hotel with a
// public egress_ip, with a local disk of baseRoomDiskGiB (admitted up to the
// hotel's hippius_admit_used_pct, disk.go diskFitsPlaced), and the rest of
// its ordered disk is a Hippius folder, sbx/<room id>/, in the same
// spaces, with the same signer, master key and scoped key rules as a VM
// folder (vm_storage.go, vm_storage_wiring.go). Gate shut, guest not listed,
// or a room that cannot reach the S3 endpoint: 429 disk_sold_out, as before,
// and the 429 says to set storage_network. A create that sets
// "storage_network": true takes the fallback for such a room too: only then,
// and only when the disk really overflows, its network becomes an allowlist
// of the S3 host on port 443 (added to the customer's own allowlist if it has
// one). The customer's network is never changed unasked; the answer's storage
// block says network_added, and a later network change that would cut the host
// is refused (409 storage_network_needed) unless it sends storage_network false.
//
// No hotel or kit change: a gVisor room cannot mount (no CAP_SYS_ADMIN, probe
// of 3 Dec 2026), so there is no /storage mount. The broker writes an rclone
// config with the folder's scoped key into the room through the hotel's
// files API (roomStoragePath), and the customer copies with rclone. The file
// is rewritten at each key renewal. The broker also writes a checked rclone
// there once (roomStorageClient), so a room that reaches only the S3 endpoint
// has one, and a pinned CA bundle with each key (roomStorageCA), so rclone can
// check the endpoint's certificate in an image with no CA certificates.
//
// Encryption mirrors the VM path: the config's "storage" remote is rclone
// crypt over the folder, and its key is made in the room and never leaves
// it; Cathedral never holds it. The "hippius" remote is the same folder
// unencrypted, for a customer who chooses that.
//
// State: state_dir/sandbox-storage.json, its own file (the sandbox switch and
// one line per folder), so vm-storage.json keeps its shape and an older
// broker still reads it. In memory the folders share the VM entries map
// (Room set), so the storage loop's teardown, sweeps, sizes and the master
// key serve both. Every answer for such a room keeps resources.disk_gib at
// the ordered size and adds storage {kind: "hippius", ...}.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	roomStorageFile     = "sandbox-storage.json"
	roomStorageLocalGiB = baseRoomDiskGiB // the local disk of a Hippius sandbox: every hotel takes it
	roomStorageMaxGiB   = 4096
	// The room's config and helper. In /work, the only path the hotel files
	// API reaches (cathedral/sandbox_guest.py _in_work refuses any other with
	// 400 path_outside_work), so not /root/.config/rclone or /usr/local/bin;
	// the helper links /root/.config/rclone/rclone.conf to the config when
	// that path is free.
	roomStorageDir    = "/work/.cathedral/storage"
	roomStoragePath   = roomStorageDir + "/rclone.conf"
	roomStorageHelper = roomStorageDir + "/cathedral-storage"
	// roomStorageUnknownLife stands in for a room's stop time before the
	// sync loop has listed it: its first key lapses a day after this.
	roomStorageUnknownLife = 3600
	roomStorageTickEvery   = 10 * time.Minute
	roomStorageWriteWait   = time.Minute
)

var (
	// A broker room id: <hotel>.<hotel room id>, the hotel room id sbx_<hex>.
	// No "-" after the dot, so csb-<id>- is never a prefix of another room's
	// token names.
	roomStorageIDRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\.sbx_[A-Za-z0-9]{1,32}$`)
	roomStorageGuestRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	errRoomStorageOff  = errors.New("sandbox storage: off or not loaded")
	// errRoomStorageNoEgress: the room's hotel has no public egress_ip label.
	errRoomStorageNoEgress = errors.New("sandbox storage: the hotel has no public egress_ip label")
)

// roomStorageLine is one folder in sandbox-storage.json: a vmStorage entry
// under the names a sandbox has. Token ids only, never a secret.
type roomStorageLine struct {
	Room             string `json:"room"`
	Guest            string `json:"guest"`
	Bucket           string `json:"bucket"`
	Prefix           string `json:"prefix"`
	TokenID          string `json:"token_id,omitempty"`
	ExpiresAt        int64  `json:"expires_at,omitempty"`
	PendingTokenID   string `json:"pending_token_id,omitempty"`
	PendingExpiresAt int64  `json:"pending_expires_at,omitempty"`
	PrevTokenID      string `json:"prev_token_id,omitempty"`
	Seq              int64  `json:"seq"`
	Created          int64  `json:"created"`
	OrderedDiskGiB   int    `json:"ordered_disk_gib"`
	LocalDiskGiB     int    `json:"local_disk_gib"`
	State            string `json:"state"`
	RetryAt          int64  `json:"retry_at,omitempty"`
	DeletingSince    int64  `json:"deleting_since,omitempty"`
	ClientSent       bool   `json:"client_sent,omitempty"`   // the rclone binary is in the room
	NetAdded         bool   `json:"network_added,omitempty"` // storage_network: the broker added the S3 endpoint to the room's network
}

type roomStorageDoc struct {
	Version int `json:"version"`
	// On: the sandbox switch, its own, apart from the VM switch
	// (hippius-buckets.json fallback_on). Off (the default): no sandbox takes
	// the fallback. Omitted when off, so a broker before it reads the file.
	On bool `json:"on,omitempty"`
	// FallbackGuests: the guests that may take it while On. Empty: none.
	FallbackGuests []string          `json:"fallback_guests"`
	Rooms          []roomStorageLine `json:"rooms"`
}

func (l roomStorageLine) entry() *vmStorage {
	return &vmStorage{VM: l.Room, Kind: vmStorageKindHippius, Bucket: l.Bucket, Prefix: l.Prefix,
		TokenID: l.TokenID, ExpiresAt: l.ExpiresAt, PendingTokenID: l.PendingTokenID, PendingExpiresAt: l.PendingExpiresAt,
		PrevTokenID: l.PrevTokenID, Seq: l.Seq, Created: l.Created, OrderedDiskGiB: l.OrderedDiskGiB, State: l.State,
		RetryAt: l.RetryAt, DeletingSince: l.DeletingSince, Room: true, Guest: l.Guest, LocalDiskGiB: l.LocalDiskGiB,
		ClientSent: l.ClientSent, NetAdded: l.NetAdded}
}

func roomStorageLineOf(e *vmStorage) roomStorageLine {
	return roomStorageLine{Room: e.VM, Guest: e.Guest, Bucket: e.Bucket, Prefix: e.Prefix, TokenID: e.TokenID,
		ExpiresAt: e.ExpiresAt, PendingTokenID: e.PendingTokenID, PendingExpiresAt: e.PendingExpiresAt,
		PrevTokenID: e.PrevTokenID, Seq: e.Seq, Created: e.Created, OrderedDiskGiB: e.OrderedDiskGiB,
		LocalDiskGiB: e.LocalDiskGiB, State: e.State, RetryAt: e.RetryAt, DeletingSince: e.DeletingSince,
		ClientSent: e.ClientSent, NetAdded: e.NetAdded}
}

func (l roomStorageLine) check() error {
	switch {
	case !roomStorageIDRe.MatchString(l.Room):
		return errors.New("bad room id")
	case !roomStorageGuestRe.MatchString(l.Guest):
		return errors.New("bad guest")
	case !hippiusBucketRe.MatchString(l.Bucket):
		return errors.New("bad bucket")
	case l.Prefix != "sbx/"+l.Room+"/":
		return errors.New("prefix must be sbx/<room>/")
	case l.State != vmStorageAttaching && l.State != vmStorageAttached && l.State != vmStorageDeleting:
		return errors.New("bad state")
	case l.Seq < 0 || l.LocalDiskGiB < 1 || l.OrderedDiskGiB <= l.LocalDiskGiB || l.OrderedDiskGiB > roomStorageMaxGiB:
		return errors.New("bad seq or sizes")
	}
	for _, id := range []string{l.TokenID, l.PendingTokenID, l.PrevTokenID} {
		if id != "" && !hippiusTokenIDRe.MatchString(id) {
			return errors.New("bad token id")
		}
	}
	return nil
}

func parseRoomStorageDoc(raw []byte) (roomStorageDoc, error) {
	var doc roomStorageDoc
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil || dec.More() {
		return doc, errors.New("not a version 1 sandbox-storage document")
	}
	if doc.Version != 1 {
		return doc, fmt.Errorf("version %d", doc.Version)
	}
	for _, g := range doc.FallbackGuests {
		if !roomStorageGuestRe.MatchString(g) {
			return doc, errors.New("bad fallback guest")
		}
	}
	seen := map[string]bool{}
	for _, l := range doc.Rooms {
		if seen[l.Room] {
			return doc, errors.New("duplicate room")
		}
		seen[l.Room] = true
		if err := l.check(); err != nil {
			return doc, fmt.Errorf("%s: %w", l.Room, err)
		}
	}
	return doc, nil
}

// loadRoomStorage reads sandbox-storage.json into the shared entries map.
// An unreadable file fences the sandbox fallback only. Run by
// loadStorageAtStart, before anything else can reach the state.
func (s *vmStore) loadRoomStorage() {
	st := s.st
	raw, err := os.ReadFile(filepath.Join(s.dir, roomStorageFile))
	if os.IsNotExist(err) {
		return
	}
	var doc roomStorageDoc
	if err == nil {
		doc, err = parseRoomStorageDoc(raw)
	}
	if err != nil {
		st.roomErr = fmt.Errorf("%s: %w", roomStorageFile, err)
		s.opsAlert(fmt.Sprintf("SANDBOX STORAGE NOT LOADED: %v; the sandbox Hippius fallback stays off and the file is not overwritten until it is fixed and the broker restarts. VMs are not affected.", st.roomErr))
		return
	}
	st.roomFile = true
	st.roomOn, st.roomGuests = doc.On, doc.FallbackGuests
	for _, l := range doc.Rooms {
		st.entries[l.Room] = l.entry()
	}
	st.roomsSeen.Store(len(doc.Rooms) > 0)
	log.Printf("sandboxes: Hippius storage: %d folders, sandbox switch on %v, fallback guests %v", len(doc.Rooms), doc.On, doc.FallbackGuests)
}

// saveRoomStorageLocked writes sandbox-storage.json. Never while fenced.
// Caller holds s.mu (saveStorageLocked calls it).
func (s *vmStore) saveRoomStorageLocked() error {
	st := s.st
	if st.roomErr != nil {
		return nil // nothing of it is in memory; the file stays as it is
	}
	if st.saveHook != nil {
		if err := st.saveHook(roomStorageFile); err != nil {
			return err
		}
	}
	doc := roomStorageDoc{Version: 1, On: st.roomOn, FallbackGuests: append([]string{}, st.roomGuests...), Rooms: []roomStorageLine{}}
	for _, e := range st.entries {
		if e.Room {
			doc.Rooms = append(doc.Rooms, roomStorageLineOf(e))
		}
	}
	sort.Slice(doc.Rooms, func(i, j int) bool { return doc.Rooms[i].Room < doc.Rooms[j].Room })
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileDurable(filepath.Join(s.dir, roomStorageFile), raw); err != nil {
		return err
	}
	st.roomFile = true
	return nil
}

// roomStorageGateLocked is the VM gate plus the sandbox switch. Caller holds s.mu.
func (s *vmStore) roomStorageGateLocked(guest string, ordered int) bool {
	st := s.st
	if st == nil || st.err != nil || st.roomErr != nil || !st.roomOn || !slices.Contains(st.roomGuests, guest) ||
		ordered <= roomStorageLocalGiB || ordered > roomStorageMaxGiB {
		return false
	}
	// The sandbox switch is its own: the VM switch is not asked, the rest of
	// the VM gate (signer, cap, master key, space, balance) is.
	ok, why := s.storageHealthLocked()
	if !ok {
		log.Printf("sandboxes: Hippius fallback not taken for guest %s: %s", guest, why)
	}
	return ok
}

// roomFallback is a disk-short create placed again on Hippius: the local
// placement and body, and the ordered size the guest asked for.
type roomFallback struct {
	ordered, local int
	netAdded       bool // the room's network was widened to the S3 endpoint (storage_network)
	pl             placement
	body           []byte
}

// roomStorageFallback answers the fallback for a create no hotel takes only
// because of its disk, or nil (429 disk_sold_out as before). Never for a
// create bound to one hotel or one body (fresh, fork, workspace, dedicated),
// and never for a room whose network cannot reach the S3 endpoint. Caller
// holds no lock.
//
// The room's network is the customer's security control and is never changed
// unasked. A room that cannot reach the S3 endpoint takes the fallback only
// when the create set storage_network: its network is then widened to the
// endpoint on port 443 only (roomStorageNetwork), and the answer says so.
// Without the flag the second result is true when the flag alone would have
// opened the fallback, so the 429 can say how.
func (b *broker) roomStorageFallback(g *guestState, pl placement, body []byte) (*roomFallback, bool) {
	s := b.vms
	if s == nil || s.st == nil || pl.diskGiB <= roomStorageLocalGiB ||
		pl.fresh != nil || pl.only != nil || pl.snapshotRef != "" || pl.hotelWorkspace != "" || pl.dedicated != "" {
		return nil, false
	}
	var payload map[string]any
	if json.Unmarshal(body, &payload) != nil {
		return nil, false
	}
	res, ok := payload["resources"].(map[string]any)
	if !ok {
		return nil, false
	}
	s.mu.Lock()
	endpoint := s.st.cfg.S3Endpoint
	open := s.roomStorageGateLocked(g.cfg.ID, pl.diskGiB)
	s.mu.Unlock()
	if !open {
		return nil, false
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	// The storage network opens port 443 only, so an endpoint on another port could not be reached.
	if p := u.Port(); p != "" && p != "443" {
		log.Printf("sandboxes: Hippius fallback not taken for guest %s: the endpoint %s is not on port 443", g.cfg.ID, endpoint)
		return nil, false
	}
	foldNetworkAllow(payload)
	netAdded := false
	if !roomNetworkReaches(payload["network"], u.Hostname()) {
		if !pl.storageNet {
			log.Printf("sandboxes: Hippius fallback not taken for guest %s: the room's network does not reach %s and storage_network is not set", g.cfg.ID, endpoint)
			return nil, true
		}
		payload["network"] = roomStorageNetwork(payload["network"], u.Hostname())
		netAdded = true
	}
	// Only a hotel with a public egress_ip: the room's key names that address.
	ids := b.roomStorageEgressHotels()
	if len(pl.ids) > 0 {
		for id := range ids {
			if !pl.ids[id] {
				delete(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		log.Printf("sandboxes: Hippius fallback not taken for guest %s: no hotel it may use has a public egress_ip label", g.cfg.ID)
		return nil, false
	}
	res["disk_gib"] = roomStorageLocalGiB
	local, err := json.Marshal(payload)
	if err != nil {
		return nil, false
	}
	lpl := pl
	lpl.diskGiB = roomStorageLocalGiB
	lpl.ids, lpl.prefer = ids, false // no "prefer" move to a hotel outside them
	lpl.hippius = true               // may use hippius_admit_used_pct (disk.go)
	return &roomFallback{ordered: pl.diskGiB, local: roomStorageLocalGiB, pl: lpl, body: local, netAdded: netAdded}, false
}

// takeStorageNetwork reads and removes the create's storage_network flag: the
// hotel never sees it. Absent or null is false; anything but a boolean is a 400.
func takeStorageNetwork(payload map[string]any) (bool, *apiErr) {
	v, ok := payload["storage_network"]
	if !ok {
		return false, nil
	}
	delete(payload, "storage_network")
	switch t := v.(type) {
	case nil:
		return false, nil
	case bool:
		return t, nil
	}
	return false, &apiErr{400, "invalid_storage_network", "storage_network must be true or false"}
}

// roomStorageNetwork is the room's network with the S3 host on port 443 added.
// deny_all, none and a missing network become an allowlist of that host alone.
// An allowlist keeps its entries and its credentials and gains the host.
// Only called for a network that does not reach host, so internet never gets here.
func roomStorageNetwork(n any, host string) map[string]any {
	entry := host + ":443"
	if m, ok := n.(map[string]any); ok {
		if mode, _ := m["mode"].(string); mode == "allowlist" {
			out := make(map[string]any, len(m))
			for k, v := range m {
				out[k] = v
			}
			allow, _ := m["allow"].([]any)
			out["allow"] = append(append([]any{}, allow...), entry)
			return out
		}
	}
	return map[string]any{"mode": "allowlist", "allow": []any{entry}}
}

// foldNetworkAllow turns the string form of a create's network ("allowlist"
// with the list beside it in network_allow) into the object form the hotel
// reads the same way, so the list is kept when the storage host is added and
// is seen when the room's reach is checked. "public" is the old name of
// "internet". Any other network is left as it is.
func foldNetworkAllow(payload map[string]any) {
	mode, ok := payload["network"].(string)
	if !ok {
		return
	}
	if mode == "public" {
		mode = "internet"
	}
	allow, _ := payload["network_allow"].([]any)
	if allow == nil {
		allow = []any{}
	}
	payload["network"] = map[string]any{"mode": mode, "allow": allow}
	delete(payload, "network_allow")
}

// canonAllowName is an allowlist entry as the hotel canonicalizes it for the
// check of 443: lower case, no trailing dot, and no ":443" (which the hotel
// also reads as ":0443"). Another port stays on the name, so it never matches.
func canonAllowName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if i := strings.LastIndex(name, ":"); i > 0 {
		if port, err := strconv.Atoi(name[i+1:]); err == nil && port == 443 {
			name = name[:i]
		}
	}
	return strings.TrimSuffix(name, ".")
}

// roomNetworkReaches: the room's network lets it reach host. internet does;
// an allowlist does when it names host or a *.parent of it; deny_all never.
func roomNetworkReaches(n any, host string) bool {
	if host == "" {
		return false
	}
	mode, allow := "", []any(nil)
	switch v := n.(type) {
	case string:
		mode = v
	case map[string]any:
		mode, _ = v["mode"].(string)
		allow, _ = v["allow"].([]any)
	}
	if mode == "public" { // the old name of internet
		mode = "internet"
	}
	switch mode {
	case "internet":
		return true
	case "allowlist":
		for _, a := range allow {
			name, _ := a.(string)
			name = canonAllowName(name)
			if name == host || (strings.HasPrefix(name, "*.") && strings.HasSuffix(host, name[1:])) {
				return true
			}
		}
	}
	return false
}

// newRoomStorage records the folder of a room the fallback just started.
// Nothing reaches Hippius here: the first key is minted by roomStorageEnsure.
func (s *vmStore) newRoomStorage(id, guest string, ordered, local int, netAdded bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	if st == nil || st.err != nil || st.roomErr != nil {
		return errRoomStorageOff
	}
	if !roomStorageIDRe.MatchString(id) || st.entries[id] != nil {
		return fmt.Errorf("sandbox storage: bad or duplicate room id %q", id)
	}
	bucket := s.pickBucketLocked("")
	if bucket == "" {
		return errors.New("sandbox storage: no open space")
	}
	st.entries[id] = &vmStorage{VM: id, Kind: vmStorageKindHippius, Bucket: bucket, Prefix: "sbx/" + id + "/",
		Created: s.now().Unix(), OrderedDiskGiB: ordered, State: vmStorageAttaching, Room: true, Guest: guest, LocalDiskGiB: local, NetAdded: netAdded}
	st.roomsSeen.Store(true) // before the save: an answer may read it at once
	if err := s.saveStorageLocked(); err != nil {
		delete(st.entries, id)
		return fmt.Errorf("sandbox storage: %s not saved: %w", roomStorageFile, err)
	}
	return nil
}

// roomStorageAny: a sandbox folder may exist. No lock.
func (b *broker) roomStorageAny() bool {
	return b.vms != nil && b.vms.st != nil && b.vms.st.roomsSeen.Load()
}

// dropRoomStorage forgets the folder of a room reaped before its guest got
// it: no key was minted for it. "" is a no-op.
func (b *broker) dropRoomStorage(id string) {
	if id == "" || b.vms == nil {
		return
	}
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st == nil || s.st.entries[id] == nil || !s.st.entries[id].Room {
		return
	}
	delete(s.st.entries, id)
	if err := s.saveStorageLocked(); err != nil {
		log.Printf("sandboxes: %s not saved after dropping the folder of reaped room %s: %v", roomStorageFile, id, err)
	}
}

// roomStorageView is the storage field of a room's answers: kind, state, the
// local part and where the config is. Bucket, prefix and token ids never
// leave the broker. The state says "attached" only once the room has all it
// needs from the broker to connect: the key, the helper and the CA bundle
// (written together) and the checked rclone (written after them). Until the
// rclone is in, the entry is attached but the room answers "attaching": the
// helper there runs only an rclone 1.61 or newer that the image already has.
func roomStorageView(e *vmStorage) map[string]any {
	state := e.State
	if state == vmStorageAttached && !e.ClientSent {
		state = vmStorageAttaching
	}
	v := map[string]any{"kind": e.Kind, "state": state, "local_gib": e.LocalDiskGiB, "config_path": roomStoragePath, "helper_path": roomStorageHelper}
	if e.NetAdded {
		// The customer asked for it (storage_network): say what the network allows.
		v["network_added"] = true
		v["network_note"] = "This room's network allows the encrypted storage host on port 443 only, because you set storage_network. Data leaves the room only as ciphertext, encrypted with a key that stays in the room."
	}
	return v
}

// roomStorageDocs gives each listed room with a folder its ordered disk_gib
// and storage. Caller holds no lock.
func (b *broker) roomStorageDocs(docs []map[string]any) {
	if !b.roomStorageAny() {
		return
	}
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st == nil {
		return
	}
	for _, d := range docs {
		id, _ := d["id"].(string)
		s.roomStorageDocLocked(id, d)
	}
}

// roomStorageDocAs is roomStorageDocs for one answer of room id, which may
// not name the room itself. Caller holds no lock.
func (b *broker) roomStorageDocAs(id string, doc map[string]any) {
	if !b.roomStorageAny() {
		return
	}
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st != nil {
		s.roomStorageDocLocked(id, doc)
	}
}

// roomStorageDocLocked: resources.disk_gib, when present, is the ordered
// size, and storage is added. Caller holds s.mu.
func (s *vmStore) roomStorageDocLocked(id string, d map[string]any) {
	e := s.st.entries[id]
	if e == nil || !e.Room || e.State == vmStorageDeleting {
		return
	}
	if res, ok := d["resources"].(map[string]any); ok {
		res["disk_gib"] = e.OrderedDiskGiB
	}
	d["storage"] = roomStorageView(e)
}

// roomHasStorage: room id has a live folder. Caller holds no lock.
func (b *broker) roomHasStorage(id string) bool {
	if !b.roomStorageAny() {
		return false
	}
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st == nil {
		return false
	}
	e := s.st.entries[id]
	return e != nil && e.Room && e.State != vmStorageDeleting
}

// roomStorageDeleted: the guest's delete of the room was answered. The
// folder goes to deleting and its keys are revoked (storageOnDelete, off the
// request); the storage loop empties it.
func (b *broker) roomStorageDeleted(id string) {
	if b.roomHasStorage(id) {
		go b.vms.storageOnDelete(id)
	}
}

// roomStorageEgressIP is the ip_allowlist of a room's key: the hotel's
// public egress address, from its "egress_ip" label. "" when the hotel has
// no public egress_ip: then no sandbox key is minted there and the fallback
// never places a room there. A key open to every address is never minted.
func roomStorageEgressIP(h *hotel) string {
	if h == nil {
		return ""
	}
	ip := net.ParseIP(strings.TrimSpace(h.labels()["egress_ip"]))
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return ""
	}
	return ip.String()
}

// roomStorageEgressHotels: the ids of the hotels with a public egress_ip.
func (b *broker) roomStorageEgressHotels() map[string]bool {
	out := map[string]bool{}
	for _, h := range b.hotelList() {
		if roomStorageEgressIP(h) != "" {
			out[h.cfg.ID] = true
		}
	}
	return out
}

// roomStorageTarget is the room as the broker holds it now: its hotel, hotel
// room id, stop time (0: not listed yet) and whether it is live.
func (b *broker) roomStorageTarget(id string) (h *hotel, hid string, stop int64, live bool) {
	hotelID, hid, _ := strings.Cut(id, ".")
	h = b.hotelByID(hotelID)
	if h == nil {
		return nil, hid, 0, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rm := h.rooms[hid]
	if rm == nil || rm.state != stRunning || rm.deleteSent {
		return h, hid, 0, false
	}
	if !rm.expiresAt.IsZero() {
		stop = rm.expiresAt.Unix()
	}
	return h, hid, stop, true
}

// roomStorageConfig is the file the room gets: the "hippius" S3 remote with
// the folder's scoped key and the "storage" crypt remote over the folder,
// with the options the VM guest uses (vmstorage/rclone.go). The crypt
// password is not in it: it is made in the room. Errors name the field,
// never its value.
func roomStorageConfig(id string, seq int64, endpoint, region, bucket, prefix, accessKeyID string, secret hippiusSecret, expiresAt int64, ordered, local int) ([]byte, error) {
	fail := func(field string) ([]byte, error) {
		return nil, fmt.Errorf("sandbox storage config: %s invalid", field)
	}
	switch {
	case !roomStorageIDRe.MatchString(id):
		return fail("room")
	case seq < 1:
		return fail("seq")
	case !vmStorageEndpointRe.MatchString(endpoint):
		return fail("endpoint")
	case !vmStorageRegionRe.MatchString(region):
		return fail("region")
	case !vmStorageBucketRe.MatchString(bucket):
		return fail("bucket")
	case prefix != "sbx/"+id+"/":
		return fail("prefix")
	case !vmStorageAccessKeyRe.MatchString(accessKeyID):
		return fail("access_key_id")
	case !vmStorageSecretRe.MatchString(string(secret)):
		return fail("secret_access_key")
	case expiresAt <= 0:
		return fail("expires_at")
	}
	exp := time.Unix(expiresAt, 0).UTC().Format("2006-01-02T15:04:05Z")
	return []byte(fmt.Sprintf(`# Cathedral sandbox storage, key %d. Cathedral rewrites this file when the key renews: do not edit it.
# This sandbox has %d GiB of disk: %d GiB local, the rest is storage on Hippius for this sandbox only.
# Storage is not a mounted folder: copy files to and from it with one command, as root:
#   %s copy /work/data storage:data     (up)
#   %s copy storage:data /work/data     (down)
#   %s ls storage:
# The helper installs rclone if it is missing and makes the storage key on first use.
# "storage" encrypts names and contents with that key, which only this sandbox holds
# (%s/key): Cathedral has no copy, so keep one.
# "hippius" is the same folder unencrypted: hippius:%s/%s
# The access key below reaches only that folder and lapses at %s. Never share it.
[hippius]
type = s3
provider = Other
access_key_id = %s
secret_access_key = %s
endpoint = %s
region = %s
force_path_style = true
no_check_bucket = true
list_version = 2

[storage]
type = crypt
remote = hippius:%s/%s
filename_encryption = standard
directory_name_encryption = true
`, seq, ordered, local, roomStorageHelper, roomStorageHelper, roomStorageHelper, roomStorageDir, bucket, prefix, exp,
		accessKeyID, string(secret), endpoint, region, bucket, prefix)), nil
}

// The rclone the broker writes into each Hippius room (roomStorageClient). Rooms often have no
// rclone, or Debian's 1.60.1, which always sends x-amz-acl (Hippius refuses every write that
// carries it), and an allowlist room reaches s3.hippius.com only, so it cannot fetch one. 1.66.0
// is what Alpine 3.20, the hotel default image, installs. The broker fetches the release zip once
// into its state dir: the zip's sha256 is the one in downloads.rclone.org/v1.66.0/SHA256SUMS (the
// GitHub asset has the same bytes), and roomStorageRcloneSHA256 is the binary inside it (the same
// as in the release's .deb). The helper checks that sha256 again before it runs the file.
const (
	roomStorageClient       = roomStorageDir + "/rclone"
	roomStorageClientWait   = 10 * time.Minute
	roomStorageRcloneSHA256 = "8cb7a66c028a81f5ed67460d0ae7bb9996ff439451514c8586463eaa905d6f82"
)

// roomStorageRclone is where the broker gets the client; tests point it at a local server.
var roomStorageRclone = struct{ url, zipSHA256, entry, sha256, file string }{
	url:       "https://downloads.rclone.org/v1.66.0/rclone-v1.66.0-linux-amd64.zip",
	zipSHA256: "b4d304b1dc76001b1d3bb820ae8d1ae60a072afbd3296be904a3ee00b3d4fab9",
	entry:     "rclone-v1.66.0-linux-amd64/rclone",
	sha256:    roomStorageRcloneSHA256,
	file:      "rclone-v1.66.0-linux-amd64", // the checked binary, in the state dir
}

// roomStorageClientMu: one client write at a time (about 58 MiB each).
var roomStorageClientMu sync.Mutex

// The CA bundle the broker writes into each Hippius room with every key
// (roomStorageEnsure). rclone checks the S3 endpoint's certificate against
// the system CA bundle, and slim or distroless images have none: in a
// node:22-slim room (the node-22 template) every request failed with "x509:
// certificate signed by unknown authority" and no byte was stored (live test,
// 4 Dec 2026). The helper points rclone at this file only when the image has
// no system bundle and the file's sha256 matches. The file is curl's extract
// of the Mozilla roots (curl.se/ca/cacert.pem, "as of" 3 Dec 2026; its sha256
// is the one curl publishes in cacert.pem.sha256). It has ISRG Root X1 and X2:
// s3.hippius.com serves Let's Encrypt YE2 under ISRG Root YE, with Root YE
// cross-signed by X2 and X2 by X1, so the bundle verifies that chain
// (TestRoomStorageCABundleVerifiesHippius). To update it, replace the file and
// this sha256 together.
const (
	roomStorageCA       = roomStorageDir + "/ca-certificates.crt"
	roomStorageCASHA256 = "e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12"
)

//go:embed room_storage_cacert.crt
var roomStorageCABundle []byte

// roomStorageHelperScript is the room's one command. Any rclone command
// works; the helper sets the config and the crypt key, and the CA bundle when
// the image has none. The key is made in the room on first use and never
// leaves it. CATHEDRAL_STORAGE_DIR and CATHEDRAL_STORAGE_SYSTEM_CA are for
// tests.
const roomStorageHelperScript = `#!/bin/sh
# cathedral-storage: copy files to and from this sandbox's storage on Hippius.
# Written by Cathedral with the storage access key. Run it as root:
#   cathedral-storage copy /work/data storage:data     (up)
#   cathedral-storage copy storage:data /work/data     (down)
#   cathedral-storage ls storage:
# The arguments go to rclone as they are.
set -eu
dir=${CATHEDRAL_STORAGE_DIR:-` + roomStorageDir + `}
key="$dir/key"
if [ $# -eq 0 ]; then
  sed -n '2,7p' "$0" | sed 's/^# //' >&2
  exit 2
fi
# rclone 1.61 or newer only: older ones always send an x-amz-acl header, and Hippius refuses
# every write that carries one (AccessControlListNotSupported). Cathedral writes rclone 1.66.0
# to $dir/rclone, and it runs only if its sha256 matches.
rclone_ok() {
  v=$("$1" version 2>/dev/null | sed -n '1s/^rclone v\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p')
  [ -n "$v" ] || return 1
  set -- $v
  [ "$1" -gt 1 ] || [ "$2" -ge 61 ]
}
if [ -x "$dir/rclone" ] && command -v sha256sum >/dev/null 2>&1 &&
  [ "$(sha256sum "$dir/rclone" | cut -d' ' -f1)" = ` + roomStorageRcloneSHA256 + ` ]; then
  rc="$dir/rclone"
elif command -v rclone >/dev/null 2>&1 && rclone_ok rclone; then
  rc=rclone
else
  echo "cathedral-storage: rclone is not in place yet. Cathedral writes it to $dir/rclone within minutes of the start; try again soon, or install rclone 1.61 or newer (older ones send an ACL header that Hippius refuses)." >&2
  exit 1
fi
if [ ! -s "$key" ]; then
  # The key that encrypts the storage: made here, kept here, never sent to Cathedral.
  (umask 077 && "$rc" obscure "$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')" > "$key.new" && mv "$key.new" "$key")
  echo "cathedral-storage: made the storage key $key; the storage cannot be read without it, so keep a copy" >&2
fi
if [ "$(id -u)" = 0 ] && [ ! -e /root/.config/rclone/rclone.conf ] && [ ! -L /root/.config/rclone/rclone.conf ]; then
  mkdir -p /root/.config/rclone && ln -s "$dir/rclone.conf" /root/.config/rclone/rclone.conf
fi
# rclone checks the storage endpoint's certificate against the system CA bundle. Slim and
# distroless images have none (then every request fails: "certificate signed by unknown
# authority"). Then the helper points rclone at the bundle Cathedral writes to
# $dir/ca-certificates.crt, if its sha256 matches. A caller's SSL_CERT_FILE or SSL_CERT_DIR stays.
system_ca=${CATHEDRAL_STORAGE_SYSTEM_CA:-/etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/ca-bundle.pem /etc/pki/tls/cacert.pem /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/cert.pem}
has_system_ca() {
  for f in $system_ca; do
    if [ -s "$f" ]; then return 0; fi
  done
  return 1
}
if [ -z "${SSL_CERT_FILE:-}" ] && [ -z "${SSL_CERT_DIR:-}" ] && ! has_system_ca; then
  if [ -s "$dir/ca-certificates.crt" ] && command -v sha256sum >/dev/null 2>&1 &&
    [ "$(sha256sum "$dir/ca-certificates.crt" | cut -d' ' -f1)" = ` + roomStorageCASHA256 + ` ]; then
    SSL_CERT_FILE="$dir/ca-certificates.crt"
    export SSL_CERT_FILE
  else
    echo "cathedral-storage: this image has no CA certificates, and the bundle Cathedral writes to $dir/ca-certificates.crt is not in place or fails its check, so storage connections will fail. Try again in a few minutes, or install the image's ca-certificates package." >&2
  fi
fi
RCLONE_CONFIG="$dir/rclone.conf"
RCLONE_CONFIG_STORAGE_PASSWORD="$(cat "$key")"
export RCLONE_CONFIG RCLONE_CONFIG_STORAGE_PASSWORD
exec "$rc" "$@"
`

// roomStorageEnsure mints and writes a key when the room needs one: the VM
// rules (storageEnsure, spec 4.1 and 4.4) with the room's stop time as its
// paid_through and the hotel's files API as the delivery. A failure leaves
// the old key in place and RetryAt set; the loop tries again.
func (b *broker) roomStorageEnsure(ctx context.Context, id string) error {
	s := b.vms
	if s == nil {
		return errRoomStorageOff
	}
	h, hid, stop, live := b.roomStorageTarget(id)
	if !live {
		return nil // not running here (yet, or any more): the tick ends a gone room's folder
	}
	s.mu.Lock()
	if !s.storageLiveLocked() || s.st.roomErr != nil {
		s.mu.Unlock()
		return errRoomStorageOff
	}
	st := s.st
	if st.busy[id] {
		s.mu.Unlock()
		return errStorageBusy
	}
	e := st.entries[id]
	if e == nil || !e.Room || e.State == vmStorageDeleting {
		s.mu.Unlock()
		return nil
	}
	now := s.now().Unix()
	if stop == 0 {
		stop = now + roomStorageUnknownLife
	}
	if !storageNeedsTokenLocked(e, stop, now) {
		s.mu.Unlock()
		return nil
	}
	st.busy[id] = true
	pending := e.PendingTokenID
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(st.busy, id)
		s.mu.Unlock()
	}()

	// 1. A pending key from a failed or interrupted write: never delivered.
	if pending != "" {
		if err := st.client.revokeSubToken(ctx, pending); err != nil {
			s.noteHippiusErr(err)
			s.storageRetryLater(id, "")
			return err
		}
		s.mu.Lock()
		if e := st.entries[id]; e != nil && e.PendingTokenID == pending {
			e.PendingTokenID, e.PendingExpiresAt = "", 0
			if err := s.saveStorageLocked(); err != nil {
				log.Printf("sandboxes: %s not saved after revoking the pending key of %s: %v", roomStorageFile, id, err)
			}
		}
		s.mu.Unlock()
	}

	// 2. Mint, only for a hotel with a public egress_ip: never a key open to
	// every address.
	ip := roomStorageEgressIP(h)
	if ip == "" {
		log.Printf("sandboxes: no Hippius key for %s: hotel %s has no public egress_ip label, and a key open to every address is never minted", id, h.cfg.ID)
		s.storageRetryLater(id, "")
		return errRoomStorageNoEgress
	}
	s.mu.Lock()
	e = st.entries[id]
	if e == nil || e.State == vmStorageDeleting {
		s.mu.Unlock()
		return nil
	}
	now = s.now().Unix()
	exp := storageTokenExpiry(stop, now)
	name := fmt.Sprintf("csb-%s-%d", id, now)
	bucket, prefix := e.Bucket, e.Prefix
	s.mu.Unlock()
	tokID, akid, secret, err := st.client.createSubToken(ctx, name, bucket, prefix, []string{ip}, time.Unix(exp, 0))
	if err != nil {
		s.noteHippiusErr(err)
		if serr := s.storageSweep(ctx, id, false); serr != nil {
			log.Printf("sandboxes: storage sweep of %s after a failed mint: %v", id, serr)
		}
		s.storageRetryLater(id, "")
		return err
	}
	revokeNew := func(why string) string {
		if rerr := st.client.revokeSubToken(context.WithoutCancel(ctx), tokID); rerr != nil {
			log.Printf("sandboxes: storage key %s of %s not revoked after %s: %v; the next try, the teardown sweep or its expiry ends it", tokID, id, why, rerr)
			return ""
		}
		return tokID
	}
	s.mu.Lock()
	e = st.entries[id]
	if e == nil || e.State == vmStorageDeleting {
		s.mu.Unlock()
		revokeNew("a delete")
		return nil
	}
	e.PendingTokenID, e.PendingExpiresAt = tokID, exp
	e.Seq++
	seq := e.Seq
	body, berr := roomStorageConfig(id, seq, st.cfg.S3Endpoint, st.cfg.S3Region, e.Bucket, e.Prefix, akid, secret, exp, e.OrderedDiskGiB, e.LocalDiskGiB)
	var serr error
	if berr == nil {
		serr = s.saveStorageLocked() // before the write: a restart finds the key
	}
	s.mu.Unlock()
	if berr != nil || serr != nil {
		s.storageRetryLater(id, revokeNew("a failed save or a key the config cannot take"))
		if berr != nil {
			return berr
		}
		return serr
	}

	// 3. The writes: the hotel's files API. The helper (0755), the CA bundle
	// (0644), then the config (0600: the room's root reads it). All three go
	// with every key, so a room keeps a current helper and bundle.
	put := func(path, mode string, data []byte) (int, error) {
		status, _, _, err := h.do(ctx, http.MethodPut, "/v1/sandboxes/"+url.PathEscape(hid)+"/files",
			url.Values{"path": {path}, "mode": {mode}}, data, roomStorageWriteWait)
		return status, err
	}
	status, perr := put(roomStorageHelper, "755", []byte(roomStorageHelperScript))
	if perr == nil && status == 200 {
		status, perr = put(roomStorageCA, "644", roomStorageCABundle)
	}
	if perr == nil && status == 200 {
		status, perr = put(roomStoragePath, "600", body)
	}
	if perr != nil || status != 200 {
		s.storageRetryLater(id, revokeNew("a failed room write"))
		if perr != nil {
			return fmt.Errorf("sandbox storage: write to %s: %v", id, perr)
		}
		return fmt.Errorf("sandbox storage: write to %s: hotel answered %d", id, status)
	}
	s.mu.Lock()
	e = st.entries[id]
	if e == nil || e.State == vmStorageDeleting {
		s.mu.Unlock()
		revokeNew("a delete")
		return nil
	}
	oldPrev := e.PrevTokenID
	s.mu.Unlock()
	if oldPrev != "" && oldPrev != tokID {
		if err := st.client.revokeSubToken(ctx, oldPrev); err != nil {
			log.Printf("sandboxes: storage key %s of %s not revoked: %v; it lapses at its expiry and the teardown sweep ends it", oldPrev, id, err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e = st.entries[id]
	if e == nil || e.State == vmStorageDeleting {
		return nil
	}
	e.PrevTokenID, e.TokenID, e.ExpiresAt = e.TokenID, tokID, exp
	e.PendingTokenID, e.PendingExpiresAt = "", 0
	e.State, e.RetryAt = vmStorageAttached, 0
	delete(st.retry, "deliver/"+id)
	if err := s.saveStorageLocked(); err != nil {
		log.Printf("sandboxes: %s not saved after writing key %d to %s: %v", roomStorageFile, seq, id, err)
	}
	return nil
}

// handleRoomStorage is GET /v1/sandboxes/{id}/storage, for the room's own
// guest (handleRoom checked ownership): the storage block only. It never
// carries the scoped key, the bucket or the prefix: the key goes to the
// room alone, through the files the broker writes there. No hotel call.
// 404 storage_not_found: the room has no Hippius storage.
// roomStorageStart is a new Hippius room's first key, then its rclone.
func (b *broker) roomStorageStart(id string) {
	ctx := context.Background()
	if err := b.roomStorageEnsure(ctx, id); err != nil {
		log.Printf("sandboxes: storage key of %s: %v; the tick tries again", id, err)
		return
	}
	if err := b.roomStorageSendClient(ctx, id); err != nil {
		log.Printf("sandboxes: rclone for %s: %v; the tick tries again", id, err)
	}
}

// roomStorageSendClient writes the checked rclone into an attached Hippius
// room that does not have it yet, through the same files API as the config.
// The room needs no egress beyond the S3 endpoint for it. A failure costs no
// key: the next tick tries again.
func (b *broker) roomStorageSendClient(ctx context.Context, id string) error {
	s := b.vms
	if s == nil {
		return nil
	}
	roomStorageClientMu.Lock()
	defer roomStorageClientMu.Unlock()
	s.mu.Lock()
	st := s.st
	if st == nil || st.roomErr != nil || st.busy[id] {
		s.mu.Unlock()
		return nil
	}
	e := st.entries[id]
	if e == nil || !e.Room || e.State != vmStorageAttached || e.ClientSent {
		s.mu.Unlock()
		return nil
	}
	st.busy[id] = true // no key write or teardown under the send
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(st.busy, id)
		s.mu.Unlock()
	}()
	h, hid, _, live := b.roomStorageTarget(id)
	if !live {
		return nil
	}
	bin, err := roomStorageRcloneBytes(ctx, s.dir)
	if err != nil {
		return err
	}
	status, _, _, err := h.do(ctx, http.MethodPut, "/v1/sandboxes/"+url.PathEscape(hid)+"/files",
		url.Values{"path": {roomStorageClient}, "mode": {"755"}}, bin, roomStorageClientWait)
	if err != nil {
		return fmt.Errorf("write: %v", err)
	}
	if status != 200 {
		return fmt.Errorf("write: hotel answered %d", status)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := st.entries[id]; e != nil && e.Room && e.State != vmStorageDeleting {
		e.ClientSent = true
		if err := s.saveStorageLocked(); err != nil {
			log.Printf("sandboxes: %s not saved after writing rclone to %s: %v; it is written again after a restart", roomStorageFile, id, err)
		}
	}
	return nil
}

// roomStorageRcloneBytes is the pinned rclone binary: the checked copy in
// dir, or else the release zip fetched once, checked by its sha256, and the
// binary in it checked by its own. An operator can also place the binary in
// dir by hand; it is used only if its sha256 matches.
func roomStorageRcloneBytes(ctx context.Context, dir string) ([]byte, error) {
	pin := roomStorageRclone
	path := filepath.Join(dir, pin.file)
	if raw, err := os.ReadFile(path); err == nil && sha256Hex(raw) == pin.sha256 {
		return raw, nil
	}
	ctx, cancel := context.WithTimeout(ctx, roomStorageClientWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pin.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("rclone download: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rclone download: %s answered %d", pin.url, resp.StatusCode)
	}
	zipped, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, fmt.Errorf("rclone download: %v", err)
	}
	if sha256Hex(zipped) != pin.zipSHA256 {
		return nil, errors.New("rclone download: the zip failed its sha256 check")
	}
	zr, err := zip.NewReader(bytes.NewReader(zipped), int64(len(zipped)))
	if err != nil {
		return nil, fmt.Errorf("rclone download: %v", err)
	}
	var raw []byte
	for _, f := range zr.File {
		if f.Name != pin.entry {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("rclone download: %v", err)
		}
		raw, err = io.ReadAll(io.LimitReader(rc, 256<<20))
		rc.Close()
		if err != nil {
			return nil, fmt.Errorf("rclone download: %v", err)
		}
	}
	if raw == nil || sha256Hex(raw) != pin.sha256 {
		return nil, errors.New("rclone download: the binary failed its sha256 check")
	}
	if err := writeFileDurable(path, raw); err != nil {
		log.Printf("sandboxes: checked rclone not kept in %s: %v; it is fetched again next time", path, err)
	}
	return raw, nil
}

func (b *broker) handleRoomStorage(w http.ResponseWriter, bid string) {
	if !b.roomStorageAny() {
		writeErr(w, 404, "storage_not_found", "sandbox "+bid+" has no Hippius storage")
		return
	}
	s := b.vms
	s.mu.Lock()
	var e vmStorage
	found := false
	if cur := s.st.entries[bid]; cur != nil && cur.Room && cur.State != vmStorageDeleting {
		e, found = *cur, true
	}
	endpoint := s.st.cfg.S3Endpoint
	s.mu.Unlock()
	if !found {
		writeErr(w, 404, "storage_not_found", "sandbox "+bid+" has no Hippius storage")
		return
	}
	var keyExpires any
	if e.TokenID != "" {
		keyExpires = time.Unix(e.ExpiresAt, 0).UTC().Format(time.RFC3339)
	}
	egress := ""
	if u, err := url.Parse(endpoint); err == nil {
		egress = u.Hostname()
	}
	block := roomStorageView(&e)
	block["ordered_disk_gib"] = e.OrderedDiskGiB
	block["remote"] = "storage"
	block["endpoint"] = endpoint
	block["egress_host"] = egress
	block["key_expires_at"] = keyExpires
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"id": bid, "storage": block})
}

// roomStorageLoop renews keys and ends the folders of gone rooms. The
// emptying of a deleting folder is the VM storage loop's (storageTeardown).
func (b *broker) roomStorageLoop(ctx context.Context) {
	if trialSkips("Hippius sandbox storage loop") {
		return
	}
	missing := map[string]bool{}
	t := time.NewTicker(roomStorageTickEvery)
	defer t.Stop()
	for {
		missing = b.roomStorageTick(ctx, missing)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// roomStorageTick is one pass. A folder ends (deleting, keys revoked) when
// its room has an end record, or when the room is missing from its hotel's
// read room list at two ticks in a row (a room that ended while the broker
// was down gets no end record). missing is what the last tick saw missing.
func (b *broker) roomStorageTick(ctx context.Context, missing map[string]bool) map[string]bool {
	s := b.vms
	s.mu.Lock()
	if !s.storageLiveLocked() || s.st.roomErr != nil {
		s.mu.Unlock()
		return missing
	}
	guests := map[string]string{}
	for id, e := range s.st.entries {
		if e.Room && e.State != vmStorageDeleting {
			guests[id] = e.Guest
		}
	}
	s.mu.Unlock()
	now := map[string]bool{}
	var gone, live []string
	for id, guest := range guests {
		h, hid, _, ok := b.roomStorageTarget(id)
		if ok {
			live = append(live, id)
			continue
		}
		if b.endedRecord(guest, id) != nil {
			gone = append(gone, id)
			continue
		}
		if h == nil {
			continue
		}
		b.mu.Lock()
		absent := !h.roomsUnchecked && h.rooms[hid] == nil
		b.mu.Unlock()
		if absent && missing[id] {
			gone = append(gone, id)
		} else if absent {
			now[id] = true
		}
	}
	for _, id := range gone {
		log.Printf("sandboxes: room %s is gone; its Hippius folder is ended", id)
		s.storageOnDelete(id)
	}
	for _, id := range live {
		if err := b.roomStorageEnsure(ctx, id); err != nil && !errors.Is(err, errStorageBusy) {
			log.Printf("sandboxes: storage key of %s: %v", id, err)
		}
		if err := b.roomStorageSendClient(ctx, id); err != nil {
			log.Printf("sandboxes: rclone for %s: %v; the next tick tries again", id, err)
		}
	}
	return now
}

// storageRoomFallbackSwitch is POST /v1/broker/storage/sandbox-fallback
// {guests}: the guests whose disk-short sandboxes may take the fallback. []
// turns it off. Saved in sandbox-storage.json: no restart, no config write.
func (b *broker) storageRoomFallbackSwitch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		On     *bool    `json:"on"`
		Guests []string `json:"guests"`
	}
	if !readVMBody(w, r, &req, false) {
		return
	}
	if req.On == nil && req.Guests == nil {
		writeErr(w, 400, "invalid_guests", "send on (the sandbox switch), guests (who may take it; [] is none), or both")
		return
	}
	for _, g := range req.Guests {
		if !roomStorageGuestRe.MatchString(g) {
			writeErr(w, 400, "invalid_guests", "a guest id must match "+roomStorageGuestRe.String())
			return
		}
	}
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	if st.roomErr != nil {
		writeErr(w, 503, "storage_state_not_loaded", roomStorageFile+" did not read at start; fix it and restart the broker")
		return
	}
	prevOn, prev := st.roomOn, st.roomGuests
	on, guests := prevOn, prev
	if req.On != nil {
		on = *req.On
	}
	if req.Guests != nil {
		guests = slices.Clone(req.Guests)
		slices.Sort(guests)
		guests = slices.Compact(guests)
	}
	st.roomOn, st.roomGuests = on, guests
	if err := s.saveRoomStorageLocked(); err != nil {
		st.roomOn, st.roomGuests = prevOn, prev
		log.Printf("sandboxes: %s not saved: %v", roomStorageFile, err)
		writeErr(w, 500, "state_not_saved", "the switch could not be recorded")
		return
	}
	log.Printf("sandboxes: Hippius sandbox switch on %v, guests %v (were %v, %v)", on, guests, prevOn, prev)
	if on && !prevOn {
		// The loop reads the signer, master key and balance only for a switch
		// that is on: read them now, not at the next tick.
		select {
		case st.kick <- struct{}{}:
		default:
		}
	}
	writeJSON(w, 200, map[string]any{"on": on, "fallback_guests": append([]string{}, guests...), "vm_fallback_on": st.buckets.FallbackOn})
}

// roomStorageNetworkGuard: "" lets a live network change through. For a room
// whose disk is on Hippius it answers the refusal when the new policy would not
// reach the S3 endpoint, unless the caller passed storage_network false, which
// accepts that the storage stops syncing. The customer keeps the last word:
// the room's data stays on Hippius and its network can be cut again at will.
func (b *broker) roomStorageNetworkGuard(id string, net any, storageNetwork any) string {
	if !b.roomHasStorage(id) {
		return ""
	}
	if off, ok := storageNetwork.(bool); ok && !off {
		return ""
	}
	s := b.vms
	s.mu.Lock()
	var host string
	if s.st != nil {
		if u, err := url.Parse(s.st.cfg.S3Endpoint); err == nil {
			host = u.Hostname()
		}
	}
	s.mu.Unlock()
	if host == "" || roomNetworkReaches(net, host) {
		return ""
	}
	return "this room's disk is on encrypted storage that syncs through " + host + " on port 443. " +
		"Keep that host allowed, or send storage_network false to cut it and stop the storage from syncing."
}
