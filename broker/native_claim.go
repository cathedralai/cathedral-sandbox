package main

// Native creates claim ready rooms (spec 2c step 1, AB#1090; option (a)).
//
// A native POST /v1/sandboxes of a guest with ready_rooms on claims a ready
// room when it passes the native rule (nativeReadyKeyOf); otherwise it goes
// cold, byte for byte as today. The claim itself is the compat claim path
// (ready_rooms.go claimReady, claim_record.go answerClaimWin): the same
// placement, share, limits, journal and billing. Only the answer differs:
// 202 in the cold native shape with id <hotel>.<room>, plus run_id, the
// attempt id the meter names (nativeClaimAnswerOf). For a guest with
// claim_names_sandbox on, the claim names the create's cathedral_sandbox_id
// label when it is a lower-case UUID, so its receipt links the room to that
// sandbox as a cold create's does; otherwise it names the attempt id
// (claimSandboxIDOf).
//
// Replay (spec 2c section 2). A keyed native create of a guest with
// ready_rooms on runs compat's idempotency runner (compat.go idemRun) on the
// native door, under WithoutCancel, so a retry after a client timeout gets
// the room. Every other native create takes today's path, which ignores the
// key: the API's keys may be reused across rebooks (spec Q2b). A key that
// already has a native answer or a claim outcome stays on the runner after
// the guest's flag turns off, so its retries still replay (the rollback).
//
// The would-claim counter (wouldClaims) counts every native create that
// reaches admission while the pool is configured, whatever the guest's
// flag: which of the three gates it fails (the flag, a reachable pool
// hotel, a body that matches a key), the key its body matches or the first
// rule that sends it cold, and the template or image it named. One day of
// counts shows per guest which fix would let its creates claim. It changes
// no answer.

import (
	"context"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// nativeReadyFields is every field a native ready-room create may carry
// after template expansion (spec 2c rule 4; template is gone by then): the
// claim sends the front only its id and the lifetime, so any other
// field (env, entrypoint, user, workdir, registry_auth, workspace,
// snapshot_id, hotel_labels, tunables) sends the create cold. A field added
// to the native create later goes cold until it is listed here.
//
// hotels and placement (spec 2d, with G4): the claim and the cold miss both
// take only the listed hotels (takeReadyRoom's pl.allows, createMany's pl).
// Only placement "require" (or none, the same) claims: "prefer" may fall
// back to other hotels on a cold create, so it goes cold as "placement".
var nativeReadyFields = map[string]bool{
	"image": true, "resources": true, "network": true, "ttl_seconds": true, "labels": true,
	"sealed": true, "create_timeout_seconds": true, "count": true, "start": true,
	"hotels": true, "placement": true,
}

// hotelDefaultResources are the hotel's Resources defaults
// (cathedral/sandbox_api.py, Resources): a room created with a resource
// field absent gets exactly these, so an absent field matches a key at
// these values (spec 2c rule 5). TestAbsentResourcesMatchHotelDefault pins
// them to the hotel's source.
var hotelDefaultResources = map[string]float64{"vcpu": 1, "memory_gib": hotelDefaultMemoryGiB, "disk_gib": 10}

// hotelTTLMaxSeconds is the hotel's TTL_MAX_SECONDS (sandbox_api.py) and
// the claim front's lifetime bound.
const hotelTTLMaxSeconds = 48 * 3600

// The hotel's label grammar (sandbox_api.py _LABEL_KEY_RE, _LABEL_VALUE_RE).
// A cold create with another label is refused by the hotel; a claim never
// shows the hotel its labels, so such a create goes cold to get that answer.
var (
	nativeLabelKey   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,62}$`)
	nativeLabelValue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$`)
)

// nativeClaimInput is what the native rule reads of one create.
type nativeClaimInput struct {
	// view is the body after template expansion and nativeNetwork, before
	// the clamps and pl.apply (which deletes sealed and the placement
	// fields): the fields the customer sent.
	view map[string]any
	// payload is the hotel body after the clamps and pl.apply: the image,
	// resources, network and lifetime the room would get.
	payload map[string]any
	count   int
	// header: a fresh (X-Escape-Fresh*), dedicated, owner-signed or
	// create-bytes (X-Broker-Return-Create-Request) request.
	header bool
	key    string // the Idempotency-Key
}

// nativeReadyKeyOf is the pool key native create in claims from, or nil
// and the first rule that sends it cold (spec 2c section 2, rules 2 to 8;
// rule 1, the guest's flag, is the caller's): count, header, fields,
// key_prefix, sealed, start, labels, network, ttl, resources or image.
func (b *broker) nativeReadyKeyOf(in nativeClaimInput) (*poolKey, string) {
	if in.count != 1 {
		return nil, "count"
	}
	if in.header {
		return nil, "header"
	}
	for f := range in.view {
		if !nativeReadyFields[f] {
			return nil, "fields"
		}
	}
	if v, ok := in.view["image"]; ok {
		if _, isStr := v.(string); !isStr {
			return nil, "fields" // the object form, with or without registry_auth
		}
	}
	if strings.HasPrefix(in.key, claimAutoKeyPrefix) {
		return nil, "key_prefix"
	}
	if v, ok := in.view["sealed"]; ok && v != true {
		return nil, "sealed"
	}
	if v, ok := in.view["placement"]; ok && v != nil && v != "require" {
		return nil, "placement"
	}
	// A start that is there must be a start; absent is none. It must be
	// the key's (spec 2a): a key's room ran its start at pool create, so a
	// create without that start, or with another, never takes it.
	start := ""
	if v, ok := in.view["start"]; ok {
		s, isStr := v.(string)
		if !isStr || s == "" {
			return nil, "start"
		}
		start = s
	}
	if !nativeLabelsOK(in.view["labels"]) {
		return nil, "labels"
	}
	if !nativeDenyAll(in.payload["network"]) {
		return nil, "network"
	}
	if ttl, ok := numberOf(in.payload["ttl_seconds"]); !ok || ttl != float64(int(ttl)) || ttl < 1 || ttl > hotelTTLMaxSeconds {
		// Unknown after the clamps (absent for a guest that is not
		// metered), or one the hotel would refuse.
		return nil, "ttl"
	}
	res, ok := nativeResources(in.payload["resources"])
	if !ok {
		return nil, "resources"
	}
	image, _ := in.payload["image"].(string)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pool == nil || image == "" {
		return nil, "image"
	}
	// The first rule a miss fails, in key order: the image, then the start
	// (no key of that image has this start), then the resources.
	imageSeen, startSeen := false, false
	for _, k := range b.pool.keys {
		if k.image != image {
			continue
		}
		imageSeen = true
		if k.start != start {
			continue
		}
		startSeen = true
		if sameResources(res, k.resources) {
			return &k, k.name
		}
	}
	if imageSeen && !startSeen {
		return nil, "start"
	}
	if imageSeen {
		return nil, "resources"
	}
	return nil, "image"
}

// nativeLabelsOK: labels are absent, null, or an object of string values
// the hotel accepts, with none of the broker's own label keys (createMany
// sets those on a cold create).
func nativeLabelsOK(v any) bool {
	if v == nil {
		return true
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	for k, x := range m {
		s, isStr := x.(string)
		if !isStr || !nativeLabelKey.MatchString(k) || (s != "" && !nativeLabelValue.MatchString(s)) || k == guestLabel || k == batchLabel {
			return false
		}
	}
	return true
}

// nativeDenyAll: the network after nativeNetwork is deny_all with no allow
// list (spec 2c rule 6): the string "deny_all", or the object with mode
// deny_all and allow absent or empty (no network at all becomes the latter
// in nativeNetwork). The API sends {"mode": "deny_all"} with no allow (Spock
// N1); the hotel reads a missing allow as an empty one, the same policy
// (cathedral/sandbox_server.py _network_spec and _allow_list). Any other
// member, a null or non-empty allow, or another mode goes cold. A claimed
// room starts deny_all and may change its network later (spec 2a). An
// internet create stays cold even on a claim_internet key: the claim's
// network switch (claimWantsInternet) reads only the object form, and
// native may send the string (follow-up, Spock F3).
func nativeDenyAll(v any) bool {
	switch n := v.(type) {
	case string:
		return n == "deny_all"
	case map[string]any:
		if n["mode"] != "deny_all" {
			return false
		}
		for k := range n {
			if k != "mode" && k != "allow" {
				return false
			}
		}
		a, has := n["allow"]
		if !has {
			return true
		}
		l, isList := a.([]any)
		return isList && len(l) == 0
	}
	return false
}

// nativeResources is a create's resources with every absent field at the
// hotel's default (hotelDefaultResources). Not an object: false.
func nativeResources(v any) (map[string]any, bool) {
	out := map[string]any{}
	if v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		for k, x := range m {
			out[k] = x
		}
	}
	for k, d := range hotelDefaultResources {
		if _, ok := out[k]; !ok {
			out[k] = d
		}
	}
	return out, true
}

// nativeNamed is what a native create named, before template expansion:
// template:<name>, image:<ref>, or none.
func nativeNamed(payload map[string]any) string {
	if t, _ := payload["template"].(string); t != "" {
		return "template:" + t
	}
	if ref := createImageRef(payload); ref != "" {
		return "image:" + ref
	}
	return "none"
}

// nativeReplays reports whether native create r of guest g runs the
// idempotency runner (spec 2c section 2): it carries an Idempotency-Key, it
// is not an Escape fresh create (those keep their own replay and refuse the
// key, escape_fresh_create.go), the broker has ready rooms, and the guest
// has ready_rooms on or the key already has a native answer or a claim
// outcome. A guest that never had the flag has neither, so its creates keep
// today's path.
func (b *broker) nativeReplays(g *guestState, r *http.Request) bool {
	key := r.Header.Get("Idempotency-Key")
	if key == "" || hasFreshHeader(r) || b.pool == nil {
		return false
	}
	if b.readyRoomsOn(g) {
		return true
	}
	k := g.cfg.ID + "|" + r.URL.Path + "|" + key
	if b.pool.claimOutcome(k) != nil {
		return true
	}
	b.compat.mu.Lock()
	defer b.compat.mu.Unlock()
	e := b.compat.idem[k]
	return e != nil && e.door == idemDoorNative
}

// nativeUnkeyedRequest is the request record of a native create that runs
// outside the runner: one with no Idempotency-Key from a guest with
// ready_rooms on (claimRequestOf gives it an auto: key no retry can name).
// A keyed create outside the runner never claims: its claim outcome would
// be published nowhere and its retry could claim a second room.
func (b *broker) nativeUnkeyedRequest(g *guestState, r *http.Request, raw []byte) *claimRequest {
	if r.Header.Get("Idempotency-Key") != "" || hasFreshHeader(r) {
		return nil
	}
	rq := b.claimRequestOf(g, "", raw)
	if rq != nil {
		rq.native, rq.fingerprint = true, nativeFingerprintOf(raw)
	}
	return rq
}

// keyedCreateContext is the context of a keyed native create under the
// runner (spec 2c section 2): it outlives its caller, as an Escape fresh
// create does, so a retry after a client timeout gets the room rather than
// a 499; with no create_timeout_seconds its slot wait is bounded by
// freshSlotWait (60 s), since no caller can end it.
func keyedCreateContext(ctx context.Context, pl *placement, tRecv time.Time) context.Context {
	if pl.deadline.IsZero() {
		pl.deadline = tRecv.Add(freshSlotWait)
	}
	return context.WithoutCancel(ctx)
}

// Bounds of the would-claim counter's memory: the template or image a
// create named is the customer's text.
const (
	wouldNamedMax = 32  // distinct names kept per guest; later ones count as "other"
	wouldNamedLen = 160 // bytes of one name kept
)

// The gates a native create passes to claim, in the order the counter names
// them. A create that passes all three counts as would_claim; whether a
// ready room is there at that moment is supply, not a gate.
const (
	gateFlagOff     = "flag_off"      // the guest has no ready_rooms
	gateNoPoolHotel = "no_pool_hotel" // no pool hotel the create can reach
	gateNoKey       = "no_key"        // the body matches no key
	gateWouldClaim  = "would_claim"
)

// gatesOf names the gates a create fails, joined by "+" in gate order, or
// would_claim when it fails none.
func gatesOf(flagOff, noPoolHotel, noKey bool) string {
	var out []string
	for _, g := range []struct {
		failed bool
		name   string
	}{{flagOff, gateFlagOff}, {noPoolHotel, gateNoPoolHotel}, {noKey, gateNoKey}} {
		if g.failed {
			out = append(out, g.name)
		}
	}
	if len(out) == 0 {
		return gateWouldClaim
	}
	return strings.Join(out, "+")
}

// nativeGates is which of the first two gates a native create of g, placed
// by pl, fails. A pool hotel is one the pool fills by its fixed rules
// (poolCreateRefusalLocked: strict attestation, not a miner, not reserved
// for any guest); the create reaches it when g's hotels and the create's
// placement allow it (takeReadyRoom's g.allowsHotel and pl.allows). A pool
// hotel's state now (attestation, free slots, ready rooms) is supply and
// not counted here.
func (b *broker) nativeGates(g *guestState, pl placement) (flagOff, noPoolHotel bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	flagOff = !g.limits.ReadyRooms
	for _, h := range b.hotelList() {
		if strictAttestation(h) && h.cfg.MinerHotkey == "" && h.reservedFor() == "" && g.allowsHotel(h) && pl.allows(h) {
			return flagOff, false
		}
	}
	return flagOff, true
}

// wouldClaims is the would-claim counter (spec 2c 3.3), shown on GET
// /v1/broker/ready-rooms. Its mutex is a leaf: nothing is taken under it.
type wouldClaims struct {
	mu     sync.Mutex
	since  time.Time
	guests map[string]*wouldGuest
}

type wouldGuest struct {
	creates int64
	gates   map[string]int64            // gatesOf -> creates
	key     map[string]map[string]int64 // key the body matches -> named -> creates
	noKey   map[string]map[string]int64 // first rule the body fails -> named -> creates
	names   map[string]bool
}

// record counts one native create of guest: the gates it fails (gatesOf),
// the key k its body matches or the rule it fails, and what it named.
func (c *wouldClaims) record(guest, gates string, k *poolKey, rule, named string) {
	if len(named) > wouldNamedLen {
		named = named[:wouldNamedLen]
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.guests == nil {
		c.guests, c.since = map[string]*wouldGuest{}, time.Now()
	}
	wg := c.guests[guest]
	if wg == nil {
		wg = &wouldGuest{gates: map[string]int64{}, key: map[string]map[string]int64{}, noKey: map[string]map[string]int64{}, names: map[string]bool{}}
		c.guests[guest] = wg
	}
	if !wg.names[named] {
		if len(wg.names) >= wouldNamedMax {
			named = "other"
		}
		wg.names[named] = true
	}
	by, result := wg.noKey, rule
	if k != nil {
		by, result = wg.key, k.name
	}
	if by[result] == nil {
		by[result] = map[string]int64{}
	}
	by[result][named]++
	wg.gates[gates]++
	wg.creates++
}

// view is the counter as GET /v1/broker/ready-rooms shows it.
func (c *wouldClaims) view() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	guests := map[string]any{}
	ids := make([]string, 0, len(c.guests))
	for id := range c.guests {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		wg := c.guests[id]
		copyBy := func(src map[string]map[string]int64) map[string]any {
			out := map[string]any{}
			for result, byName := range src {
				names := map[string]int64{}
				for n, v := range byName {
					names[n] = v
				}
				out[result] = names
			}
			return out
		}
		gates := map[string]int64{}
		for g, v := range wg.gates {
			gates[g] = v
		}
		guests[id] = map[string]any{"creates": wg.creates, "would_claim": wg.gates[gateWouldClaim], "gates": gates,
			"body": map[string]any{"key": copyBy(wg.key), "no_key": copyBy(wg.noKey)}}
	}
	out := map[string]any{"guests": guests}
	if !c.since.IsZero() {
		out["since"] = c.since.UTC().Format(time.RFC3339)
	}
	return out
}
