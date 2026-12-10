// Hotel choice, snapshots and image prefetch through central booking.
//
// Hotel choice: a create (and a prefetch) can name hotels, or ask for hotels
// by label. "hotels": ["a", "b"] keeps only those hotels. "hotel_labels":
// {"sealed": "true"} keeps hotels with every pair. "exclude_hotel_labels"
// drops hotels with any pair. The broker removes these fields before it
// calls a hotel.
//
// Snapshots: a snapshot lives on the hotel that made it. The broker gives
// it the id "<hotel>.<hotel snapshot id>", like a room id. A fork with that
// id goes only to that hotel. The broker labels each snapshot with the guest
// and puts the guest id in front of a snapshot name, so a guest sees, forks,
// pushes and deletes only its own snapshots. To start rooms from a snapshot
// on any hotel, push it to a registry and create from the image.
//
// Prefetch: POST /v1/images/prefetch pulls images on the chosen hotels in the
// background. GET /v1/images/prefetch/<id> gives the state on each hotel.
// The optional registry login goes to the hotels and is not kept.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- hotel choice

var chipIDHex = regexp.MustCompile(`(?i)^[0-9a-f]{128}$`)

// preferChip, when preferChipID is set and at least one weighted hotel matches
// that CHIP_ID, zeroes the weight of every non-matching hotel (soft prefer).
func preferChip(hotels []*hotel, weight []float64, total float64, preferChipID string) float64 {
	if preferChipID == "" || total <= 0 {
		return total
	}
	matchTotal := 0.0
	for i, h := range hotels {
		if weight[i] > 0 && strings.EqualFold(h.adm.chipFull, preferChipID) {
			matchTotal += weight[i]
		}
	}
	if matchTotal <= 0 {
		return total
	}
	for i, h := range hotels {
		if weight[i] > 0 && !strings.EqualFold(h.adm.chipFull, preferChipID) {
			total -= weight[i]
			weight[i] = 0
		}
	}
	return matchTotal
}

// placement limits where a create can go.
type placement struct {
	ids     map[string]bool   // empty: any hotel
	match   map[string]string // the hotel has every pair
	exclude map[string]string // the hotel has none of the pairs
	only    *hotel            // a fork: the hotel that holds the snapshot
	// snapshotRef is the broker snapshot id the guest sent; hotelSnap is the
	// id on the hotel. snapshotFallback is set only after the source hotel
	// could not take the fork and a verified shared copy exists (snapshot_restore.go).
	snapshotRef, hotelSnap string
	snapshotFallback       *snapshotFallbackEntry
	allowed                map[string]bool // non-empty: the guest may use only these hotels (guests.go)
	// hotelWorkspace: the hotel name of the workspace the create mounts
	// (workspaces.go). only is then the hotel that holds it.
	hotelWorkspace string
	// prefer: "placement": "prefer". When every named hotel is down or full,
	// the create may go to another hotel of the same class (fallbackFor).
	prefer bool
	// class: set only on a fallback, always "sealed" (the one class, AB#776):
	// the hotel must be of that class, on top of every rule above.
	class string
	// policy: the guest's placement policy (capacity.go), nil for a guest
	// with none. tier: "" for any tier the policy reaches, or "prefer" or
	// "allow" for that tier only (pick tries prefer, then allow).
	policy *guestPolicy
	tier   string
	// guest: the guest id (set by scope). A hotel reserved for another
	// guest never matches; an empty guest matches no reserved hotel. A hotel
	// lent from this guest never matches either (lend.go).
	guest string
	// yield: the guest's yield rules the create's labels match (yield.go).
	yield []*yieldRule
	// image: the image the create runs, for the warm preference (prewarm.go).
	image string
	// noLent: a workspace create. A lent hotel is destroyed at reclaim, so it
	// never holds a workspace (lend.go).
	noLent bool
	// hippius: a Hippius fallback room (room_storage.go), base local disk;
	// it may use the hotel's hippius_admit_used_pct (disk.go diskFitsPlaced).
	hippius bool
	// storageNet: the create set "storage_network": true. If its disk overflows
	// to Hippius, the room's network is widened to s3.hippius.com:443 only
	// (room_storage.go); without it the overflow is refused for a room that
	// cannot reach Hippius.
	storageNet bool
	// forkReserve: pick's first pass for a create that is not a fork; it
	// leaves each hotel's fork reserve free (snapshot_hold.go).
	forkReserve bool
	// ownHostsOnly: "own_hosts_only": true. No miner hotel (isMinerHotel)
	// matches, whatever the guest policy says, so no retry, fallback or
	// queue move can reach one either.
	ownHostsOnly bool
	// preferChipID / requireChipID (dedicated customer Q10): soft (or hard) match on
	// the hotel's admitted SNP CHIP_ID (128 hex).
	preferChipID  string
	requireChipID bool
	// fresh: an AB#683 fresh create (escape_fresh_create.go). only is then
	// its assigned hotel; the create is sent there once or not at all.
	fresh *freshCreate
	// diskGiB: the create's resources.disk_gib (0: the hotel default). Above
	// the base disk it must fit a hotel's disk budget (disk.go).
	diskGiB int
	// memGiB: the create's resources.memory_gib (0: the hotel default, 4).
	// On a mem_quota_admit hotel it must fit the hotel's memory quota
	// (quota_mem.go).
	memGiB int
	// registryAuth: the create carries the guest's own registry login
	// (image.registry_auth, AB#817). Only a hotel whose create leg is
	// encrypted to the room runtime matches (encryptedCreateLeg), on every
	// retry, fallback and queue move too.
	registryAuth bool
	// deadline: the create's create_timeout_seconds as a time (zero: none,
	// AB#862). A create still waiting for a hotel create slot at this time
	// ends with 503 create_timeout; one already sent to a hotel is not cut.
	deadline time.Time
	// dedicated, dedicatedGen: the validated X-Cathedral-Dedicated-Hotel
	// marker (pin_only.go). A pin_only hotel matches only this hotel at this
	// generation, on every pick, retry, queue move and recheck.
	dedicated    string
	dedicatedGen uint64
}

func (pl placement) selects(h *hotel) bool {
	if h.held() {
		return false // a custom guest holds the host: no pick, retry or prefetch (custom_guest_hold.go)
	}
	if h.cfg.MinerHotkey != "" && !pl.policy.minerOptIn(h) {
		return false
	}
	if pl.ownHostsOnly && isMinerHotel(h) {
		return false
	}
	if pl.registryAuth && !encryptedCreateLeg(h) {
		return false
	}
	if len(pl.allowed) > 0 && !pl.allowed[h.cfg.ID] {
		return false
	}
	if len(pl.ids) > 0 && !pl.ids[h.cfg.ID] {
		return false
	}
	if r := h.reservedFor(); r != "" && r != pl.guest {
		return false
	}
	if pin, gen := h.pinState(); (pin || h.quarantined()) && (pl.dedicated != h.cfg.ID || pl.dedicatedGen != gen) {
		return false // a shared create never reaches a pin_only hotel (pin_only.go)
	}
	if l := h.lentFrom(); l != "" && (l == pl.guest || pl.noLent) {
		return false
	}
	if pl.policy != nil {
		t := pl.policy.tier(h) // deny wins: a denied hotel has no tier
		if t == "" || (pl.tier != "" && t != pl.tier) {
			return false
		}
	}
	// Every hotel is sealed (AB#776), so every create is a sealed create and
	// needs no opt-in: the guest's hotel set and policy (above) decide.
	if pl.class != "" && hotelClass(h) != pl.class {
		return false
	}
	for k, v := range pl.match {
		if h.labels()[k] != v {
			return false
		}
	}
	for k, v := range pl.exclude {
		if h.labels()[k] == v {
			return false
		}
	}
	return true
}

// withoutDisk is pl with no disk check at all: the hotels pl allows by room
// alone (disk.go noDiskCheck).
func (pl placement) withoutDisk() placement { pl.diskGiB = noDiskCheck; return pl }

func (pl placement) allows(h *hotel) bool {
	return (pl.only == nil || pl.only == h) && pl.selects(h)
}

// apply removes the broker fields from a create body and sets the hotel
// snapshot id. network_capability is left for the hotel (TUN / CapAdd).
func (pl placement) apply(payload map[string]any) {
	delete(payload, "hotels")
	delete(payload, "hotel_labels")
	delete(payload, "exclude_hotel_labels")
	delete(payload, "sealed")
	delete(payload, "placement")
	delete(payload, "own_hosts_only")
	delete(payload, "prefer_chip_id")
	delete(payload, "require_chip_id")
	if pl.hotelSnap != "" {
		payload["snapshot_id"] = pl.hotelSnap
	}
	if pl.hotelWorkspace != "" {
		setWorkspaceName(payload, pl.hotelWorkspace)
	}
}

// noRoom is the answer when pick finds no hotel and no hotel was tried.
// Caller must NOT hold b.mu; noRoomReason locks.
func (b *broker) noRoom(pl placement) createResult {
	if pl.fresh != nil {
		return freshUnavailable(pl.fresh)
	}
	if pl.only != nil && pl.hotelSnap == "" && pl.hotelWorkspace != "" {
		return createResult{status: 503, header: http.Header{"Retry-After": {"5"}}, doc: errDoc("workspace_hotel_unavailable",
			"the hotel that holds this workspace has no free room or does not answer; retry later")}
	}
	if pl.only != nil {
		return createResult{status: 503, header: http.Header{"Retry-After": {"5"}}, doc: errDoc("snapshot_hotel_unavailable",
			"the hotel that holds this snapshot has no free room or does not answer; retry later, or push the snapshot to a registry and create from the image")}
	}
	return b.noRoomReason(pl)
}

// noRoomReason distinguishes "hotels down" from "hotels full" so a dead hotel
// (e.g. green) is not reported as 429 all hotels are full. The status and code
// are as before; the error also carries "reason": the count of matching hotels
// in each state, so a guest (and an operator reading logs) sees why nothing fit.
// Hotels waiting for admission (admission.go) count as "pending_admission";
// when only those match, the code is hotels_not_admitted.
func (b *broker) noRoomReason(pl placement) createResult {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	var matching, down, draining, silent, resting, pending, full, free, capped, memFull int
	mb := b.minerBudgetNow()
	for _, h := range b.hotelList() {
		if !pl.allows(h) {
			continue
		}
		matching++
		switch {
		case !h.ok:
			down++
		case h.drain():
			draining++
		case h.listSilent:
			silent++ // its room list does not answer (list_silence.go)
		case now.Before(h.backoffUntil):
			resting++
		case !b.admitted(h, now) || b.awaitsRoomCheck(h) || !b.freshAttestOK(h, now):
			pending++ // a miner hotel without a fresh pass waits like admission (fresh_attest.go)
		case b.freeFor(h) > 0 && mb.limit(h) == 0:
			full++ // a miner cap (placement.go) takes no more rooms here
			capped++
		case b.freeFor(h) > 0 && h.capByMemQuota(1, pl.memGiB, now) == 0:
			full++ // its memory quota has no room of this size, or no good read (quota_mem.go)
			memFull++
		case b.freeFor(h) > 0:
			free++
		default:
			full++
		}
	}
	unavailable := down + draining + silent + resting + pending
	reason := map[string]int{"matching": matching, "down": down, "draining": draining, "list_silent": silent, "resting": resting,
		"pending_admission": pending, "full": full}
	if capped > 0 {
		reason["miner_capped"] = capped
	}
	if memFull > 0 {
		reason["quota_mem_full"] = memFull
	}
	ra := http.Header{"Retry-After": {"5"}}
	answer := func(status int, code, msg string) createResult {
		doc := errDoc(code, msg)
		doc["reason"] = reason
		return createResult{status: status, header: ra, doc: doc}
	}
	if matching == 0 {
		return answer(409, "no_matching_hotel", "no hotel matches the hotel selection")
	}
	if free > 0 {
		// Race: a room freed between pick and noRoom; still ask the guest to retry.
		return answer(429, "no_free_rooms", "all hotels are full; retry later")
	}
	if pending > 0 && pending == unavailable && full == 0 {
		return answer(503, "hotels_not_admitted", "the selected hotels have not passed admission (health and attestation) yet; retry later")
	}
	if unavailable > 0 && full == 0 {
		if silent > 0 {
			return answer(503, "hotels_unavailable", "selected hotels are down, draining or not listing their rooms; retry later")
		}
		return answer(503, "hotels_unavailable", "selected hotels are down or draining; retry later")
	}
	if unavailable > 0 {
		return answer(503, "hotels_unavailable", "selected hotels are down or full; retry later")
	}
	return answer(429, "no_free_rooms", "all hotels are full; retry later")
}

func errDoc(code, msg string) map[string]any {
	return map[string]any{"error": map[string]string{"code": code, "message": msg}}
}

type apiErr struct {
	status    int
	code, msg string
}

func (e *apiErr) Error() string { return e.code + ": " + e.msg }

// encryptedCreateLeg reports whether a create body sent to h is encrypted all
// the way to the room runtime that reads it. Only guest TLS qualifies: TLS
// terminates inside the sealed guest on a key its SNP attestation names
// (miner_tls.go), so the host never sees registry_auth. Sealed hotels without
// guest TLS may terminate on the host; unsealed https still exposes the body
// to the hotel process. AB#817: sealed-only — no unsealed create leg.
func encryptedCreateLeg(h *hotel) bool {
	return h.guestTLS()
}

// createImageRef is the image reference of a create: the string form, or the
// "image" of the object form {"image", "registry_auth"} (AB#817). "" for none.
func createImageRef(payload map[string]any) string {
	switch v := payload["image"].(type) {
	case string:
		return v
	case map[string]any:
		ref, _ := v["image"].(string)
		return ref
	}
	return ""
}

// createRegistryAuth checks the registry login of an object form image. It
// reports whether the create carries one. The login goes to the hotel in the
// create bytes and nowhere else: no message here names a value.
func createRegistryAuth(payload map[string]any) (*apiErr, bool) {
	img, ok := payload["image"].(map[string]any)
	if !ok {
		return nil, false
	}
	raw, ok := img["registry_auth"]
	if !ok || raw == nil {
		return nil, false
	}
	auth, ok := raw.(map[string]any)
	if !ok || len(auth) != 2 {
		return &apiErr{400, "invalid_registry_auth", "registry_auth needs exactly username and password"}, true
	}
	for _, k := range []string{"username", "password"} {
		if s, _ := auth[k].(string); s == "" {
			return &apiErr{400, "invalid_registry_auth", "registry_auth needs non-empty username and password"}, true
		}
	}
	return nil, true
}

// localImageRefusal refuses an image reference a guest sends that names a
// hotel-local artifact instead of a registry image. A hotel keeps every
// guest's snapshot images (cathedral-snap-<id>) in its one Docker image
// store, and a create resolves a local image before it pulls, so naming a
// snapshot image would start that snapshot whoever made it. Snapshots are
// scoped to their guest on snapshot_id (findSnapshot): a fork goes there, and
// a snapshot meant for other hotels is pushed to a registry first. An image
// id (sha256:..., or a bare hex id) can name any local image the same way.
func localImageRefusal(ref string) *apiErr {
	r := strings.ToLower(strings.TrimSpace(ref))
	if strings.HasPrefix(r, "sha256:") || isImageID(r) {
		return &apiErr{422, "image_reference_refused", "name an image by repository and tag, not by image id"}
	}
	if strings.HasPrefix(imageRepoName(r), "cathedral-snap-") {
		return &apiErr{422, "snapshot_image_by_name", "start from a snapshot with snapshot_id; a snapshot image cannot be named in image"}
	}
	return nil
}

// imageRefPattern is the hotel's image reference grammar, byte for byte
// (_IMAGE_REF_RE in cathedral/sandbox_api.py): optional registry, repository,
// then a :tag or an @sha256 digest. A name with neither is refused, not read
// as :latest: every hotel refuses it, and a mutable implicit tag would also
// split warm-cache keys (AB#868). image_ref_test.go pins the parity.
const imageRefPattern = `^(?:(?P<registry>[a-z0-9][a-z0-9._-]*(?::[0-9]+)?)/)?(?P<repository>[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*?)` +
	`(?::(?P<tag>[A-Za-z0-9][A-Za-z0-9_.-]{0,127})|@(?P<digest>sha256:[0-9a-f]{64}))$`

var (
	imageRefRE = regexp.MustCompile(imageRefPattern)
	// The same grammar without the tag or digest: such a ref only lacks one.
	untaggedRefRE = regexp.MustCompile(`^(?:[a-z0-9][a-z0-9._-]*(?::[0-9]+)?/)?[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*$`)
	// An Agent IDE template uid, which the hotel resolves to an image (sandbox_api.py _TEMPLATE_UID_RE).
	templateUIDRE = regexp.MustCompile(`^sbt-[a-z0-9][a-z0-9-]{0,48}$`)
)

// imageRefRefusal refuses a guest's image reference before anything is
// placed, started or pulled: a hotel-local artifact (localImageRefusal), or a
// reference no hotel accepts. A create may also name a template uid; a
// prefetch may not (the hotel's prefetch takes registry references only).
func imageRefRefusal(ref string, templateOK bool) *apiErr {
	if e := localImageRefusal(ref); e != nil {
		return e
	}
	if imageRefRE.MatchString(ref) || (templateOK && templateUIDRE.MatchString(ref)) {
		return nil
	}
	shown := ref
	if len(shown) > 200 {
		shown = shown[:200] + "..."
	}
	if untaggedRefRE.MatchString(ref) {
		return &apiErr{400, "invalid_image_reference", fmt.Sprintf(
			"image %q has no tag or digest: add :tag or @sha256:<digest>, for example %s:<tag>; an untagged name is not read as :latest", shown, shown)}
	}
	return &apiErr{400, "invalid_image_reference", fmt.Sprintf(
		"image %q is not a valid reference: use [registry/]name:tag or [registry/]name@sha256:<64 hex>", shown)}
}

// imageRepoName is the last path part of an image reference without its
// registry, tag or digest: "docker.io/library/x:1@sha256:..." is "x".
func imageRepoName(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	name := ref
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	if i := strings.Index(name, ":"); i >= 0 {
		name = name[:i]
	}
	return name
}

func isImageID(ref string) bool {
	if len(ref) < 12 || len(ref) > 64 {
		return false
	}
	for _, c := range ref {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func stringMap(v any, field string) (map[string]string, *apiErr) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, &apiErr{400, "invalid_hotel_selection", field + " must be an object of strings"}
	}
	out := map[string]string{}
	for k, x := range m {
		s, ok := x.(string)
		if !ok {
			return nil, &apiErr{400, "invalid_hotel_selection", field + " must be an object of strings"}
		}
		out[k] = s
	}
	return out, nil
}

// parseSelection reads "hotels", "hotel_labels", "exclude_hotel_labels" and
// "sealed", and applies the guest's hotel set or policy (guests.go). It
// answers 400 sealed_only for "sealed": false, 409 for an unknown hotel id
// and 409 when no hotel matches.
func (b *broker) parseSelection(g *guestState, payload map[string]any) (placement, *apiErr) {
	return b.parseSelectionMarked(g, payload, nil)
}

// parseSelectionMarked is parseSelection for a create that carries a
// validated dedicated marker (pin_only.go); nil for every other route.
func (b *broker) parseSelectionMarked(g *guestState, payload map[string]any, mark *dedicatedMark) (placement, *apiErr) {
	var pl placement
	// First, so the answer does not depend on the rest of the selection.
	if v, ok := payload["sealed"].(bool); ok && !v {
		return pl, errSealedOnly
	}
	if v, ok := payload["hotels"]; ok && v != nil {
		list, ok := v.([]any)
		if !ok {
			return pl, &apiErr{400, "invalid_hotel_selection", "hotels must be a list of hotel ids"}
		}
		pl.ids = map[string]bool{}
		for _, x := range list {
			id, _ := x.(string)
			if h := b.hotelByID(id); h != nil && h.lentFrom() == g.cfg.ID {
				return pl, errHotelLent(id)
			}
			if b.hotelByID(id) == nil || !g.limitsAllow(b, id) {
				return pl, &apiErr{409, "unknown_hotel", fmt.Sprintf("no hotel %q", fmt.Sprint(x))}
			}
			pl.ids[id] = true
		}
	}
	var e *apiErr
	if pl.match, e = stringMap(payload["hotel_labels"], "hotel_labels"); e != nil {
		return pl, e
	}
	// "sealed": true is short for hotel_labels {"sealed": "true"}; false was
	// refused above.
	if v, ok := payload["sealed"]; ok && v != nil {
		if _, ok := v.(bool); !ok {
			return pl, &apiErr{400, "invalid_hotel_selection", "sealed must be true or false"}
		}
		if pl.match == nil {
			pl.match = map[string]string{}
		}
		pl.match["sealed"] = "true"
	}
	if pl.exclude, e = stringMap(payload["exclude_hotel_labels"], "exclude_hotel_labels"); e != nil {
		return pl, e
	}
	// "placement": "require" (default) keeps a create on the named hotels;
	// "prefer" lets it fall back to a hotel of the same class (fallbackFor).
	if v, ok := payload["placement"]; ok && v != nil {
		switch v {
		case "require":
		case "prefer":
			pl.prefer = true
		default:
			return pl, &apiErr{400, "invalid_hotel_selection", `placement must be "require" or "prefer"`}
		}
	}
	// "own_hosts_only": true keeps the create off miner hotels.
	if v, ok := payload["own_hosts_only"]; ok && v != nil {
		own, ok := v.(bool)
		if !ok {
			return pl, &apiErr{400, "invalid_hotel_selection", "own_hosts_only must be true or false"}
		}
		pl.ownHostsOnly = own
	}
	if v, ok := payload["prefer_chip_id"]; ok && v != nil {
		chip, ok := v.(string)
		if !ok || !chipIDHex.MatchString(chip) {
			return pl, &apiErr{400, "invalid_prefer_chip_id", "prefer_chip_id must be 128 hex digits"}
		}
		pl.preferChipID = strings.ToLower(chip)
	}
	if v, ok := payload["require_chip_id"]; ok && v != nil {
		req, ok := v.(bool)
		if !ok {
			return pl, &apiErr{400, "invalid_require_chip_id", "require_chip_id must be true or false"}
		}
		pl.requireChipID = req
	}
	if pl.requireChipID && pl.preferChipID == "" {
		return pl, &apiErr{400, "require_chip_id_needs_prefer", "require_chip_id needs prefer_chip_id"}
	}
	_, pl.registryAuth = createRegistryAuth(payload)
	if mark != nil {
		pl.dedicated, pl.dedicatedGen = mark.hotel, mark.gen
	}
	b.scope(g, &pl)
	b.scopeYield(g, &pl, payload["labels"])
	if pl.requireChipID {
		matched := false
		for _, h := range b.hotelList() {
			if pl.selects(h) && strings.EqualFold(h.adm.chipFull, pl.preferChipID) {
				matched = true
				break
			}
		}
		if !matched {
			return pl, &apiErr{409, "chip_id_unavailable", "no matching hotel for prefer_chip_id"}
		}
	}
	for _, h := range b.hotelList() {
		if pl.selects(h) {
			return pl, nil
		}
	}
	if pl.registryAuth {
		open := pl
		open.registryAuth = false
		for _, h := range b.hotelList() {
			if open.selects(h) {
				return pl, &apiErr{409, "registry_auth_needs_encrypted_hotel", "a create with registry_auth goes only to a sealed hotel with attested guest TLS; none matches the hotel selection"}
			}
		}
	}
	if b.lentAway(pl) {
		return pl, &apiErr{403, "hotel_lent", "the hotels that match are lent to the pool; your rooms go to your other hotels until they are reclaimed"}
	}
	return pl, &apiErr{409, "no_matching_hotel", "no hotel matches the hotel selection"}
}

// fallbackFor widens a "prefer" placement whose named hotels are all down or
// full: any other sealed hotel that the rest of the selection and the guest's
// hotel list or policy allow. It needs that list or policy, so a guest never
// lands on a hotel it was not given. Forks do not fall back.
func (b *broker) fallbackFor(pl placement) (placement, bool) {
	if !pl.prefer || len(pl.ids) == 0 || pl.only != nil {
		return pl, false
	}
	for id := range pl.ids {
		if h := b.hotelByID(id); h == nil || hotelClass(h) != classSealed {
			return pl, false
		}
	}
	if len(pl.allowed) == 0 && pl.policy == nil {
		return pl, false
	}
	// The class is a separate rule, so the request's own hotel_labels and
	// exclude_hotel_labels still apply.
	fb := pl
	fb.ids = nil
	fb.class = classSealed
	return fb, true
}

// placementFor reads the hotel choice of a create and, for a fork or a
// workspace, finds the hotel that holds it.
func (b *broker) placementFor(ctx context.Context, g *guestState, payload map[string]any, mark *dedicatedMark) (placement, *apiErr) {
	pl, e := b.snapshotPlacement(ctx, g, payload, mark)
	if e != nil {
		return pl, e
	}
	return b.workspacePlacement(ctx, g, payload, pl)
}

func (b *broker) snapshotPlacement(ctx context.Context, g *guestState, payload map[string]any, mark *dedicatedMark) (placement, *apiErr) {
	ref, _ := payload["snapshot_id"].(string)
	pl, e := b.parseSelectionMarked(g, payload, mark)
	if e != nil && !(ref != "" && (e.code == "no_matching_hotel" || e.code == "hotel_lent")) {
		return pl, e
	}
	if ref == "" {
		return pl, nil
	}
	h, sid, fromStore, e := b.findSnapshot(ctx, g, ref)
	if e != nil {
		return pl, e
	}
	// A fork goes to its snapshot's hotel.
	if !pl.selects(h) {
		return pl, &apiErr{409, "snapshot_hotel_excluded", "the hotel that holds this snapshot does not match the hotel selection"}
	}
	snapRef := h.cfg.ID + "." + sid
	pl.only, pl.snapshotRef, pl.hotelSnap = h, snapRef, sid
	if fromStore {
		// Resolved from the Hippius catalog because the hotel did not list the
		// snapshot locally (e.g. after a hotel restart). Force Hippius restore
		// before POST /v1/sandboxes, and clear any stale per-boot import cache.
		entry := b.snapshotStoreReadyForRestore(g.cfg.ID, snapRef)
		if entry == nil {
			return pl, &apiErr{404, "snapshot_not_found", "no snapshot " + ref}
		}
		b.invalidateImportedOnHotel(h.cfg.ID, entry.SnapshotID)
		pl.snapshotFallback = entry
	}
	return pl, nil
}

// GET /v1/broker/hotels: hotel ids, labels and free rooms, so a guest can choose.
func (b *broker) handleHotels(w http.ResponseWriter, g *guestState) {
	b.mu.Lock()
	out := []map[string]any{}
	for _, h := range b.hotelList() {
		if !g.guestReaches(h) {
			continue
		}
		now := time.Now()
		free := h.capByMemQuota(b.freeFor(h), 0, now) // a 4 GiB room, as the capacity reads (quota_mem.go)
		if free < 0 || !h.ok || h.drain() || h.listSilent || !b.admitted(h, now) || !b.freshAttestOK(h, now) {
			free = 0
		}
		labels := h.labels()
		if labels == nil {
			labels = map[string]string{}
		}
		row := map[string]any{"id": h.cfg.ID, "name": h.cfg.Name, "labels": labels, "up": h.ok, "drain": h.drain(), "list_silent": h.listSilent, "free_rooms": free, "down_since": downSince(h)}
		if h.apiStartedAt != "" {
			row["api_started_at"] = h.apiStartedAt
		}
		if h.adm.bindingSHA != "" {
			row["binding_sha256"] = h.adm.bindingSHA
		}
		addHotelState(row, h, now) // retry_after.go
		if h.pinOnly() {
			row["pin_only"] = true // listed for its owner; takes only marked dedicated creates (pin_only.go)
		}
		out = append(out, row)
	}
	b.mu.Unlock()
	writeJSON(w, 200, map[string]any{"hotels": out})
}

// ---------------------------------------------------------------- snapshots

// snapshotName is the hotel name of a guest snapshot name. Hotel names are
// global, so the guest id keeps guests apart.
func snapshotName(g *guestState, name string) string { return g.cfg.ID + ":" + name }

// guestSnapshot rewrites one hotel snapshot document for the guest.
func hotelsWord(ids []string) string {
	if len(ids) == 1 {
		return "hotel"
	}
	return "hotels"
}

func guestSnapshot(g *guestState, h *hotel, doc map[string]any) {
	if sid, ok := doc["snapshot_id"].(string); ok {
		doc["snapshot_id"] = h.cfg.ID + "." + sid
	}
	if name, ok := doc["name"].(string); ok {
		doc["name"] = strings.TrimPrefix(name, g.cfg.ID+":")
	}
	if labels, ok := doc["labels"].(map[string]any); ok {
		delete(labels, guestLabel)
	}
	doc["hotel"] = h.cfg.ID
}

// hotelSnapshots lists the guest's snapshots on one hotel.
func (b *broker) hotelSnapshots(ctx context.Context, g *guestState, h *hotel) ([]map[string]any, error) {
	q := url.Values{"label": {guestLabel + "=" + g.cfg.ID}}
	// The hotel lists a snapshot only to the guest that owns it (AB#650), by
	// the guest header; without it a fork of a ready snapshot is not found (AB#604).
	status, _, out, err := h.doGuest(ctx, g, "GET", "/v1/snapshots", q, nil, 30*time.Second)
	if err != nil {
		return nil, err
	}
	if status != 200 {
		return nil, fmt.Errorf("HTTP %d", status)
	}
	var doc struct {
		Snapshots []map[string]any `json:"snapshots"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, err
	}
	return doc.Snapshots, nil
}

func matchSnapshot(g *guestState, list []map[string]any, ref string) string {
	for _, s := range list {
		sid, _ := s["snapshot_id"].(string)
		name, _ := s["name"].(string)
		if sid == ref || (name != "" && name == snapshotName(g, ref)) {
			return sid
		}
	}
	return ""
}

type snapshotHit struct {
	h   *hotel
	sid string
}

// findSnapshot finds the hotel and hotel snapshot id of a guest snapshot.
// ref is "<hotel>.<snapshot id or name>", or a bare snapshot name or id.
// The hotel must list the snapshot under the guest's label, or (when restore_on
// is enabled) the shared Hippius catalog must hold a verified copy, in which
// case fromStore is true so callers know the hotel does not hold it locally.
func (b *broker) findSnapshot(ctx context.Context, g *guestState, ref string) (*hotel, string, bool, *apiErr) {
	notFound := &apiErr{404, "snapshot_not_found", "no snapshot " + ref}
	if hotelID, rest, ok := strings.Cut(ref, "."); ok && b.hotelByID(hotelID) != nil {
		h := b.hotelByID(hotelID)
		if !g.limitsAllow(b, h.cfg.ID) {
			return nil, "", false, notFound
		}
		list, err := b.hotelSnapshots(ctx, g, h)
		if err != nil {
			if fh, fsid, ok := b.snapshotStoreResolveRef(g.cfg.ID, ref); ok {
				return fh, fsid, true, nil
			}
			return nil, "", false, hotelAPIErr(h, err)
		}
		if sid := matchSnapshot(g, list, rest); sid != "" {
			return h, sid, false, nil
		}
		if fh, fsid, ok := b.snapshotStoreResolveRef(g.cfg.ID, ref); ok {
			return fh, fsid, true, nil
		}
		return nil, "", false, notFound
	}
	// A bare name or id: ask every hotel. It must match on exactly one
	// logical snapshot (replicas restored via Hippius are deduplicated).
	var mu sync.Mutex
	var hits []snapshotHit
	var busy []string
	var unanswered []*hotel
	var wg sync.WaitGroup
	for _, h := range b.hotelList() {
		if !g.limitsAllow(b, h.cfg.ID) { // a hotel outside the list may hang; it holds none of this guest's snapshots
			continue
		}
		wg.Add(1)
		go func(h *hotel) {
			defer wg.Done()
			list, err := b.hotelSnapshots(ctx, g, h)
			if errors.Is(err, errHotelBusy) {
				mu.Lock()
				busy = append(busy, h.cfg.ID)
				mu.Unlock()
				return
			}
			if err != nil {
				mu.Lock()
				unanswered = append(unanswered, h)
				mu.Unlock()
				return
			}
			if sid := matchSnapshot(g, list, ref); sid != "" {
				mu.Lock()
				hits = append(hits, snapshotHit{h, sid})
				mu.Unlock()
			}
		}(h)
	}
	wg.Wait()
	switch len(hits) {
	case 1:
		return hits[0].h, hits[0].sid, false, nil
	case 0:
		// A hotel that did not answer may hold the snapshot (AB#866): if it is
		// up, the miss is a retry, not "not found". One already known down
		// keeps 404 (named), so a long-down hotel does not make every unknown
		// name a retry loop.
		var up, down []string
		b.mu.Lock()
		for _, h := range unanswered {
			if h.ok {
				up = append(up, h.cfg.ID)
			} else {
				down = append(down, h.cfg.ID)
			}
		}
		b.mu.Unlock()
		sort.Strings(up)
		sort.Strings(down)
		if len(up) > 0 {
			return nil, "", false, &apiErr{502, "hotel_unreachable", "no answer from " + hotelsWord(up) + " " + strings.Join(up, ", ") +
				", which may hold snapshot " + ref + "; retry, or use the id <hotel>.<snapshot id>"}
		}
		// A busy hotel was never asked; it may hold the snapshot (AB#819).
		if len(busy) > 0 {
			return nil, "", false, busyHotelsErr(busy)
		}
		if fh, fsid, ok := b.snapshotStoreResolveRef(g.cfg.ID, ref); ok {
			if g.limitsAllow(b, fh.cfg.ID) {
				return fh, fsid, true, nil
			}
		}
		if len(down) > 0 {
			return nil, "", false, &apiErr{404, "snapshot_not_found", "no snapshot " + ref + " on the hotels that answered; " +
				hotelsWord(down) + " " + strings.Join(down, ", ") + " down, not checked"}
		}
		return nil, "", false, notFound
	default:
		if dh, dsid, ok := b.snapshotStoreDedupeHits(g.cfg.ID, hits); ok {
			return dh, dsid, false, nil
		}
		return nil, "", false, &apiErr{409, "snapshot_ambiguous", "several hotels have a snapshot " + ref + "; use the id <hotel>.<snapshot id>"}
	}
}

// roomSnapshot: POST /v1/sandboxes/<room>/snapshot goes to the room's hotel.
// Returns the snapshot metadata a 2xx answer names (sid "" if none): a claimed
// room's answer the fence withholds deletes it (claims_revoke.go), and an
// unfenced 2xx enqueues async Hippius copy-on-save (snapshot_store.go).
// ctx is the hotel call's context (handleRoom says why it is not r's).
func (b *broker) roomSnapshot(w http.ResponseWriter, r *http.Request, ctx context.Context, g *guestState, h *hotel, hid string, body []byte) (saved savedSnapshot) {
	payload := map[string]any{}
	if len(body) > 0 && json.Unmarshal(body, &payload) != nil {
		writeErr(w, 400, "invalid_json", "request body is not JSON")
		return saved
	}
	var reqTTL int64
	if rawTTL, ok := payload["ttl_seconds"].(float64); ok && rawTTL > 0 {
		reqTTL = int64(rawTTL)
	}
	var reqName string
	if name, ok := payload["name"].(string); ok && name != "" {
		reqName = name
	}
	labels, _ := payload["labels"].(map[string]any)
	if labels == nil {
		labels = map[string]any{}
	}
	labels[guestLabel] = g.cfg.ID
	payload["labels"] = labels
	if reqName != "" {
		payload["name"] = snapshotName(g, reqName)
	}
	out, _ := json.Marshal(payload)
	status, hdr, resp, err := h.do(ctx, "POST", "/v1/sandboxes/"+url.PathEscape(hid)+"/snapshot", nil, out, 10*time.Minute)
	if err != nil {
		writeHotelErr(w, h, err)
		return saved
	}
	// The machine's signed receipt travels in X-Room-* headers, as on every other room route.
	copyRoomHeaders(w.Header(), hdr)
	var doc map[string]any
	if json.Unmarshal(resp, &doc) != nil {
		writeRaw(w, status, resp)
		return saved
	}
	if res, ok := doc["result"].(map[string]any); ok {
		if s, _ := res["snapshot_id"].(string); s != "" && status/100 == 2 {
			saved.sid = s
			if ttl, ok := res["ttl_seconds"].(float64); ok && ttl > 0 {
				saved.expiresAt = time.Now().Unix() + int64(ttl)
			} else if reqTTL > 0 {
				saved.expiresAt = time.Now().Unix() + reqTTL
			}
			if expStr, ok := res["expires_at"].(string); ok {
				if t, terr := time.Parse(time.RFC3339, expStr); terr == nil {
					saved.expiresAt = t.Unix()
				}
			}
		}
		guestSnapshot(g, h, res)
		if saved.sid != "" {
			if n, _ := res["name"].(string); n != "" {
				saved.name = n
			} else {
				saved.name = reqName
			}
		}
	}
	writeJSON(w, status, doc)
	return saved
}

func writeRaw(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// GET /v1/snapshots: the guest's snapshots on all hotels.
func (b *broker) handleSnapshotList(w http.ResponseWriter, r *http.Request, g *guestState) {
	all := []map[string]any{}
	errs := map[string]string{}
	answered := []string{}
	var answeredHotels []*hotel
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, h := range b.hotelList() {
		if !g.limitsAllow(b, h.cfg.ID) {
			continue
		}
		wg.Add(1)
		go func(h *hotel) {
			defer wg.Done()
			list, err := b.hotelSnapshots(r.Context(), g, h)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs[h.cfg.ID] = "unavailable"
				return
			}
			answered = append(answered, h.cfg.ID)
			answeredHotels = append(answeredHotels, h)
			for _, s := range list {
				guestSnapshot(g, h, s)
				all = append(all, s)
			}
		}(h)
	}
	wg.Wait()
	sort.Slice(all, func(i, j int) bool { return fmt.Sprint(all[i]["snapshot_id"]) < fmt.Sprint(all[j]["snapshot_id"]) })
	sort.Strings(answered)
	epochs := map[string]map[string]string{}
	if len(answeredHotels) > 0 {
		b.mu.Lock()
		for _, h := range answeredHotels {
			ep := map[string]string{}
			if h.apiStartedAt != "" {
				ep["api_started_at"] = h.apiStartedAt
			}
			if h.adm.bindingSHA != "" {
				ep["binding_sha256"] = h.adm.bindingSHA
			}
			epochs[h.cfg.ID] = ep
		}
		b.mu.Unlock()
	}
	restorable, restorableKnown := b.snapshotStoreRestorableIDs(g.cfg.ID)
	writeJSON(w, 200, map[string]any{
		"snapshots":               all,
		"count":                   len(all),
		"hotel_errors":            errs,
		"answered_hotels":         answered,
		"restorable_snapshot_ids": restorable,
		"restorable_known":        restorableKnown,
		"hotel_epochs":            epochs,
	})
}

// DELETE /v1/snapshots/<id> and POST /v1/snapshots/<id>/push.
func (b *broker) handleSnapshot(w http.ResponseWriter, r *http.Request, g *guestState, rest string) {
	ref, tail, _ := strings.Cut(rest, "/")
	if ref == "" || !((r.Method == "DELETE" && tail == "") || (r.Method == "POST" && tail == "push")) {
		writeErr(w, 404, "route_not_found", "central booking does not route "+r.Method+" "+r.URL.Path)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	h, sid, fromStore, e := b.findSnapshot(r.Context(), g, ref)
	if e != nil {
		writeAPIErr(w, e)
		return
	}
	path := "/v1/snapshots/" + url.PathEscape(sid)
	timeout := 2 * time.Minute
	var arg []byte
	if tail == "push" {
		path += "/push"
		timeout = 30 * time.Minute
		arg = body
	}
	// Delete and push are owner-scoped on the hotel too (AB#650).
	status, hdr, out, err := h.doGuest(r.Context(), g, r.Method, path, nil, arg, timeout)
	if err != nil {
		if fromStore && r.Method == "DELETE" {
			b.onSnapshotDeleted(r.Context(), g, h.cfg.ID, sid)
			writeJSON(w, 200, map[string]any{"deleted": true, "snapshot_id": h.cfg.ID + "." + sid})
			return
		}
		writeHotelErr(w, h, err)
		return
	}
	if r.Method == "DELETE" && (status/100 == 2 || (fromStore && status == 404)) {
		b.onSnapshotDeleted(r.Context(), g, h.cfg.ID, sid)
		if fromStore && status == 404 {
			writeJSON(w, 200, map[string]any{"deleted": true, "snapshot_id": h.cfg.ID + "." + sid})
			return
		}
	}
	copyRoomHeaders(w.Header(), hdr)
	var doc map[string]any
	if json.Unmarshal(out, &doc) == nil && doc["error"] == nil {
		if _, ok := doc["snapshot_id"]; ok {
			guestSnapshot(g, h, doc)
		}
		writeJSON(w, status, doc)
		return
	}
	writeRaw(w, status, out)
}

// ---------------------------------------------------------------- prefetch

type prefetchHotel struct {
	State  string           `json:"state"` // pulling, done, failed
	Images []map[string]any `json:"images,omitempty"`
	Error  map[string]any   `json:"error,omitempty"`
	// Pin is "pinned" when the hotel kept the images from its GC, or
	// "not_supported" when it pulled them but has no pins (an older room
	// kit); empty for a prefetch without pin (AB#860).
	Pin        string     `json:"pin,omitempty"`
	Pinned     []any      `json:"pinned,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

type prefetchJob struct {
	ID      string                    `json:"prefetch_id"`
	guest   string                    // not shown
	pin     int64                     // the pin cap sent with a pin prefetch; 0: no pin (AB#860)
	Images  []string                  `json:"images"`
	Created time.Time                 `json:"created_at"`
	Hotels  map[string]*prefetchHotel `json:"hotels"`
}

// pulling reports whether any hotel of the job is still pulling. Caller holds
// b.prefetch.mu.
func (j *prefetchJob) pulling() bool {
	for _, st := range j.Hotels {
		if st.State == "pulling" {
			return true
		}
	}
	return false
}

type prefetchJobs struct {
	mu   sync.Mutex
	jobs map[string]*prefetchJob
}

const prefetchKeep = 24 * time.Hour

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

// POST /v1/images/prefetch {images, registry_auth?, pin?, hotels?, hotel_labels?, exclude_hotel_labels?}
func (b *broker) handlePrefetch(w http.ResponseWriter, r *http.Request, g *guestState) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var req map[string]any
	if err != nil || json.Unmarshal(raw, &req) != nil {
		writeErr(w, 400, "invalid_json", "request body is not JSON")
		return
	}
	list, _ := req["images"].([]any)
	images := []string{}
	for _, x := range list {
		if s, ok := x.(string); ok && s != "" {
			images = append(images, s)
		}
	}
	if len(images) == 0 || len(images) != len(list) {
		writeErr(w, 400, "invalid_prefetch", "images must be a non-empty list of image references")
		return
	}
	for _, ref := range images { // refused here, at once, not as a failed pull on every hotel
		if e := imageRefRefusal(ref, false); e != nil {
			writeErr(w, e.status, e.code, e.msg)
			return
		}
	}
	pl, e := b.parseSelection(g, req)
	if e != nil {
		writeErr(w, e.status, e.code, e.msg)
		return
	}
	pin, _ := req["pin"].(bool)
	if v, ok := req["pin"]; ok && v != nil {
		if _, isBool := v.(bool); !isBool {
			writeErr(w, 400, "invalid_prefetch", "pin must be true or false")
			return
		}
	}
	var pinMax int64
	if pin {
		b.mu.Lock()
		pinMax = g.limits.pinMaxBytes()
		b.mu.Unlock()
		if pinMax == 0 {
			writeErr(w, 403, "pins_not_enabled", "this key may not pin images; ask Cathedral for a pin limit")
			return
		}
	}
	auth := req["registry_auth"] // passed to the hotels, never stored

	job := &prefetchJob{ID: newID("pf_"), guest: g.cfg.ID, pin: pinMax, Images: images, Created: time.Now().UTC(), Hotels: map[string]*prefetchHotel{}}
	var targets []*hotel
	b.mu.Lock()
	for _, h := range b.hotelList() {
		if !pl.selects(h) {
			continue
		}
		st := &prefetchHotel{State: "pulling", StartedAt: job.Created}
		job.Hotels[h.cfg.ID] = st
		if b.prefetchDiskFull(h) { // AB#861: a pull would fill the scratch the rooms write to
			err := imageStoreFull(h)
			st.State, st.Error, st.FinishedAt = "failed", err, &job.Created
			for _, ref := range images {
				st.Images = append(st.Images, map[string]any{"ref": ref, "state": "failed", "error": err})
			}
			continue
		}
		for _, ref := range images {
			st.Images = append(st.Images, map[string]any{"ref": ref, "state": "pulling"})
		}
		h.claim() // same hold as pl.selects: a switch to pin_only waits for the pulls (pin_only.go)
		targets = append(targets, h)
	}
	gens := make([]int, len(targets))
	for i, h := range targets {
		gens[i] = h.warmGen
	}
	b.mu.Unlock()
	b.prefetch.mu.Lock()
	if b.prefetch.jobs == nil {
		b.prefetch.jobs = map[string]*prefetchJob{}
	}
	for id, j := range b.prefetch.jobs {
		if time.Since(j.Created) > prefetchKeep && !j.pulling() {
			delete(b.prefetch.jobs, id) // a job with a hotel still pulling stays: its pulls hold claims
		}
	}
	b.prefetch.jobs[job.ID] = job
	view := b.prefetchView(job)
	b.prefetch.mu.Unlock()

	for i, h := range targets {
		go b.prefetchOn(h, job, auth, gens[i])
	}
	writeJSON(w, 202, view)
}

// prefetchOn pulls the job's images on one hotel, one ref per hotel call and
// up to prefetchPerHotel at once, each with its own cap (AB#859): one call
// for the whole list ran past its cap on a long list while the hotel kept
// pulling. gen is h.warmGen when the job started.
func (b *broker) prefetchOn(h *hotel, job *prefetchJob, auth any, gen int) {
	defer b.releaseClaim(h) // taken by handlePrefetch with the selection
	g := b.guestByID(job.guest)
	sem := make(chan struct{}, prefetchPerHotel)
	var wg sync.WaitGroup
	for i, ref := range job.Images {
		sem <- struct{}{}
		// Earlier pulls of this job may have taken the hotel to its disk line
		// since the job was accepted: check again before each ref (AB#861).
		b.mu.Lock()
		full := b.prefetchDiskFull(h)
		var refused map[string]any
		if full {
			refused = imageStoreFull(h)
		}
		b.mu.Unlock()
		if full {
			<-sem
			b.prefetch.mu.Lock()
			job.Hotels[h.cfg.ID].Images[i] = map[string]any{"ref": ref, "state": "failed", "error": refused}
			b.prefetch.mu.Unlock()
			continue
		}
		wg.Add(1)
		go func(i int, ref string) {
			defer wg.Done()
			defer func() { <-sem }()
			entry := b.prefetchRefPin(h, g, ref, auth, gen, true, job.pin)
			b.prefetch.mu.Lock()
			job.Hotels[h.cfg.ID].Images[i] = entry // a new map: views hold the old one
			b.prefetch.mu.Unlock()
		}(i, ref)
	}
	wg.Wait()
	now := time.Now().UTC()
	b.prefetch.mu.Lock()
	defer b.prefetch.mu.Unlock()
	st := job.Hotels[h.cfg.ID]
	st.FinishedAt = &now
	st.State = "done"
	failed := 0
	for _, e := range st.Images {
		if e["state"] == "failed" {
			failed++
			if st.Error == nil {
				st.Error, _ = e["error"].(map[string]any)
			}
		}
	}
	if job.pin > 0 {
		// A kit before AB#860 pulls and ignores "pin"; only its echo says the
		// images are kept, so one hotel without it reads not_supported.
		done := 0
		for _, e := range st.Images {
			if e["state"] == "done" {
				done++
			}
			switch e["pin"] {
			case "pinned":
				st.Pinned = append(st.Pinned, e["ref"])
			case imageListNotKitted:
				st.Pin = imageListNotKitted
			}
		}
		switch {
		case st.Pin != "":
		case len(st.Pinned) > 0 && len(st.Pinned) == done:
			st.Pin = "pinned"
		case len(st.Pinned) > 0:
			st.Pin = "partial" // some pulled images are not pinned: see each entry's pin
		}
	}
	if failed > 0 {
		st.State = "failed"
		if failed > 1 && st.Error != nil {
			st.Error = map[string]any{"code": st.Error["code"], "message": fmt.Sprintf("%d of %d images failed; first: %v", failed, len(st.Images), st.Error["message"])}
		}
	}
}

// prefetchView is a copy of the job for the guest. Caller holds b.prefetch.mu.
func (b *broker) prefetchView(job *prefetchJob) map[string]any {
	hotels := map[string]any{}
	summary := map[string]int{"pulling": 0, "done": 0, "failed": 0}
	for id, st := range job.Hotels {
		cp := *st
		// Entries are replaced, never changed in place, so a copy of the
		// slice is enough for the caller to encode after the lock.
		cp.Images = slices.Clone(st.Images)
		hotels[id] = cp
		summary[st.State]++
	}
	state := "done"
	if summary["pulling"] > 0 {
		state = "pulling"
	} else if summary["failed"] > 0 {
		state = "failed"
	}
	return map[string]any{"prefetch_id": job.ID, "images": job.Images, "created_at": job.Created, "state": state, "summary": summary, "hotels": hotels}
}

// GET /v1/images/prefetch/<id>
func (b *broker) handlePrefetchStatus(w http.ResponseWriter, g *guestState, id string) {
	b.prefetch.mu.Lock()
	job := b.prefetch.jobs[id]
	if job == nil || job.guest != g.cfg.ID {
		b.prefetch.mu.Unlock()
		writeErr(w, 404, "prefetch_not_found", "no prefetch "+id)
		return
	}
	view := b.prefetchView(job)
	b.prefetch.mu.Unlock()
	writeJSON(w, 200, view)
}

// errSealedOnly answers a create that asks for an unsealed room. Every hotel
// is sealed (AB#776), so there is no class to place it on.
var errSealedOnly = &apiErr{400, "sealed_only", `every Cathedral room is sealed; "sealed": false is not accepted (omit it or send "sealed": true)`}
