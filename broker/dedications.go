// Hotel dedications (AB#1180 P2): an operator dedicates one hotel to one
// client without a config file change or a hand script.
//
//	POST   /v1/broker/dedications               {"hotel", "client_id", "label"?, "force_const"?}
//	GET    /v1/broker/dedications               every dedication, never a key or a hash
//	DELETE /v1/broker/dedications/<client_id>   end it (only with nothing of the client's on the hotel)
//	POST   /v1/broker/dedications/adopt         {"hotel", "label"?}: record a hand-made reservation, change nothing live
//	GET    /v1/broker/hotels                    (operator key) every hotel with its owner (handleOperatorHotels)
//
// Operator key only. A POST makes a broker guest whose id is the client_id
// (it must start with "ded-"), with its own key, limited to the one hotel
// (hotels [id], default_sealed, own_hosts_only, postpaid: billed monthly,
// never frozen for balance), and reserves the hotel for that guest
// (reserved_for, reservation_ref "dedication:<client_id>", reservations.go).
// The broker mints the key and answers it once, in the 201; it keeps only
// its SHA-256, and never logs the key.
//
// A POST is refused (409, nothing changed) when the hotel:
//   - is a miner hotel: no miner trust tier exists yet, so v1 dedicates only
//     Cathedral's own hotels (miner_hotel_refused);
//   - is a const hotel (nc-sealed, chi-sealed, or reserved for or lent from
//     a const guest), unless force_const is true (const_hotel);
//   - is reserved for anyone, lent, under a custom guest hold or drained
//     (hotel_reserved, hotel_lent, hotel_held, hotel_drained);
//   - has a room, a create, a call, a pool claim or an unreaped create on it,
//     or a room count the broker does not know (hotel_busy, rooms_unknown);
//   - holds a snapshot or workspace of any guest, or did not answer for one
//     (hotel_holds_data, holdings_unknown).
//
// A DELETE is refused (409) while the client has a room, a create, a call, a
// snapshot or a workspace on the hotel, or any of them is not known: the
// same counts as GET /v1/broker/hotels/<id>/restart-check, /snapshots and
// /workspaces, for the client's guest. The client's key stops for the time
// of the check, and works again if the DELETE is refused. Then the
// reservation goes, the hotel is drained and marked needs_reseal (the
// client's data volume must be wiped by a re-seal before anyone else uses
// the hotel; this route does not re-seal), and the key is revoked for good.
// The guest stays without a key, so its id is never reused by mistake; a new
// POST with the same client_id after the end makes a new key. A repeated
// DELETE of an ended dedication answers 200 and finishes the hotel side only
// if it was not done; it never drains a hotel held by another client since.
//
// Hotels dedicated by hand (Toby, Core 22593): GET lists every hotel with
// reserved_for set, or lent from an owner (lend.go), as source "config" with
// the owner as client and state "reserved" or "lent_to_pool"; the
// dedications made here are source "dedication". POST .../adopt records such
// a hotel (owner = the reserved or lent-from guest, which must exist) with no
// new key and no change to the live reservation. No route here ever changes
// a hand-made reservation, const's above all: DELETE ends only dedications
// made by POST, and POST never takes a reserved hotel, force_const or not.
//
// Dedications are kept in state_dir/dedications.json (0600, temporary file,
// fsync, rename, directory fsync) before a POST or DELETE answers. They load
// at start after the config file and self-serve guests; an entry whose id is
// one of theirs is skipped and kept with its key cleared (the file wins).
// Without state_dir the routes answer 409 no_state_dir.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const dedicationsFile = "dedications.json"

// dedicationIDRE is the shape of a client_id: "ded-" and 4 to 60 more of
// a-z, 0-9 and -. The prefix keeps the ids apart from config file and
// self-serve guests.
var dedicationIDRE = regexp.MustCompile(`^ded-[a-z0-9][a-z0-9-]{3,59}$`)

// constHotelIDs are const's hotels by name; a hotel reserved for or lent
// from a guest whose id starts with "const" is const's too.
var constHotelIDs = map[string]bool{"nc-sealed": true, "chi-sealed": true}

const dedicationMaxCreatesPerMinute = 120

type dedicationRecord struct {
	ClientID string `json:"client_id"`
	Hotel    string `json:"hotel"`
	Label    string `json:"label,omitempty"`
	// KeySHA256 is the hex SHA-256 of the guest key; "" once ended.
	KeySHA256   string     `json:"key_sha256,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	EndedAt     *time.Time `json:"ended_at,omitempty"`
	NeedsReseal bool       `json:"needs_reseal,omitempty"`
	ForcedConst bool       `json:"forced_const,omitempty"`
	// HotelReleased: the end's release and drain of the hotel are done (or
	// were skipped because the hotel had a new owner). A repeated DELETE
	// then never touches the hotel again: it may be re-sealed, undrained
	// and someone else's by now.
	HotelReleased bool `json:"hotel_released,omitempty"`
}

func (r *dedicationRecord) active() bool { return r.EndedAt == nil && r.KeySHA256 != "" }

// adoptedRecord is a hotel reserved (or lent) by hand before this route,
// adopted as a dedication record (POST /v1/broker/dedications/adopt). It
// records the owner only: no key is made, and the live reservation is never
// changed by adopting it, by listing it or by any route here.
type adoptedRecord struct {
	Hotel     string    `json:"hotel"`
	GuestID   string    `json:"guest_id"`
	Label     string    `json:"label,omitempty"`
	AdoptedAt time.Time `json:"adopted_at"`
}

type dedicationFileDoc struct {
	Version     int                         `json:"version"`
	Dedications map[string]dedicationRecord `json:"dedications"`
	Adopted     map[string]adoptedRecord    `json:"adopted,omitempty"` // by hotel id
}

// dedicationState is the dedications of a broker.
type dedicationState struct {
	// mu keeps one POST or DELETE commit at a time. A reload takes it too
	// (after hotelsMutationMu and selfServe.mu, before b.mu). A handler that
	// needs hotelsMutationMu takes it first.
	mu sync.Mutex
	// recs: client_id -> record. Guarded by b.mu (writers also hold mu).
	recs map[string]*dedicationRecord
	// skipped: entries not loaded (the id is a config file or self-serve
	// guest's); every save writes them back. Guarded by mu.
	skipped map[string]dedicationRecord
	// ending: client ids whose DELETE is checking now; their key is out of
	// the index meanwhile. Guarded by b.mu.
	ending map[string]bool
	// adopted: hotel id -> adopted hand-made dedication. Guarded by b.mu
	// (writers also hold mu).
	adopted map[string]adoptedRecord
}

func newDedicationGuest(r *dedicationRecord) *guestState {
	g := &guestState{cfg: guestConfig{ID: r.ClientID}, dedicated: true}
	g.limits = guestLimits{MaxCreatesPerMinute: dedicationMaxCreatesPerMinute, DefaultSealed: true,
		Hotels: []string{r.Hotel}, OwnHostsOnly: true, Postpaid: true}
	return g
}

// loadDedications reads state_dir/dedications.json at start.
func (b *broker) loadDedications() error {
	b.dedications = &dedicationState{recs: map[string]*dedicationRecord{}, skipped: map[string]dedicationRecord{}, ending: map[string]bool{}, adopted: map[string]adoptedRecord{}}
	if b.cfg.StateDir == "" {
		return nil
	}
	path := filepath.Join(b.cfg.StateDir, dedicationsFile)
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	var f dedicationFileDoc
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.Version != 1 || f.Dedications == nil {
		// Fail closed: no dedication key works; the reservations stay.
		aside := path + ".corrupt-" + time.Now().UTC().Format("20060102T150405Z")
		kept := "not moved aside"
		if rerr := os.Rename(path, aside); rerr == nil {
			kept = "kept at " + aside
		}
		b.alerts.send("OPS-ALERT", b.alerts.opsChat, fmt.Sprintf("DEDICATIONS NOT LOADED: %s does not parse (%v); %s. No dedication key works; the hotel reservations stay.", dedicationsFile, err, kept), nil, nil)
		return nil
	}
	for hid, a := range f.Adopted {
		a.Hotel = hid
		b.dedications.adopted[hid] = a // a record only: no guest, key or reservation comes from it
	}
	ids := make([]string, 0, len(f.Dedications))
	for id := range f.Dedications {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	changed := false
	for _, id := range ids {
		r := f.Dedications[id]
		r.ClientID = id
		if !dedicationIDRE.MatchString(id) || reservedGuestID(id) || b.guests[id] != nil {
			log.Printf("%s: dedication %s skipped: the id is not a dedication id or another guest has it (that guest wins)", path, id)
			if r.KeySHA256 != "" {
				r.KeySHA256, changed = "", true
			}
			b.dedications.skipped[id] = r
			continue
		}
		if r.KeySHA256 != "" {
			r.KeySHA256 = strings.ToLower(r.KeySHA256)
			if !validKeyHash(r.KeySHA256) {
				log.Printf("%s: dedication %s: the key hash is not a SHA-256 hex digest; the key is revoked", path, id)
				r.KeySHA256, changed = "", true
			} else if why := b.keyHashTakenLocked(r.KeySHA256, id); why != "" {
				log.Printf("%s: dedication %s: its key hash is %s; the key is revoked", path, id, why)
				r.KeySHA256, changed = "", true
			}
		}
		rp := &r
		g := newDedicationGuest(rp)
		b.guests[id] = g
		b.dedications.recs[id] = rp
		if rp.active() {
			b.byKey[rp.KeySHA256] = g
		}
	}
	if changed {
		if err := b.saveDedications(b.dedications.recs, b.dedications.skipped, b.dedications.adopted); err != nil {
			log.Printf("%s: the revoked keys were not written: %v; they stay revoked in memory", path, err)
		}
	}
	return nil
}

// dedicationKeysLocked is hash -> guest of every active dedication not being
// ended. A reload puts them in the index it builds. Caller holds b.mu.
func (b *broker) dedicationKeysLocked() map[string]*guestState {
	out := map[string]*guestState{}
	if b.dedications == nil {
		return out
	}
	for id, r := range b.dedications.recs {
		if r.active() && !b.dedications.ending[id] {
			if g := b.guests[id]; g != nil {
				out[r.KeySHA256] = g
			}
		}
	}
	return out
}

// saveDedications writes recs (plus the skipped ones). Caller holds
// b.dedications.mu, not b.mu.
func (b *broker) saveDedications(recs map[string]*dedicationRecord, skipped map[string]dedicationRecord, adopted map[string]adoptedRecord) error {
	if b.cfg.StateDir == "" {
		return errors.New("no state_dir")
	}
	doc := dedicationFileDoc{Version: 1, Dedications: make(map[string]dedicationRecord, len(recs)+len(skipped))}
	for id, r := range skipped {
		doc.Dedications[id] = r
	}
	for id, r := range recs {
		doc.Dedications[id] = *r
	}
	if len(adopted) > 0 {
		doc.Adopted = maps.Clone(adopted)
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(b.cfg.StateDir, 0o700); err != nil {
		return err
	}
	return writeFileDurable(filepath.Join(b.cfg.StateDir, dedicationsFile), raw)
}

// isConstHotel: one of const's hotels by name, or reserved for or lent from
// a const guest.
func isConstHotel(h *hotel) bool {
	v := h.reservationView()
	return constHotelIDs[h.cfg.ID] || strings.HasPrefix(v.reservedFor, "const") || strings.HasPrefix(v.lentFrom, "const")
}

// clientBusyLocked counts what the client has or may soon have on h: its
// rooms, its admitted creates, and every create or call on h (a reserved
// hotel takes creates from its owner only). known is false while h's room
// count is not known. Caller holds b.mu.
func (b *broker) clientBusyLocked(g *guestState, h *hotel) (n int, known bool) {
	n = h.creating + h.queued + h.claims + len(h.unreaped)
	if g != nil {
		n += g.pending
	}
	for _, rm := range h.rooms {
		if g != nil && rm.guest == g.cfg.ID {
			n++
		}
	}
	return n, !h.roomsUnchecked && h.listOK
}

// hotelHoldings asks h for the snapshots and workspaces of each guest, as
// /v1/broker/hotels/<id>/snapshots and /workspaces do. unanswered names the
// guests h did not answer for: their count is not 0.
func (b *broker) hotelHoldings(r *http.Request, h *hotel, guests []*guestState) (snaps, workspaces int, unanswered []string) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	seen := map[string]bool{}
	for _, g := range guests {
		wg.Add(1)
		go func(g *guestState) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			sl, serr := b.hotelSnapshots(r.Context(), g, h)
			wl, werr := b.hotelGuestWorkspaces(r.Context(), g, h)
			mu.Lock()
			defer mu.Unlock()
			if serr != nil || werr != nil {
				if !seen[g.cfg.ID] {
					seen[g.cfg.ID] = true
					unanswered = append(unanswered, g.cfg.ID)
				}
			}
			if serr == nil {
				snaps += len(sl)
			}
			if werr == nil {
				workspaces += len(wl)
			}
		}(g)
	}
	wg.Wait()
	sort.Strings(unanswered)
	return snaps, workspaces, unanswered
}

// hotelSpec is the hotel as a dedication answer describes it to the client.
// Caller holds b.mu.
func (b *broker) hotelSpecLocked(h *hotel, r *http.Request) map[string]any {
	now := time.Now()
	adm := b.admissionDoc(h, now)
	d := map[string]any{"id": h.cfg.ID, "name": h.cfg.Name, "vcpu": h.cfg.Threads, "ram_gib": h.cfg.RAMGiB,
		"slots": h.slots, "max_slots": h.cfg.MaxSlots, "sealed": h.cfg.Sealed, "up": h.ok,
		"measurement": adm["measurement"], "binding_sha256": adm["binding_sha256"], "attested_at": adm["attested_at"],
		"admission": adm["state"], "endpoint": brokerEndpoint(r)}
	var disk, scratch any
	if h.cfg.DiskExtraGiB != nil {
		disk = *h.cfg.DiskExtraGiB
	}
	if h.cfg.ScratchGiB != nil {
		scratch = *h.cfg.ScratchGiB
	}
	d["disk_extra_gib"], d["scratch_gib"] = disk, scratch
	return d
}

// brokerEndpoint is the broker's base URL as the caller reached it.
func brokerEndpoint(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func newDedicationKey() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "cbg_" + base64.RawURLEncoding.EncodeToString(raw), nil
}

// ---------------------------------------------------------------- routes

func (b *broker) handleDedications(w http.ResponseWriter, r *http.Request, rest string) {
	if !b.isOperator(r) {
		writeErr(w, 401, "unauthorized", "operator key required")
		return
	}
	if b.cfg.StateDir == "" {
		writeErr(w, 409, "no_state_dir", "set state_dir in the config: dedications must be saved")
		return
	}
	id, ok := strings.CutPrefix(rest, "/")
	switch {
	case rest == "" && r.Method == "GET":
		b.listDedications(w)
	case rest == "" && r.Method == "POST":
		b.postDedication(w, r)
	case rest == "/adopt" && r.Method == "POST":
		b.adoptDedication(w, r)
	case ok && id != "" && !strings.Contains(id, "/") && r.Method == "DELETE":
		b.deleteDedication(w, r, id)
	default:
		writeErr(w, 404, "route_not_found", "no such dedication route")
	}
}

// dedicationViewLocked is the operator view of one dedication: never a key
// or a hash. Caller holds b.mu.
func (b *broker) dedicationViewLocked(rec *dedicationRecord) map[string]any {
	v := map[string]any{"client_id": rec.ClientID, "guest_id": rec.ClientID, "hotel": rec.Hotel, "label": rec.Label,
		"created_at": rec.CreatedAt.UTC().Format(time.RFC3339), "active": rec.active(), "needs_reseal": rec.NeedsReseal,
		"forced_const": rec.ForcedConst, "ended_at": nil, "rooms_in_use": 0, "reserved": false, "hotel_up": false}
	if rec.EndedAt != nil {
		v["ended_at"] = rec.EndedAt.UTC().Format(time.RFC3339)
	}
	if h := b.hotelByID(rec.Hotel); h != nil {
		n, _ := b.clientBusyLocked(b.guests[rec.ClientID], h)
		v["rooms_in_use"] = n
		v["reserved"] = h.reservedFor() == rec.ClientID
		v["hotel_up"] = h.ok
	}
	return v
}

// hotelOwnerState is how h is held for owner now: "reserved" (reserved for
// owner), "lent_to_pool" (lent from owner, lend.go), or "released" (neither).
func hotelOwnerState(h *hotel, owner string) string {
	v := h.reservationView()
	switch {
	case v.reservedFor == owner:
		return "reserved"
	case v.lentFrom == owner:
		return "lent_to_pool"
	}
	return "released"
}

// handOwner is the owner of a hotel reserved or lent by hand, "" for a pool hotel.
func handOwner(h *hotel) string {
	v := h.reservationView()
	if v.reservedFor != "" {
		return v.reservedFor
	}
	return v.lentFrom
}

// listDedications lists the dedications made here (source "dedication"),
// and every hotel reserved or lent by hand (source "config": the config
// file, a hotel PATCH or a join), adopted or not. Read only: it changes no
// reservation.
func (b *broker) listDedications(w http.ResponseWriter) {
	b.mu.Lock()
	out := make([]map[string]any, 0, len(b.dedications.recs))
	covered := map[string]bool{} // hotel ids listed already
	for _, rec := range b.dedications.recs {
		v := b.dedicationViewLocked(rec)
		v["source"], v["adopted"] = "dedication", false
		state := "ended"
		if rec.active() {
			state = "released"
			if h := b.hotelByID(rec.Hotel); h != nil {
				state = hotelOwnerState(h, rec.ClientID)
			}
			covered[rec.Hotel] = true
		}
		v["state"] = state
		out = append(out, v)
	}
	for _, h := range b.hotelList() {
		if covered[h.cfg.ID] {
			continue
		}
		a, adopted := b.dedications.adopted[h.cfg.ID]
		owner := handOwner(h)
		if owner == "" && !adopted {
			continue
		}
		if adopted {
			owner = a.GuestID // the adopted owner; state says if it still holds the hotel
		}
		out = append(out, b.handDedicationViewLocked(h, owner, a, adopted))
		covered[h.cfg.ID] = true
	}
	for hid, a := range b.dedications.adopted {
		if !covered[hid] { // an adopted hotel that is not in the broker now
			v := map[string]any{"client_id": a.GuestID, "guest_id": a.GuestID, "hotel": hid, "label": a.Label, "source": "config",
				"adopted": true, "adopted_at": a.AdoptedAt.UTC().Format(time.RFC3339), "active": true, "state": "hotel_gone",
				"rooms_in_use": 0, "hotel_up": false, "reserved": false, "needs_reseal": false, "ended_at": nil}
			out = append(out, v)
		}
	}
	b.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i]["client_id"] != out[j]["client_id"] {
			return out[i]["client_id"].(string) < out[j]["client_id"].(string)
		}
		return out[i]["hotel"].(string) < out[j]["hotel"].(string)
	})
	writeJSON(w, 200, map[string]any{"dedications": out})
}

// handDedicationViewLocked is the view of a hotel reserved or lent by hand.
// Caller holds b.mu.
func (b *broker) handDedicationViewLocked(h *hotel, owner string, a adoptedRecord, adopted bool) map[string]any {
	n := 0
	if g := b.guests[owner]; g != nil {
		for _, rm := range h.rooms {
			if rm.guest == owner {
				n++
			}
		}
	}
	v := map[string]any{"client_id": owner, "guest_id": owner, "hotel": h.cfg.ID, "label": a.Label, "source": "config",
		"adopted": adopted, "active": true, "state": hotelOwnerState(h, owner), "rooms_in_use": n,
		"reserved": h.reservedFor() == owner, "hotel_up": h.ok, "needs_reseal": false, "ended_at": nil, "created_at": nil}
	if adopted {
		v["adopted_at"] = a.AdoptedAt.UTC().Format(time.RFC3339)
	}
	return v
}

// adoptDedication records a hotel reserved or lent by hand as a dedication
// of its current owner: POST /v1/broker/dedications/adopt {"hotel", "label"?}.
// It makes no key and no guest, and never changes the hotel's reservation,
// lend, drain or anything else (const's hotels included): it writes
// dedications.json only.
func (b *broker) adoptDedication(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hotel string `json:"hotel"`
		Label string `json:"label"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() {
		writeErr(w, 400, "invalid_json", `body must be one JSON object {"hotel", "label"?}`)
		return
	}
	if len(req.Label) > 128 {
		writeErr(w, 400, "invalid_label", "label is at most 128 bytes")
		return
	}
	h := b.hotelByID(req.Hotel)
	if h == nil {
		writeErr(w, 404, "hotel_not_found", "no hotel "+req.Hotel)
		return
	}
	ds := b.dedications
	ds.mu.Lock()
	defer ds.mu.Unlock()
	b.mu.Lock()
	owner := handOwner(h)
	if owner == "" {
		b.mu.Unlock()
		writeErr(w, 409, "hotel_not_reserved", "hotel "+h.cfg.ID+" is neither reserved nor lent: there is nothing to adopt (POST /v1/broker/dedications makes a new dedication)")
		return
	}
	if b.guests[owner] == nil {
		b.mu.Unlock()
		writeErr(w, 409, "unknown_guest", "hotel "+h.cfg.ID+" is held for "+owner+", which is not a guest of this broker; nothing changed")
		return
	}
	if _, ok := ds.adopted[h.cfg.ID]; ok {
		b.mu.Unlock()
		writeErr(w, 409, "already_adopted", "hotel "+h.cfg.ID+" is adopted already")
		return
	}
	for id, rec := range ds.recs {
		if rec.active() && rec.Hotel == h.cfg.ID {
			b.mu.Unlock()
			writeErr(w, 409, "dedication_exists", "hotel "+h.cfg.ID+" is dedicated to "+id+" by this route already")
			return
		}
	}
	a := adoptedRecord{Hotel: h.cfg.ID, GuestID: owner, Label: req.Label, AdoptedAt: time.Now().UTC().Truncate(time.Second)}
	next := maps.Clone(ds.adopted)
	next[h.cfg.ID] = a
	b.mu.Unlock()
	if err := b.saveDedications(ds.recs, ds.skipped, next); err != nil {
		log.Printf("adopt of hotel %s not written: %v; nothing changed", h.cfg.ID, err)
		writeErr(w, 500, "state_write_failed", "could not write "+dedicationsFile+"; nothing changed")
		return
	}
	b.mu.Lock()
	ds.adopted = next
	v := b.handDedicationViewLocked(h, owner, a, true)
	b.mu.Unlock()
	log.Printf("hotel %s: hand-made dedication of %s adopted (record only; the reservation is unchanged)", h.cfg.ID, owner)
	writeJSON(w, 201, v)
}

// hotelRefusalLocked says why h cannot be dedicated to clientID now (nil:
// it can, as far as the broker's own counts go). Caller holds b.mu.
func (b *broker) hotelRefusalLocked(h *hotel, clientID string, forceConst bool) *apiErr {
	id := h.cfg.ID
	if isMinerHotel(h) {
		return &apiErr{409, "miner_hotel_refused", "hotel " + id + " is a miner hotel: no miner trust tier exists yet, so v1 dedicates only Cathedral's own hotels"}
	}
	if isConstHotel(h) && !forceConst {
		return &apiErr{409, "const_hotel", "hotel " + id + " is const's; send force_const true only with const's yes"}
	}
	v := h.reservationView()
	switch {
	case v.lentFrom != "":
		return &apiErr{409, "hotel_lent", "hotel " + id + " is lent from " + v.lentFrom}
	case v.reservedFor != "" && v.reservedFor != clientID:
		return &apiErr{409, "hotel_reserved", "hotel " + id + " is reserved for " + v.reservedFor}
	case v.hold != nil:
		return &apiErr{409, "hotel_held", "hotel " + id + " is under a custom guest hold"}
	case v.drain:
		return &apiErr{409, "hotel_drained", "hotel " + id + " is drained (a re-seal may be due); undrain it when it is ready, then dedicate it"}
	}
	if !h.occupancyKnown() {
		return &apiErr{409, "rooms_unknown", "hotel " + id + ": its room count is not known yet (no good room list since start, or unconfirmed create cleanup); retry"}
	}
	c := b.restartCheckLocked(h)
	if n := c.Rooms + c.Creating + c.Queued + c.PoolClaims + c.Unreaped + c.HotelRooms + c.Claims; n > 0 {
		return &apiErr{409, "hotel_busy", fmt.Sprintf("hotel %s is not free: %d rooms, %d creates in flight, %d queued, %d pool claims, %d calls, %d rooms by the hotel's own count",
			id, c.Rooms, c.Creating, c.Queued, c.PoolClaims, c.Claims, c.HotelRooms)}
	}
	return nil
}

func (b *broker) postDedication(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hotel      string `json:"hotel"`
		ClientID   string `json:"client_id"`
		Label      string `json:"label"`
		ForceConst bool   `json:"force_const"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() {
		writeErr(w, 400, "invalid_json", `body must be one JSON object {"hotel", "client_id", "label"?, "force_const"?}`)
		return
	}
	if !dedicationIDRE.MatchString(req.ClientID) {
		writeErr(w, 400, "invalid_client_id", `client_id must start with "ded-" and be 8 to 64 of a-z, 0-9 and -`)
		return
	}
	if len(req.Label) > 128 {
		writeErr(w, 400, "invalid_label", "label is at most 128 bytes")
		return
	}
	h := b.hotelByID(req.Hotel)
	if h == nil {
		writeErr(w, 404, "hotel_not_found", "no hotel "+req.Hotel)
		return
	}
	// Cheap checks first, so a refused hotel costs no hotel call.
	b.mu.Lock()
	if old := b.dedications.recs[req.ClientID]; old != nil && old.active() {
		// Before the hotel checks: the API's retry after a lost 201 must read
		// dedication_exists, not hotel_busy, whatever is on the hotel now.
		b.mu.Unlock()
		writeErr(w, 409, "dedication_exists", "client "+req.ClientID+" already has hotel "+old.Hotel+"; nothing changed (the key is never shown again: end the dedication and make a new one for a new key)")
		return
	}
	e := b.hotelRefusalLocked(h, req.ClientID, req.ForceConst)
	guests := make([]*guestState, 0, len(b.guests))
	for _, g := range b.guests {
		guests = append(guests, g)
	}
	b.mu.Unlock()
	if e != nil {
		writeErr(w, e.status, e.code, e.msg)
		return
	}
	// Another guest's snapshot or workspace on the hotel would be out of its
	// reach once the hotel is reserved: refuse, and refuse an unknown count.
	snaps, wss, unanswered := b.hotelHoldings(r, h, guests)
	if len(unanswered) > 0 {
		writeErr(w, 409, "holdings_unknown", fmt.Sprintf("hotel %s did not list its snapshots or workspaces for %d guest(s) (%s); retry when it answers", h.cfg.ID, len(unanswered), strings.Join(unanswered, ", ")))
		return
	}
	if snaps+wss > 0 {
		writeErr(w, 409, "hotel_holds_data", fmt.Sprintf("hotel %s holds %d snapshot(s) and %d workspace(s) of other guests; move or delete them first (GET /v1/broker/hotels/%s/snapshots and /workspaces)", h.cfg.ID, snaps, wss, h.cfg.ID))
		return
	}

	key, err := newDedicationKey()
	if err != nil {
		writeErr(w, 500, "key_mint_failed", "could not make a key; nothing changed")
		return
	}
	hash := sha(key)

	b.hotelsMutationMu.Lock()
	defer b.hotelsMutationMu.Unlock()
	ds := b.dedications
	ds.mu.Lock()
	defer ds.mu.Unlock()
	b.mu.Lock()
	if b.hotelByID(h.cfg.ID) != h {
		b.mu.Unlock()
		writeErr(w, 409, "hotel_changed", "hotel "+req.Hotel+" left or was replaced; nothing changed")
		return
	}
	old := ds.recs[req.ClientID]
	if old != nil && old.active() {
		b.mu.Unlock()
		writeErr(w, 409, "dedication_exists", "client "+req.ClientID+" already has hotel "+old.Hotel+"; nothing changed (the key is never shown again: end the dedication and make a new one for a new key)")
		return
	}
	if old != nil && ds.ending[req.ClientID] {
		b.mu.Unlock()
		writeErr(w, 409, "dedication_ending", "client "+req.ClientID+": a DELETE is in progress; nothing changed")
		return
	}
	if g := b.guests[req.ClientID]; (g != nil && !g.dedicated) || ds.skipped[req.ClientID].ClientID != "" || reservedGuestID(req.ClientID) {
		b.mu.Unlock()
		writeErr(w, 409, "guest_exists", "guest "+req.ClientID+" exists and is not a dedication guest; nothing changed")
		return
	}
	for id, rec := range ds.recs {
		if rec.active() && rec.Hotel == h.cfg.ID {
			b.mu.Unlock()
			writeErr(w, 409, "hotel_reserved", "hotel "+h.cfg.ID+" is dedicated to "+id)
			return
		}
	}
	// Again under the locks every reservation change holds: a create or a
	// PATCH may have come since the first check.
	if e := b.hotelRefusalLocked(h, req.ClientID, req.ForceConst); e != nil {
		b.mu.Unlock()
		writeErr(w, e.status, e.code, e.msg)
		return
	}
	if why := b.keyHashTakenLocked(hash, req.ClientID); why != "" {
		b.mu.Unlock()
		writeErr(w, 500, "key_mint_failed", "the new key's hash is already in use; nothing changed")
		return
	}
	rec := &dedicationRecord{ClientID: req.ClientID, Hotel: h.cfg.ID, Label: req.Label, KeySHA256: hash,
		CreatedAt: time.Now().UTC().Truncate(time.Second), ForcedConst: req.ForceConst && isConstHotel(h)}
	next := maps.Clone(ds.recs)
	next[req.ClientID] = rec
	b.mu.Unlock()

	// Saved before anything applies: an answer means the dedication, and its
	// key, survive a restart. The key is not in the index yet.
	if err := b.saveDedications(next, ds.skipped, ds.adopted); err != nil {
		log.Printf("dedication %s not written: %v; nothing changed", req.ClientID, err)
		writeErr(w, 500, "state_write_failed", "could not write "+dedicationsFile+"; nothing changed")
		return
	}

	// Stage the hotel ownership snapshot under b.mu without mutating h.cfg yet,
	// write it durably outside b.mu (under hotelsMutationMu + ds.mu), then commit
	// in memory only if the durable write succeeds.
	ref := "dedication:" + req.ClientID
	b.mu.Lock()
	var rtSnap []hotelConfig
	var resSnap map[string]reservationRecord
	if h.runtime {
		rtSnap = b.snapshotRuntimeHotelsLocked()
		for i := range rtSnap {
			if rtSnap[i].ID == h.cfg.ID {
				if rtSnap[i].ReservedFor != req.ClientID || rtSnap[i].ReservationRef != ref {
					rtSnap[i].ReservationGeneration++
				}
				if rtSnap[i].ReservedFor != req.ClientID {
					rtSnap[i].PinOnly = false
				}
				rtSnap[i].ReservedFor, rtSnap[i].ReservationRef = req.ClientID, ref
				break
			}
		}
	} else {
		h.cfgMu.RLock()
		cand := h.cfg
		h.cfgMu.RUnlock()
		oldGen := cand.ReservationGeneration
		if cand.ReservedFor != req.ClientID || cand.ReservationRef != ref {
			cand.ReservationGeneration++
		}
		if cand.ReservedFor != req.ClientID {
			cand.PinOnly = false
		}
		cand.ReservedFor, cand.ReservationRef = req.ClientID, ref
		if cand.ReservationGeneration != oldGen {
			resSnap = b.snapshotConfigReservationsLocked()
			resSnap[h.cfg.ID] = reservationRecord{
				ReservedFor:       cand.ReservedFor,
				Ref:               cand.ReservationRef,
				Generation:        cand.ReservationGeneration,
				ConfigReservedFor: h.fileReservedFor,
				PinOnly:           cand.PinOnly,
				CustomGuestHold:   cand.CustomGuestHold,
			}
		}
	}
	b.mu.Unlock()

	var ownErr error
	if h.runtime {
		ownErr = b.writeRuntimeHotels(rtSnap)
	} else if resSnap != nil {
		ownErr = b.writeConfigReservations(resSnap)
	}
	if ownErr != nil {
		if e := b.saveDedications(ds.recs, ds.skipped, ds.adopted); e != nil {
			log.Printf("dedication %s: %s not put back: %v; its key is in the file but not in use until a restart", req.ClientID, dedicationsFile, e)
		}
		log.Printf("dedication %s: hotel %s reservation not saved: %v; nothing changed", req.ClientID, h.cfg.ID, ownErr)
		writeErr(w, 500, "state_write_failed", "could not save the hotel reservation; nothing changed")
		return
	}

	b.mu.Lock()
	h.cfgMu.Lock()
	setReservation(h, req.ClientID, ref)
	h.cfgMu.Unlock()
	if !h.runtime {
		b.noteConfigReservationLocked(h)
	}
	g := b.guests[req.ClientID]
	if g == nil {
		g = newDedicationGuest(rec)
		b.guestsMu.Lock()
		b.guests[req.ClientID] = g
		b.guestsMu.Unlock()
	} else {
		g.limits = newDedicationGuest(rec).limits // a new dedication of an ended client: maybe another hotel
	}
	ds.recs = next
	b.swapKeysLocked(func(keys map[string]*guestState) { keys[hash] = g })
	view := b.dedicationViewLocked(rec)
	view["hotel_spec"] = b.hotelSpecLocked(h, r)
	b.mu.Unlock()
	log.Printf("dedication %s: hotel %s dedicated (key hash %s...)", req.ClientID, h.cfg.ID, hash[:8])
	view["api_key"] = key // the only time the key leaves the broker
	view["api_key_note"] = "shown once: the broker keeps only its SHA-256"
	writeJSON(w, 201, view)
}

func (b *broker) deleteDedication(w http.ResponseWriter, r *http.Request, id string) {
	ds := b.dedications
	ds.mu.Lock()
	b.mu.Lock()
	rec := ds.recs[id]
	if rec == nil {
		b.mu.Unlock()
		ds.mu.Unlock()
		writeErr(w, 404, "dedication_not_found", "no dedication "+id+" made by this route (a hand-made or adopted one is changed by hotel PATCH, never here)")
		return
	}
	if ds.ending[id] {
		b.mu.Unlock()
		ds.mu.Unlock()
		writeErr(w, 409, "dedication_ending", "a DELETE of "+id+" is in progress")
		return
	}
	if !rec.active() {
		// Ended before: make sure the hotel side is done too (a DELETE whose
		// hotel save failed answered 500 and asked for this retry).
		b.mu.Unlock()
		ds.mu.Unlock()
		b.finishDedicationEnd(w, r, id)
		return
	}
	// The key stops while the check runs, so no new room, workspace or
	// snapshot can start between the check and the end.
	ds.ending[id] = true
	hash := rec.KeySHA256
	b.swapKeysLocked(func(keys map[string]*guestState) { delete(keys, hash) })
	g := b.guests[id]
	h := b.hotelByID(rec.Hotel)
	b.mu.Unlock()
	ds.mu.Unlock()

	reopen := func() {
		ds.mu.Lock()
		b.mu.Lock()
		delete(ds.ending, id)
		if cur := ds.recs[id]; cur != nil && cur.active() && g != nil {
			b.swapKeysLocked(func(keys map[string]*guestState) { keys[cur.KeySHA256] = g })
		}
		b.mu.Unlock()
		ds.mu.Unlock()
	}
	if h != nil {
		b.mu.Lock()
		n, known := b.clientBusyLocked(g, h)
		b.mu.Unlock()
		if !known || n > 0 {
			reopen()
			writeErr(w, 409, "client_busy", fmt.Sprintf("client %s has %d rooms, creates or calls on hotel %s (count known: %v); delete them first", id, n, h.cfg.ID, known))
			return
		}
		snaps, wss, unanswered := b.hotelHoldings(r, h, []*guestState{g})
		if len(unanswered) > 0 {
			reopen()
			writeErr(w, 409, "holdings_unknown", fmt.Sprintf("hotel %s did not list the snapshots or workspaces of %s; retry when it answers", h.cfg.ID, id))
			return
		}
		if snaps+wss > 0 {
			reopen()
			writeErr(w, 409, "client_holds_data", fmt.Sprintf("client %s has %d snapshot(s) and %d workspace(s) on hotel %s; they are lost at the re-seal, so delete or export them first", id, snaps, wss, h.cfg.ID))
			return
		}
	}

	b.hotelsMutationMu.Lock()
	ds.mu.Lock()
	b.mu.Lock()
	if h != nil {
		if n, known := b.clientBusyLocked(g, h); !known || n > 0 {
			b.mu.Unlock()
			ds.mu.Unlock()
			b.hotelsMutationMu.Unlock()
			reopen()
			writeErr(w, 409, "client_busy", fmt.Sprintf("client %s has %d rooms, creates or calls on hotel %s (count known: %v); delete them first", id, n, h.cfg.ID, known))
			return
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	ended := *rec
	ended.KeySHA256, ended.EndedAt, ended.NeedsReseal = "", &now, true
	next := maps.Clone(ds.recs)
	next[id] = &ended
	b.mu.Unlock()
	if err := b.saveDedications(next, ds.skipped, ds.adopted); err != nil {
		ds.mu.Unlock()
		b.hotelsMutationMu.Unlock()
		reopen()
		log.Printf("dedication %s: end not written: %v; nothing changed", id, err)
		writeErr(w, 500, "state_write_failed", "could not write "+dedicationsFile+"; nothing changed, the key works again")
		return
	}
	b.mu.Lock()
	ds.recs = next
	delete(ds.ending, id) // the key is out of the index for good: the record has none
	b.mu.Unlock()
	ds.mu.Unlock()
	b.hotelsMutationMu.Unlock()
	log.Printf("dedication %s: ended; key revoked; hotel %s to be released, drained and marked needs_reseal", id, rec.Hotel)
	b.finishDedicationEnd(w, r, id)
}

// finishDedicationEnd releases and drains the hotel of an ended dedication,
// saves it, and answers. It is safe to run again.
func (b *broker) finishDedicationEnd(w http.ResponseWriter, r *http.Request, id string) {
	b.hotelsMutationMu.Lock()
	defer b.hotelsMutationMu.Unlock()
	ds := b.dedications
	ds.mu.Lock()
	defer ds.mu.Unlock()
	b.mu.Lock()
	rec := ds.recs[id]
	if rec == nil || rec.active() {
		b.mu.Unlock()
		writeErr(w, 409, "dedication_changed", "dedication "+id+" changed meanwhile; read it again")
		return
	}
	if h := b.hotelByID(rec.Hotel); h != nil && rec.NeedsReseal && !rec.HotelReleased {
		var rtSnap []hotelConfig
		var drainsSnap map[string]drainRecord
		var resSnap map[string]reservationRecord
		var drainsBefore map[string]drainRecord
		var resBefore map[string]reservationRecord
		saveOwner := false
		// Only while the hotel is still this client's or no one's: a hotel
		// reserved or lent to someone else since is theirs, never drained here.
		if owner := handOwner(h); owner == "" || owner == id {
			h.cfgMu.Lock()
			oldCfg := h.cfg
			if h.cfg.ReservedFor == id {
				setReservation(h, "", "")
			}
			h.cfg.Drain = true // no one else's room until the re-seal
			drainChanged := h.cfg.Drain != oldCfg.Drain
			resChanged := h.cfg.ReservationGeneration != oldCfg.ReservationGeneration
			h.cfgMu.Unlock()
			saveOwner = true
			if h.runtime {
				rtSnap = b.snapshotRuntimeHotelsLocked()
			} else {
				if drainChanged {
					drainsBefore = maps.Clone(b.drains)
					b.noteConfigDrainLocked(h)
					drainsSnap = b.snapshotConfigDrainsLocked()
				}
				if resChanged {
					resBefore = maps.Clone(b.reservations)
					b.noteConfigReservationLocked(h)
					resSnap = b.snapshotConfigReservationsLocked()
				}
			}
		} else {
			log.Printf("dedication %s: hotel %s is held for %s now; left as it is", id, h.cfg.ID, owner)
		}
		done := *rec
		done.HotelReleased = true
		next := maps.Clone(ds.recs)
		next[id] = &done
		b.mu.Unlock()

		if saveOwner {
			var err error
			if h.runtime {
				err = b.writeRuntimeHotels(rtSnap)
			} else {
				if drainsSnap != nil {
					if err = b.writeConfigDrains(drainsSnap); err != nil {
						b.mu.Lock()
						b.drains = drainsBefore
						b.mu.Unlock()
					}
				}
				if err == nil && resSnap != nil {
					if err = b.writeConfigReservations(resSnap); err != nil {
						b.mu.Lock()
						b.reservations = resBefore
						b.mu.Unlock()
					}
				}
			}
			if err != nil {
				// Kept in memory (released and drained): the key is already gone.
				log.Printf("dedication %s: hotel %s release and drain not saved: %v", id, h.cfg.ID, err)
				writeErr(w, 500, "state_write_failed", "the dedication is ended and its key revoked, but the hotel's release and drain were not saved, so a restart would bring the reservation back; send the DELETE again")
				return
			}
		}
		if err := b.saveDedications(next, ds.skipped, ds.adopted); err != nil {
			// The hotel side is saved; only the marker is not. A repeat still
			// leaves a hotel held by someone else alone (the owner check).
			log.Printf("dedication %s: hotel_released not written: %v; kept in memory", id, err)
		}
		b.mu.Lock()
		ds.recs = next
		view := b.dedicationViewLocked(&done)
		b.mu.Unlock()
		writeJSON(w, 200, view)
		return
	}
	view := b.dedicationViewLocked(rec)
	b.mu.Unlock()
	writeJSON(w, 200, view)
}

// handleOperatorHotels is GET /v1/broker/hotels with the operator key: every
// hotel, config file and joined, with its owner, counts and attestation, as
// GET /v1/broker/hotels/<id> shows one, plus its size and dedication. Read only.
func (b *broker) handleOperatorHotels(w http.ResponseWriter) {
	hotels := b.hotelList()
	out := make([]map[string]any, 0, len(hotels))
	for _, h := range hotels {
		d := b.hotelDoc(h) // takes b.mu
		src := "config"
		if h.runtime {
			src = "join"
		}
		d["source"], d["threads"], d["ram_gib"], d["sealed"] = src, h.cfg.Threads, h.cfg.RAMGiB, h.cfg.Sealed
		var dedicatedTo any
		needsReseal := false
		b.mu.Lock()
		for _, rec := range b.dedications.recs {
			if rec.Hotel != h.cfg.ID {
				continue
			}
			if rec.active() {
				dedicatedTo = rec.ClientID
			} else if rec.NeedsReseal {
				needsReseal = true
			}
		}
		dedSource := any(nil)
		if dedicatedTo != nil {
			dedSource = "dedication"
		} else if a, ok := b.dedications.adopted[h.cfg.ID]; ok {
			dedicatedTo, dedSource = a.GuestID, "config"
		} else if o := handOwner(h); o != "" {
			dedicatedTo, dedSource = o, "config"
		}
		d["dedicated_to"], d["dedication_source"], d["needs_reseal"] = dedicatedTo, dedSource, needsReseal && dedSource == nil
		b.mu.Unlock()
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["id"].(string) < out[j]["id"].(string) })
	writeJSON(w, 200, map[string]any{"hotels": out})
}
