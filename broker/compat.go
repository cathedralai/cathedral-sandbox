// Compatibility layer for the published Cathedral clients (the Harbor plugin,
// ctcli and the ComputeSDK provider). They speak the Cathedral cloud API, not
// the hotel /v1 API.
// A request is a client request when its User-Agent starts with one of
// compatAgents. Native /v1 callers are not affected.
//
// What the layer does:
//   - Answers routes the hotels do not have: account, catalog, image import,
//     background execs (/execs), run reports.
//   - Translates create, exec, lifetime and file-mode fields.
//   - Gives each room a UUID id (ctcli accepts only UUIDs).
//   - Moves files with exec + base64, because the hotel files and tar routes
//     reach only the room's /work volume, not its root file system.
//   - Puts errors in the client envelope {"detail": {"error": code, ...}}.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// computesdk-cathedral/ is the ComputeSDK provider (@computesdk/cathedral) in
// front-door mode: it sends the cloud API shape straight here (AB#894).
var compatAgents = []string{"cathedral-harbor/", "ctcli/", "computesdk-cathedral/"}

const (
	defaultMaxExecSeconds = 14400    // Harbor asks for up to 4 hours; the hotels allow it by default
	fileMaxBytes          = 64 << 20 // file and tar moves through exec, base64 encoded
)

func isCompat(r *http.Request) bool {
	ua := r.Header.Get("User-Agent")
	for _, p := range compatAgents {
		if strings.HasPrefix(ua, p) {
			return true
		}
	}
	return false
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

type compatImage struct {
	ID        string
	Ref       string
	CPU       float64
	MemoryGiB float64
	DiskGiB   float64
	// A built image from older state (build.go): no hotel builds now, so it
	// is never ready. The fields stay so that state still loads and saves.
	Build      bool
	Dockerfile string
}

type compatExec struct {
	ID     string
	room   string // uuid
	guest  string // the guest that started it: the bounds count per guest (AB#752)
	done   chan struct{}
	cancel context.CancelFunc
	result map[string]any
	state  string
	doneAt time.Time // when the command ended; a finished result is kept one hour
}

// execKeep is how long a finished background exec result stays for polling.
const execKeep = time.Hour

type compatTomb struct {
	bid string
	at  time.Time
}

type compatState struct {
	mu     sync.Mutex
	images map[string]*compatImage // image_id -> image
	idem   map[string]*idemEntry   // guest + Idempotency-Key -> answer
	execs  map[string]*compatExec  // exec_id -> exec
	tombs  map[string]compatTomb   // uuid -> deleted room
}

type idemEntry struct {
	done   chan struct{}
	status int
	body   []byte
	at     time.Time
	// claim: the entry ended with a claim outcome (claim_record.go). It is
	// out of the map before done closes, so it is never saved; it is set
	// only for the requests blocked on it, which need its headers.
	claim *claimAnswer
	// door is the door of the request that made the entry: idemDoorNative,
	// or "" for compat (and for every entry an older binary saved). Both
	// doors share one replay key per guest and Idempotency-Key, so a hit
	// from the other door answers 422 (spec 2c section 2). fingerprint is
	// the native request's body fingerprint (nativeFingerprintOf); a native
	// hit with another body answers 422. header is the native answer's
	// replayed headers (replayHeaders). All three are set only on the
	// native door: compat entries stay as they were.
	door        string
	fingerprint string
	header      http.Header
}

// idemDoorNative is the door of a native create in the replay cache.
const idemDoorNative = "native"

func newCompat() *compatState {
	return &compatState{images: map[string]*compatImage{}, idem: map[string]*idemEntry{}, execs: map[string]*compatExec{}, tombs: map[string]compatTomb{}}
}

// compatErr writes an error in both envelopes: the hotel one and the client one.
func compatErr(w http.ResponseWriter, status int, code, msg string, retryAfter int) {
	compatErrReason(w, status, code, msg, retryAfter, nil)
}

// compatErrReason is compatErr with the broker's reason counts of a create no
// hotel took (images.go noRoomReason: matching, down, draining, resting,
// list_silent, pending_admission, full). The native answer has always carried
// them; without them a compat 503 says "down or draining" for hotels that
// were only resting after a failed create (2 Dec 2026, ready-room M1).
func compatErrReason(w http.ResponseWriter, status int, code, msg string, retryAfter int, reason map[string]int) {
	detail := map[string]any{"error": code, "message": msg}
	if reason != nil {
		detail["reason"] = reason
	}
	if retryAfter > 0 {
		detail["retry_after_s"] = retryAfter
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	}
	writeJSON(w, status, map[string]any{"detail": detail})
}

// reEnvelope turns a hotel or broker error body into the client envelope.
func reEnvelope(status int, hdr http.Header, body []byte) []byte {
	var doc map[string]any
	if json.Unmarshal(body, &doc) != nil {
		return body
	}
	code, msg := "", ""
	switch e := doc["error"].(type) {
	case map[string]any:
		code, _ = e["code"].(string)
		msg, _ = e["message"].(string)
	case string:
		code = e
	}
	if code == "" {
		return body
	}
	detail := map[string]any{"error": code, "message": msg}
	if ra, err := strconv.Atoi(hdr.Get("Retry-After")); err == nil && ra > 0 {
		detail["retry_after_s"] = ra
	}
	out, _ := json.Marshal(map[string]any{"detail": detail})
	return out
}

// capture records a handler's answer so the layer can rewrite it.
type capture struct {
	hdr    http.Header
	status int
	buf    bytes.Buffer
}

func (c *capture) Header() http.Header         { return c.hdr }
func (c *capture) WriteHeader(s int)           { c.status = s }
func (c *capture) Write(p []byte) (int, error) { return c.buf.Write(p) }

// compatPortSocket reports whether a compat room request is a WebSocket on
// the guest port socket (ports/<p>/ws), which `ctcli desktop` opens.
func compatPortSocket(r *http.Request, tail string) bool {
	return isWebSocketUpgrade(r) && guestPortWSTail(tail)
}

func (b *broker) roomByUUID(g *guestState, id string) *room {
	b.mu.Lock()
	defer b.mu.Unlock()
	rm := b.byUUID[id]
	if rm == nil || rm.guest != g.cfg.ID {
		return nil
	}
	return rm
}

// hotelExec runs one exec on a room's hotel and returns the hotel answer.
func (b *broker) hotelExec(ctx context.Context, rm *room, body map[string]any, timeout int) (int, map[string]any, error) {
	status, _, doc, err := b.hotelExecH(ctx, rm, body, timeout)
	return status, doc, err
}

// hotelExecH is hotelExec with the hotel's response headers (the signed receipt).
// It reads at most execAnswerMaxBytes of the answer (AB#752).
func (b *broker) hotelExecH(ctx context.Context, rm *room, body map[string]any, timeout int) (int, http.Header, map[string]any, error) {
	return b.hotelExecRead(ctx, rm, body, timeout, nil, answerRead{maxBytes: execAnswerMaxBytes, pool: b.answers, owner: rm.guest})
}

// execAnswerMaxBytes bounds one hotel exec answer read by the compat routes:
// two output streams, each capped at execOutputCapBytes by the hotel, at most
// six bytes of JSON each (a \uXXXX escape), plus 1 MiB for the rest.
var execAnswerMaxBytes int64 = 2*6*execOutputCapBytes + 1<<20

// clampExecTimeout is the time limit the hotel exec runs under.
func (b *broker) clampExecTimeout(timeout int) int {
	if max := b.maxExec(); timeout <= 0 || timeout > max {
		return max
	}
	return timeout
}

// hotelExecKept is hotelExecH with extra request headers: the native exec path
// sends its exec handle, so the receipts front keeps the answer for a broker
// that restarts while the command runs (AB#756).
func (b *broker) hotelExecKept(ctx context.Context, rm *room, body map[string]any, timeout int, extra http.Header) (int, http.Header, map[string]any, error) {
	return b.hotelExecRead(ctx, rm, body, timeout, extra, answerRead{})
}

// hotelExecRead is hotelExecKept under an answerRead (doHeadersMax).
func (b *broker) hotelExecRead(ctx context.Context, rm *room, body map[string]any, timeout int, extra http.Header, lim answerRead) (int, http.Header, map[string]any, error) {
	timeout = b.clampExecTimeout(timeout)
	body["timeout_seconds"] = timeout
	raw, _ := json.Marshal(body)
	status, hdr, out, release, err := rm.h.doHeadersMax(ctx, rm.h.cfg.API, "POST", "/v1/sandboxes/"+url.PathEscape(rm.hid)+"/exec", nil, raw, time.Duration(timeout+60)*time.Second, extra, lim)
	if err != nil {
		return 0, nil, nil, err
	}
	var doc map[string]any
	_ = json.Unmarshal(out, &doc)
	// The decoded output is no larger than the answer it came from, and the
	// callers clip it (clipExecDoc) before they keep or send it.
	release()
	return status, hdr, doc, nil
}

func (b *broker) serveCompat(w http.ResponseWriter, r *http.Request, g *guestState) {
	p := r.URL.Path
	switch {
	case p == "/v1/account" && r.Method == "GET":
		writeJSON(w, 200, map[string]any{"owner_id": g.cfg.ID, "email": "", "scopes": []string{"sandboxes:control"},
			"teams": []any{}, "api_key": map[string]any{"expires_at": nil, "budget_usd": nil}})
	case p == "/v1/sandboxes/catalog" && r.Method == "GET":
		b.compatCatalog(w, g)
	case p == "/v1/runs" && r.Method == "POST":
		writeJSON(w, 201, map[string]any{"url": ""})
	case p == "/v1/images/import" && r.Method == "POST":
		b.compatImport(w, r, g)
	case p == "/v1/images/build" && r.Method == "POST":
		b.compatBuild(w, r, g)
	case strings.HasPrefix(p, "/v1/images/") && r.Method == "GET":
		id := strings.TrimPrefix(p, "/v1/images/")
		b.compat.mu.Lock()
		img := b.compat.images[id]
		b.compat.mu.Unlock()
		if img == nil {
			compatErr(w, 404, "image_not_found", "no image "+id, 0)
			return
		}
		writeJSON(w, 200, b.imageView(img))
	case p == "/v1/sandboxes" && r.Method == "POST":
		if hasFreshHeader(r) {
			// AB#683: a fresh create is the native create only; this path
			// would start a room without the headers (a legacy create).
			compatErr(w, 400, "escape_fresh_refused", "a fresh create (X-Escape-Fresh) is made on the native create, not the compat API", 0)
			return
		}
		b.compatIdemRun(w, r, g, 1<<20, true, func(w http.ResponseWriter, body []byte, rq *claimRequest) { b.compatCreate(w, r, g, body, rq) })
	case p == "/v1/sandboxes" && r.Method == "GET":
		b.compatList(w, r, g)
	case p == "/v1/quota" && r.Method == "GET":
		b.compatQuota(w, r, g)
	case p == "/v1/usage" && r.Method == "GET":
		writeJSON(w, 200, map[string]any{"as_of": time.Now().UTC().Format(time.RFC3339), "groups": []any{},
			"hotels": b.usageParts(r, g), "cost": usageCostNote, "price_doc": usagePriceDoc})
	case strings.HasPrefix(p, "/v1/sandboxes/"):
		b.compatRoom(w, r, g, strings.TrimPrefix(p, "/v1/sandboxes/"))
	default:
		c := &capture{hdr: http.Header{}, status: 200}
		b.serveNative(c, r, g)
		b.flushCompat(w, c, nil)
	}
}

func (b *broker) compatCatalog(w http.ResponseWriter, g *guestState) {
	free := b.freeRoomsFor(g)
	writeJSON(w, 200, map[string]any{
		// Each hotel enforces the room policy outside the room (nftables,
		// a hotel DNS resolver and an SNI/HTTP egress proxy) and can switch
		// it live: PUT /v1/sandboxes/{id}/network.
		"dynamic_network_policy": true,
		"network_allowlist": map[string]any{"hostnames": true, "wildcard_hostnames": true, "ipv4_addresses": true,
			"ipv4_cidrs": true, "ipv6": false, "hostname_ports": []int{80, 443}},
		"available": free > 0, "free_rooms": free, "max_lifetime_seconds": 23 * 3600, "cleanup_margin_seconds": 0,
		"exec_output_limit_bytes": 16 << 20, "max_exec_seconds": b.maxExec(),
		"default_exec_seconds": min(compatExecDefaultSeconds, b.maxExec()),
		"templates":            catalogTemplateViews(),
	})
}

func (b *broker) compatImport(w http.ResponseWriter, r *http.Request, g *guestState) {
	var req struct {
		Image     string         `json:"image"`
		Resources map[string]any `json:"resources"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if json.Unmarshal(raw, &req) != nil || req.Image == "" {
		compatErr(w, 400, "invalid_image", "image is required", 0)
		return
	}
	if e := imageRefRefusal(req.Image, true); e != nil {
		compatErr(w, e.status, e.code, e.msg, 0)
		return
	}
	num := func(k string, d float64) float64 {
		if v, ok := req.Resources[k].(float64); ok && v > 0 {
			return v
		}
		return d
	}
	img := &compatImage{Ref: req.Image, CPU: num("cpu", 1), MemoryGiB: num("memory_gib", 4), DiskGiB: num("minimum_free_disk_gib", 10)}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%v|%v|%v", g.cfg.ID, img.Ref, img.CPU, img.MemoryGiB, img.DiskGiB)))
	h := hex.EncodeToString(sum[:16])
	img.ID = h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	b.compat.mu.Lock()
	b.compat.images[img.ID] = img
	b.compat.mu.Unlock()
	b.markDirty()
	// Warm every hotel in the background; a create pulls a missing image anyway.
	// As the guest (AB#859): the hotel grants the image to the guest, and the
	// guest's creates of it then prefer the hotels that hold it.
	for _, ht := range b.hotelList() {
		gen, ok := b.claimForImport(g, ht)
		if !ok {
			continue
		}
		go func(ht *hotel) {
			defer b.releaseClaim(ht)
			b.prefetchRef(ht, g, img.Ref, nil, gen, true)
		}(ht)
	}
	writeJSON(w, 200, map[string]any{"image_id": img.ID, "state": "ready", "image": img.Ref})
}

// claimForImport decides whether the compat image import may pull on ht as g
// and takes the claim in the same b.mu hold: the hotel is in the guest's list
// now (a reservation made a moment ago counts), is not pin_only or held by a
// custom guest, and its scratch is not full (AB#861). It returns ht.warmGen for the pull. The caller
// releases the claim (pin_only.go, AB#982).
func (b *broker) claimForImport(g *guestState, ht *hotel) (gen int, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !g.allowsHotel(ht) || ht.closedToShared() || ht.held() || b.prefetchDiskFull(ht) {
		return 0, false
	}
	ht.claim()
	return ht.warmGen, true
}

// compatIdem runs fn at most once per guest + Idempotency-Key and replays its answer.
func (b *broker) compatIdem(w http.ResponseWriter, r *http.Request, g *guestState, fn func(http.ResponseWriter, []byte)) {
	b.compatIdemLimit(w, r, g, 1<<20, fn)
}

// compatIdemLimit is compatIdem for a body of up to limit bytes. The native
// exec start passes a body handleRoom already read whole (up to 256 MiB), as
// the sync exec route does; cutting it at 1 MiB would refuse a large stdin.
func (b *broker) compatIdemLimit(w http.ResponseWriter, r *http.Request, g *guestState, limit int64, fn func(http.ResponseWriter, []byte)) {
	b.compatIdemRun(w, r, g, limit, false, func(w http.ResponseWriter, body []byte, _ *claimRequest) { fn(w, body) })
}

// compatIdemRun is compatIdemLimit. create: the route is the compat create,
// whose requests on the phase 2 path carry a claim request record (rq) and
// follow the claim-path outcome rule (claim_record.go). A keyed compat create
// off the path (rq nil) also looks at the claim map; a key with no claim
// outcome then takes exactly today's steps. Every other request takes
// exactly today's steps.
func (b *broker) compatIdemRun(w http.ResponseWriter, r *http.Request, g *guestState, limit int64, create bool, fn func(http.ResponseWriter, []byte, *claimRequest)) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, limit))
	b.idemRun(w, r, g, body, create, "", fn)
}

// idemRun is compatIdemRun over a body already read, for door ("" compat,
// or idemDoorNative). The native door (spec 2c section 2) is a create only:
// a keyed native create of a guest with ready_rooms on (handleCreate). It
// differs from compat in five places, and compat is unchanged:
//   - its request record carries the native fingerprint, salted by door
//     (nativeFingerprintOf), so a claim outcome of one door answers 422 to
//     the other;
//   - a client key that starts with auto: goes cold (no request record)
//     rather than 400;
//   - its entry carries its door, fingerprint and replayed headers, and a
//     hit from the other door, or a native hit with another body, answers
//     422 in the requester's envelope;
//   - a 499 is not kept (its create runs under WithoutCancel anyway);
//   - its errors use the native envelope.
func (b *broker) idemRun(w http.ResponseWriter, r *http.Request, g *guestState, body []byte, create bool, door string, fn func(http.ResponseWriter, []byte, *claimRequest)) {
	native := door == idemDoorNative
	key := r.Header.Get("Idempotency-Key")
	var rq *claimRequest
	if create {
		rq = b.claimRequestOf(g, key, body)
	}
	if rq != nil && strings.HasPrefix(key, claimAutoKeyPrefix) {
		// The prefix marks the broker's own keys, and recovery keeps no
		// outcome for them: after a restart a retry under such a client key
		// would find no claim outcome and could claim a second room.
		if !native {
			compatErr(w, 400, "invalid_idempotency_key", "an Idempotency-Key may not start with "+claimAutoKeyPrefix+"; send this create with another key", 0)
			return
		}
		// Native (spec 2c rule 8): the create goes cold, so it never has a
		// claim outcome to lose; its cold answer is kept as any other.
		rq = nil
	}
	if native && rq != nil {
		rq.native, rq.fingerprint = true, nativeFingerprintOf(body)
	}
	if key == "" {
		fn(w, body, rq)
		return
	}
	k := g.cfg.ID + "|" + r.URL.Path + "|" + key
	// claimKey: the key may hold a claim outcome, so the claim map is looked
	// at whether or not this request is on the phase 2 path. A key that won a
	// claim stays that claim's key when its retry is off the path: the guest's
	// ready_rooms turned off (the rollback), or a body whose count is not 1.
	// Without the look such a retry would find no replay entry (the claim's
	// answer is never in today's cache) and make a second room under the key.
	claimKey := create && b.pool != nil
	// fingerprint is the request's body fingerprint, compared with a claim
	// outcome's to answer 422 for another body: the request record's, or
	// computed the same way off the path. Only a hit computes it.
	fingerprint := func() string {
		if rq != nil {
			return rq.fingerprint
		}
		if native {
			return nativeFingerprintOf(body)
		}
		return claimFingerprintOf(body)
	}
	if claimKey {
		// The key's claim outcome may be in a claim journal not read yet (it
		// could not be opened at start; the pool tries again): without it the
		// key could buy a second room. Nothing runs until it is read. Only a
		// guest with ready_rooms on waits: a guest without it keeps today's
		// steps (work order PR 5, "Must not change").
		if (rq != nil || b.readyRoomsOn(g)) && !b.claimRecordsRead() {
			doorErr(w, native, 503, "sold_out", "ready rooms are sold out for a moment while the broker reads its claim records; retry shortly", 1)
			return
		}
		// A claim outcome for the key comes before today's replay cache. A
		// 409 request_outcome_unknown here writes no outcome record (design
		// 2.6 as amended 2 Dec): recovery rebuilds it at every start from the
		// unchanged records of a read-only incomplete journal, and journal
		// replacement (item 6) sets that history aside, so a written outcome
		// would add nothing (claim_recovery.go, unknown).
		if a := b.pool.claimOutcome(k); a != nil {
			writeClaimReplayDoor(w, a, fingerprint(), native)
			return
		}
		afterClaimLook()
	}
	b.compat.mu.Lock()
	e := b.compat.idem[k]
	if e == nil {
		if claimKey {
			// Look again before becoming the key's owner: an owner that
			// published a claim outcome since the first look has removed
			// its entry, and this request must replay that outcome, not
			// claim again or create cold. Publication holds b.compat.mu, so
			// this look and the new entry below are one step against it.
			if a := b.pool.claimOutcome(k); a != nil {
				b.compat.mu.Unlock()
				writeClaimReplayDoor(w, a, fingerprint(), native)
				return
			}
		}
		e = &idemEntry{done: make(chan struct{}), at: time.Now()}
		if native {
			e.door, e.fingerprint = door, fingerprint()
		}
		b.compat.idem[k] = e
		b.compat.mu.Unlock()
		if native {
			defer b.endEntryOnPanic(k, e)
		}
		c := &capture{hdr: http.Header{}, status: 200}
		fn(c, body, rq)
		if rq != nil && rq.answer != nil {
			b.publishClaimAnswer(k, e, rq.answer) // never in today's replay cache
		} else {
			e.status, e.body = c.status, c.buf.Bytes()
			if native {
				e.header = replayHeaders(c.hdr)
			}
			// A retry may run it again. Native also drops a 499: its keyed
			// create outlives the caller, so a 499 is never its outcome.
			if c.status == 429 || c.status >= 500 || c.hdr.Get("Retry-After") != "" || (native && c.status == 499) {
				b.compat.mu.Lock()
				delete(b.compat.idem, k)
				b.compat.mu.Unlock()
			}
			close(e.done)
			b.markDirty()
		}
		for kk, v := range c.hdr {
			w.Header()[kk] = v
		}
	} else {
		b.compat.mu.Unlock()
		// The door and the native fingerprint are the entry's from its
		// start, so another door or body is refused without the wait.
		// Compat on compat has no body check, as before.
		if e.door != door || (native && e.fingerprint != fingerprint()) {
			writeKeyReusedDoor(w, native)
			return
		}
		beforeIdemWait()
		select {
		case <-e.done:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if a := e.claim; a != nil {
			// The owner's answer was a claim outcome: the whole answer,
			// headers included, or 422 for another body, on the path or off
			// it (a count other than 1 is another body).
			if fingerprint() != a.fingerprint {
				writeKeyReusedDoor(w, native)
				return
			}
			setClaimHeaders(w.Header(), a)
		} else {
			for kk, v := range e.header {
				w.Header()[kk] = append([]string(nil), v...)
			}
		}
	}
	w.WriteHeader(e.status)
	_, _ = w.Write(e.body)
}

// endEntryOnPanic ends native owner entry e of replay key k when its create
// panics: an entry still running is never saved or swept, so without this
// the key would wait in flight until a restart and every retry with it. The
// entry leaves the map, its waiters get a 500 (not kept), and the panic goes
// on to the server's recovery.
func (b *broker) endEntryOnPanic(k string, e *idemEntry) {
	p := recover()
	if p == nil {
		return
	}
	b.compat.mu.Lock()
	if b.compat.idem[k] == e {
		delete(b.compat.idem, k)
	}
	b.compat.mu.Unlock()
	select {
	case <-e.done:
	default:
		e.status, e.body = 500, []byte(`{"error":{"code":"internal_error","message":"the create failed inside the broker; retry"}}`+"\n")
		close(e.done)
	}
	panic(p)
}

// replayHeaders is the part of a native create answer's headers a replay
// carries (spec 2c section 2): the receipt headers (X-Room-*), the hotel and
// the placement tier, and Retry-After for the waiters of an answer that is
// not kept. Per-request timings and anything else are not kept.
func replayHeaders(src http.Header) http.Header {
	out := http.Header{}
	copyRoomHeaders(out, src)
	for _, k := range []string{"X-Broker-Hotel", "X-Broker-Placement-Tier", "Retry-After"} {
		if v := src.Values(k); len(v) > 0 {
			out[k] = append([]string(nil), v...)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// doorErr writes an error in the envelope of the request's door: the native
// {"error": {"code", "message"}} with Retry-After, or compatErr's.
func doorErr(w http.ResponseWriter, native bool, status int, code, msg string, retryAfter int) {
	if native {
		writeLimitErr(w, &apiErr{status, code, msg}, retryAfter)
		return
	}
	compatErr(w, status, code, msg, retryAfter)
}

// compatMaxCount bounds count on one compat create (AB#865). The call is
// synchronous and its answer is kept for Idempotency-Key replays.
const compatMaxCount = 1000

// compatCreateErr is the client error code and message of a failed create.
func compatCreateErr(out createResult) (string, string) {
	code, msg := "create_failed", "the hotel refused the room"
	if e, ok := out.doc["error"].(map[string]string); ok {
		code, msg = e["code"], e["message"]
	} else if len(out.body) > 0 {
		var d map[string]any
		if json.Unmarshal(reEnvelope(out.status, out.header, out.body), &d) == nil {
			if dd, ok := d["detail"].(map[string]any); ok {
				code, _ = dd["error"].(string)
				msg, _ = dd["message"].(string)
			}
		}
	}
	return code, msg
}

// compatCreateBatch answers a compat create with count > 1 (AB#865): 201
// with the rooms that started, a short view each (GET /v1/sandboxes/{id}
// has the rest), and the failures counted by "<status> <code>". When none
// started, the first failure as a single create answers it.
func (b *broker) compatCreateBatch(w http.ResponseWriter, results []createResult) {
	rooms := []any{}
	errs := map[string]int{}
	for _, out := range results {
		if out.status != 202 {
			code, _ := compatCreateErr(out)
			errs[strconv.Itoa(out.status)+" "+code]++
			continue
		}
		bid, _ := out.doc["id"].(string)
		b.mu.Lock()
		u := ""
		if rm := b.byBID(bid); rm != nil {
			u = rm.uuid
		}
		b.mu.Unlock()
		v := map[string]any{"id": u, "hotel": out.doc["hotel"], "state": "running"}
		if st, ok := out.doc["state"]; ok {
			v["state"] = st
		}
		for _, k := range []string{"image", "expires_at", "created_at", "placement_tier"} {
			if x, ok := out.doc[k]; ok {
				v[k] = x
			}
		}
		if ttl, ok := out.doc["ttl_seconds"]; ok {
			v["lifetime_seconds"] = ttl
		}
		rooms = append(rooms, v)
	}
	if len(rooms) == 0 {
		out := results[0]
		code, msg := compatCreateErr(out)
		ra, _ := strconv.Atoi(out.header.Get("Retry-After"))
		reason, _ := out.doc["reason"].(map[string]int)
		compatErrReason(w, out.status, code, msg, ra, reason)
		return
	}
	writeJSON(w, 201, map[string]any{"sandboxes": rooms, "count": len(rooms), "errors": errs})
}

// compatCreate answers a compat create. rq: the request record of a create
// on the phase 2 path (claim_record.go), nil off it.
func (b *broker) compatCreate(w http.ResponseWriter, r *http.Request, g *guestState, raw []byte, rq *claimRequest) {
	tRecv := time.Now()
	var req map[string]any
	if json.Unmarshal(raw, &req) != nil {
		compatErr(w, 400, "invalid_json", "request body is not JSON", 0)
		return
	}
	// A metered guest out of its allowance: refused before any hotel or build call (allowance.go).
	if e, retry := b.meteredRefusal(g, compatCountOf(req)); e != nil {
		compatErr(w, e.status, e.code, e.msg, retry)
		return
	}
	if ref, _ := req["image"].(string); ref != "" {
		if e := imageRefRefusal(ref, true); e != nil {
			compatErr(w, e.status, e.code, e.msg, 0)
			return
		}
	}
	if e := applyCatalogTemplate(req); e != nil {
		compatErr(w, e.status, e.code, e.msg, 0)
		return
	}
	// Every room is sealed (AB#776): there is no unsealed class to ask for.
	if v, ok := req["sealed"].(bool); ok && !v {
		compatErr(w, errSealedOnly.status, errSealedOnly.code, errSealedOnly.msg, 0)
		return
	}
	native := map[string]any{"labels": req["labels"]}
	res := map[string]any{"vcpu": 1, "memory_gib": 4, "disk_gib": 10}
	var pl placement
	if id, _ := req["image_id"].(string); id != "" {
		b.compat.mu.Lock()
		img := b.compat.images[id]
		b.compat.mu.Unlock()
		if img == nil {
			compatErr(w, 404, "image_not_found", "no image "+id+"; import it first", 0)
			return
		}
		if img.Build {
			// No hotel builds (build.go), so this image never becomes ready:
			// a retrying image_not_ready would make the client wait forever.
			compatErr(w, 409, "shared_hotel_build_refused", buildRefusedMsg, 0)
			return
		}
		native["image"] = img.Ref
		res = map[string]any{"vcpu": img.CPU, "memory_gib": img.MemoryGiB, "disk_gib": img.DiskGiB}
	} else if ref, _ := req["image"].(string); ref != "" {
		native["image"] = ref
		if r, ok := req["resources"].(map[string]any); ok && r != nil {
			res = r
		}
	} else if t, _ := req["template"].(string); t != "" {
		// applyCatalogTemplate already mapped a known template to image.
		// An unknown name is an error, never a silent base-image room.
		compatErr(w, 404, "template_not_found", "no template "+t+"; see /v1/sandboxes/catalog", 0)
		return
	} else {
		compatErr(w, 400, "invalid_source", "image_id is required", 0)
		return
	}
	if shape, ok := req["shape"].(map[string]any); ok { // the cloud API's size fields
		if v, ok := shape["vcpus"].(float64); ok && v > 0 {
			res["vcpu"] = int(v)
		}
		if v, ok := shape["memory_mib"].(float64); ok && v > 0 {
			res["memory_gib"] = int(math.Ceil(v / 1024))
		}
		if v, ok := shape["disk_gib"].(float64); ok && v > 0 {
			res["disk_gib"] = int(v)
		}
	}
	native["resources"] = res
	if env, ok := req["env"].(map[string]any); ok && len(env) > 0 {
		native["env"] = env // the hotel checks the names; the room needs them to run the task
	}
	// A template's start, or the client's (spec 2a): the hotel checks it
	// against its per-digest allowlist. The native path passes it through
	// already; compat builds the body field by field and dropped it.
	if s, ok := req["start"]; ok && s != nil {
		native["start"] = s
	}
	net, nerr := compatNetwork(req["network"], req["network_allow"])
	if nerr != nil {
		compatErr(w, 400, nerr.code, nerr.msg, 0)
		return
	}
	native["network"] = net
	ttl := 3600
	if v, ok := req["lifetime_seconds"].(float64); ok && v > 0 {
		ttl = int(v)
	}
	if ttl > 48*3600 {
		ttl = 48 * 3600
	}
	native["ttl_seconds"] = ttl
	// A metered guest: allowance, size and lifetime before any hotel call (allowance.go).
	if e, retry := b.meteredCreate(g, native, compatCountOf(req)); e != nil {
		compatErr(w, e.status, e.code, e.msg, retry)
		return
	}
	// Hotel choice: the guest's hotel set or policy applies. "sealed": false
	// was refused above, and every hotel is sealed, so "sealed": true adds
	// nothing.
	b.scope(g, &pl)
	b.scopeYield(g, &pl, req["labels"])
	// storage_network (room_storage.go): the customer's own opt in, read here
	// because compat builds the hotel body field by field.
	sn, serr := takeStorageNetwork(req)
	if serr != nil {
		compatErr(w, serr.status, serr.code, serr.msg, 0)
		return
	}
	pl.storageNet = sn
	// create_timeout_seconds (AB#862): the native rule; compat builds the
	// hotel body field by field, so the value never reaches a hotel.
	deadline, derr := createDeadline(req, tRecv)
	if derr != nil {
		compatErr(w, derr.status, derr.code, derr.msg, 0)
		return
	}
	pl.deadline = deadline
	// The warm preference (prewarm.go) reads pl.image; the native path sets it
	// in handleCreate. Only catalog images are ever marked warm, so any other
	// ref leaves placement unchanged.
	pl.image, _ = native["image"].(string)
	count := 1
	if v, ok := req["count"]; ok && v != nil {
		f, isNum := v.(float64)
		if !isNum || f != math.Trunc(f) || f < 1 || f > compatMaxCount {
			compatErr(w, 400, "invalid_count", "count must be a whole number from 1 to "+strconv.Itoa(compatMaxCount), 0)
			return
		}
		count = int(f)
	}
	if e, retry := b.admitCreate(g, count, native); e != nil {
		compatErr(w, e.status, e.code, e.msg, retry)
		return
	}
	if count > 1 {
		b.compatCreateBatch(w, b.createMany(r.Context(), g, native, count, tRecv, pl))
		return
	}
	if rq != nil && b.claimsOpen() {
		// The claim path (ready_rooms.go). Its reservation owner holds the
		// reservation admitCreate took; when the claim path gives up it
		// transfers it to createMany below, which releases it as today.
		own := &claimReservation{b: b, g: g}
		if b.readyClaim != nil {
			// A test's claim path (PR 5's tests hand over a claim win
			// directly). Production leaves readyClaim nil.
			switch res := b.readyClaim(r.Context(), g, req, native, pl); {
			case res.win != nil:
				b.answerClaimWin(w, g, rq, res.win, own, tRecv)
				return
			case res.end != nil:
				own.release()
				compatErr(w, res.end.status, res.end.code, res.end.msg, 0)
				return
			}
		} else if k := b.readyKeyOf(req, native); k != nil {
			if b.claimReady(r.Context(), w, g, rq, req, native, k, pl, tRecv, own) {
				return
			}
		}
	}
	out := b.createMany(r.Context(), g, native, 1, tRecv, pl)[0]
	if out.status != 202 {
		code, msg := compatCreateErr(out)
		ra, _ := strconv.Atoi(out.header.Get("Retry-After"))
		reason, _ := out.doc["reason"].(map[string]int)
		compatErrReason(w, out.status, code, msg, ra, reason)
		return
	}
	bid, _ := out.doc["id"].(string)
	b.mu.Lock()
	rm := b.byBID(bid)
	u := ""
	if rm != nil {
		u = rm.uuid
	}
	b.mu.Unlock()
	copyRoomHeaders(w.Header(), out.header) // the signed receipt, when the hotel has one
	// The hotel that took it, as on a native create.
	w.Header().Set("X-Broker-Hotel", out.header.Get("X-Broker-Hotel"))
	view := compatView(out.doc, u)
	if t, _ := out.doc["placement_tier"].(string); t != "" { // a guest policy placed it (capacity.go)
		w.Header().Set("X-Broker-Placement-Tier", t)
		view["placement_tier"] = t
	}
	writeJSON(w, 201, view)
}

// compatNetwork turns the client network fields into the hotel network
// object. The client sends a mode name ("internet", "deny_all", "allowlist",
// or the old "none") with the list in network_allow, or the hotel object
// {"mode", "allow"} itself. "deny_all" and "none" become the hotel mode
// deny_all: the room keeps a network interface, so its policy can switch
// later. A create that names no mode fails closed to deny_all: egress is
// something a client asks for, never something it gets by leaving a field
// out. The hotel checks every entry.
func compatNetwork(mode, allow any) (map[string]any, *apiErr) {
	if obj, ok := mode.(map[string]any); ok {
		mode, allow = obj["mode"], obj["allow"]
	}
	list := []any{}
	switch a := allow.(type) {
	case nil:
	case []any:
		list = a
	default:
		return nil, &apiErr{400, "invalid_network_allowlist", "network_allow must be a list of strings"}
	}
	switch mode {
	case "internet", "public":
		return map[string]any{"mode": "internet", "allow": []any{}}, nil
	case nil, "", "deny_all", "none":
		return map[string]any{"mode": "deny_all", "allow": []any{}}, nil
	case "allowlist":
		if len(list) == 0 {
			return nil, &apiErr{400, "invalid_network_allowlist", "allowlist mode needs at least one network_allow entry"}
		}
		return map[string]any{"mode": "allowlist", "allow": list}, nil
	}
	return nil, &apiErr{400, "invalid_network_mode", fmt.Sprintf("network must be internet, deny_all or allowlist, not %v", mode)}
}

// compatSetNetwork switches a room's policy live: PUT /v1/sandboxes/{uuid}/network.
func (b *broker) compatSetNetwork(w http.ResponseWriter, r *http.Request, rm *room, id string) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var req map[string]any
	if json.Unmarshal(raw, &req) != nil {
		compatErr(w, 400, "invalid_json", "request body is not JSON", 0)
		return
	}
	allow := req["allow"]
	if allow == nil {
		allow = req["network_allow"]
	}
	// A live change must name its mode: a malformed change must neither
	// open the room nor silently close it.
	if m, _ := req["mode"].(string); m == "" {
		compatErr(w, 400, "invalid_network_mode", "network change needs a mode: internet, deny_all or allowlist", 0)
		return
	}
	net, nerr := compatNetwork(req["mode"], allow)
	if nerr != nil {
		compatErr(w, 400, nerr.code, nerr.msg, 0)
		return
	}
	// A room whose disk is on Hippius syncs through its network: a change that
	// cuts the storage host is refused unless the caller says storage_network
	// false (room_storage.go roomStorageNetworkGuard).
	if msg := b.roomStorageNetworkGuard(rm.id, net, req["storage_network"]); msg != "" {
		compatErr(w, 409, "storage_network_needed", msg, 0)
		return
	}
	// Credential references (host, header, secret name) go to the hotel as
	// sent: the hotel validates them against the allowlist and resolves the
	// secret for the room's owner (sandbox_api.normalize_credentials).
	// Dropping them here made the API answer 502 credentials_not_applied.
	if creds, ok := req["credentials"]; ok && creds != nil {
		net["credentials"] = creds
	}
	body, _ := json.Marshal(net)
	status, hdr, out, err := rm.h.do(r.Context(), "PUT", "/v1/sandboxes/"+url.PathEscape(rm.hid)+"/network", nil, body, 2*time.Minute)
	if err != nil {
		compatHotelErr(w, err, "the hotel did not answer")
		return
	}
	copyRoomHeaders(w.Header(), hdr)
	var doc map[string]any
	if status != 200 || json.Unmarshal(out, &doc) != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(reEnvelope(status, hdr, out))
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "network": doc["network"]})
}

// compatView turns a hotel sandbox document into the client view.
func compatView(doc map[string]any, u string) map[string]any {
	v := map[string]any{}
	for k, x := range doc {
		v[k] = x
	}
	v["id"] = u
	v["hardware"] = "standard"
	if _, ok := v["state"]; !ok {
		v["state"] = "running"
	}
	if ttl, ok := doc["ttl_seconds"]; ok {
		v["lifetime_seconds"] = ttl
	}
	return v
}

func (b *broker) compatList(w http.ResponseWriter, r *http.Request, g *guestState) {
	c := &capture{hdr: http.Header{}, status: 200}
	q := r.URL.Query()
	q.Del("limit")
	q.Del("offset")
	r2 := r.Clone(r.Context())
	r2.URL.RawQuery = q.Encode()
	b.handleList(c, r2, g)
	var doc struct {
		Sandboxes []map[string]any `json:"sandboxes"`
	}
	_ = json.Unmarshal(c.buf.Bytes(), &doc)
	out := []any{}
	b.mu.Lock()
	for _, s := range doc.Sandboxes {
		bid, _ := s["id"].(string)
		if rm := b.byBID(bid); rm != nil {
			out = append(out, compatView(s, rm.uuid))
		}
	}
	b.mu.Unlock()
	writeJSON(w, 200, map[string]any{"sandboxes": out, "count": len(out)})
}

func (b *broker) compatQuota(w http.ResponseWriter, r *http.Request, g *guestState) {
	c := &capture{hdr: http.Header{}, status: 200}
	b.handleQuota(c, r, g)
	var doc map[string]any
	_ = json.Unmarshal(c.buf.Bytes(), &doc)
	free := b.freeRoomsFor(g)
	doc["admission_open"] = free > 0
	doc["available"] = map[string]any{"rooms": free}
	writeJSON(w, 200, doc)
}

func (b *broker) compatRoom(w http.ResponseWriter, r *http.Request, g *guestState, rest string) {
	id, tail, _ := strings.Cut(rest, "/")
	rm := b.roomByUUID(g, id)
	if rm == nil && strings.HasPrefix(tail, "execs/") {
		// A claimed room a revoke removed: the results its commands finished
		// before the revoke stay readable (claims_revoke.go).
		if bid := b.revokedRoomOfRun(g, id); bid != "" {
			b.compatExecPoll(w, r, bid, id, strings.TrimPrefix(tail, "execs/"))
			return
		}
	}
	if rm == nil {
		b.compat.mu.Lock()
		t, dead := b.compat.tombs[id]
		b.compat.mu.Unlock()
		if dead && r.Method == "GET" && tail == "" {
			// An operator forget also writes a tombstone; its end record says
			// hotel_removed, which the client must see (review F1 on #637).
			reason, goneAt := endDeleted, t.at
			if rec := b.endedByUUID(g.cfg.ID, id); rec != nil {
				reason, goneAt = rec.Reason, rec.GoneAt
			}
			writeJSON(w, 200, map[string]any{"id": id, "state": "deleted", "cleanup_state": b.cleanupState(r.Context(), t.bid),
				"end_reason": reason, "gone_at": goneAt.UTC().Format(time.RFC3339Nano)})
			return
		}
		if dead && r.Method == "DELETE" && tail == "" {
			writeJSON(w, 200, map[string]any{"id": id, "state": "deleted", "cleanup_state": b.cleanupState(r.Context(), t.bid)})
			return
		}
		// A room that vanished reads as deleted, with why (AB#864).
		if rec := b.endedByUUID(g.cfg.ID, id); rec != nil && r.Method == "GET" && tail == "" {
			writeJSON(w, 200, map[string]any{"id": id, "state": "deleted", "end_reason": rec.Reason,
				"gone_at": rec.GoneAt.UTC().Format(time.RFC3339Nano)})
			return
		}
		// A port socket on an ended room answers the native 410, as on the
		// native route (handleRoom's writeGone), so a viewer stops retrying.
		if rec := b.endedByUUID(g.cfg.ID, id); rec != nil && compatPortSocket(r, tail) && b.writeGone(w, g, rec.ID) {
			return
		}
		compatErr(w, 404, "sandbox_not_found", "no sandbox "+id, 0)
		return
	}
	bid := rm.id
	// The guest port socket (ctcli desktop): the capture in the default branch
	// cannot hijack, so it goes to handleRoom with the real writer, which
	// enters the room itself. Native gates, pump, 5 s recheck and revoke; its
	// refusals come in the native error format (spec 2b r2, P1).
	if compatPortSocket(r, tail) {
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/v1/sandboxes/" + bid + "/" + tail
		b.handleRoom(w, r2, g, bid+"/"+tail)
		return
	}
	// A background command's poll checks the room's revocation itself
	// (compatExecPoll): a result finished before the revoke stays readable.
	if strings.HasPrefix(tail, "execs/") {
		b.compatExecPoll(w, r, bid, id, strings.TrimPrefix(tail, "execs/"))
		return
	}
	// Every room route enters the room (claims_revoke.go); a claimed room's
	// delete is its revoke. Other rooms: today's path.
	del := tail == "" && r.Method == "DELETE"
	ectx, leave, refusal := b.enterRoom(r.Context(), rm, del)
	defer leave()
	if refusal != nil {
		compatErr(w, refusal.status, refusal.code, refusal.msg, 0)
		return
	}
	r = r.WithContext(ectx)
	b.mu.Lock()
	claimed := rm.mapping != nil
	b.mu.Unlock()
	if del && claimed {
		b.compatRevoke(w, r, rm, id)
		return
	}
	switch {
	case tail == "" && r.Method == "GET":
		status, _, out, err := rm.h.do(r.Context(), "GET", "/v1/sandboxes/"+url.PathEscape(rm.hid), nil, nil, 30*time.Second)
		if claimed && b.fenced(rm, answeredAt(err)) {
			compatErr(w, 409, "sandbox_deleting", "this sandbox is being deleted", 0)
			return
		}
		if err != nil {
			compatHotelErr(w, err, "the hotel did not answer")
			return
		}
		if status == 404 {
			doc := map[string]any{"id": id, "state": "deleted", "cleanup_state": "confirmed"}
			b.mu.Lock()
			if rm.deleteSent { // the client's delete, before the sync loop lets the room go
				doc["end_reason"] = endDeleted
				if !rm.vanished.IsZero() {
					doc["gone_at"] = rm.vanished.UTC().Format(time.RFC3339Nano)
				}
			}
			b.mu.Unlock()
			writeJSON(w, 200, doc)
			return
		}
		var doc map[string]any
		if status != 200 || json.Unmarshal(out, &doc) != nil {
			w.WriteHeader(status)
			_, _ = w.Write(reEnvelope(status, http.Header{}, out))
			return
		}
		doc["hotel"] = rm.h.cfg.ID
		doc["isolation"] = isolationDoc(rm.h, doc)
		b.claimedView(doc, rm) // a claimed room: the customer's labels and the win time
		writeJSON(w, 200, compatView(doc, id))
	case tail == "" && r.Method == "DELETE":
		c := &capture{hdr: http.Header{}, status: 200}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/v1/sandboxes/" + bid
		b.handleRoom(c, r2, g, bid)
		if c.status != 204 && c.status != 404 {
			b.flushCompat(w, c, rm)
			return
		}
		b.compat.mu.Lock()
		b.compat.tombs[id] = compatTomb{bid: bid, at: time.Now()}
		for eid, ex := range b.compat.execs { // results of a deleted room have no reader
			if ex.room == id {
				delete(b.compat.execs, eid)
			}
		}
		b.compat.mu.Unlock()
		b.markDirty()
		copyRoomHeaders(w.Header(), c.hdr)
		writeJSON(w, 200, map[string]any{"id": id, "state": "deleted", "cleanup_state": b.cleanupState(r.Context(), bid)})
	case tail == "exec" && r.Method == "POST":
		b.compatIdem(w, r, g, func(w http.ResponseWriter, raw []byte) {
			body, timeout, err := compatExecBody(raw, b.maxExec())
			if err != nil {
				compatErr(w, 400, "invalid_exec", err.Error(), 0)
				return
			}
			status, hdr, doc, herr := b.hotelExecH(r.Context(), rm, body, timeout)
			if claimed && b.fenced(rm, answeredAt(herr)) {
				compatErr(w, 409, "sandbox_deleting", "this sandbox is being deleted", 0)
				return
			}
			if herr != nil {
				compatHotelErr(w, herr, "the hotel did not answer")
				return
			}
			copyRoomHeaders(w.Header(), hdr)
			if status != 200 {
				out, _ := json.Marshal(doc)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = w.Write(reEnvelope(status, http.Header{}, out))
				return
			}
			doc["state"] = "exited"
			if t, _ := doc["timed_out"].(bool); t {
				doc["state"] = "timed_out"
			}
			clipExecDoc(doc)
			writeJSON(w, 200, doc)
		})
	case tail == "network" && (r.Method == "PUT" || r.Method == "POST" || r.Method == "PATCH"):
		if b.networkFixedRefusal(w, rm, "network", r.Method) { // expose only, since spec 2a (ready_rooms.go)
			return
		}
		b.compatSetNetwork(w, r, rm, id)
	case tail == "execs" && r.Method == "POST":
		b.compatIdem(w, r, g, func(w http.ResponseWriter, raw []byte) { b.compatExecStart(w, g, rm, id, raw) })
	// The file routes write their own answers: on a claimed room each is
	// written only if it was complete before a revoke (claims_revoke.go).
	case tail == "files" && r.Method == "PUT":
		b.fenceAnswer(w, rm, claimed, true, func(w http.ResponseWriter) { b.compatPutFile(w, r, rm) })
	case tail == "files" && r.Method == "GET":
		b.fenceAnswer(w, rm, claimed, true, func(w http.ResponseWriter) { b.compatGetFile(w, r, rm) })
	case tail == "tar" && r.Method == "PUT":
		b.fenceAnswer(w, rm, claimed, true, func(w http.ResponseWriter) { b.compatPutTar(w, r, rm) })
	case tail == "tar" && r.Method == "GET":
		b.fenceAnswer(w, rm, claimed, true, func(w http.ResponseWriter) { b.compatGetTar(w, r, rm) })
	case tail == "stat" && r.Method == "GET":
		b.fenceAnswer(w, rm, claimed, true, func(w http.ResponseWriter) { b.compatStat(w, r, rm) })
	case tail == "lifetime" && (r.Method == "POST" || r.Method == "PATCH"):
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		// A claimed room's lifetime change takes the room's turn first and
		// holds it until its answer (claims_deadline.go).
		var life *claimLifetime
		if claimed {
			l, err := b.beginLifetime(r.Context(), rm)
			if err != nil {
				e := b.lifetimeRefusal(rm)
				compatErr(w, e.status, e.code, e.msg, 0)
				return
			}
			life = l
			defer life.end()
		}
		var req map[string]any
		_ = json.Unmarshal(raw, &req)
		ttl := 3600.0
		if v, ok := req["extend_by_seconds"].(float64); ok && v > 0 {
			// Relative: the hotel's heartbeat takes an absolute TTL, so add
			// to what the room has left (sending v alone shortened rooms).
			left := b.roomSecondsLeft(r.Context(), rm)
			if left < 0 {
				compatErr(w, 502, "hotel_unreachable", "the hotel did not say when the room ends", 5)
				return
			}
			ttl = left + v
		} else if v, ok := req["lifetime_seconds"].(float64); ok && v > 0 {
			ttl = v // absolute from now, the cloud API's field
		} else if v, ok := req["ttl_seconds"].(float64); ok && v > 0 {
			ttl = v
		}
		if ttl > 48*3600 {
			ttl = 48 * 3600
		}
		// A metered guest: the extension is a new admission, checked after
		// the body is read and the hotel lookup is done, right before the
		// heartbeat goes out (allowance.go), and the room's use must have
		// been observed lately (list_silence.go).
		maxTTL, e, retry := b.meteredLifetime(g, rm.id)
		if e != nil {
			compatErr(w, e.status, e.code, e.msg, retry)
			return
		}
		if maxTTL > 0 && ttl > float64(maxTTL) {
			ttl = float64(maxTTL)
		}
		hbTimeout := 50 * time.Second
		if life != nil {
			life.grant(int(ttl)) // written and awaited before the call
			hbTimeout = claimLifetimeTimeout
		}
		hb, _ := json.Marshal(map[string]any{"ttl_seconds": int(ttl)})
		status, hdr, out, err := rm.h.do(r.Context(), "POST", "/v1/sandboxes/"+url.PathEscape(rm.hid)+"/heartbeat", nil, hb, hbTimeout)
		if life != nil {
			life.answered(status, out, err)
		}
		if claimed && b.fenced(rm, answeredAt(err)) {
			compatErr(w, 409, "sandbox_deleting", "this sandbox is being deleted", 0)
			return
		}
		if err != nil {
			compatHotelErr(w, err, "the hotel did not answer")
			return
		}
		b.writeHotelCompat(w, status, hdr, out, rm, id)
	default:
		// Everything else passes through to the hotel (processes, heartbeat, wait, ...).
		c := &capture{hdr: http.Header{}, status: 200}
		r2 := r.Clone(r.Context())
		suffix := ""
		if tail != "" {
			suffix = "/" + tail
		}
		r2.URL.Path = "/v1/sandboxes/" + bid + suffix
		b.handleRoom(c, r2, g, bid+suffix)
		b.flushCompat(w, c, rm)
	}
}

func (b *broker) cleanupState(ctx context.Context, bid string) string {
	hotelID, hid, _ := strings.Cut(bid, ".")
	h := b.hotelByID(hotelID)
	if h == nil {
		return "confirmed"
	}
	// Hotel GET 404 means the record and guest are gone. While docker rm is
	// still running the hotel answers 409 sandbox_deleting — that stays pending
	// so Polaris does not treat a live cloudflared container as cleaned up.
	status, _, _, err := h.do(ctx, "GET", "/v1/sandboxes/"+url.PathEscape(hid), nil, nil, 15*time.Second)
	if err == nil && status == 404 {
		return "confirmed"
	}
	return "pending"
}

func (b *broker) writeHotelCompat(w http.ResponseWriter, status int, hdr http.Header, out []byte, rm *room, u string) {
	if status >= 400 {
		out = reEnvelope(status, hdr, out)
	} else {
		out = bytes.ReplaceAll(out, []byte(`"`+rm.hid+`"`), []byte(`"`+u+`"`))
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(out)
}

func (b *broker) flushCompat(w http.ResponseWriter, c *capture, rm *room) {
	out := c.buf.Bytes()
	for k, v := range c.hdr {
		w.Header()[k] = v
	}
	if c.status >= 400 {
		out = reEnvelope(c.status, c.hdr, out)
		w.Header().Del("Content-Length")
	} else if rm != nil && strings.HasPrefix(c.hdr.Get("Content-Type"), "application/json") {
		out = bytes.ReplaceAll(out, []byte(`"`+rm.id+`"`), []byte(`"`+rm.uuid+`"`))
		w.Header().Del("Content-Length")
	}
	w.WriteHeader(c.status)
	_, _ = w.Write(out)
}

// compatExecBody translates a client exec body to a hotel exec body.
func spillToken(v any) (string, bool) {
	s, ok := v.(string)
	if !ok || len(s) != 32 {
		return "", false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", false
		}
	}
	return s, true
}

// compatExecDefaultSeconds is the time limit of a compat exec that sends no
// timeout_seconds (AB#862).
const compatExecDefaultSeconds = 600

func compatExecBody(raw []byte, maxExec int) (map[string]any, int, error) {
	var req map[string]any
	if json.Unmarshal(raw, &req) != nil {
		return nil, 0, fmt.Errorf("request body is not JSON")
	}
	cmd := req["command"]
	if cmd == nil {
		cmd = req["cmd"]
	}
	if cmd == nil {
		return nil, 0, fmt.Errorf("cmd is required")
	}
	list, ok := cmd.([]any)
	if !ok || len(list) == 0 {
		return nil, 0, fmt.Errorf("cmd must be a non-empty list of strings")
	}
	argv := make([]string, 0, len(list))
	for _, x := range list {
		s, ok := x.(string)
		if !ok || s == "" {
			return nil, 0, fmt.Errorf("cmd must be a non-empty list of strings")
		}
		argv = append(argv, s)
	}
	body := map[string]any{"cmd": argv}
	for _, k := range []string{"cwd", "env", "user", "stdin"} {
		if v, ok := req[k]; ok && v != nil {
			body[k] = v
		}
	}
	if v, ok := req["spill_token"]; ok && v != nil {
		token, good := spillToken(v)
		if !good {
			return nil, 0, fmt.Errorf("spill_token must be 32 lowercase hex characters")
		}
		body["spill_token"] = token
	}
	// No timeout_seconds: 600 s, not the 14,400 s ceiling. An exec holds a
	// hotel data connection for its whole run (AB#862).
	timeout := min(compatExecDefaultSeconds, maxExec)
	if v, ok := req["timeout_seconds"].(float64); ok && v > 0 {
		timeout = int(v)
	}
	return body, timeout, nil
}

func (b *broker) compatExecStart(w http.ResponseWriter, g *guestState, rm *room, roomUUID string, raw []byte) {
	body, timeout, err := compatExecBody(raw, b.maxExec())
	if err != nil {
		compatErr(w, 400, "invalid_exec", err.Error(), 0)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	ex := &compatExec{ID: newUUID(), room: roomUUID, guest: g.cfg.ID, done: make(chan struct{}), cancel: cancel, state: "running"}
	// On a claimed room the worker is registered until it ends, so a revoke
	// cancels it (claims_revoke.go).
	leave, ok := b.registerRoomCall(rm.id, true, cancel)
	if !ok {
		cancel()
	}
	b.compat.mu.Lock()
	b.compat.pruneExecsLocked(time.Now())
	b.compat.execs[ex.ID] = ex
	b.compat.mu.Unlock()
	go func() {
		defer close(ex.done)
		defer leave()
		status, doc, herr := b.hotelExec(ctx, rm, body, timeout)
		b.compat.mu.Lock()
		defer b.compat.mu.Unlock()
		if ex.state == execCancelledByDelete { // a revoke ended it: the hotel's answer is dropped
			return
		}
		ex.doneAt = time.Now()
		switch {
		case ex.state == "killed":
		case errors.Is(herr, errAnswerTooLarge):
			ex.state, ex.result = "lost", map[string]any{"message": "the hotel answer was over the size the broker reads"}
		case errors.Is(herr, errHotelBusy):
			ex.state, ex.result = "lost", map[string]any{"message": "the hotel had no free connection, so the command did not start; run it again", "reason": "sold_out"}
		case herr != nil:
			ex.state, ex.result = "lost", map[string]any{"message": "the hotel did not answer"}
		case status != 200:
			ex.state, ex.result = "lost", map[string]any{"message": fmt.Sprintf("hotel answered %d", status)}
		default:
			clipExecDoc(doc) // each stream at most execOutputCapBytes, as the sync exec answers
			ex.state, ex.result = "exited", doc
			if t, _ := doc["timed_out"].(bool); t {
				ex.state = "timed_out"
			}
		}
		b.compat.pruneExecsLocked(ex.doneAt)
	}()
	writeJSON(w, 202, map[string]any{"exec_id": ex.ID, "state": "running"})
}

// compatExecPoll answers GET (optionally waiting) and DELETE of background
// command execID of room roomUUID; bid is the room's broker id.
func (b *broker) compatExecPoll(w http.ResponseWriter, r *http.Request, bid, roomUUID, execID string) {
	b.compat.mu.Lock()
	ex := b.compat.execs[execID]
	b.compat.mu.Unlock()
	if ex == nil || ex.room != roomUUID {
		compatErr(w, 404, "exec_not_found", "no command "+execID, 0)
		return
	}
	if r.Method == "DELETE" {
		b.compat.mu.Lock()
		if ex.state == "running" {
			ex.state = "killed"
			ex.doneAt = time.Now() // the bounds count a stopped exec as finished from here
			ex.result = map[string]any{"message": "stopped on request; the command may run on inside the room until its timeout"}
		}
		b.compat.mu.Unlock()
		ex.cancel()
	} else if wait, _ := strconv.Atoi(r.URL.Query().Get("wait")); wait > 0 {
		if wait > 25 {
			wait = 25
		}
		select {
		case <-ex.done:
		case <-time.After(time.Duration(wait) * time.Second):
		case <-r.Context().Done():
		case <-b.stopping(): // answer with the state as it is; the caller polls again
		}
	}
	b.compat.mu.Lock()
	state, doneAt := ex.state, ex.doneAt
	b.compat.mu.Unlock()
	if b.revokedExecView(bid, ex.guest, state, doneAt) {
		writeCancelledExec(w, ex.ID) // a revoked claimed room (claims_revoke.go)
		return
	}
	b.compat.mu.Lock()
	out := map[string]any{"exec_id": ex.ID, "state": ex.state}
	for k, v := range ex.result {
		out[k] = v
	}
	b.compat.mu.Unlock()
	writeJSON(w, 200, out)
}

// ---------------------------------------------------------------- files through exec

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }

func (b *broker) runScript(ctx context.Context, rm *room, script string, stdin string, timeout int) (map[string]any, error) {
	body := map[string]any{"cmd": []string{"sh", "-c", script}, "user": "root"}
	if stdin != "" {
		body["stdin"] = stdin
	}
	status, doc, err := b.hotelExec(ctx, rm, body, timeout)
	if errors.Is(err, errHotelBusy) {
		return nil, err
	}
	if err != nil {
		// A transport error names the hotel's private API URL; guests see the hotel id only.
		return nil, fmt.Errorf("hotel %s did not answer", rm.h.cfg.ID)
	}
	if status != 200 {
		return nil, fmt.Errorf("hotel answered %d", status)
	}
	return doc, nil
}

func exitCode(doc map[string]any) int {
	if v, ok := doc["exit_code"].(float64); ok {
		return int(v)
	}
	return -1
}

func (b *broker) compatPutFile(w http.ResponseWriter, r *http.Request, rm *room) {
	p := r.URL.Query().Get("path")
	if !strings.HasPrefix(p, "/") {
		compatErr(w, 400, "invalid_path", "path must be absolute", 0)
		return
	}
	data, _ := io.ReadAll(io.LimitReader(r.Body, fileMaxBytes+1))
	if len(data) > fileMaxBytes {
		compatErr(w, 413, "file_too_large", "file is larger than the broker limit", 0)
		return
	}
	mode := ""
	if m := r.URL.Query().Get("mode"); m != "" {
		if n, err := strconv.Atoi(m); err == nil { // clients send the mode as a decimal integer
			mode = strconv.FormatInt(int64(n), 8)
		}
	}
	script := "set -e; mkdir -p " + shq(path.Dir(p)) + "; base64 -d > " + shq(p)
	if mode != "" {
		script += "; chmod " + mode + " " + shq(p)
	}
	doc, err := b.runScript(r.Context(), rm, script, base64.StdEncoding.EncodeToString(data), 900)
	if errors.Is(err, errHotelBusy) {
		compatHotelErr(w, err, "")
		return
	}
	if err != nil || exitCode(doc) != 0 {
		compatErr(w, 500, "file_write_failed", fmt.Sprint(err, doc["stderr"]), 0)
		return
	}
	writeJSON(w, 200, map[string]any{"path": p, "written": len(data)})
}

func (b *broker) compatGetFile(w http.ResponseWriter, r *http.Request, rm *room) {
	p := r.URL.Query().Get("path")
	doc, err := b.runScript(r.Context(), rm, "test -f "+shq(p)+" || exit 44; base64 "+shq(p), "", 900)
	if err != nil {
		compatHotelErr(w, err, err.Error())
		return
	}
	if exitCode(doc) == 44 {
		compatErr(w, 404, "file_not_found", "no file "+p, 0)
		return
	}
	if exitCode(doc) != 0 {
		compatErr(w, 500, "file_read_failed", fmt.Sprint(doc["stderr"]), 0)
		return
	}
	s, _ := doc["stdout"].(string)
	data, derr := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if derr != nil || doc["truncated"] == true {
		compatErr(w, 413, "file_too_large", "file is larger than the exec output limit", 0)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}

func (b *broker) compatPutTar(w http.ResponseWriter, r *http.Request, rm *room) {
	p := r.URL.Query().Get("path")
	if !strings.HasPrefix(p, "/") || p == "/" {
		compatErr(w, 400, "invalid_path", "path must be absolute and not /", 0)
		return
	}
	data, _ := io.ReadAll(io.LimitReader(r.Body, fileMaxBytes+1))
	if len(data) > fileMaxBytes {
		compatErr(w, 413, "file_too_large", "archive is larger than the broker limit", 0)
		return
	}
	flag := "-xf"
	if len(data) > 2 && data[0] == 0x1f && data[1] == 0x8b {
		flag = "-xzf"
	}
	script := "set -e; mkdir -p " + shq(p) + "; base64 -d | tar --no-same-owner " + flag + " - -C " + shq(p)
	doc, err := b.runScript(r.Context(), rm, script, base64.StdEncoding.EncodeToString(data), 900)
	if errors.Is(err, errHotelBusy) {
		compatHotelErr(w, err, "")
		return
	}
	if err != nil || exitCode(doc) != 0 {
		compatErr(w, 500, "tar_extract_failed", fmt.Sprint(err, doc["stderr"]), 0)
		return
	}
	writeJSON(w, 200, map[string]any{"path": p, "written": len(data)})
}

func (b *broker) compatGetTar(w http.ResponseWriter, r *http.Request, rm *room) {
	p := r.URL.Query().Get("path")
	ex := ""
	for _, e := range r.URL.Query()["exclude"] {
		ex += " --exclude=" + shq(e)
	}
	doc, err := b.runScript(r.Context(), rm, "test -d "+shq(p)+" || exit 44; tar -czf -"+ex+" -C "+shq(p)+" . | base64", "", 900)
	if err != nil {
		compatHotelErr(w, err, err.Error())
		return
	}
	if exitCode(doc) == 44 {
		compatErr(w, 404, "path_not_found", "no directory "+p, 0)
		return
	}
	s, _ := doc["stdout"].(string)
	data, derr := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if doc["truncated"] == true {
		compatErr(w, 413, "file_too_large", "the archive is larger than the exec output limit; fetch the files one by one", 0)
		return
	}
	if exitCode(doc) != 0 || derr != nil {
		msg := strings.TrimSpace(fmt.Sprint(doc["stderr"]))
		if msg == "" || msg == "<nil>" {
			msg = "tar failed inside the room"
		}
		compatErr(w, 500, "tar_failed", msg, 0)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}

func (b *broker) compatStat(w http.ResponseWriter, r *http.Request, rm *room) {
	p := r.URL.Query().Get("path")
	doc, err := b.runScript(r.Context(), rm, "if [ -d "+shq(p)+" ]; then echo dir; elif [ -f "+shq(p)+" ]; then echo file; elif [ -e "+shq(p)+" ]; then echo other; else exit 44; fi", "", 30)
	if err != nil {
		compatHotelErr(w, err, err.Error())
		return
	}
	if exitCode(doc) == 44 {
		compatErr(w, 404, "path_not_found", "no path "+p, 0)
		return
	}
	kind := strings.TrimSpace(fmt.Sprint(doc["stdout"]))
	writeJSON(w, 200, map[string]any{"path": p, "exists": true, "is_dir": kind == "dir", "is_file": kind == "file"})
}

// roomSecondsLeft asks the hotel when the room ends. -1 when it cannot say.
func (b *broker) roomSecondsLeft(ctx context.Context, rm *room) float64 {
	status, _, out, err := rm.h.do(ctx, "GET", "/v1/sandboxes/"+url.PathEscape(rm.hid), nil, nil, 10*time.Second)
	if err != nil || status != 200 {
		return -1
	}
	var doc struct {
		ExpiresAt string `json:"expires_at"`
	}
	if json.Unmarshal(out, &doc) != nil || doc.ExpiresAt == "" {
		return -1
	}
	t, err := time.Parse(time.RFC3339Nano, doc.ExpiresAt)
	if err != nil {
		if t, err = time.Parse(time.RFC3339, doc.ExpiresAt); err != nil {
			return -1
		}
	}
	left := time.Until(t).Seconds()
	if left < 0 {
		left = 0
	}
	return left
}

// freeRoomsFor counts free slots on the hotels the guest may use. Counting
// the whole chain told a guest whose only hotel is full that rooms are free.
func (b *broker) freeRoomsFor(g *guestState) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	free := 0
	for _, h := range b.hotelList() {
		if !h.ok || !g.allowsHotel(h) || h.closedToShared() || !b.admitted(h, time.Now()) {
			continue // a pin_only hotel is no free room for unmarked creates (pin_only.go)
		}
		if f := h.capByMemQuota(b.freeFor(h), 0, time.Now()); f > 0 { // 4 GiB rooms on a mem_quota_admit hotel (quota_mem.go)
			free += f
		}
	}
	return free
}
