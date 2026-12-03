package main

// Idempotency-Key on native creates, per guest (spec 2c Q2b). A customer
// asked for it after a client timeout left a room it never got the id of.
//
// Who. A guest with native_idempotency on (config or PATCH; off by default).
// A guest with ready_rooms on keeps the ready-room path's own replay
// (#947: compat.go idemRun on the native door), unchanged. A key this store
// already holds stays here when the guest's flags change, so its retry still
// replays. Escape fresh creates keep their own replay. Every other native
// create ignores the key, as before.
//
// What. The replay key is guest id + path + key, so one guest never reads
// another's answer. Keys are per door: this store does not look at compat's
// replay cache (that look would take compat.mu).
//   - The same key and body get the first answer (status, body, X-Room-*,
//     hotel and tier headers) for the TTL, live and after a restart.
//   - Another body under a held key: 422 idempotency_key_reused.
//   - A request with the key of a create in flight waits for it and gets its
//     answer. If that create's caller left (499), the waiter runs its own.
//   - Only the answer of a create that ran is kept: a 2xx, or 409
//     deleted_during_create (the guest's own delete by label removed it).
//     Any other answer is a refusal that left no room (never sent, or
//     reaped), so its key is freed and a retry runs again.
//   - Caller gone: today's path. The room is reaped and not billed, 499 is
//     not kept, and the retry makes a new room. The API's own callers rely on
//     that reap.
//   - A keyed count is at most nativeKeyedCountMax: its 202 lists every room.
//
// Scale. const and Affine each make about 15k creates an hour, so a keyed
// guest can hold hundreds of thousands of answers. They are kept here, not in
// client-state.json, and never under compat.mu:
//   - In memory: one map under s.mu, held only for a lookup or an insert,
//     never across I/O. A per-guest list in answer order bounds each guest to
//     max_per_guest answers and max_bytes_per_guest bytes (body, headers,
//     keys). Both are refusals, not evictions: at a bound, expired answers go
//     first (swept from the front), then a create with a NEW key gets 503
//     idempotency_store_full, so a live key is never dropped (answers in
//     flight add to the count and bytes when kept, so the bounds overshoot by
//     them). No bound or TTL ever removes a create in flight, so its retry
//     always waits.
//   - On disk: state_dir/native-idempotency/seg-<start>.jsonl, one JSON line
//     per kept answer, appended. A create marshals its own record and adds it
//     to a pending batch (s.pmu, a slice append); the writer goroutine swaps
//     the batch and writes it about once a second. A save never takes s.mu,
//     so a create never waits for one. A new segment starts every TTL/24 (or
//     at 256 MB), and a segment is deleted once the next one started more
//     than a TTL ago: nothing is ever rewritten. A load keeps every answer
//     within the TTL (the live store admitted each one, and the bounds only
//     refuse new keys), so a restart never drops a live key.
//   - A start reads the segments in the background (openNativeIdemStore):
//     every route serves at once, and until the read ends a keyed create the
//     store would take answers 503 idempotency_store_loading, Retry-After 2.
//
// Not covered: a create in flight is never saved, so a broker restart in the
// middle of one forgets its key, and a retry after it can make a second room
// (the first is listed as the guest's). Labels and the delete by label stay
// the way to find and remove it. Answers are written in batches about once a
// second: a crash (not a stop) loses the answers of its last second the same
// way. While a start reads the segments, a guest switched off since its keys
// were kept gets today's create for a key not read yet.

import (
	"bufio"
	"container/list"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// nativeIdemConfig is the config's "native_idempotency_store".
type nativeIdemConfig struct {
	TTLSeconds       int   `json:"ttl_seconds,omitempty"`         // how long an answer is kept; 0: 86400
	MaxPerGuest      int   `json:"max_per_guest,omitempty"`       // answers kept per guest; at it a new key gets 503 idempotency_store_full; 0: 100000
	MaxPendingBytes  int64 `json:"max_pending_bytes,omitempty"`   // bytes of answers not yet written, for the whole broker; at it a new key gets 503 idempotency_store_unwritable; 0: 64 MiB
	MaxBytesPerGuest int64 `json:"max_bytes_per_guest,omitempty"` // bytes of answers kept per guest; at it a new key gets 503 idempotency_store_full; 0: 256 MiB
}

const (
	nativeIdemDefaultTTL = 24 * time.Hour
	nativeIdemDefaultMax = 100000
	// nativeIdemDefaultBytes bounds a guest's answers in memory: a 1000-room
	// answer is about 600 KB, a one-room answer about 2 KB.
	nativeIdemDefaultBytes         = 256 << 20
	nativeIdemDirName              = "native-idempotency"
	nativeIdemSaveEvery            = time.Second
	nativeIdemSegmentMax           = 256 << 20 // bytes in one segment before the next starts
	nativeIdemSweepMax             = 10000     // expired answers removed in one hold of s.mu
	nativeIdemLineMax              = 16 << 20  // longest record a load reads (a 1000-room answer is about 1 MB)
	nativeIdemLoadChunk            = 1024      // answers a load inserts in one hold of s.mu
	nativeIdemDefaultPending       = 64 << 20
	nativeIdemUnwritableRetryAfter = 30 // seconds, on the 503 when the answers cannot be written
	nativeIdemMaxBackoff           = 30 * time.Second
	nativeIdemFullRetryAfter       = 60 // seconds, on the 503 when a guest's store is full
	nativeIdemRetryAfter           = 2  // seconds, on the 503 while the store loads
	// nativeKeyedCountMax bounds count on a keyed create here, as
	// compatMaxCount bounds every compat create.
	nativeKeyedCountMax = compatMaxCount
)

// nativeIdemDuringWrite runs in a save after the batch is taken and before
// it is written. Tests hold a save there.
var nativeIdemDuringWrite = func() {}

// nativeIdemDuringLoad runs in a load after the segments are listed and
// before they are read. Tests hold a load there.
var nativeIdemDuringLoad = func() {}

type nativeIdemStore struct {
	ttl      time.Duration
	max      int
	maxBytes int64
	dir      string        // "": answers live in memory only
	loaded   chan struct{} // closed when the answers on disk are read

	mu     sync.Mutex
	m      map[string]*nidemEntry // replay key -> answer or create in flight
	guests map[string]*list.List  // guest -> kept answers, oldest first
	bytes  map[string]int64       // guest -> answerSize of its kept answers

	pmu        sync.Mutex
	pending    [][]byte // records not yet written
	unsaved    int64    // bytes of pending and of a batch being written (under pmu)
	maxUnsaved int64
	closedLog  bool // the unwritable state was logged (under pmu)

	wmu      sync.Mutex // one save at a time; the writer's fields below
	seg      *os.File
	segStart time.Time
	segBytes int64
}

type nidemEntry struct {
	k, guest string
	fp       string        // nativeFingerprintOf the body
	done     chan struct{} // closed when the answer is set
	// Set before done closes, never changed after.
	kept   bool
	status int
	body   []byte
	header http.Header   // replayHeaders of the answer
	at     time.Time     // when it was kept
	size   int64         // answerSize, set when kept
	elem   *list.Element // in its guest's list; nil while in flight
}

// nidemRecord is one kept answer on disk.
type nidemRecord struct {
	K   string      `json:"k"`
	G   string      `json:"g"`
	At  int64       `json:"at"` // unix milliseconds
	S   int         `json:"s"`
	F   string      `json:"f"`
	B   string      `json:"b,omitempty"`   // the body, when it is UTF-8 (always for a JSON answer)
	B64 []byte      `json:"b64,omitempty"` // any other body
	H   http.Header `json:"h,omitempty"`
}

var nidemClosed = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

// newNativeIdemStore is an empty store, loaded: nothing on disk is read.
func newNativeIdemStore(cfg nativeIdemConfig, stateDir string) *nativeIdemStore {
	s := &nativeIdemStore{ttl: nativeIdemDefaultTTL, max: nativeIdemDefaultMax, maxBytes: nativeIdemDefaultBytes, maxUnsaved: nativeIdemDefaultPending, loaded: nidemClosed,
		m: map[string]*nidemEntry{}, guests: map[string]*list.List{}, bytes: map[string]int64{}}
	if cfg.TTLSeconds > 0 {
		s.ttl = time.Duration(cfg.TTLSeconds) * time.Second
	}
	if cfg.MaxPerGuest > 0 {
		s.max = cfg.MaxPerGuest
	}
	if cfg.MaxPendingBytes > 0 {
		s.maxUnsaved = cfg.MaxPendingBytes
	}
	if cfg.MaxBytesPerGuest > 0 {
		s.maxBytes = cfg.MaxBytesPerGuest
	}
	if stateDir != "" {
		s.dir = filepath.Join(stateDir, nativeIdemDirName)
	}
	return s
}

// openNativeIdemStore is the broker's store: it reads the answers on disk in
// the background, and isLoaded reports when it has. A start never waits for
// it (1M answers take about 12 s).
func openNativeIdemStore(cfg nativeIdemConfig, stateDir string) *nativeIdemStore {
	s := newNativeIdemStore(cfg, stateDir)
	if s.dir != "" {
		s.loaded = make(chan struct{})
		go s.load(time.Now())
	}
	return s
}

// loadNativeIdemStore is openNativeIdemStore read as of now, returned once
// read.
func loadNativeIdemStore(cfg nativeIdemConfig, stateDir string, now time.Time) *nativeIdemStore {
	s := newNativeIdemStore(cfg, stateDir)
	if s.dir != "" {
		s.loaded = make(chan struct{})
		s.load(now)
	}
	return s
}

// isLoaded reports whether the answers on disk are read.
func (s *nativeIdemStore) isLoaded() bool {
	if s == nil {
		return true
	}
	select {
	case <-s.loaded:
		return true
	default:
		return false
	}
}

// nativeIdemLoadRetry is the wait before a failed load tries again (doubling
// to nativeIdemMaxBackoff). Tests shorten it.
var nativeIdemLoadRetry = time.Second

// load reads the answers on disk until a read succeeds, then closes s.loaded.
// A failed read (a directory or segment that cannot be listed, opened or read)
// never counts as loaded: keyed creates keep answering 503
// idempotency_store_loading, because the unread keys could otherwise be
// created a second time. The first read is as of now; a retry is as of its
// own time.
func (s *nativeIdemStore) load(now time.Time) {
	defer close(s.loaded)
	wait := nativeIdemLoadRetry
	for !s.loadOnce(now) {
		time.Sleep(wait)
		wait = min(wait*2, nativeIdemMaxBackoff)
		now = time.Now()
	}
}

// loadOnce reads the answers on disk still within the TTL at now, in file
// order, through insertKeptLocked: every answer within the TTL is kept, as the
// live store admitted it. It holds s.mu for one chunk of answers at a time,
// and reports false on a read failure (a retry inserts the same answers
// again, which replaces them). A line that does not parse (a write cut by a
// crash) is skipped; appends always go to a new segment after a start.
func (s *nativeIdemStore) loadOnce(now time.Time) bool {
	segs, err := s.segments()
	if err != nil {
		if os.IsNotExist(err) {
			return true // no directory: an empty store
		}
		log.Printf("native idempotency: answers not read, retrying: %v", err)
		return false
	}
	nativeIdemDuringLoad()
	chunk := make([]*nidemEntry, 0, nativeIdemLoadChunk)
	put := func() {
		s.mu.Lock()
		for _, e := range chunk {
			if old := s.m[e.k]; old != nil && old.elem == nil {
				continue // a create in flight is newer than any line (none starts before the load ends)
			}
			s.insertKeptLocked(e) // a load keeps every answer within the TTL: the live store admitted them, and a bound only refuses new keys
		}
		s.mu.Unlock()
		chunk = chunk[:0]
	}
	began, lines, bad := time.Now(), 0, 0
	failed := false
	for _, sg := range segs {
		f, err := os.Open(sg.path)
		if err != nil {
			if os.IsNotExist(err) {
				continue // removed as expired since the listing
			}
			log.Printf("native idempotency: segment not read, retrying: %v", err)
			failed = true
			continue
		}
		rd := bufio.NewReaderSize(f, 64<<10)
		var rerr error
		for {
			line, err := rd.ReadBytes('\n') // a line over the limit is skipped, never the lines after it
			if len(line) == 0 && err != nil {
				if err != io.EOF {
					rerr = err
				}
				break
			}
			lines++
			var rec nidemRecord
			if len(line) > nativeIdemLineMax || json.Unmarshal(line, &rec) != nil || rec.K == "" || rec.G == "" {
				bad++
				continue
			}
			at := time.UnixMilli(rec.At)
			if now.Sub(at) > s.ttl {
				continue
			}
			body := rec.B64
			if body == nil && rec.B != "" {
				body = []byte(rec.B)
			}
			chunk = append(chunk, &nidemEntry{k: rec.K, guest: rec.G, fp: rec.F, done: nidemClosed, kept: true,
				status: rec.S, body: body, header: rec.H, at: at})
			if len(chunk) == nativeIdemLoadChunk {
				put()
			}
			if err != nil {
				if err != io.EOF {
					rerr = err // a read error after some bytes: the rest of the segment is unread
				}
				break
			}
		}
		if rerr != nil {
			log.Printf("native idempotency: segment %s read to an error, retrying: %v", filepath.Base(sg.path), rerr)
			failed = true
		}
		_ = f.Close()
	}
	put()
	s.mu.Lock()
	n := len(s.m)
	s.mu.Unlock()
	log.Printf("native idempotency: %d answers kept from %d lines in %d segments (%d unreadable) in %s",
		n, lines, len(segs), bad, time.Since(began).Round(time.Millisecond))
	return !failed
}

type nidemSegment struct {
	path  string
	start time.Time
}

// segments lists the store's segment files, oldest first.
func (s *nativeIdemStore) segments() ([]nidemSegment, error) {
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []nidemSegment
	for _, e := range ents {
		name := e.Name()
		if !strings.HasPrefix(name, "seg-") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		ns, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(name, "seg-"), ".jsonl"), 10, 64)
		if err != nil {
			continue
		}
		out = append(out, nidemSegment{path: filepath.Join(s.dir, name), start: time.Unix(0, ns)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start.Before(out[j].start) })
	return out, nil
}

// insertKeptLocked adds kept answer e as its guest's newest. It evicts
// nothing: both bounds refuse new keys at begin, so a kept answer is never
// dropped before its TTL, live or after a load. Caller holds s.mu.
func (s *nativeIdemStore) insertKeptLocked(e *nidemEntry) {
	if old := s.m[e.k]; old != nil && old != e && old.elem != nil {
		s.removeLocked(old)
	}
	s.m[e.k] = e
	l := s.guests[e.guest]
	if l == nil {
		l = list.New()
		s.guests[e.guest] = l
	}
	e.size = answerSize(e)
	e.elem = l.PushBack(e)
	s.bytes[e.guest] += e.size
}

// answerSize is what max_bytes_per_guest counts of kept answer e: its body,
// headers and keys.
func answerSize(e *nidemEntry) int64 {
	n := len(e.k) + len(e.fp) + len(e.body)
	for k, vs := range e.header {
		n += len(k)
		for _, v := range vs {
			n += len(v)
		}
	}
	return int64(n)
}

// removeLocked drops kept answer e. Caller holds s.mu.
func (s *nativeIdemStore) removeLocked(e *nidemEntry) {
	if l := s.guests[e.guest]; l != nil && e.elem != nil {
		l.Remove(e.elem)
		s.bytes[e.guest] -= e.size
		if l.Len() == 0 {
			delete(s.guests, e.guest)
			delete(s.bytes, e.guest)
		}
	}
	e.elem = nil
	if s.m[e.k] == e {
		delete(s.m, e.k)
	}
}

func (s *nativeIdemStore) expired(e *nidemEntry, now time.Time) bool {
	return e.elem != nil && now.Sub(e.at) > s.ttl
}

// has reports whether the store holds replay key k: a kept answer within the
// TTL, or a create in flight.
func (s *nativeIdemStore) has(k string, now time.Time) bool {
	if s == nil { // a broker built without loadBroker
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.m[k]
	return e != nil && !s.expired(e, now)
}

// begin is the entry of replay key k: the one there (owner false), or a new
// create in flight that the caller owns and must end with finish. A new key
// for a guest at max_bytes_per_guest, after its expired answers are dropped,
// gets (nil, false): the store is full, and no live answer is evicted.
func (s *nativeIdemStore) begin(k, guest, fp string, now time.Time) (*nidemEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.m[k]; e != nil {
		if !s.expired(e, now) {
			return e, false
		}
		s.removeLocked(e)
	}
	full := func() bool {
		l := s.guests[guest]
		return s.bytes[guest] >= s.maxBytes || (l != nil && l.Len() >= s.max)
	}
	if full() {
		if l := s.guests[guest]; l != nil {
			for f := l.Front(); f != nil && s.expired(f.Value.(*nidemEntry), now); f = l.Front() {
				s.removeLocked(f.Value.(*nidemEntry))
				if s.guests[guest] == nil {
					break
				}
			}
		}
		if full() {
			return nil, false
		}
	}
	e := &nidemEntry{k: k, guest: guest, fp: fp, done: make(chan struct{})}
	s.m[k] = e
	return e, true
}

// finish ends owned entry e with its answer. A kept answer becomes its
// guest's newest and goes to the pending batch; any other answer frees the
// key. Waiters see the answer either way.
func (s *nativeIdemStore) finish(e *nidemEntry, status int, body []byte, header http.Header, kept bool, now time.Time) {
	e.kept, e.status, e.body, e.header = kept, status, body, header
	var rec []byte
	if kept {
		e.at = now
		if s.dir != "" {
			rec = recordOf(e)                 // marshalled here, outside every lock
			if len(rec) > nativeIdemLineMax { // a load could not read it: kept in memory only
				log.Printf("native idempotency: answer of %d bytes is over the %d line limit, not saved", len(rec), nativeIdemLineMax)
				rec = nil
			}
		}
	}
	s.mu.Lock()
	if kept {
		s.insertKeptLocked(e) // both bounds are checked at begin: a live answer is never dropped for them
	} else if s.m[e.k] == e {
		delete(s.m, e.k)
	}
	s.mu.Unlock()
	close(e.done)
	if rec != nil {
		s.pmu.Lock()
		s.pending = append(s.pending, rec)
		s.unsaved += int64(len(rec))
		if s.unsaved >= s.maxUnsaved && !s.closedLog {
			s.closedLog = true
			log.Printf("native idempotency: %d bytes of answers are not written (limit %d): new keys get 503 idempotency_store_unwritable until a write succeeds", s.unsaved, s.maxUnsaved)
		}
		s.pmu.Unlock()
	}
}

func recordOf(e *nidemEntry) []byte {
	rec := nidemRecord{K: e.k, G: e.guest, At: e.at.UnixMilli(), S: e.status, F: e.fp, H: e.header}
	if utf8.Valid(e.body) {
		rec.B = string(e.body)
	} else {
		rec.B64 = e.body
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(rec) // ends the line
	return []byte(buf.String())
}

// start runs the writer until ctx ends, then writes the last batch; the
// channel closes when it has. It also sweeps expired answers.
func (s *nativeIdemStore) start(ctx context.Context) <-chan struct{} {
	if s == nil { // a broker built without loadBroker
		return nidemClosed
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(nativeIdemSaveEvery)
		defer t.Stop()
		var fails int
		var retryAt time.Time
		s.wmu.Lock()
		s.removeExpiredSegmentsLocked(time.Now())
		s.wmu.Unlock()
		for {
			select {
			case <-ctx.Done():
				if err := s.flush(time.Now()); err != nil {
					log.Printf("native idempotency: last answers not written at stop: %v", err)
				}
				s.wmu.Lock()
				if s.seg != nil {
					_ = s.seg.Close()
					s.seg = nil
				}
				s.wmu.Unlock()
				return
			case <-t.C:
				now := time.Now()
				if now.Before(retryAt) {
					s.sweep(now)
					continue
				}
				if err := s.flush(now); err != nil {
					fails++
					backoff := nativeIdemSaveEvery << min(fails, 5)
					retryAt = now.Add(min(backoff, nativeIdemMaxBackoff))
					log.Printf("native idempotency: answers not written (retry in %s): %v", min(backoff, nativeIdemMaxBackoff), err)
				} else {
					fails, retryAt = 0, time.Time{}
				}
				s.sweep(now)
			}
		}
	}()
	return done
}

// flush writes the pending batch to the current segment. It never takes
// s.mu; a failed write puts the batch back for the next flush.
func (s *nativeIdemStore) flush(now time.Time) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.pmu.Lock()
	batch := s.pending
	s.pending = nil
	s.pmu.Unlock()
	if s.dir == "" {
		return nil
	}
	s.rotateLocked(now)
	if len(batch) == 0 {
		return nil
	}
	nativeIdemDuringWrite()
	if s.seg == nil {
		if err := os.MkdirAll(s.dir, 0o700); err != nil {
			s.requeue(batch)
			return err
		}
		f, err := os.OpenFile(filepath.Join(s.dir, fmt.Sprintf("seg-%019d.jsonl", now.UnixNano())), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			s.requeue(batch)
			return err
		}
		s.seg, s.segStart, s.segBytes = f, now, 0
	}
	w := bufio.NewWriterSize(s.seg, 1<<20)
	for _, rec := range batch {
		_, _ = w.Write(rec)
	}
	if err := w.Flush(); err != nil {
		// Part of the batch may be on disk: the whole batch goes again, to a
		// new segment. A load keeps the later line of a key.
		_ = s.seg.Close()
		s.seg = nil
		s.requeue(batch)
		return err
	}
	var written int64
	for _, rec := range batch {
		written += int64(len(rec))
	}
	s.segBytes += written
	s.pmu.Lock()
	s.unsaved -= written
	if s.closedLog && s.unsaved < s.maxUnsaved {
		s.closedLog = false
		log.Printf("native idempotency: answers are written again (%d bytes not yet written): new keys are accepted", s.unsaved)
	}
	s.pmu.Unlock()
	return nil
}

func (s *nativeIdemStore) requeue(batch [][]byte) {
	s.pmu.Lock()
	s.pending = append(batch, s.pending...)
	s.pmu.Unlock()
}

// rotateLocked ends the current segment once it spans TTL/24 or holds
// nativeIdemSegmentMax bytes, and deletes every segment whose successor
// started more than a TTL ago. Caller holds s.wmu.
func (s *nativeIdemStore) rotateLocked(now time.Time) {
	span := s.ttl / 24
	if span < time.Minute {
		span = time.Minute
	}
	if s.seg == nil || (now.Sub(s.segStart) < span && s.segBytes < nativeIdemSegmentMax) {
		return
	}
	_ = s.seg.Close()
	s.seg = nil
	s.removeExpiredSegmentsLocked(now)
}

// removeExpiredSegmentsLocked deletes every segment whose successor started
// more than a TTL ago. It runs at a rotation and at a start (a broker that
// restarts before its segment rotates would otherwise never clean up).
func (s *nativeIdemStore) removeExpiredSegmentsLocked(now time.Time) {
	segs, err := s.segments()
	if err != nil {
		return
	}
	for i := 0; i+1 < len(segs); i++ {
		if now.Sub(segs[i+1].start) > s.ttl {
			if err := os.Remove(segs[i].path); err != nil {
				log.Printf("native idempotency: expired segment not removed: %v", err)
			}
		}
	}
}

// sweep drops expired answers from the front of each guest's list, at most
// nativeIdemSweepMax in one hold of s.mu.
func (s *nativeIdemStore) sweep(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, l := range s.guests {
		for f := l.Front(); f != nil && n < nativeIdemSweepMax; f = l.Front() {
			e := f.Value.(*nidemEntry)
			if !s.expired(e, now) {
				break
			}
			s.removeLocked(e)
			n++
			if l.Len() == 0 {
				break
			}
		}
	}
}

// run runs the owner's create into a capture and finishes e with its
// answer. A panic ends e with a 500 that is not kept, so no waiter hangs,
// and goes on to the server's recovery.
func (s *nativeIdemStore) run(e *nidemEntry, fn func(c *capture)) *capture {
	c := &capture{hdr: http.Header{}, status: 200}
	defer func() {
		if p := recover(); p != nil {
			s.finish(e, 500, []byte(`{"error":{"code":"internal_error","message":"the create failed inside the broker; retry"}}`+"\n"), nil, false, time.Now())
			panic(p)
		}
	}()
	fn(c)
	body := c.buf.Bytes()
	s.finish(e, c.status, body, replayHeaders(c.hdr), nativeKept(c.status, body), time.Now())
	return c
}

// nativeKept reports whether a native create answer (status, body) is kept
// for replay: the create ran (see the file comment).
func nativeKept(status int, body []byte) bool {
	if status >= 200 && status < 300 {
		return true
	}
	return status == 409 && (errCodeOf(body) == "deleted_during_create" || bulkDeletedDuringCreate(body))
}

// bulkDeletedDuringCreate reports whether body is the bulk answer of a count
// above 1 whose rooms were all removed by a delete by label: its errors map
// holds only "409 deleted_during_create" and nothing was created.
func bulkDeletedDuringCreate(body []byte) bool {
	var doc struct {
		Count  int            `json:"count"`
		Errors map[string]int `json:"errors"`
	}
	if json.Unmarshal(body, &doc) != nil || doc.Count != 0 || len(doc.Errors) == 0 {
		return false
	}
	for k := range doc.Errors {
		if k != "409 deleted_during_create" {
			return false
		}
	}
	return true
}

// nativeKeyedCountRefusal is the 400 of a keyed create whose count is above
// nativeKeyedCountMax, or nil. A body that does not parse, or a count that
// is not a number, is createNative's to answer.
func nativeKeyedCountRefusal(raw []byte) *apiErr {
	var req struct {
		Count any `json:"count"`
	}
	if json.Unmarshal(raw, &req) != nil {
		return nil
	}
	if c, ok := req.Count.(float64); !ok || c <= nativeKeyedCountMax {
		return nil
	}
	return &apiErr{400, "invalid_count", "a create with an Idempotency-Key may ask for at most " +
		strconv.Itoa(nativeKeyedCountMax) + " rooms; send a larger batch in parts, each with its own key"}
}

// nativeIdemKeyOf is the replay key of keyed native create r of guest g, or
// "" for a create this store never takes (no key, or an Escape fresh create).
func nativeIdemKeyOf(g *guestState, r *http.Request) string {
	key := r.Header.Get("Idempotency-Key")
	if key == "" || hasFreshHeader(r) {
		return ""
	}
	return g.cfg.ID + "|" + r.URL.Path + "|" + key
}

// nativeIdemFirst reports whether the store already holds r's key: it then
// takes the create whatever the guest's flags are now.
func (b *broker) nativeIdemFirst(g *guestState, r *http.Request) bool {
	k := nativeIdemKeyOf(g, r)
	if k == "" {
		return false
	}
	// While the store loads it cannot tell a held key from a new one: a guest
	// with the switch on (ready_rooms too) answers 503 loading rather than
	// let the ready-room path make a second room for a key kept before.
	if b.nidem != nil && !b.nidem.isLoaded() && b.nativeIdemOn(g, r) {
		return true
	}
	return b.nidem.has(k, time.Now())
}

// nativeIdemOn reports whether keyed create r goes to the store: the guest
// has native_idempotency on. handleCreate asks after the ready-room replay.
func (b *broker) nativeIdemOn(g *guestState, r *http.Request) bool {
	if b.nidem == nil || nativeIdemKeyOf(g, r) == "" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return g.limits.NativeIdempotency
}

// unwritable reports whether the answers not yet written are at the limit.
func (s *nativeIdemStore) unwritable() bool {
	if s == nil {
		return false
	}
	s.pmu.Lock()
	defer s.pmu.Unlock()
	return s.unsaved >= s.maxUnsaved
}

// nativeIdemCreate runs keyed native create r of guest g through the store.
func (b *broker) nativeIdemCreate(w http.ResponseWriter, r *http.Request, g *guestState, raw []byte, tRecv time.Time) {
	if e := nativeKeyedCountRefusal(raw); e != nil {
		writeAPIErr(w, e)
		return
	}
	if !b.nidem.isLoaded() {
		writeLimitErr(w, &apiErr{503, "idempotency_store_loading",
			"the broker is reading its Idempotency-Key answers after a start; retry with the same key and body"}, nativeIdemRetryAfter)
		return
	}
	k, fp := nativeIdemKeyOf(g, r), nativeFingerprintOf(raw)
	for {
		// Fail closed: with the answers unwritable, a new key could be lost at
		// a restart and make a second room, so it is refused; a held key
		// replays. Asked on every pass: a waiter whose owner left runs again.
		if !b.nidem.has(k, time.Now()) && b.nidem.unwritable() {
			writeLimitErr(w, &apiErr{503, "idempotency_store_unwritable",
				"the broker cannot write its Idempotency-Key answers; retry later, or create without a key"}, nativeIdemUnwritableRetryAfter)
			return
		}
		e, owner := b.nidem.begin(k, g.cfg.ID, fp, time.Now())
		if e == nil {
			writeLimitErr(w, &apiErr{503, "idempotency_store_full",
				"this guest's Idempotency-Key answers are at max_per_guest or max_bytes_per_guest; retry later, or create without a key"}, nativeIdemFullRetryAfter)
			return
		}
		if owner {
			// Today's create, the caller's context included: a caller that
			// leaves gets its room reaped (createOne) and the 499 is not kept.
			c := b.nidem.run(e, func(c *capture) { b.createNative(c, r, g, raw, nil, false, tRecv) })
			for kk, v := range c.hdr {
				w.Header()[kk] = v
			}
			w.WriteHeader(c.status)
			_, _ = w.Write(c.buf.Bytes())
			return
		}
		if e.fp != fp {
			writeKeyReusedDoor(w, true)
			return
		}
		beforeIdemWait()
		select {
		case <-e.done:
		case <-r.Context().Done():
			return
		}
		if !e.kept && e.status == 499 {
			continue // the owner's caller left and its room was reaped: this caller is here, so it runs
		}
		for kk, v := range e.header {
			w.Header()[kk] = append([]string(nil), v...)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(e.status)
		_, _ = w.Write(e.body)
		return
	}
}
