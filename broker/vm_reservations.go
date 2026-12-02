// VM reservation journal (PR 1 of the reservation record work): the
// append-only file of reservation events that lets a VM be charged from
// create to delete. The broker loads it when vm_reservation_journal is on
// (vm_reservations_wiring.go, vm_reservations_recovery.go,
// vm_reservations_startup.go). This file is the journal module only: append,
// index, settle and read APIs.
//
// File: state_dir/vm-reservation-events.jsonl, mode 0600, created on the first
// append. One JSON object per line, newline terminated, at most 1024 encoded
// bytes including the newline. Every line carries the envelope
//
//	{"seq","event","vm","account","account_source","effective_at","appended_at"}
//
// followed by the fields of its kind, flat. seq is gapless from 1.
//
// # Kinds
//
// This build writes and understands eight kinds: reserved, released,
// delete_observed, unresolved, resolved, control, open_attest, open_skip. The loader accepts any other
// event name as an unknown kind: it checks only the envelope and the size
// bound, counts it, and keeps the line on disk byte for byte. The journal never
// rewrites the file (appends, and cuts a torn fragment off the end), so an
// unknown line is never altered. That is what lets a binary one step older than
// the writer still start. An unknown line still advances seq, the offset table
// and the counters; only the per-VM and per-issue maps leave it out, because
// this build cannot know what it means. Known kinds are read leniently too:
// keys this build does not know are ignored, keys it requires must be present.
//
// # Durability
//
// Append writes the whole line, fsyncs the file, and fsyncs the directory when
// the call created the file. Any error after the file is open leaves the journal
// dirty: the line may be on disk although the caller was told it failed. A dirty
// journal refuses appends until Settle succeeds. Settle reads the file, cuts an
// unfinished last line (and only that), fsyncs file and directory, and only then
// replaces the in-memory index, so a line is published (HighWater, Page, VM)
// only once it is known durable. A complete line that does not parse makes the
// journal unavailable and nothing in the file is touched. The same holds for a
// final fragment without a newline that is longer than any line this journal
// can write (1023 bytes): Append refuses lines over 1024 bytes, so such bytes
// were not written by an interrupted append, and cutting them could destroy
// something that is not ours. It is refused, never cut.
//
// Readers (HighWater, Page, VM, Issue, Stats) return an error when the first
// load failed: an empty answer from an unreadable journal would read as "no VM
// to charge".
//
// The journal has its own mutex, not the vmStore lock.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
	"unicode"
)

const (
	vmResvFile       = "vm-reservation-events.jsonl"
	vmResvMaxLine    = 1024 // encoded bytes including the trailing newline
	vmResvMaxField   = 64
	vmResvMaxAccount = 128 // the longest account the broker accepts (vmAccountRE)
	vmResvMaxIssueID = 96
	vmResvMaxNote    = 120 // an operator's note on a resolution (the contract's feed_release bound)
	vmResvMaxPage    = 500

	resvBillable  = "operator_closed_billable"
	resvNotBilled = "operator_closed_not_billable"
)

var (
	errResvLineTooLong = errors.New("reservation journal: line over 1024 bytes")
	errResvBadEvent    = errors.New("reservation journal: invalid event")
	errResvKind        = errors.New("reservation journal: kind not writable by this build")
	errResvDirty       = errors.New("reservation journal: dirty, settle first")
	errResvCorrupt     = errors.New("reservation journal: unreadable complete line")
	errResvConflict    = errors.New("reservation journal: same key, different body")
	errResvNotLoaded   = errors.New("reservation journal: never loaded")
)

var (
	resvSHA256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	resvPassIDRE = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// resvEnvelope is the set of keys every line carries.
type resvEnvelope struct {
	Seq           int64  `json:"seq"`
	Event         string `json:"event"`
	VM            string `json:"vm"`
	Account       string `json:"account"`
	AccountSource string `json:"account_source"`
	EffectiveAt   int64  `json:"effective_at"`
	AppendedAt    int64  `json:"appended_at"`
	ClockAnomaly  bool   `json:"clock_anomaly,omitempty"`
}

// stamp sets what only the journal decides: the event name, seq, appended_at
// and the anomaly flag. Callers never set them.
func (e *resvEnvelope) stamp(event string, seq, appendedAt int64, anomaly bool) {
	e.Event, e.Seq, e.AppendedAt, e.ClockAnomaly = event, seq, appendedAt, anomaly
}

type resvReserved struct {
	resvEnvelope
	Host            string `json:"host"`
	VCPUs           int    `json:"vcpus"`
	MemGiB          int    `json:"mem_gib"`
	DiskGiB         int    `json:"disk_gib"`
	CreatedAt       int64  `json:"created_at"`
	RequestIDSHA256 string `json:"request_id_sha256"`
	Source          string `json:"source"`
}

type resvReleased struct {
	resvEnvelope
	Reason            string `json:"reason"`
	Source            string `json:"source"`
	EndpointUncertain bool   `json:"endpoint_uncertain,omitempty"`
}

type resvDeleteObserved struct {
	resvEnvelope
	Certain bool `json:"certain"`
}

type resvUnresolved struct {
	resvEnvelope
	IssueID string          `json:"issue_id"`
	Why     string          `json:"why"`
	Detail  json.RawMessage `json:"detail"`
}

type resvResolved struct {
	resvEnvelope
	IssueID       string `json:"issue_id"`
	Outcome       string `json:"outcome"`
	EffectiveFrom int64  `json:"effective_from,omitempty"`
	EffectiveTo   int64  `json:"effective_to,omitempty"`
	Note          string `json:"note,omitempty"` // operator resolutions only
}

type resvControl struct {
	resvEnvelope
	Kind string `json:"kind"`
}

type resvOpenAttest struct {
	resvEnvelope
	AsOf        int64  `json:"as_of"`
	Host        string `json:"host"`
	PassID      string `json:"pass_id"`
	ReservedSeq int64  `json:"reserved_seq"`
	HeldFrom    int64  `json:"held_from"`
	PrefixSeq   int64  `json:"prefix_seq"`
}

type resvOpenSkip struct {
	resvEnvelope
	Host   string `json:"host"`
	PassID string `json:"pass_id"`
	Why    string `json:"why"`
	Since  int64  `json:"since"`
}

// resvPayload is what a caller hands to Append: one of the structs above
// with Event, Seq, AppendedAt and ClockAnomaly left zero.
type resvPayload interface {
	kind() string
	envelopeOf() resvEnvelope
	stamped(seq, appendedAt int64, anomaly bool) resvPayload // a copy
}

func (p resvReserved) kind() string               { return "reserved" }
func (p resvReleased) kind() string               { return "released" }
func (p resvDeleteObserved) kind() string         { return "delete_observed" }
func (p resvUnresolved) kind() string             { return "unresolved" }
func (p resvResolved) kind() string               { return "resolved" }
func (p resvControl) kind() string                { return "control" }
func (p resvOpenAttest) kind() string             { return "open_attest" }
func (p resvOpenSkip) kind() string               { return "open_skip" }
func (p resvReserved) envelopeOf() resvEnvelope   { return p.resvEnvelope }
func (p resvReleased) envelopeOf() resvEnvelope   { return p.resvEnvelope }
func (p resvUnresolved) envelopeOf() resvEnvelope { return p.resvEnvelope }
func (p resvResolved) envelopeOf() resvEnvelope   { return p.resvEnvelope }
func (p resvControl) envelopeOf() resvEnvelope    { return p.resvEnvelope }
func (p resvOpenAttest) envelopeOf() resvEnvelope { return p.resvEnvelope }
func (p resvOpenSkip) envelopeOf() resvEnvelope   { return p.resvEnvelope }
func (p resvDeleteObserved) envelopeOf() resvEnvelope {
	return p.resvEnvelope
}

func (p resvReserved) stamped(seq, at int64, anomaly bool) resvPayload {
	p.stamp("reserved", seq, at, anomaly)
	return p
}
func (p resvReleased) stamped(seq, at int64, anomaly bool) resvPayload {
	p.stamp("released", seq, at, anomaly)
	return p
}
func (p resvDeleteObserved) stamped(seq, at int64, anomaly bool) resvPayload {
	p.stamp("delete_observed", seq, at, anomaly)
	return p
}
func (p resvUnresolved) stamped(seq, at int64, anomaly bool) resvPayload {
	p.stamp("unresolved", seq, at, anomaly)
	return p
}
func (p resvResolved) stamped(seq, at int64, anomaly bool) resvPayload {
	p.stamp("resolved", seq, at, anomaly)
	return p
}
func (p resvControl) stamped(seq, at int64, anomaly bool) resvPayload {
	p.stamp("control", seq, at, anomaly)
	return p
}
func (p resvOpenAttest) stamped(seq, at int64, anomaly bool) resvPayload {
	p.stamp("open_attest", seq, at, anomaly)
	return p
}
func (p resvOpenSkip) stamped(seq, at int64, anomaly bool) resvPayload {
	p.stamp("open_skip", seq, at, anomaly)
	return p
}

// norm is the body used to recognise an exact repeat: everything but what the
// journal stamps.
func (p resvReserved) norm() resvReserved {
	p.stamp("reserved", 0, 0, false)
	return p
}
func (p resvReleased) norm() resvReleased {
	p.stamp("released", 0, 0, false)
	return p
}
func (p resvResolved) norm() resvResolved {
	p.stamp("resolved", 0, 0, false)
	return p
}
func (p resvDeleteObserved) norm() resvDeleteObserved {
	p.stamp("delete_observed", 0, 0, false)
	return p
}

// resvUnresolvedBody is the comparable body of an unresolved line (detail is
// raw JSON, so it is compared in compact form).
type resvUnresolvedBody struct {
	Env     resvEnvelope
	IssueID string
	Why     string
	Detail  string
}

func (p resvUnresolved) body() resvUnresolvedBody {
	env := p.resvEnvelope
	env.stamp("unresolved", 0, 0, false)
	detail := "null"
	if len(p.Detail) > 0 {
		var buf bytes.Buffer
		if json.Compact(&buf, p.Detail) == nil {
			detail = buf.String()
		} else {
			detail = string(p.Detail)
		}
	}
	return resvUnresolvedBody{Env: env, IssueID: p.IssueID, Why: p.Why, Detail: detail}
}

func (p resvControl) norm() resvControl {
	p.stamp("control", 0, 0, false)
	return p
}

var resvOpenSkipWhys = map[string]bool{
	"creating": true, "issue_open": true, "op_in_flight": true, "outcome_unknown": true,
	"listing_failed": true, "changed_during_pass": true, "clock_unhealthy": true, "stale_listing": true,
}

func resvKnownKind(k string) bool {
	switch k {
	case "reserved", "released", "delete_observed", "unresolved", "resolved", "control",
		"open_attest", "open_skip":
		return true
	}
	return false
}

// resvLine is one stored line. Raw has no trailing newline.
type resvLine struct {
	Seq   int64
	Event string
	Raw   []byte
}

// ---------------------------------------------------------------- validation

func resvStr(s string) bool { return s != "" && len(s) <= vmResvMaxField }

// resvIssueIDOK: an issue id is opaque (hex hashes and q:void:<vm>:<seq> style
// ids both occur): 1 to 96 bytes, no whitespace, no control characters.
func resvIssueIDOK(id string) bool {
	if id == "" || len(id) > vmResvMaxIssueID {
		return false
	}
	for _, r := range id {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

func resvBad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errResvBadEvent, fmt.Sprintf(format, a...))
}

// validateResv is the strict check applied to what this build writes.
func validateResv(p resvPayload) error {
	e := p.envelopeOf()
	if len(e.Account) > vmResvMaxAccount {
		return resvBad("account over %d bytes", vmResvMaxAccount)
	}
	switch e.AccountSource {
	case "", "reserved", "record", "tombstone":
	default:
		return resvBad("account_source %q", e.AccountSource)
	}
	if e.EffectiveAt <= 0 {
		return resvBad("effective_at must be positive")
	}
	if _, isControl := p.(resvControl); isControl {
		if e.VM != "" {
			return resvBad("control carries no vm")
		}
	} else if !vmIDRE.MatchString(e.VM) {
		return resvBad("vm %q", e.VM)
	}
	switch v := p.(type) {
	case resvReserved:
		switch {
		case !resvStr(v.Host):
			return resvBad("host")
		case v.VCPUs <= 0 || v.MemGiB <= 0 || v.DiskGiB < 0:
			return resvBad("size")
		case v.CreatedAt <= 0:
			return resvBad("created_at")
		case !resvSHA256RE.MatchString(v.RequestIDSHA256):
			return resvBad("request_id_sha256")
		case v.Source != "create" && v.Source != "migration" && v.Source != "claim":
			return resvBad("source %q", v.Source)
		}
	case resvReleased:
		switch v.Reason {
		case "deleted", "create_refused", "create_aborted":
		default:
			return resvBad("reason %q", v.Reason)
		}
		if v.Source != "live" && v.Source != "repair" {
			return resvBad("source %q", v.Source)
		}
	case resvDeleteObserved:
	case resvUnresolved:
		if !resvIssueIDOK(v.IssueID) {
			return resvBad("issue_id")
		}
		if !resvStr(v.Why) {
			return resvBad("why")
		}
	case resvResolved:
		if !resvIssueIDOK(v.IssueID) {
			return resvBad("issue_id")
		}
		if !resvStr(v.Outcome) {
			return resvBad("outcome")
		}
		if v.EffectiveFrom < 0 || v.EffectiveTo < 0 {
			return resvBad("effective_from and effective_to must not be negative")
		}
		if len(v.Note) > vmResvMaxNote {
			return resvBad("note over %d bytes", vmResvMaxNote)
		}
	case resvControl:
		if !resvStr(v.Kind) {
			return resvBad("kind")
		}
	case resvOpenAttest:
		switch {
		case v.AsOf <= 0:
			return resvBad("as_of")
		case !resvStr(v.Host):
			return resvBad("host")
		case !resvPassIDRE.MatchString(v.PassID):
			return resvBad("pass_id")
		case v.ReservedSeq < 1:
			return resvBad("reserved_seq")
		case v.HeldFrom <= 0:
			return resvBad("held_from")
		case v.PrefixSeq < 0:
			return resvBad("prefix_seq")
		case v.EffectiveAt != v.AsOf:
			return resvBad("effective_at must equal as_of")
		}
	case resvOpenSkip:
		switch {
		case !resvStr(v.Host):
			return resvBad("host")
		case !resvPassIDRE.MatchString(v.PassID):
			return resvBad("pass_id")
		case !resvOpenSkipWhys[v.Why]:
			return resvBad("why %q", v.Why)
		case v.Since <= 0:
			return resvBad("since")
		}
	}
	return nil
}

// ---------------------------------------------------------------- parsing

// resvParsed is one validated line: its envelope and, for a kind this build
// knows, the typed value (nil for an unknown kind).
type resvParsed struct {
	env   resvEnvelope
	known any
}

func resvNeed(keys map[string]json.RawMessage, names ...string) error {
	for _, n := range names {
		raw, ok := keys[n]
		if !ok || string(bytes.TrimSpace(raw)) == "null" {
			return fmt.Errorf("missing %q", n)
		}
	}
	return nil
}

// parseResvLine checks one line (without its newline). Lenient about keys it
// does not know, strict about the ones it requires.
func parseResvLine(b []byte) (resvParsed, error) {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(b, &keys); err != nil || keys == nil {
		return resvParsed{}, errors.New("not a JSON object")
	}
	if err := resvNeed(keys, "seq", "event", "vm", "account", "account_source", "effective_at", "appended_at"); err != nil {
		return resvParsed{}, err
	}
	var env resvEnvelope
	if err := json.Unmarshal(b, &env); err != nil {
		return resvParsed{}, err
	}
	switch {
	case env.Seq < 1:
		return resvParsed{}, errors.New("seq below 1")
	case env.Event == "":
		return resvParsed{}, errors.New("empty event")
	case len(env.VM) > vmResvMaxField, len(env.Account) > vmResvMaxAccount:
		return resvParsed{}, errors.New("vm over 64 or account over 128 bytes")
	}
	pp := resvParsed{env: env}
	var err error
	switch env.Event {
	case "reserved":
		var v resvReserved
		if err = resvNeed(keys, "host", "vcpus", "mem_gib", "disk_gib", "created_at", "request_id_sha256", "source"); err == nil {
			err = json.Unmarshal(b, &v)
		}
		if err == nil && (v.Host == "" || v.Source == "") {
			err = errors.New("empty host or source")
		}
		pp.known = v
	case "released":
		var v resvReleased
		if err = resvNeed(keys, "reason", "source"); err == nil {
			err = json.Unmarshal(b, &v)
		}
		if err == nil && (v.Reason == "" || v.Source == "") {
			err = errors.New("empty reason or source")
		}
		pp.known = v
	case "delete_observed":
		var v resvDeleteObserved
		if err = resvNeed(keys, "certain"); err == nil {
			err = json.Unmarshal(b, &v)
		}
		pp.known = v
	case "unresolved":
		var v resvUnresolved
		// detail may be null, but the key must be there.
		if _, ok := keys["detail"]; !ok {
			err = errors.New(`missing "detail"`)
		} else if err = resvNeed(keys, "issue_id", "why"); err == nil {
			err = json.Unmarshal(b, &v)
		}
		if err == nil && (!resvIssueIDOK(v.IssueID) || v.Why == "") {
			err = errors.New("bad issue_id or empty why")
		}
		pp.known = v
	case "resolved":
		var v resvResolved
		if err = resvNeed(keys, "issue_id", "outcome"); err == nil {
			err = json.Unmarshal(b, &v)
		}
		if err == nil && (!resvIssueIDOK(v.IssueID) || v.Outcome == "") {
			err = errors.New("bad issue_id or empty outcome")
		}
		pp.known = v
	case "control":
		var v resvControl
		if err = resvNeed(keys, "kind"); err == nil {
			err = json.Unmarshal(b, &v)
		}
		if err == nil && v.Kind == "" {
			err = errors.New("empty kind")
		}
		pp.known = v
	case "open_attest":
		var v resvOpenAttest
		if err = resvNeed(keys, "as_of", "host", "pass_id", "reserved_seq", "held_from", "prefix_seq"); err == nil {
			err = json.Unmarshal(b, &v)
		}
		pp.known = v
	case "open_skip":
		var v resvOpenSkip
		if err = resvNeed(keys, "host", "pass_id", "why", "since"); err == nil {
			err = json.Unmarshal(b, &v)
		}
		pp.known = v
	}
	if err != nil {
		return resvParsed{}, fmt.Errorf("%s: %w", env.Event, err)
	}
	if pp.known != nil && env.Event != "control" && env.VM == "" {
		return resvParsed{}, fmt.Errorf("%s: empty vm", env.Event)
	}
	return pp, nil
}

// ---------------------------------------------------------------- index

type resvSeqBody[T comparable] struct {
	Seq  int64
	Body T
}

func resvFind[T comparable](bs []resvSeqBody[T], b T) (int64, bool) {
	for _, x := range bs {
		if x.Body == b {
			return x.Seq, true
		}
	}
	return 0, false
}

// resvVMView is what the index knows about one VM.
type resvVMView struct {
	Account       string
	AccountSource string
	OwnerConflict bool // a later line named another account; the first stays

	Reserved         *resvReserved // the first accepted birth
	ReservedSeq      int64
	ReservedCount    int
	ReservedConflict bool // two lines with different bodies

	Released         *resvReleased // the first terminal event
	ReleasedSeq      int64
	ReleasedCount    int
	ReleasedConflict bool

	DeleteObservedSeq     int64 // 0 when none
	DeleteObservedAt      int64
	DeleteObservedCertain bool

	// AnomalySeqs are the lines of kind reserved, released or delete_observed
	// that carry clock_anomaly (an unresolved line never gets an issue for itself).
	AnomalySeqs  []int64
	OpenIssueIDs []string

	// Open attest writer state (vm_reservations_open_attest.go), rebuilt from the journal.
	UsableAttestAsOf  int64
	LastOpenSkipAt    int64 // unix of the last skip line's effective_at
	LastOpenSkipWhy   string
	LastOpenSkipSince int64
}

type resvVM struct {
	resvVMView
	reservedBodies []resvSeqBody[resvReserved]
	releasedBodies []resvSeqBody[resvReleased]
	observedBodies []resvSeqBody[resvDeleteObserved]
	issueIDs       []string
}

type resvIssueState struct {
	VM            string
	Why           string
	Account       string // the owner on the unresolved line, which a resolution copies
	AccountSource string
	OpenSeq       int64 // 0 when the issue was only ever seen as resolved
	ClosedSeq     int64 // 0 while open
	Outcome       string
	EffectiveFrom int64
	EffectiveTo   int64
	Note          string
}

type resvIssue struct {
	resvIssueState
	openBody resvUnresolvedBody // the stored unresolved line, when OpenSeq != 0
	body     resvResolved
}

type resvIndex struct {
	lastSeq        int64
	offsets        []int64 // offsets[i] is the start byte of seq i+1
	size           int64   // bytes of complete lines
	lastAppendedAt int64
	kindCount      map[string]int64
	unknownKinds   int64
	controls       map[string]int64 // control kind -> seq of the first such line
	controlBodies  []resvSeqBody[resvControl]
	issues         map[string]*resvIssue
	vms            map[string]*resvVM
}

func newResvIndex() *resvIndex {
	return &resvIndex{kindCount: map[string]int64{}, controls: map[string]int64{}, issues: map[string]*resvIssue{}, vms: map[string]*resvVM{}}
}

func (v *resvVM) noteAnomaly(env resvEnvelope) {
	if env.ClockAnomaly {
		v.AnomalySeqs = append(v.AnomalySeqs, env.Seq)
	}
}

func (x *resvIndex) vmFor(env resvEnvelope) *resvVM {
	v := x.vms[env.VM]
	if v == nil {
		v = &resvVM{}
		x.vms[env.VM] = v
	}
	if env.Account != "" {
		switch {
		case v.Account == "":
			v.Account, v.AccountSource = env.Account, env.AccountSource
		case v.Account != env.Account:
			v.OwnerConflict = true
		}
	}
	return v
}

// apply adds one validated line whose bytes (with newline) take lineLen. A line
// of a kind this build does not know advances seq, offsets and counters only.
func (x *resvIndex) apply(pp resvParsed, lineLen int64) {
	env := pp.env
	x.offsets = append(x.offsets, x.size)
	x.size += lineLen
	x.lastSeq, x.lastAppendedAt = env.Seq, env.AppendedAt
	x.kindCount[env.Event]++
	switch p := pp.known.(type) {
	case nil:
		x.unknownKinds++
	case resvReserved:
		v := x.vmFor(env)
		v.noteAnomaly(env)
		v.ReservedCount++
		if _, ok := resvFind(v.reservedBodies, p.norm()); !ok {
			v.reservedBodies = append(v.reservedBodies, resvSeqBody[resvReserved]{env.Seq, p.norm()})
		}
		if v.Reserved == nil {
			cp := p
			v.Reserved, v.ReservedSeq = &cp, env.Seq
		}
		v.ReservedConflict = len(v.reservedBodies) > 1
	case resvReleased:
		v := x.vmFor(env)
		v.noteAnomaly(env)
		v.ReleasedCount++
		if _, ok := resvFind(v.releasedBodies, p.norm()); !ok {
			v.releasedBodies = append(v.releasedBodies, resvSeqBody[resvReleased]{env.Seq, p.norm()})
		}
		if v.Released == nil {
			cp := p
			v.Released, v.ReleasedSeq = &cp, env.Seq
		}
		v.ReleasedConflict = len(v.releasedBodies) > 1
	case resvDeleteObserved:
		v := x.vmFor(env)
		v.noteAnomaly(env)
		if _, ok := resvFind(v.observedBodies, p.norm()); !ok {
			v.observedBodies = append(v.observedBodies, resvSeqBody[resvDeleteObserved]{env.Seq, p.norm()})
		}
		// The strongest observation stands: the first one, unless that was
		// uncertain and a later one is certain. A certain one is never replaced.
		if v.DeleteObservedSeq == 0 || (!v.DeleteObservedCertain && p.Certain) {
			v.DeleteObservedSeq, v.DeleteObservedAt, v.DeleteObservedCertain = env.Seq, env.EffectiveAt, p.Certain
		}
	case resvUnresolved:
		v := x.vmFor(env)
		if x.issues[p.IssueID] == nil {
			x.issues[p.IssueID] = &resvIssue{resvIssueState: resvIssueState{VM: env.VM, Why: p.Why, Account: env.Account, AccountSource: env.AccountSource, OpenSeq: env.Seq}, openBody: p.body()}
			v.issueIDs = append(v.issueIDs, p.IssueID)
		} else if iss := x.issues[p.IssueID]; iss.OpenSeq == 0 {
			// Resolved before it was seen open (a file written by another
			// writer): keep the unresolved line as the stored opening.
			iss.VM, iss.Why, iss.OpenSeq, iss.openBody = env.VM, p.Why, env.Seq, p.body()
			iss.Account, iss.AccountSource = env.Account, env.AccountSource
			v.issueIDs = append(v.issueIDs, p.IssueID)
		}
	case resvResolved:
		x.vmFor(env)
		iss := x.issues[p.IssueID]
		if iss == nil {
			iss = &resvIssue{resvIssueState: resvIssueState{VM: env.VM}}
			x.issues[p.IssueID] = iss
		}
		if iss.ClosedSeq == 0 {
			iss.ClosedSeq, iss.Outcome, iss.EffectiveFrom, iss.EffectiveTo, iss.Note = env.Seq, p.Outcome, p.EffectiveFrom, p.EffectiveTo, p.Note
			iss.body = p.norm()
		}
	case resvControl:
		if x.controls[p.Kind] == 0 {
			x.controls[p.Kind] = env.Seq
		}
		if _, ok := resvFind(x.controlBodies, p.norm()); !ok {
			x.controlBodies = append(x.controlBodies, resvSeqBody[resvControl]{env.Seq, p.norm()})
		}
	case resvOpenAttest:
		v := x.vmFor(env)
		if resvOpenAttestUsable(v, p, x) && p.AsOf > v.UsableAttestAsOf {
			v.UsableAttestAsOf = p.AsOf
		}
	case resvOpenSkip:
		v := x.vmFor(env)
		v.LastOpenSkipWhy, v.LastOpenSkipAt, v.LastOpenSkipSince = p.Why, env.EffectiveAt, p.Since
	}
}

// ---------------------------------------------------------------- journal

type resvOptions struct {
	now   func() time.Time
	write func(f *os.File, b []byte) (int, error)
	read  func(f *os.File, p []byte, off int64) (int, error)
	close func(f *os.File) error
}

type vmResvJournal struct {
	mu          sync.Mutex
	dir         string
	now         func() time.Time
	write       func(f *os.File, b []byte) (int, error)
	read        func(f *os.File, p []byte, off int64) (int, error)
	closeFile   func(f *os.File) error
	idx         *resvIndex
	dirty       bool     // an append may have half happened
	unavailable error    // a complete line did not parse
	loaded      bool     // an index was built from disk at least once
	loadErr     error    // why the first load failed
	syncParents []string // directories created by Append whose parent is not yet fsynced
}

// openVMResvJournal loads the journal in dir. It creates nothing. When the file
// holds a complete line that does not parse, it returns the journal in the
// unavailable state together with the error; the file is not touched.
func openVMResvJournal(dir string, o resvOptions) (*vmResvJournal, error) {
	j := &vmResvJournal{dir: dir, now: o.now, write: o.write, read: o.read, closeFile: o.close, idx: newResvIndex(), dirty: true}
	if j.now == nil {
		j.now = time.Now
	}
	if j.write == nil {
		j.write = (*os.File).Write
	}
	if j.read == nil {
		j.read = (*os.File).ReadAt
	}
	if j.closeFile == nil {
		j.closeFile = (*os.File).Close
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j, j.settleLocked()
}

func (j *vmResvJournal) path() string { return filepath.Join(j.dir, vmResvFile) }

// Dirty reports whether an append failed and no settle has succeeded since.
func (j *vmResvJournal) Dirty() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.dirty
}

// HighWater is the seq of the last published line.
func (j *vmResvJournal) HighWater() (int64, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.readableLocked(); err != nil {
		return 0, err
	}
	return j.idx.lastSeq, nil
}

// readableLocked is the error every reader returns until an index has been
// built from disk once.
func (j *vmResvJournal) readableLocked() error {
	if j.loaded {
		return nil
	}
	return fmt.Errorf("%w: %v", errResvNotLoaded, j.loadErr)
}

// Append durably adds one event. It validates, drops exact repeats (existed is
// true and the stored line comes back), stamps seq, appended_at and the clock
// anomaly flag, and writes. See the package comment for the failure rules.
func (j *vmResvJournal) Append(p resvPayload) (line resvLine, existed bool, err error) {
	if !resvKnownKind(p.kind()) {
		return resvLine{}, false, fmt.Errorf("%w: %s", errResvKind, p.kind())
	}
	if err := validateResv(p); err != nil {
		return resvLine{}, false, err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.unavailable != nil {
		return resvLine{}, false, j.unavailable
	}
	if j.dirty {
		return resvLine{}, false, errResvDirty
	}
	if seq, ok, err := j.repeatLocked(p); err != nil {
		return resvLine{}, false, err
	} else if ok {
		raw, err := j.rangeLocked(seq, seq)
		if err != nil {
			return resvLine{}, false, err
		}
		var head struct {
			Event string `json:"event"`
		}
		if err := json.Unmarshal(raw[0], &head); err != nil || head.Event != p.kind() {
			// A repeat must resolve to a line of its own kind; anything else is a bug here.
			return resvLine{}, false, fmt.Errorf("reservation journal: stored line %d is %q, not %q", seq, head.Event, p.kind())
		}
		return resvLine{Seq: seq, Event: head.Event, Raw: raw[0]}, true, nil
	}

	seq := j.idx.lastSeq + 1
	at := j.now().Unix()
	raw, err := json.Marshal(p.stamped(seq, at, j.anomalyLocked(p, at)))
	if err != nil {
		return resvLine{}, false, fmt.Errorf("%w: %v", errResvBadEvent, err)
	}
	raw = append(raw, '\n')
	if len(raw) > vmResvMaxLine {
		return resvLine{}, false, fmt.Errorf("%w: %d bytes", errResvLineTooLong, len(raw))
	}
	pp, err := parseResvLine(raw[:len(raw)-1]) // what is written must load again
	if err != nil {
		return resvLine{}, false, fmt.Errorf("%w: %v", errResvBadEvent, err)
	}

	// A state directory created here is not durable until its parent is
	// fsynced. The pending list survives a failed fsync, so the next Append
	// tries again before it writes.
	for d := j.dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil || !os.IsNotExist(err) || filepath.Dir(d) == d {
			break
		}
		j.syncParents = append(j.syncParents, filepath.Dir(d))
	}
	if err := os.MkdirAll(j.dir, 0o700); err != nil {
		j.syncParents = nil // nothing was recorded as created if MkdirAll gave up early
		return resvLine{}, false, err
	}
	for len(j.syncParents) > 0 {
		if err := syncDir(j.syncParents[0]); err != nil {
			return resvLine{}, false, err
		}
		j.syncParents = j.syncParents[1:]
	}
	_, statErr := os.Stat(j.path())
	if statErr != nil && !os.IsNotExist(statErr) {
		return resvLine{}, false, statErr
	}
	created := statErr != nil
	f, err := os.OpenFile(j.path(), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return resvLine{}, false, err
	}
	j.dirty = true // cleared only by a settle, or below once the line is durable
	n, err := j.write(f, raw)
	if err == nil && n < len(raw) {
		err = io.ErrShortWrite
	}
	if err != nil {
		f.Close()
		return resvLine{}, false, err
	}
	if err := durableSync(f); err != nil {
		f.Close()
		return resvLine{}, false, err
	}
	if err := j.closeFile(f); err != nil {
		return resvLine{}, false, err
	}
	if created {
		if err := syncDir(j.dir); err != nil {
			return resvLine{}, false, err
		}
	}
	j.idx.apply(pp, int64(len(raw)))
	j.dirty = false
	return resvLine{Seq: seq, Event: p.kind(), Raw: raw[:len(raw)-1]}, false, nil
}

// repeatLocked finds an exact repeat of p (seq of the stored line), or a
// conflicting resolution (errResvConflict).
func (j *vmResvJournal) repeatLocked(p resvPayload) (int64, bool, error) {
	x := j.idx
	switch v := p.(type) {
	case resvReserved:
		if vm := x.vms[v.VM]; vm != nil {
			seq, ok := resvFind(vm.reservedBodies, v.norm())
			return seq, ok, nil
		}
	case resvReleased:
		if vm := x.vms[v.VM]; vm != nil {
			seq, ok := resvFind(vm.releasedBodies, v.norm())
			return seq, ok, nil
		}
	case resvDeleteObserved:
		if vm := x.vms[v.VM]; vm != nil {
			seq, ok := resvFind(vm.observedBodies, v.norm())
			return seq, ok, nil
		}
	case resvUnresolved:
		// Ids come from content, so a known id with another body is a caller
		// bug. The same body returns the stored unresolved line (never the
		// resolved one); a re-open needs a new id.
		if iss := x.issues[v.IssueID]; iss != nil {
			if iss.OpenSeq != 0 && iss.openBody == v.body() {
				return iss.OpenSeq, true, nil
			}
			return 0, false, fmt.Errorf("%w: issue %s is already known with another body", errResvConflict, v.IssueID)
		}
	case resvResolved:
		if iss := x.issues[v.IssueID]; iss != nil && iss.ClosedSeq != 0 {
			if iss.body == v.norm() {
				return iss.ClosedSeq, true, nil
			}
			return 0, false, fmt.Errorf("%w: issue %s is already resolved", errResvConflict, v.IssueID)
		}
		if other, ok := x.otherDecision(v); ok {
			return 0, false, fmt.Errorf("%w: issue %s of %s is closed with another operator decision", errResvConflict, other, v.VM)
		}
	case resvControl:
		seq, ok := resvFind(x.controlBodies, v.norm())
		return seq, ok, nil
	}
	return 0, false, nil
}

// anomalyLocked is true when this line's own clock facts go backwards: the
// journal clock is behind the previous line, or a release ends before its
// birth. Nothing is clamped.
func (j *vmResvJournal) anomalyLocked(p resvPayload, at int64) bool {
	if j.idx.lastSeq > 0 && at < j.idx.lastAppendedAt {
		return true
	}
	if r, ok := p.(resvReleased); ok {
		if vm := j.idx.vms[r.VM]; vm != nil && vm.Reserved != nil && r.EffectiveAt < vm.Reserved.EffectiveAt {
			return true
		}
	}
	return false
}

// Settle makes the journal trustworthy again; see the package comment. nil
// means the index equals durable disk contents.
func (j *vmResvJournal) Settle() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.dirty && j.unavailable == nil {
		return nil
	}
	return j.settleLocked()
}

func (j *vmResvJournal) settleLocked() error {
	err := j.settleSteps()
	if err != nil && !j.loaded {
		j.loadErr = err
	}
	return err
}

func (j *vmResvJournal) settleSteps() error {
	f, err := os.OpenFile(j.path(), os.O_RDWR, 0)
	if os.IsNotExist(err) {
		j.idx, j.dirty, j.unavailable, j.loaded = newResvIndex(), false, nil, true
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	idx, tailAt, hasTail, err := scanResv(f)
	if err != nil {
		if errors.Is(err, errResvCorrupt) {
			j.unavailable = err
		}
		return err
	}
	if hasTail {
		log.Printf("vms: %s ends with an unfinished line; dropping it", vmResvFile)
		if err := f.Truncate(tailAt); err != nil {
			return err
		}
	}
	if err := durableSync(f); err != nil {
		return err
	}
	if err := syncDir(j.dir); err != nil {
		return err
	}
	j.idx, j.dirty, j.unavailable, j.loaded = idx, false, nil, true
	return nil
}

func resvCorrupt(line int, why string) error {
	return fmt.Errorf("%w: line %d: %s", errResvCorrupt, line, why)
}

// scanResv reads the whole file once, never holding more than one bounded line,
// and changes nothing on disk. tailAt is where the unfinished last line starts.
func scanResv(f *os.File) (idx *resvIndex, tailAt int64, hasTail bool, err error) {
	idx = newResvIndex()
	r := bufio.NewReaderSize(f, 4096)
	for n := 1; ; n++ {
		line, rerr := r.ReadSlice('\n')
		switch {
		case rerr == nil:
			if len(line) > vmResvMaxLine {
				return nil, 0, false, resvCorrupt(n, "over 1024 bytes")
			}
			pp, perr := parseResvLine(line[:len(line)-1])
			if perr != nil {
				return nil, 0, false, resvCorrupt(n, perr.Error())
			}
			if pp.env.Seq != idx.lastSeq+1 {
				return nil, 0, false, resvCorrupt(n, fmt.Sprintf("seq %d after %d", pp.env.Seq, idx.lastSeq))
			}
			idx.apply(pp, int64(len(line)))
		case errors.Is(rerr, io.EOF):
			if len(line) == 0 {
				return idx, idx.size, false, nil
			}
			if len(line) > vmResvMaxLine-1 {
				return nil, 0, false, resvCorrupt(n, "unfinished line over 1023 bytes")
			}
			return idx, idx.size, true, nil
		case errors.Is(rerr, bufio.ErrBufferFull):
			return nil, 0, false, resvCorrupt(n, "over 1024 bytes")
		default:
			return nil, 0, false, rerr
		}
	}
}

// rangeLocked reads the raw lines first..last (inclusive, published only).
func (j *vmResvJournal) rangeLocked(first, last int64) ([][]byte, error) {
	start, end := j.span(first, last)
	return j.readSpan(start, end, first, last)
}

func (j *vmResvJournal) span(first, last int64) (start, end int64) {
	start = j.idx.offsets[first-1]
	if last == j.idx.lastSeq {
		return start, j.idx.size
	}
	return start, j.idx.offsets[last]
}

func (j *vmResvJournal) readSpan(start, end, first, last int64) ([][]byte, error) {
	f, err := os.Open(j.path())
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, end-start)
	n, err := j.read(f, buf, start)
	if n < len(buf) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	parts := bytes.Split(bytes.TrimSuffix(buf, []byte("\n")), []byte("\n"))
	if int64(len(parts)) != last-first+1 {
		return nil, fmt.Errorf("reservation journal: read %d lines, wanted %d", len(parts), last-first+1)
	}
	return parts, nil
}

// Page returns published lines with after < seq, at most limit (1 to 500), and
// the seq of the last line scanned (after when the page is empty). The offsets
// are copied under the lock; the file is read outside it.
func (j *vmResvJournal) Page(after int64, limit int) ([]resvLine, int64, error) {
	out, last, _, err := j.PageHW(after, limit)
	return out, last, err
}

// PageHW is Page plus the high water of the same snapshot, so the seq of the
// last line scanned never passes it.
func (j *vmResvJournal) PageHW(after int64, limit int) ([]resvLine, int64, int64, error) {
	limit = min(max(limit, 1), vmResvMaxPage)
	after = max(after, 0)
	j.mu.Lock()
	if err := j.readableLocked(); err != nil {
		j.mu.Unlock()
		return nil, after, 0, err
	}
	hi := j.idx.lastSeq
	if after >= hi {
		j.mu.Unlock()
		return nil, after, hi, nil
	}
	last := min(hi, after+int64(limit))
	start, end := j.span(after+1, last)
	j.mu.Unlock()
	parts, err := j.readSpan(start, end, after+1, last)
	if err != nil {
		return nil, after, 0, err
	}
	out := make([]resvLine, len(parts))
	for i, raw := range parts {
		var head struct {
			Event string `json:"event"`
		}
		if err := json.Unmarshal(raw, &head); err != nil || head.Event == "" {
			// Every line was parsed at load, so the file changed under us.
			return nil, after, 0, fmt.Errorf("reservation journal: line %d does not parse", after+1+int64(i))
		}
		out[i] = resvLine{Seq: after + 1 + int64(i), Event: head.Event, Raw: raw}
	}
	return out, last, hi, nil
}

// VM returns a copy of what the index holds for one VM.
func (j *vmResvJournal) VM(id string) (resvVMView, bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.readableLocked(); err != nil {
		return resvVMView{}, false, err
	}
	v := j.idx.vms[id]
	if v == nil {
		return resvVMView{}, false, nil
	}
	out := v.resvVMView
	if v.Reserved != nil {
		cp := *v.Reserved
		out.Reserved = &cp
	}
	if v.Released != nil {
		cp := *v.Released
		out.Released = &cp
	}
	out.AnomalySeqs = append([]int64(nil), v.AnomalySeqs...)
	out.OpenIssueIDs = nil
	for _, id := range v.issueIDs {
		if j.idx.issues[id].ClosedSeq == 0 {
			out.OpenIssueIDs = append(out.OpenIssueIDs, id)
		}
	}
	return out, true, nil
}

// VMIDs lists every vm id the index holds, the ids VM answers seen for.
func (j *vmResvJournal) VMIDs() ([]string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.readableLocked(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(j.idx.vms))
	for id := range j.idx.vms {
		out = append(out, id)
	}
	return out, nil
}

// Issue returns the state of one issue id (open, closed, or only seen resolved).
func (j *vmResvJournal) Issue(id string) (resvIssueState, bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.readableLocked(); err != nil {
		return resvIssueState{}, false, err
	}
	iss := j.idx.issues[id]
	if iss == nil {
		return resvIssueState{}, false, nil
	}
	return iss.resvIssueState, true, nil
}

// resvOperatorOutcome: an outcome only an operator gives.
func resvOperatorOutcome(o string) bool { return o == resvBillable || o == resvNotBilled }

// resvSameDecision: what the API reader compares between two operator decisions
// for one VM: the outcome, and the interval when billable.
func resvSameDecision(st resvIssueState, p resvResolved) bool {
	return st.Outcome == p.Outcome && (p.Outcome != resvBillable || (st.EffectiveFrom == p.EffectiveFrom && st.EffectiveTo == p.EffectiveTo))
}

// otherDecision finds another issue of p's VM closed with a different operator
// decision. The reader holds such a VM for good, so Append refuses p; checked
// under the journal lock, so two writers can never both land.
func (x *resvIndex) otherDecision(p resvResolved) (string, bool) {
	v := x.vms[p.VM]
	if !resvOperatorOutcome(p.Outcome) || v == nil {
		return "", false
	}
	for _, id := range v.issueIDs {
		if o := x.issues[id]; id != p.IssueID && o.ClosedSeq != 0 && resvOperatorOutcome(o.Outcome) && !resvSameDecision(o.resvIssueState, p) {
			return id, true
		}
	}
	return "", false
}

// VMIssues returns every issue opened for one VM, by id.
func (j *vmResvJournal) VMIssues(vm string) (map[string]resvIssueState, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.readableLocked(); err != nil {
		return nil, err
	}
	out := map[string]resvIssueState{}
	if v := j.idx.vms[vm]; v != nil {
		for _, id := range v.issueIDs {
			out[id] = j.idx.issues[id].resvIssueState
		}
	}
	return out, nil
}

// resvOwnerLocked is the account the feed files a VM under: its first accepted
// birth's, else the first account any of its lines named (approved spec 5).
func resvOwnerLocked(v *resvVM) string {
	if v.Reserved != nil {
		return v.Reserved.Account
	}
	return v.Account
}

// Owners maps each VM id the index holds to its feed owner, in one lock hold.
func (j *vmResvJournal) Owners(vms []string) (map[string]string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.readableLocked(); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, id := range vms {
		if v := j.idx.vms[id]; v != nil {
			out[id] = resvOwnerLocked(v)
		}
	}
	return out, nil
}

// ReservedAt maps each VM id with a published birth to that birth's
// effective_at, in one lock hold.
func (j *vmResvJournal) ReservedAt(vms []string) (map[string]int64, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.readableLocked(); err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, id := range vms {
		if v := j.idx.vms[id]; v != nil && v.Reserved != nil {
			out[id] = v.Reserved.EffectiveAt
		}
	}
	return out, nil
}

type resvStats struct {
	Lines         int64
	Bytes         int64
	Kinds         map[string]int64
	Unknown       int64
	MigrationDone bool
	// MigrationDoneAt is the effective_at of the first migration_done line.
	MigrationDoneAt int64
}

func (j *vmResvJournal) Stats() (resvStats, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.readableLocked(); err != nil {
		return resvStats{}, err
	}
	s := resvStats{Lines: j.idx.lastSeq, Bytes: j.idx.size, Unknown: j.idx.unknownKinds, Kinds: map[string]int64{}, MigrationDone: j.idx.controls["migration_done"] != 0}
	for k, v := range j.idx.kindCount {
		s.Kinds[k] = v
	}
	for _, c := range j.idx.controlBodies {
		if s.MigrationDone && c.Seq == j.idx.controls["migration_done"] {
			s.MigrationDoneAt = c.Body.EffectiveAt
		}
	}
	return s, nil
}
