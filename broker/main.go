// Thin broker ("central booking") in front of room hosts ("hotels").
//
// It does four things and nothing more:
//   - Scatter: a create goes to one hotel, picked at random with weight = free rooms.
//     Each hotel has a bounded number of creates in flight.
//   - Gather: list, quota and usage ask every hotel in parallel and merge.
//   - Route: a room id is "<hotel>.<hotel room id>"; calls on a room go to its hotel.
//   - Show: /<guest>/live is a live view of the hotels and the guest's rooms.
//
// Hotel addresses, hotel keys, guest keys and view tokens come from a private
// config file. Guest keys and view tokens are stored as SHA-256 hashes only.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

//go:embed live.html
var liveHTML []byte

type hotelConfig struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Threads     int    `json:"threads"`
	RAMGiB      int    `json:"ram_gib"`
	API         string `json:"api"`    // base URL of the hotel /v1 API (private path)
	Health      string `json:"health"` // base URL of the hotel /room/health endpoint
	KeyFile     string `json:"key_file"`
	Concurrency int    `json:"concurrency"` // creates in flight at this hotel
	Drain       bool   `json:"drain"`       // true: no new rooms here; existing rooms keep working
	// DataConns: data connections to the hotel (room calls; each exec holds
	// one for its run). 0: concurrency + 64. DataConnWaitSeconds: how long a
	// call waits for a free one before 503 sold_out; 0: 10 s, -1: until the
	// call's own deadline (hotelconns.go, AB#819). DataConnShortReserve: opt-in
	// slots reserved for short room CRUD ops (default 0: off, SB-12).
	DataConns            int `json:"data_conns,omitempty"`
	DataConnWaitSeconds  int `json:"data_conn_wait_seconds,omitempty"`
	DataConnShortReserve int `json:"data_conn_short_reserve,omitempty"`
	// Labels describe the hotel, for example {"sealed": "true"}. A guest can
	// ask for rooms only on hotels with (or without) some labels.
	Labels   map[string]string `json:"labels"`
	Sealed   bool              `json:"sealed"`    // true: a sealed hotel (SEV-SNP guest); only creates with "sealed": true go here
	MaxSlots int               `json:"max_slots"` // > 0: cap on the slots the hotel reports, set at the broker (no hotel restart)
	// ReservedFor: a guest id. Only that guest may use the hotel; every other
	// guest treats it as denied (capacity.go). Empty: a pool hotel.
	ReservedFor string `json:"reserved_for,omitempty"`
	// LentFrom: the guest a reserved hotel was lent from (lend.go). The hotel
	// is in the pool, and that guest's rooms never go there until reclaim.
	// LentReportID: the SEV-SNP REPORT_ID of the launch at lend time; reclaim
	// needs a different one (a new launch). Set by PATCH {"lend": true}.
	LentFrom     string `json:"lent_from,omitempty"`
	LentReportID string `json:"lent_report_id,omitempty"`
	// DrainLaunchID: the REPORT_ID a fresh attestation showed right after the
	// drain was applied on this lent hotel, or "unknown" (lend.go). The
	// reclaim needs the drain set since, and another REPORT_ID. Set by
	// PATCH {"drain": true} on a lent hotel; cleared by un-drain.
	DrainLaunchID string `json:"drain_launch_id,omitempty"`
	// ReservationGeneration: bumped by every change of ReservedFor or
	// ReservationRef; a PATCH with expect_generation is fenced by it.
	// ReservationRef: the caller's name for the reservation (an order id).
	// Set by PATCH, never by the config file (reservations.go, AB#982).
	ReservationGeneration uint64 `json:"reservation_generation,omitempty"`
	ReservationRef        string `json:"reservation_ref,omitempty"`
	// PinOnly: a reserved sealed hotel that takes only a create marked for it
	// by its owner (pin_only.go, AB#982 Track A). Any change of ReservedFor
	// clears it.
	PinOnly bool `json:"pin_only,omitempty"`
	// CustomGuestHold: a dedicated custom SNP guest holds the hotel's host
	// (custom_guest_hold.go, AB#1008). Set by the operator PATCH only, never
	// by the config file or a join; kept with the reservation.
	CustomGuestHold *customGuestHold `json:"custom_guest_hold,omitempty"`
	// MinerHotkey: the SS58 hotkey of the SN94 miner that runs the hotel.
	// The hotel then carries the labels miner=true and miner_hotkey=<key>,
	// so a guest policy can deny miner hotels ({"label": {"miner": "true"}}).
	MinerHotkey string `json:"miner_hotkey,omitempty"`
	// RequireAttestation was the config file hotel's opt-in to the SEV-SNP
	// gate. Since AB#596 every sealed hotel is gated (admission.go), so it is
	// redundant; it still loads, needs "sealed": true, and logs once.
	RequireAttestation bool `json:"require_attestation,omitempty"`
	// SealedAdmission: absent or "gate" (default) gates a sealed hotel.
	// "off" skips the gate, for an operator hotel in the config file only:
	// the emergency ops escape. A miner hotel or a joined hotel with "off"
	// is refused (admission.go).
	SealedAdmission string `json:"sealed_admission,omitempty"`
	// TLSSPKISHA256 is derived from a miner hotel's verified SNP binding at
	// join and persisted for safe reconnect after a broker restart.
	TLSSPKISHA256 string `json:"tls_spki_sha256,omitempty"`
	// DrainNotice: the miner's signed planned-maintenance notice, set by
	// PATCH {"drain": true, "drain_notice": ...} (drain_notice.go).
	DrainNotice *drainNoticeRecord `json:"drain_notice,omitempty"`
	// GuestTLS (AB#378): a sealed hotel reached only over the TLS key its
	// guest made and named in its attested binding, with the hotel key
	// installed in the guest (hotel_key_source "install"), as a miner hotel
	// is. The broker verifies the key without sending the hotel key and pins
	// it (miner_tls.go syncGuestPin); a config file never names the pin.
	GuestTLS bool `json:"guest_tls,omitempty"`
	// HotelKeyInstallSigningKeyFile (AB#817): a "guest_tls" config hotel
	// whose guest takes its hotel key only by install (room-kit
	// SEALED_MINER=1). The file holds base64 of an Ed25519 seed (mode 600);
	// its public key must be in the guest's SEALED_HOTEL_KEY_INSTALL_SIGNERS.
	// The broker installs key_file's key after each new pin
	// (hotel_key_install.go), and admission waits for it.
	HotelKeyInstallSigningKeyFile string `json:"hotel_key_install_signing_key_file,omitempty"`
	// Commitment: the slots and daily hours a miner hotel declares at join
	// (commitment.go). Nil: none declared.
	Commitment *capacityCommitment `json:"commitment,omitempty"`
	// AlertChatID: the miner operator's Telegram chat for the first missed
	// heartbeat of this hotel (alerts.go). Empty: a log line only.
	AlertChatID string `json:"alert_chat_id,omitempty"`
	// DiskExtraGiB: the disk this hotel may give rooms above the base 10 GiB
	// each, summed over its rooms (disk.go, AB#831). Nil: no disk limit.
	// 0: rooms of 10 GiB or less only.
	DiskExtraGiB *int `json:"disk_extra_gib,omitempty"`
	// DiskAdmitUsedPct: admit by the scratch the hotel really uses, not by
	// the rooms' disk limits (disk.go, AB#831 50 GiB default). Set, the hotel
	// takes any room of any disk while its room_data_used_pct is under this
	// value and none at or above it; disk_extra_gib is not counted. Nil: the
	// disk_extra_gib rule above.
	DiskAdmitUsedPct *float64 `json:"disk_admit_used_pct,omitempty"`
	// ScratchGiB: the size of the volume room_data_used_pct is measured on
	// (the sealed guest's scratch disk, SEALED_SCRATCH_GIB). With
	// disk_admit_used_pct, a room above bigRoomDiskGiB is taken only while its
	// whole disk fits under the admit line beside the hotel's other big rooms
	// (disk.go). Nil: big rooms are admitted like any room. Restart only.
	ScratchGiB *int `json:"scratch_gib,omitempty"`
	// DiskDeclaredAdmit: with disk_admit_used_pct and scratch_gib, every room,
	// not only one above bigRoomDiskGiB, is taken only while its whole
	// declared disk (resources.disk_gib, the base 10 GiB when absent) fits in
	// the scratch left under the admit line beside the hotel's big rooms
	// (disk.go, AB#1185). Off by default: rooms up to bigRoomDiskGiB are
	// admitted by use alone, as before. Creates in flight hold their declared
	// disk from pick to create end. A config reload changes it.
	DiskDeclaredAdmit bool `json:"disk_declared_admit,omitempty"`
	// PullOutsideSlot: a create's image is pulled on this hotel before the
	// create takes a create slot (create_pull.go). Off by default: the hotel
	// create pulls it inside the slot, as before. A config reload changes it.
	PullOutsideSlot bool `json:"pull_outside_slot,omitempty"`
	// RefillImages: when this hotel comes up again (a sealed hotel's image
	// store is empty after a reboot), pull back up to this many of the images
	// its guests used here, newest use first, each as its guest (refill.go).
	// 0: off, the default. A config reload changes it.
	RefillImages int `json:"refill_images,omitempty"`
	// RefillStopUsedPct: the refill pulls nothing once the scratch is this
	// full, nor past the prefetch line. Nil: 70, under the image cleanup's
	// lines, so a refill never starts a cleanup. A config reload changes it.
	RefillStopUsedPct *float64 `json:"refill_stop_used_pct,omitempty"`
	// PoolStopUsedPct: no ready-room (pool) create on this hotel while its
	// room_data_used_pct is at or over this value (disk_tiers.go, AB#1182),
	// and none again until it is 5 points under. Nil: 80, on again under
	// 80, as before. A config reload changes it.
	PoolStopUsedPct *float64 `json:"pool_stop_used_pct,omitempty"`
	// PoolReleaseUsedPct: at or over this room_data_used_pct the pool
	// releases this hotel's idle ready rooms (never a claimed or claiming
	// room). Nil: off, the default. At least the pool stop line, so a
	// released room is never made again at once. A config reload changes it.
	PoolReleaseUsedPct *float64 `json:"pool_release_used_pct,omitempty"`
	// ReadyRoomsCap: per ready_rooms key, the most ready rooms this hotel
	// holds; its target here is the lower of this and the key's per_hotel
	// setting. Absent key: the per_hotel setting, as before. A config
	// reload changes it.
	ReadyRoomsCap map[string]int `json:"ready_rooms_cap,omitempty"`
	// PoolSlotShare: ready-room bound as this share of hotel slots (pool.go).
	// Nil: 0.20. Hard maximum 0.50. A config reload changes it.
	PoolSlotShare *float64 `json:"pool_slot_share,omitempty"`
	// PoolMemShare: ready-room memory bound as this share of hotel RAM at
	// idle footprint. Nil: 0.05. Hard maximum 0.25. A config reload changes it.
	PoolMemShare *float64 `json:"pool_mem_share,omitempty"`
	// PoolKeepFreeMemGiB: keep at least this many GiB free (min of quota and
	// limit free); under it, release idle ready rooms and refuse new ones.
	// Nil: off. Needs a readable free figure. A config reload changes it.
	PoolKeepFreeMemGiB *float64 `json:"pool_keep_free_mem_gib,omitempty"`
	// DiskTierAlerts: an OPS-ALERT line each time this hotel's disk crosses
	// its pool stop line or its disk_admit_used_pct, and again when it is 5
	// points under (disk_tiers.go). Off by default. A config reload changes it.
	DiskTierAlerts bool `json:"disk_tier_alerts,omitempty"`
	// DiskWarnUsedPct: early OPS-ALERT line when this hotel's room_data_used_pct
	// reaches or exceeds this value (recommended: 70), clearing 5 points under
	// (disk_tiers.go). Nil: off by default. A config reload changes it.
	DiskWarnUsedPct *float64 `json:"disk_warn_used_pct,omitempty"`
	// HippiusAdmitUsedPct: the line for a Hippius fallback room only
	// (room_storage.go), whose local disk is the base 10 GiB: such a room is
	// still admitted while room_data_used_pct is under this value, when a
	// normal room is refused at disk_admit_used_pct. Nil: disk_admit_used_pct
	// for every room, as before. Needs disk_admit_used_pct, and at least it.
	HippiusAdmitUsedPct *float64 `json:"hippius_admit_used_pct,omitempty"`
	// MemFullPct: this hotel's memory limit for new rooms, in place of the
	// broker-wide mem_full_pct (placement.go memFull, AB#855). A sealed hotel
	// that holds many rooms needs a lower mark than a plain one. Nil: the
	// broker-wide value. 1 to 100. PATCH sets or clears it live.
	MemFullPct *float64 `json:"mem_full_pct,omitempty"`
	// MemQuotaAdmit: take a room only while its memory fits what the hotel's
	// own /v1/quota has left (quota_mem.go). Off by default: free slots alone,
	// as before. Config file or operator join; a config reload changes it.
	MemQuotaAdmit bool `json:"mem_quota_admit,omitempty"`
	// MemLimitReserveGiB: take a room only while the memory limits of the
	// hotel's rooms plus the new room's fit ram_gib less this reserve
	// (mem_limits.go). Nil (the default): no limit rule, as before. Needs
	// ram_gib. Config file or reload; a miner enroller cannot set it.
	MemLimitReserveGiB *float64 `json:"mem_limit_reserve_gib,omitempty"`
	// GuardKeySHA256: SHA-256 of a host-local key that may only GET this
	// hotel's restart-check (restart_guard.go). Empty: no host key works.
	// Config file or reload; never an operator or guest key.
	GuardKeySHA256 string `json:"guard_key_sha256,omitempty"`
	// AutoSlots: automatic slot ceiling from reported RAM/disk (auto_slots.go).
	// mode off (default) | shadow | enforce. With shadow/enforce the memory
	// limit rule uses limit_factor (default 2) over usable RAM. Reloadable.
	AutoSlots *autoSlotsConfig `json:"auto_slots,omitempty"`
}

type guestConfig struct {
	ID        string `json:"id"`
	KeySHA256 string `json:"key_sha256"` // empty: the guest has a view only
	// NextKeySHA256 is accepted alongside key_sha256 for the same guest while
	// a key rotates: the client moves to the new key, then the old hash is
	// removed. Rooms stay with the guest throughout, so nothing is cut off.
	NextKeySHA256   string `json:"next_key_sha256,omitempty"`
	ViewTokenSHA256 string `json:"view_token_sha256"` // token for /<id>/live
	Ops             bool   `json:"ops"`               // may run the probe and reset the broker counters
	// LiveShares lets this guest mint share links to its live view (AB#584).
	// Off unless set: with it off, /v1/live/shares answers 403 and no share
	// link or cookie opens the view.
	LiveShares bool `json:"live_shares,omitempty"`
	// EscapeFreshGuest opts the guest into the AB#683 fresh guest capability
	// on /v1/quota (fresh_guest.go). Absent: off. Present, it is still not
	// advertised until this build implements the enforcement it names.
	EscapeFreshGuest *freshGuestConfig `json:"escape_fresh_guest,omitempty"`
	guestLimits                        // max_rooms, max_creates_per_minute, default_sealed, hotels (guests.go)
}

type config struct {
	Listen         string        `json:"listen"`
	StateDir       string        `json:"state_dir"` // optional: keeps probe results across restarts
	Hotels         []hotelConfig `json:"hotels"`
	Guests         []guestConfig `json:"guests"`
	InsecureCookie bool          `json:"insecure_cookie"` // true only for plain-HTTP local tests
	// NativeIdemStore bounds the native idempotency store (native_idem.go).
	NativeIdemStore nativeIdemConfig `json:"native_idempotency_store,omitempty"`
	// MaxExecSeconds is the longest exec the broker accepts (default 14,400).
	// Keep it at or below the hotels' CATHEDRAL_SANDBOX_EXEC_TIMEOUT_MAX.
	MaxExecSeconds int `json:"max_exec_seconds"`
	// MaxQueueWaitSeconds: a create that waits longer than this for a create
	// slot at its hotel moves to another eligible hotel (default 10; -1: never).
	MaxQueueWaitSeconds float64 `json:"max_queue_wait_seconds"`
	// CreateBudgetSeconds: with a guest's honest_refusals on, the most time
	// one create that sets create_timeout_seconds may wait before a send, and
	// keep trying hotels, across all the hotels it tries (refusal.go,
	// AB#1184). A call already sent is never cut by it. 0 or absent: 120. A
	// restart applies a change.
	CreateBudgetSeconds float64 `json:"create_budget_seconds,omitempty"`
	// UncertainCreateHoldSeconds: how long a metered guest's create attempt
	// whose answer was lost, and whose reap found no room, still counts
	// against its cap (allowance.go). 0 or absent: the create timeout to a
	// hotel (hotelCreateTimeout, 720); less is refused.
	UncertainCreateHoldSeconds int `json:"uncertain_create_hold_seconds,omitempty"`
	// MemFullPct: a hotel whose host memory use is at or above this percent
	// takes no new rooms (default 90; -1: no memory limit). Slots come from an
	// install-time sizing with memory overcommit, so they cannot see rooms
	// that use their full memory limit.
	MemFullPct float64 `json:"mem_full_pct"`
	// PrewarmCatalog (default off): when a hotel comes up, pull the live
	// catalog images on it, and prefer hotels that hold a create's image.
	// The scratch disk of a sealed hotel is wiped every boot (AB#532).
	PrewarmCatalog bool `json:"prewarm_catalog"`
	// PrewarmCatalogHotels narrows prewarm_catalog to these hotel ids, for a
	// one-hotel canary. Empty: every hotel. Each id must be a hotel in hotels
	// (the config file), and the list needs prewarm_catalog on. Unlike
	// terminal_hotels, an id that is not known yet is refused: a typo would
	// leave the canary cold and its measurement would say nothing.
	PrewarmCatalogHotels []string `json:"prewarm_catalog_hotels,omitempty"`
	// PreferGuestWarm (default on): prefer a hotel where the create's guest
	// prefetched the create's image (POST /v1/images/prefetch or a compat
	// import) since the hotel last came up. false: guest prefetches pull
	// but never steer creates (AB#859).
	PreferGuestWarm *bool `json:"prefer_guest_warm,omitempty"`
	// OperatorKeySHA256 is the SHA-256 of the operator key. It allows hotel
	// join, change and leave at runtime (hotels.go). Empty: no operator routes.
	OperatorKeySHA256 string `json:"operator_key_sha256"`
	// MinerEnrollKeySHA256 permits only verified miner joins, miner reads,
	// drain=true, and empty miner leaves through the hotel admin routes.
	MinerEnrollKeySHA256 string `json:"miner_enroll_key_sha256,omitempty"`
	// OperatorReadKeySHA256 is the SHA-256 of a read-only operator key. It
	// allows only GET /v1/broker/capacity with the operator view (every
	// hotel). It cannot join, change or leave hotels or touch guests. The
	// admin fleet feed uses it, so a leaked feed key cannot change the fleet.
	OperatorReadKeySHA256 string `json:"operator_read_key_sha256,omitempty"`
	// MeterKeySHA256 is the SHA-256 of the meter key (AB#890, meter.go). It
	// allows only GET /v1/broker/guests/{id}/rooms and POST
	// /v1/broker/guests/{id}/freeze-all: an external meter reads one guest's
	// rooms and freezes them when that guest's account runs out. Empty: both
	// routes answer 404.
	MeterKeySHA256 string `json:"meter_key_sha256,omitempty"`
	// RoomTokenKeyID and RoomTokenSecretFile: the console room token (spec 2d G7,
	// room_token.go). The kid the API signs with, and a file (mode 600 or 640) holding
	// the raw shared HMAC secret, the API's SESSION_GRANT_ROOM_TOKEN_SECRET: the
	// verifier recomputes the HMAC, so it needs the secret, never a hash, and the
	// secret stays out of this file. Both or neither; neither: no room token verifies.
	RoomTokenKeyID      string `json:"room_token_key_id,omitempty"`
	RoomTokenSecretFile string `json:"room_token_secret_file,omitempty"`
	// RoomTokenEnabled lets a room token stand in for its room's guest key on that
	// room's command routes (room_token_route.go). Off by default; on needs the
	// key id and secret file above.
	RoomTokenEnabled bool `json:"room_token_enabled,omitempty"`
	// ViewerGrantsEnabled turns on Ed25519 viewer stream-grant verification,
	// optional X-Cathedral-Viewer-Grant-ID tracking in proxyGuestPortWS, and
	// POST /v1/broker/viewer-grants/revoke (viewer_grants.go). Off by default.
	// A change needs a restart.
	ViewerGrantsEnabled bool `json:"viewer_grants_enabled,omitempty"`
	// ViewerGrantPublicKeys maps kid -> 32-byte Ed25519 public key (hex or
	// base64) used to verify viewer stream grants (viewer_grants.go). Supports
	// key rotation by holding multiple kids. Required when
	// viewer_grants_enabled is true. A change needs a restart.
	ViewerGrantPublicKeys map[string]string `json:"viewer_grant_public_keys,omitempty"`
	// ViewerGrantProxyGuests optionally narrows which authenticated configured
	// guests (e.g. the Polaris API proxy guest) may supply bare
	// X-Cathedral-Viewer-Grant-ID without a signed X-Cathedral-Viewer-Grant-Token
	// (viewer_grants.go). Empty: any authenticated non-self-serve, non-dedicated
	// configured guest. A change needs a restart.
	ViewerGrantProxyGuests []string `json:"viewer_grant_proxy_guests,omitempty"`
	// MinerHotkeyCaps is the operator-approved maximum number of joined hotels
	// per miner hotkey. Miner joins without an entry are refused.
	MinerHotkeyCaps map[string]int `json:"miner_hotkey_caps,omitempty"`
	// MinerMaxHotels is the operator-approved maximum across all miner hotkeys.
	// Zero refuses miner joins; pending and draining hotels count.
	MinerMaxHotels int `json:"miner_max_hotels,omitempty"`
	// MinerProbationSeconds: a joined miner hotel takes test traffic only
	// for this long (observed time) and graduates to the shared pool at
	// MinerProbationMinUptimePct verified uptime (probation.go). 0: off.
	MinerProbationSeconds      float64 `json:"miner_probation_seconds,omitempty"`
	MinerProbationMinUptimePct float64 `json:"miner_probation_min_uptime_pct,omitempty"`
	// Room caps on miner hotels (placement.go, AB#335). Both are off at 0.
	// MinerMaxRoomsPerHotkey caps the rooms of one miner hotkey across all
	// its hotels. MinerPoolShare (0 < x < 1) caps the rooms on miner hotels
	// in the shared sealed pool at that share of the pool when it is full.
	MinerMaxRoomsPerHotkey int     `json:"miner_max_rooms_per_hotkey,omitempty"`
	MinerPoolShare         float64 `json:"miner_pool_share,omitempty"`
	// MinerMinCommitment is the floor a miner join's commitment must meet
	// (commitment.go). Nil or zero: a commitment is optional.
	MinerMinCommitment *capacityCommitment `json:"miner_min_commitment,omitempty"`
	// Admission of sealed hotels (admission.go). The top-level
	// SealedAdmission loads only as absent or "on": the gate cannot be
	// turned off for every hotel or for joined hotels. The ops escape is
	// "sealed_admission": "off" on one operator hotel's entry.
	SealedAdmission    string   `json:"sealed_admission,omitempty"`
	SealedMeasurements []string `json:"sealed_measurements,omitempty"` // a gated hotel's measurement must be one of these; empty refuses every gated hotel
	SealedHostData     []string `json:"sealed_host_data,omitempty"`    // non-empty: its HOST_DATA must be one of these
	// SignedMeasurementsURL + SignedMeasurementsAdmission (dedicated customer Q3): when
	// admission is true and URL is set, prefer Cathedral's published sealed
	// hotels list for measurement membership; fall back to sealed_measurements
	// if the list cannot be loaded.
	SignedMeasurementsURL       string                          `json:"signed_measurements_url,omitempty"`
	SignedMeasurementsAdmission bool                            `json:"signed_measurements_admission,omitempty"`
	SignedMeasurementsPins      map[string]signedMeasurementPin `json:"signed_measurements_pins,omitempty"` // key_id -> pin; empty uses sealed-hotels-local-1 default
	// SignedMeasurementsRefuseV1 refuses a cathedral_sealed_hotels_v1 list.
	// Off until the v2 cutover is complete (Wave 3A); v2 is always read.
	SignedMeasurementsRefuseV1 bool `json:"signed_measurements_refuse_v1,omitempty"`
	// Strict admission (strict_admission.go, found by Bolt): "off" (the
	// default, also false), "warn" (log what it would refuse) or "enforce"
	// (also true). MinTCB: per-generation TCB floor ("genoa", "turin"), every
	// component named. SignedMeasurementsMaxAgeSeconds: the signed list's
	// maximum age (default 86400). All three change with a reload.
	StrictSignedMeasurements        strictMode                `json:"strict_signed_measurements,omitempty"`
	MinTCB                          map[string]map[string]int `json:"min_tcb,omitempty"`
	SignedMeasurementsMaxAgeSeconds float64                   `json:"signed_measurements_max_age_seconds,omitempty"`
	// EscapeFreshMeasurements lists the launch measurements of guest kits
	// that enforce the AB#683 fresh guest guarantees (room-kit with #671,
	// #672 and #676). Each must also be in sealed_measurements. Only a hotel
	// attested with one of these is a fresh slot (fresh_guest.go). Empty, the
	// default: no fresh guest capability is advertised and no fresh create is
	// sent. A change needs a restart.
	EscapeFreshMeasurements []string `json:"escape_fresh_measurements,omitempty"`
	// An optional Genoa SNP firmware component floor. Zero leaves it unset
	// until patched hosts are available. It does not prove the OEM PI fix.
	MinGenoaSNPSPL int `json:"min_genoa_snp_spl,omitempty"`
	// An optional Genoa microcode component floor (AB#809). AMD-SB-3061 is
	// fixed by microcode, not SNP firmware, so the SNP floor cannot see it.
	// Zero leaves it unset.
	MinGenoaMicrocodeSPL int     `json:"min_genoa_microcode_spl,omitempty"`
	AttestTTLSeconds     float64 `json:"attest_ttl_seconds,omitempty"`   // a pass is good this long (default 600)
	AttestEverySeconds   float64 `json:"attest_every_seconds,omitempty"` // check a passed hotel again this often (default 60)
	// MinerFreshAttestSeconds (AB#947): a miner hotel takes a new room only
	// with a fresh report younger than this (fresh_attest.go). Default 30,
	// 5 to 300.
	MinerFreshAttestSeconds float64 `json:"miner_fresh_attest_seconds,omitempty"`
	// RequireSealedGuestTLS (AB#378): every sealed hotel is reached only over
	// its attested guest TLS key. A sealed config hotel must set "guest_tls":
	// true, and a sealed join must pass the keyless HTTPS bootstrap. Off by
	// default until every sealed hotel runs a guest that installs its key.
	RequireSealedGuestTLS bool `json:"require_sealed_guest_tls,omitempty"`
	// AMDVerifier runs room-kit/verify_receipts.py on a sealed hotel's
	// attestation to check the AMD chain (amd_chain.go). Required for miner hotels.
	AMDVerifier *amdVerifierConfig `json:"amd_verifier,omitempty"`
	// EscapeNonceAllowPlaintext is a leftover key. Live configs still set
	// it to false. The loader accepts false and logs that it is ignored;
	// true is refused so a leftover "on" cannot start a broker. The nonce
	// is never sent in the clear.
	EscapeNonceAllowPlaintext *bool `json:"escape_nonce_allow_plaintext,omitempty"`
	// TerminalHotels names the operator hotels whose room kit runs a terminal
	// line through the runtime's exec, in the room (B154, hotel API b1739d0).
	// Room terminal routes reach only these hotels. Empty: no hotel. A miner
	// hotel never gets them, listed or not (terminalsRefused).
	TerminalHotels []string `json:"terminal_hotels,omitempty"`
	// ACMEDNS turns on the DNS-01 challenge service for Preview URL
	// certificates (acme_dns.go, AB#423). Absent: off.
	ACMEDNS *acmeDNSConfig `json:"acme_dns,omitempty"`
	// Alerts: where the missed heartbeat and customer drop alerts go
	// (alerts.go). Absent: log lines only.
	Alerts *alertsConfig `json:"alerts,omitempty"`
	// AutopilotAlarms: capacity floor and silent hotel alarms
	// (autopilot_alarms.go, AB#1183). Absent: off. A reload applies it.
	AutopilotAlarms *autopilotAlarmsConfig `json:"autopilot_alarms,omitempty"`
	// AutopilotRemediate: safe closed-loop refill resume + per-hotel pause
	// (autopilot_remediate.go). Absent: off. Never drains or deletes rooms.
	AutopilotRemediate *autopilotRemediateConfig `json:"autopilot_remediate,omitempty"`
	// UsageMeterEverySeconds: a running room gets a usage reading this
	// often while hotel lists show it (usage_meter.go). 0: 60. The meter
	// needs state_dir; without one it is off.
	UsageMeterEverySeconds int `json:"usage_meter_every_seconds,omitempty"`
	// UsageMeterMinSecond: a billable run's ended reading rounds its seconds
	// up to the next whole second, at least 1 (usage_meter.go). Off (the
	// default): seconds are truncated, so a room used and deleted within one
	// observed second records 0. Turning it on changes what customers pay:
	// a pricing decision for a person.
	UsageMeterMinSecond bool `json:"usage_meter_min_second,omitempty"`
	// ReadyRooms turns on the ready-room pool (pool.go, AB#894). Absent: off.
	// ReadyRoomsUnsealedForTests: the Mac rig's level-1 fronts only
	// (pool_settings.go); refused unless everything is on 127.0.0.1.
	ReadyRooms                 *readyRoomsConfig `json:"ready_rooms,omitempty"`
	ReadyRoomsUnsealedForTests bool              `json:"ready_rooms_unsealed_for_tests,omitempty"`
	// SelfServe turns on self-serve metered guests (self_serve.go, AB#894):
	// the API registers a key hash per account at runtime. Absent: off.
	SelfServe *selfServeConfig `json:"self_serve,omitempty"`
	// VMsEnabled turns on the operator VM routes /v1/broker/vms (vms.go,
	// AB#991). Off (the default): every one of them answers 404 like an
	// unknown route. Needs state_dir, operator_key_sha256 and vm_hosts. A
	// change to it or to vm_hosts needs a restart.
	VMsEnabled bool           `json:"vms_enabled,omitempty"`
	VMHosts    []vmHostConfig `json:"vm_hosts,omitempty"`
	// Hippius turns on the VM storage fallback's machinery (vm_storage.go,
	// storage spec r5 1.2): the state files, the storage loop and
	// /v1/broker/storage. Absent: none of it. Present, the fallback itself
	// stays off until an operator turns the switch on (POST
	// /v1/broker/storage/fallback). Needs vms_enabled. Restart only.
	Hippius *hippiusConfig `json:"hippius,omitempty"`
	// HostProbeSeconds: read every VM host's ledger (vm-ctl.sh capacity) this
	// often and show it in the operator capacity view (host_probe.go). 0 (the
	// default) is off; else 10 to 3600. Needs vms_enabled. Read only: no
	// admission or placement reads it.
	HostProbeSeconds int `json:"host_probe_seconds,omitempty"`
	// VMCapsFromLedger: a VM host's memory cap for placing and starting VMs
	// is the smaller of its max_mem_gib and its own ledger's VM share
	// (vm_share.mem_gib, host_probe.go) while that read is fresh; a stale or
	// missing read keeps max_mem_gib (vm_caps.go, sweeper spec PR 11). Off by
	// default. Needs host_probe_seconds. A change needs a restart.
	VMCapsFromLedger bool `json:"vm_caps_from_ledger,omitempty"`
	// HostRoomGuard: a hotel on a VM host that is over at full touch takes
	// no new room while the host's usable memory is under max(16 GiB, 10 min
	// at its fall rate) (host_guard.go, sweeper spec 3.2). Off by default.
	// Needs host_probe_seconds. A stale reading never blocks.
	HostRoomGuard bool `json:"host_room_guard,omitempty"`
	// PlacementPack: new rooms go first to hotels whose SNP guest has already
	// touched its memory, on hosts that are not at risk, then to the fullest
	// hotel (placement_pack.go, sweeper spec PR 8). Off by default. Tier A
	// needs host_probe_seconds and the host watch. A change needs a restart.
	PlacementPack bool `json:"placement_pack,omitempty"`
	// PlacementMemStrategy: how the hotels with mem_limit_reserve_gib that
	// can take a room share their picks (placement_bestfit.go, AB#1185).
	// "most_free" (the default, also when absent): the one with the most
	// memory left, so no guest runs hot. "best_fit": the one with the least
	// left after the room, so big rooms still find space. "spread": the
	// weighted spread, as before. Hotels without the limit rule keep their
	// share. A config reload changes it.
	PlacementMemStrategy string `json:"placement_mem_strategy,omitempty"`
	// PlacementWeightMode: "slots" (default, also when absent) weights picks by
	// raw free slot count and picks ready rooms from the largest shelf.
	// "free_share" weights both creates and ready-room claims by live free
	// memory/disk/slot share and lowers lent hotels by PlacementLentWeight
	// (placement_fair_share.go). Reloadable.
	PlacementWeightMode string   `json:"placement_weight_mode,omitempty"`
	PlacementLentWeight *float64 `json:"placement_lent_weight,omitempty"`
	// SnapshotHold: how a create from a snapshot waits for a room on its one
	// hotel, and the rooms other creates leave for it (snapshot_hold.go).
	// Absent: the defaults there.
	SnapshotHold *snapshotHoldConfig `json:"snapshot_hold,omitempty"`
	// CreateHold: how a non-fork create waits when no matching hotel has a
	// free room (create_hold.go). Absent: default ON (120 s, 64 global, 16 per
	// guest); wait_seconds 0 turns it off. Reloadable.
	CreateHold *createHoldConfig `json:"create_hold,omitempty"`
	// VMPool is the premade VM pool (vm_pool_state.go, vm_pool_keeper.go, AB
	// 1033, VM GA spec r6 2.1): per entry, the keeper keeps count running pool
	// VMs of one shape on one host, waiting for a claim. Empty (the default): no
	// keeper runs and nothing changes. count 0 retires that entry's pool VMs.
	// Needs vms_enabled and vm_pool_front. With vm_reservation_journal on, pool
	// VMs write no journal line and are exempt from its birth checks
	// (vm_pool_journal.go). A change needs a restart.
	VMPool []vmPoolTarget `json:"vm_pool,omitempty"`
	// VMPoolFront is the id of the hotel whose front makes the pool's slot keys
	// (POST /room/vm-slot-key; ROOM_VM_SIGNER on there).
	VMPoolFront string `json:"vm_pool_front,omitempty"`
	// VMPoolClaims turns on POST /v1/broker/vms/claim (vm_pool_claim.go, piece
	// 15a). Off (the default): the route does not exist and no claim code runs.
	// Needs vm_pool; refused while vm_reservation_journal is on (piece 15c).
	// A change needs a restart. Keep it off until every item of
	// the activation gate in README.md ("Claim") holds: 15a alone is not a usable claim.
	VMPoolClaims bool `json:"vm_pool_claims,omitempty"`
	// VMPoolEvict lets a cold create with a request id that finds no room
	// evict ready pool VMs (vm_pool_evict.go, piece 15b): their room is held
	// for that create in vm-pool-state.json until its own record holds it.
	// Off (the default): no hold is read, counted or written, and holds read
	// at start are dropped. Needs vm_pool. A change needs a restart.
	VMPoolEvict bool `json:"vm_pool_evict,omitempty"`
	// VMPoolClaimBirth makes a claim write the customer's reservation journal
	// birth, source "claim", after the claim line and before vms.json names the
	// customer (vm_pool_claim.go, piece 15c). Off (the default): no claim writes
	// a journal line. Needs vm_pool_claims and vm_reservation_journal; with the
	// journal on, vm_pool_claims needs it. Keep it off until the API accepts
	// source "claim" in production (API PR 2417). A change needs a restart.
	VMPoolClaimBirth bool `json:"vm_pool_claim_birth,omitempty"`
	// VMPoolBundleCheck (r6 rule R6, vm_pool_bundles.go): a claim hands over only
	// a pool VM whose host-reported bundle id is in the allowed set. Off (the
	// default): the pick is as before and no bundle is recorded. Needs
	// vm_pool_claims. A change needs a restart.
	VMPoolBundleCheck bool `json:"vm_pool_bundle_check,omitempty"`
	// VMPoolBundles is the allowed set's stand-in source until the signed list
	// carries VM bundles: bundle ids, 64 lowercase hex. Read only with
	// vm_pool_bundle_check. Empty or malformed with the check on: every claim
	// answers pool_empty (create still works). A change needs a restart.
	VMPoolBundles []string `json:"vm_pool_bundles,omitempty"`
	// VMPoolBundlesFile is the signed VM bundle list (vm_pool_bundles_signed.go,
	// schema cathedral_vm_bundles_v1): a local file path, verified against the
	// signed_measurements_pins keys on every claim. Set: it is the allowed set's
	// only source and vm_pool_bundles is not read. Missing, expired, badly signed
	// or empty: every claim answers pool_empty (create still works). Read only
	// with vm_pool_bundle_check. A change needs a restart; a new file does not.
	VMPoolBundlesFile string `json:"vm_pool_bundles_file,omitempty"`
	// VMReservationJournal makes VM create and delete write reservation
	// events to state_dir/vm-reservation-events.jsonl (vm_reservations.go).
	// Off (the default): the journal is never opened and nothing changes.
	// Needs vms_enabled. Off by default: enable only after Spock ops (PR 3a/3b
	// recovery is in broker/vm_reservations_recovery.go and
	// vm_reservations_startup.go).
	VMReservationJournal bool `json:"vm_reservation_journal,omitempty"`
	// VMReservationOpenAttest runs the §2.2 host pass that journals
	// open_attest and open_skip (vm_reservations_open_attest.go). Off (the
	// default): no pass and no v2 attest lines. Needs vm_reservation_journal
	// and vm_reservation_open_attest_reader_release (the polaris reader build
	// that stores these kinds).
	VMReservationOpenAttest bool `json:"vm_reservation_open_attest,omitempty"`
	// VMReservationOpenAttestReaderRelease names the reader release that
	// understands open_attest and open_skip. Required when open attest is on;
	// check-config and broker start refuse an empty value.
	VMReservationOpenAttestReaderRelease string `json:"vm_reservation_open_attest_reader_release,omitempty"`
	// SettingsStore turns on GET+PATCH /v1/broker/settings (settings_store.go):
	// file/stored/running/computed auto-slots views, and durable PATCH of
	// auto_slots + mem_limit_reserve_gib into state_dir/settings.json. Off by default.
	// Restart only for the switch itself; PATCH rows reload with the broker.
	SettingsStore bool `json:"settings_store,omitempty"`
}

func (b *broker) maxExec() int {
	if b.cfg.MaxExecSeconds > 0 {
		return b.cfg.MaxExecSeconds
	}
	return defaultMaxExecSeconds
}

// Room states. One byte each, so the live view can send a grid as a string.
const (
	stFree     = '.'
	stCreating = 'c'
	stRunning  = 'r'
	stDeleting = 'd'
	stFailed   = 'f'
	stOther    = 'o' // a room of another guest (live view only)
)

const guestLabel = "broker_guest"

type room struct {
	id       string // broker id: <hotel>.<hotel room id>
	uuid     string // id shown to the Cathedral clients (compat.go)
	hid      string // hotel room id
	h        *hotel
	guest    string
	state    byte
	slot     int // index in the hotel grid, -1 if not drawn
	since    time.Time
	vanished time.Time
	diskGiB  int // resources.disk_gib; 0: unknown, the hotel default (disk.go)
	memGiB   int // resources.memory_gib; 0: unknown, the hotel default (mem_limits.go)
	// deleteSent: the guest asked for the delete. A room marked deleting by
	// the sync loop alone may be listed again (a late list) and come back.
	deleteSent bool
	// End record inputs (ended.go, AB#864). born: when the broker first had
	// the room. reaped: a refused or cancelled create the guest never had.
	// labels, expiresAt, hotelDeath (a listed dead container's end_reason)
	// and hotelEnd (the hotel's "ended" entry) come from the hotel list;
	// hotelRestarted: the room went with a hotel API restart.
	born           time.Time
	reaped         bool
	labels         map[string]string
	expiresRaw     string
	expiresAt      time.Time
	hotelDeath     string
	hotelEnd       string
	hotelRestarted bool
	// listedState is the room's state in the hotel's last room list
	// ("running", "failed", ...); "" until listed, or from a hotel that sends
	// none. A ready pool room listed as anything but running is not handed
	// out (pool.go liveReadyLocked, spec 2a bug 2).
	listedState string
	// mapping: a claimed ready room's customer run (claims_state.go); nil
	// for every other room, which then takes exactly the paths it always did.
	mapping *roomMapping
	// periodRun: the run of a time a once-claimed room is the pool's again
	// (claims_state.go, poolPeriodLocked); "" for every other room.
	periodRun string
	// revoke: a claimed room's delete (claims_revoke.go); nil until then and
	// for every room without a mapping.
	revoke *roomRevoke
	// bill: a claimed room's billing deadline (claims_deadline.go); nil for
	// every room without a mapping.
	bill *claimBilling
}

type latencies struct{ hotel, queue, overhead []float64 }

type hotel struct {
	cfg       hotelConfig
	key       string
	client    *http.Client
	ctl       *http.Client // sync loop and hotel documents
	tlsPinErr error        // non-nil: guest TLS calls must not send the hotel key
	// guestPin is the verified guest TLS SPKI (miner_tls.go); nil: none yet.
	// Read on every TLS handshake, so atomic.
	guestPin atomic.Pointer[[sha256.Size]byte]
	cfgMu    sync.RWMutex // guards cfg.Labels, cfg.Drain, cfg.DrainNotice, cfg.ReservedFor, cfg.ReservationGeneration, cfg.ReservationRef, cfg.PinOnly, cfg.CustomGuestHold, cfg.LentFrom and cfg.LentReportID, which PATCH changes while creates read them
	sem      chan struct{}
	conns    *connGate // data connection slots (hotelconns.go)

	// Guarded by broker.mu.
	slots    int
	grid     []*room
	rooms    map[string]*room // by hotel room id
	queued   int
	creating int
	// forkLine: the forks waiting for a room here, first come first
	// served; forkSeen: when a fork last came for this hotel (snapshot_hold.go).
	forkLine     []*forkTicket
	forkSeen     time.Time
	claims       int // prefetch, workspace create and prewarm calls selected here and not ended (pin_only.go)
	diskPending  int // extra disk GiB of the creates in queued and creating (disk.go)
	bigPending   int // whole disk GiB of the creates above bigRoomDiskGiB in queued and creating (disk.go)
	declPending  int // declared disk GiB of the other creates queued and creating, for disk_declared_admit (disk.go)
	memPending   int // memory GiB of the creates in queued and creating (quota_mem.go)
	backoffUntil time.Time
	restReason   string          // the refusal reason of the create that started the rest (refusal.go)
	secretCalls  int             // secret calls admitted here and not ended (custom_guest_hold.go)
	secretClosed string          // the launch whose kit_down PATCH closed secret admission here; memory only
	ok           bool            // health answered within okWindow, or room calls did (see syncHotel)
	warm         map[string]bool // catalog images pulled since the hotel last came up (prewarm.go)
	warmGen      int             // bumped when the hotel goes down, so a stale prewarm marks nothing
	pullsOwed    bool            // came up before its hotel key install: syncHotel starts the come-up pulls once it lands (AB#896)
	prewarmFull  map[string]bool // catalog images whose pull was skipped for a full scratch, logged once (prewarm.go)
	healthLate   bool            // ok only because room calls answer; health is late
	lastOK       time.Time       // last good /room/health answer
	downSince    time.Time       // when ok last went false; zero while ok
	lastAnswer   atomic.Int64    // unix ns of the last eligible room reply (status < 500, excluding 401/403)
	healthMs     float64         // duration of the last /room/health call
	pinCheckedAt time.Time       // last keyless guest TLS check (syncGuestPin)
	pinErr       string          // why the last guest TLS check failed; "" after a pin
	pinChip      string          // CHIP_ID of the pinned guest TLS key's binding; a re-pin must match it
	keyInst      keyInstall      // hotel key install into the guest (hotel_key_install.go)
	// installer signs hotel key installs (hotel_key_install_signing_key_file);
	// nil: none. Set at config load only, never on a joined hotel.
	installer ed25519.PrivateKey
	// healthRuntime: the room runtime the hotel last reported in /room/health
	// ("runsc"...), or "" when it reported none. Atomic because isolationDoc
	// reads it with or without b.mu held.
	healthRuntime atomic.Value // string
	// healthIsolated: the same answer's kernel_isolation probe passed (a
	// throwaway guest under the hotel's default runtime ran under gVisor).
	// isolationDoc needs it before a known runtime replaces an old guest's
	// generic "docker" label.
	healthIsolated atomic.Bool
	// poolStart: pool_start of the last good /room/health (spec 2a): the
	// hotel takes a pool create with a start and its ready probe. 0: absent,
	// so the pool sends it no start key's create.
	poolStart atomic.Int32
	// guestPortWS: the guest_port_ws version of the last good /room/health.
	// 0 is unsupported: absent, unknown, or a hotel not yet heard from, so the
	// port WebSocket route fails closed (guest_port_ws.go).
	guestPortWS     atomic.Int32
	kernelIsolation *bool // kernel_isolation of the last good /room/health; nil when absent
	listOK          bool  // last room list answered
	// listAnswered: the last answered room list, or, before any since start,
	// the first list asked; listFails: failed lists since. listSilent: none
	// answered for listSilentAfter over listSilentFails lists, so the hotel
	// takes no new room (list_silence.go).
	listAnswered    time.Time
	listFails       int
	listSilent      bool
	apiStartedAt    string // the hotel API's start time from its list (AB#864); "": not sent
	lastErr         string
	caps            map[string]any // capability probe results (probe.go)
	cpuPct          float64
	memPct          float64
	memGiB          float64
	imageStore      *imageStoreView // image store of the last good health (guest_images.go); nil: none yet
	roomDataPct     *float64        // live.room_data_used_pct of the last good health; nil: no reading (disk.go)
	diskTiers       diskTierState   // disk tier alert state (disk_tiers.go); guarded by b.mu
	load1           float64
	containers      int
	apiRunning      int
	apiDeleting     int
	removingDiskGiB int             // usage.removing_disk_gib: disk of killed rooms not yet removed (AB#863, disk.go); 0 from an old hotel
	resources       json.RawMessage // "resources" of the last good health (hotel_resources.go, AB#1186); nil: none
	resourcesAt     time.Time       // when resources was last refreshed from health (auto_slots.go)
	deletes         *hotelDeletes   // open deletes of the last good quota (hotel_resources.go); nil: none yet
	autoSlots       autoSlotLimit   // last computed auto slot ceiling (auto_slots.go)
	created         int
	failed          int
	rejected        int
	lat             latencies
	createEWMA      float64    // seconds, moving average of the hotel create call (placement.go)
	moved           int        // creates that left this hotel's queue for another hotel
	runtime         bool       // joined at runtime (hotels.go), not from the config file
	adm             admission  // attestation gate of a joined sealed hotel (admission.go)
	freshAtt        freshProof // fresh attestation of a miner hotel before new rooms (fresh_attest.go)
	prob            probation  // miner probation (probation.go)
	probationOn     atomic.Bool
	delivery        delivery // delivered capacity against the commitment (commitment.go)
	// roomsUnchecked: loaded at start and no room list has answered since. A
	// reserved hotel takes no rooms until one has passed the fail-closed
	// check (lend.go). baselineTry: last REPORT_ID fetch for an unknown
	// lend baseline (lend.go).
	roomsUnchecked bool
	baselineTry    time.Time
	leaving        bool               // a leave passed its empty check; no new rooms (hotels.go)
	stop           context.CancelFunc // stops the sync loop when the hotel leaves
	syncDone       chan struct{}      // closed when the sync loop has returned: its last step is stored
	alerts         hotelAlerts        // missed heartbeat and drop alerts sent (alerts.go)
	// unreaped: create requests (by batch id) whose rooms on this hotel were
	// not confirmed removed after the hotel failed the create. The sync loop
	// keeps those rooms out of the guest's rooms and retries their removal
	// until a list shows none left (AB#338).
	unreaped map[string]*unreapedBatch
	// lostPending: creates sent here whose outcome is unknown (the reply was
	// lost or the hotel failed after starting the room) and whose cleanup has
	// not ended. Counted in the hold that ends h.creating, so the hotel is
	// never seen empty in between (pin_only.go occupancyKnown). Guarded by
	// broker.mu.
	lostPending int
	// quotaMem: the memory of the hotel's last good /v1/quota read; memSent:
	// the creates answered since (quota_mem.go). Guarded by broker.mu.
	quotaMem quotaMemRead
	memSent  []memSend
	// lostCreateUntil: until when a create sent here with no usable answer may
	// still start a room (UnixNano; lend.go noteLostCreate).
	lostCreateUntil atomic.Int64
	// guardedLost: of those, the attempts that were guarded (pin_only, held or
	// quarantined) when sent. They keep the hotel guarded until reapOrphans
	// installs the record, in the same b.mu hold (pin_only.go).
	guardedLost int
	// quarantineUntil (unix ns): a pin_only hotel with a lost create is closed
	// to every unmarked placement until the create deadline, even after the
	// flag is cleared (pin_only.go quarantined). Atomic: selects reads it
	// without b.mu.
	quarantineUntil atomic.Int64
	// Guarded by broker.mu. guestWarm: per guest, the images that guest
	// prefetched here since the hotel last came up. guestWant: per guest,
	// the refs to pull again when the hotel comes back (prefetched without a
	// login, prewarm.go; on a refill_images hotel also the images of the
	// rooms creates started, refill.go). AB#859.
	guestWarm map[string]map[string]bool
	guestWant map[string]map[string]time.Time
	// guestPinned: per guest, the refs this hotel pinned for it, so the replay
	// after a reboot pins them again (AB#860). Guarded by broker.mu.
	guestPinned map[string]map[string]bool
	// createPulls: image pulls of creates, outside the create slots (create_pull.go).
	createPulls createPulls
	// fileDrain: this config file hotel's drain in the last file applied
	// (drains.go). Guarded by broker.mu.
	fileDrain bool
	// fileMaxSlots: this config file hotel's max_slots in the last file
	// applied (max_slots.go). Guarded by broker.mu.
	fileMaxSlots int
	// fileAutoSlots and fileMemLimitReserveGiB: last config file baseline
	// before settings.json overrides (settings_store.go). Guarded by broker.mu.
	fileAutoSlots          *autoSlotsConfig
	fileMemLimitReserveGiB *float64
	// fileReservedFor: this config file hotel's reserved_for in the last
	// file applied (reservations.go). Guarded by broker.mu.
	fileReservedFor string
}

// unreapedBatch is one create request's leftover rooms on a hotel.
type unreapedBatch struct {
	guest string
	keep  map[string]bool // room ids the request did receive: never reaped
	busy  bool            // a removal pass is running
	// holdUntil: a metered guest's lost create whose reap found no room; the
	// record stays, unlisted, until then (allowance.go settleUncertain).
	holdUntil time.Time
	// unsettled: reapOrphans recorded the request before settleUncertain
	// counted its lost attempts, which still count in uncertain until then
	// (allowance.go unresolvedLocked).
	unsettled bool
	// lostHold: kept only because an empty cleanup list proves nothing before
	// holdUntil (reapOrphans, pin_only.go). A metered request whose attempts
	// all got a room listed and removed is settled and drops it.
	lostHold bool
}

// recordedLeftover reports whether listed room id, with these labels, is a
// room a failed or cancelled create left behind: its batch is a recorded
// unreaped request of the same guest that did not keep it. Such a room is
// never the guest's room. Caller holds b.mu.
func (h *hotel) recordedLeftover(id string, labels map[string]string) bool {
	ub := h.unreaped[labels[batchLabel]]
	return ub != nil && ub.guest == labels[guestLabel] && !ub.keep[id]
}

type guestState struct {
	cfg      guestConfig
	created  int
	failed   int
	rejected int // 429 sent to the guest
	queued   int
	recent   []time.Time // create times in the last 60 s
	limits   guestLimits // from the config; an operator can change them at runtime (guests.go)
	pending  int         // rooms admitted and not yet placed or failed
	admits   []time.Time // admitted rooms in the last 60 s, for max_creates_per_minute
	// selfServe: a self-serve guest (self_serve.go), not from the config
	// file. Set when the guest is built; never changes.
	selfServe bool
	// dedicated: the guest of a hotel dedication (dedications.go), not from
	// the config file. Set when the guest is built; never changes.
	dedicated bool
}

type broker struct {
	cfg              config
	loopsCtx         atomic.Pointer[context.Context] // the sync loops' context from main; nil in tests (loopsContext)
	freshReplays     freshReplays                    // AB#683 fresh creates by attempt and launch (escape_fresh_create.go)
	freshEnforcement freshGuestGuarantees            // AB#683 guarantees this broker enforces, set at start from cfg (fresh_guest.go)
	escSlots         map[string]*escapeSlotState     // AB#683 fresh slot launches and destroys by hotel (escape_destroy.go); guarded by mu
	escSaveMu        sync.Mutex                      // serialises escape-slots.json writes and destroy/retire transitions outside b.mu (escape_destroy.go)
	escSlotsDirty    atomic.Bool                     // set when noteEscapeLaunch adds a launch under b.mu; flushed outside b.mu
	escDestroyWait   time.Duration                   // escape-destroy wait for the host's stop; 0: defaultEscapeDestroyWait
	portWSRecheck    time.Duration                   // room re-check period of a live port socket; 0: guestPortWSRecheck
	portWSMaxSession time.Duration                   // session bound of a guest port socket; 0: guestPortWSMaxSession (guest_port_ws.go)
	portWSHandshake  time.Duration                   // the hotel's handshake answer bound for a port socket; 0: terminalWSHandshakeTimeout
	portSocketCap    int                             // live port sockets per guest per hotel; 0: guestPortSocketsPerHotel (guest_port_ws.go)
	portSockets      map[portSocketKey]int           // live port sockets by guest and hotel (guest_port_ws.go); guarded by mu
	terminalWSIdle   time.Duration                   // idle close of a terminal socket; 0: defaultTerminalWSIdle (terminal_ws.go)
	hostProbes       hostProbes                      // the last ledger read of each VM host (host_probe.go)
	roomTokens       roomTokenSecrets                // console room token secrets by kid, read at start (room_token.go)
	viewerGrants     *viewerGrantState               // Ed25519 stream-grant verifier and live-socket revocation registry (viewer_grants.go); nil when off
	mu               sync.Mutex
	hset             atomic.Pointer[hotelSet] // hotels; replaced as a whole when one joins or leaves (hotels.go)
	hotelsMu         sync.Mutex               // serialises joins and leaves
	acmeDNS          acmeDNSState             // DNS-01 challenge records (acme_dns.go)
	hotelsMutationMu sync.Mutex               // keeps runtime mutations and their saves in order (hotels.json and hotel-lends.json)
	stateSaveMu      sync.Mutex               // one client-state save at a time, snapshot through rename (state.go)
	guests           map[string]*guestState
	allow            allowances                // metered guests (allowance.go)
	capsOnDisk       map[string]map[string]any // probe results read from state_dir at start
	probationFileMu  sync.Mutex                // serializes miner-probation.json writes (probation.go)
	probationSavedAt time.Time                 // guarded by mu
	lendsOnDisk      map[string]lendEntry      // lend state of hotels not in the config file now (lend.go); guarded by mu
	byKey            map[string]*guestState    // sha256(key) -> guest
	byUUID           map[string]*room
	compat           *compatState
	answers          *answerPool  // bytes of hotel exec answers being read on the compat routes (AB#752)
	nexec            *nativeExecs // background execs on the native route (nativeexec.go)
	prefetch         prefetchJobs
	refill           refillState // the saved refill lists (refill.go)
	started          time.Time
	alerts           *alerter // missed heartbeat and drop alerts (alerts.go)
	// requireAttestationNoted logs the require_attestation deprecation once
	// per broker, from the config file or a join (admission.go).
	requireAttestationNoted sync.Once

	// Native create Idempotency-Key answers of guests with
	// native_idempotency (native_idem.go); never under compat.mu.
	nidem *nativeIdemStore

	// Durable client state (state.go).
	savedUUIDs map[string]string // broker room id -> client id, from the state file
	dirty      atomic.Bool

	// guestRooms is guest id -> hotel id -> hotel-local room id. It keeps
	// rooms after they leave the hotel list, so a guest can still read their
	// own receipts. Guarded by b.mu.
	guestRooms map[string]map[string]map[string]struct{}

	// tombs is guest id -> recent deletes by label, which also catch creates
	// in flight (inflight.go). Guarded by b.mu.
	tombs map[string][]tombstone

	// minerExits: miner hotels that went down holding customer rooms
	// (miner_exits.go). Guarded by b.mu.
	minerExits []*minerExit

	// ended is guest id -> end records of its rooms (ended.go); endSeq
	// numbers them in write order. Guarded by b.mu.
	ended  map[string]*guestEnded
	endSeq uint64

	// shares is sha256(share token) -> live view share link (live_share.go).
	// In memory only. Guarded by b.mu.
	shares map[string]*liveShare

	// usageMeter writes the usage readings of every room (usage_meter.go). nil:
	// no state_dir, metering is off.
	usageMeter *usageMeter

	// pool is the ready-room pool (pool.go). nil: no ready_rooms config.
	pool *readyRooms

	// readyClaim replaces the claim path (ready_rooms.go) for tests that hand
	// a claim win over directly (PR 5's outcome and recovery tests). nil in
	// production: the claim path is claimReady. Set before serving.
	readyClaim claimFunc
	// claimDeletes counts the front deletes of cancelled claims in flight.
	claimDeletes sync.WaitGroup

	// Live reload (reload.go, AB#946). cfgPath: the config file; fileCfg:
	// the last file applied (start or reload), what a reload compares with.
	// adml and keys: the reloaded admission lists and key index (nil: the
	// start's b.cfg and b.byKey). guestsMu guards b.guests against a reload
	// adding guests while handlers without b.mu read it. admGen: bumped when
	// the admission lists change, so a check that read the old lists is
	// dropped. drains: saved runtime drains of config file hotels (drains.go),
	// guarded by b.mu. reservations: saved reservations of config file
	// hotels (reservations.go, AB#982), guarded by b.mu.
	cfgPath  string
	fileCfg  atomic.Pointer[config]
	adml     atomic.Pointer[admissionLists]
	keys     atomic.Pointer[map[string]*guestState]
	guestsMu sync.RWMutex
	admGen   atomic.Uint64
	drains   map[string]drainRecord
	// maxSlots: saved runtime max_slots of config file hotels (max_slots.go),
	// guarded by b.mu.
	maxSlots map[string]maxSlotsRecord
	// settings: optional settings store (settings_store.go).
	settings *settingsStore
	// holdPressure / holdGraceUntil: last wait pressure and post-restart grace
	// (hold_persist.go). Guarded by b.mu for pressure; graceUntil read unlocked.
	holdPressure      holdPressureRecord
	holdGraceUntil    time.Time
	holdPressureDirty atomic.Bool // saveLoop writes the pressure (hold_persist.go)
	// listSilentSaved: hotels that were listSilent across restart (list_silence_persist.go).
	listSilentSaved  map[string]time.Time
	listSilentSaveMu sync.Mutex // serialises hotel-list-silent.json writes outside b.mu
	// autopilotPaused: hotels where set-and-forget remediate must not act
	// (autopilot_remediate.go). Guarded by b.mu; disk writes serialised by
	// autopilotPauseSaveMu outside b.mu.
	autopilotPaused       map[string]bool
	autopilotPauseCorrupt bool
	autopilotPauseSaveMu  sync.Mutex

	reservations map[string]reservationRecord

	// memStrategy: placement_mem_strategy as a reload set it (nil: the
	// start's b.cfg), placement_bestfit.go.
	memStrategy atomic.Pointer[string]

	// fairShareCfg: placement_weight_mode + placement_lent_weight as a reload
	// set them (nil: the start's b.cfg), placement_fair_share.go.
	fairShareCfg atomic.Pointer[fairShareSettings]

	// snapHold: snapshot_hold as a reload set it (nil: the start's b.cfg),
	// snapshot_hold.go.
	snapHold atomic.Pointer[snapshotHold]

	// createHold: create_hold as a reload set it (nil: the start's b.cfg);
	// createLine / createLineByGuest / roomFreed are guarded by b.mu
	// (create_hold.go).
	createHold        atomic.Pointer[createHold]
	createLine        []*createTicket
	createLineByGuest map[string]int
	roomFreed         chan struct{}

	// strictCfg: strict_signed_measurements, min_tcb and
	// signed_measurements_max_age_seconds as a reload set them (nil: the
	// start's b.cfg), strict_admission.go.
	strictCfg atomic.Pointer[strictSettings]

	// selfServe: the self-serve guests (self_serve.go). nil: no self_serve
	// config.
	selfServe *selfServeState

	// dedications: hotels dedicated to one client each (dedications.go,
	// AB#1180). Always set by loadBroker.
	dedications *dedicationState

	// vms: the customer VMs on vm_hosts (vms.go, AB#991). nil: vms_enabled
	// is off.
	vms *vmStore
}

// A hotel counts as answering while its last good health answer is younger than okWindow.
const okWindow = 15 * time.Second

// byBID finds a room by its broker id. Caller holds b.mu.
func (b *broker) byBID(bid string) *room {
	hotelID, hid, _ := strings.Cut(bid, ".")
	if h := b.hotelByID(hotelID); h != nil {
		return h.rooms[hid]
	}
	return nil
}

// register gives a room its client UUID. Caller holds b.mu.
func (b *broker) register(rm *room) {
	if rm.uuid == "" {
		// After a restart, a room keeps the client id it had (state.go).
		if u := b.savedUUIDs[rm.id]; u != "" && b.byUUID[u] == nil {
			rm.uuid = u
			delete(b.savedUUIDs, rm.id)
		} else {
			rm.uuid = newUUID()
		}
	}
	b.byUUID[rm.uuid] = rm
	b.markDirty()
	if rm.h != nil {
		b.rememberGuestRoom(rm.guest, rm.h.cfg.ID, rm.hid)
	}
}

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func loadBroker(path string) (*broker, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c config
	// An unknown field is a typo, and a typo here fails open: "hotel" for
	// "hotels" gives a dedicated guest every hotel. Refuse the file.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := validateTopConfig(c); err != nil {
		return nil, err
	}
	if err := checkFreshMeasurementsSealed(c); err != nil {
		return nil, err
	}
	roomTokens, err := loadRoomTokenSecrets(c)
	if err != nil {
		return nil, err
	}
	viewerGrantKeys, err := loadViewerGrantKeys(c)
	if err != nil {
		return nil, err
	}
	var viewerGrants *viewerGrantState
	if c.ViewerGrantsEnabled {
		viewerGrants = newViewerGrantState(viewerGrantKeys, nil)
	}
	alerts, err := newAlerter(c.Alerts)
	if err != nil {
		return nil, err
	}
	b := &broker{cfgPath: path, cfg: c, alerts: alerts, guests: map[string]*guestState{}, byKey: map[string]*guestState{}, byUUID: map[string]*room{}, compat: newCompat(), answers: newAnswerPool(), nexec: newNativeExecs(), shares: map[string]*liveShare{}, started: time.Now(), roomTokens: roomTokens, viewerGrants: viewerGrants}
	b.freshEnforcement = freshGuestEnforcementFor(c)
	b.nidem = openNativeIdemStore(c.NativeIdemStore, c.StateDir) // reads its answers in the background
	for _, gc := range c.Guests {
		if gc.EscapeFreshGuest != nil && !b.freshEnforcement.complete() {
			log.Printf("guest %s: escape_fresh_guest configured, but escape_fresh_measurements is empty: no fresh guest kit is known, not advertised (AB#683)", gc.ID)
		}
	}
	var optedIn []string // require_attestation hotels, for one deprecation line
	for _, hc := range c.Hotels {
		h, err := prepareConfigHotel(c, hc)
		if err != nil {
			return nil, err
		}
		if hc.RequireAttestation {
			optedIn = append(optedIn, hc.ID)
		}
		if hc.SealedAdmission == sealedAdmissionOff {
			log.Printf("config: hotel %s: sealed_admission off: the SEV-SNP admission gate is OFF for this hotel (ops escape, AB#596)", hc.ID)
		}
		if h.installer != nil {
			log.Printf("config: hotel %s: broker installs its hotel key into the guest, signer %s", hc.ID, installSignerPublicB64(h.installer))
		}
		if err := b.addHotel(h); err != nil {
			return nil, err
		}
	}
	if len(c.PrewarmCatalogHotels) > 0 && !c.PrewarmCatalog {
		return nil, errors.New("config: prewarm_catalog_hotels needs \"prewarm_catalog\": true (the list only narrows it)")
	}
	for _, id := range c.PrewarmCatalogHotels {
		if b.hotelByID(id) == nil {
			return nil, fmt.Errorf("config: prewarm_catalog_hotels entry %q is not a hotel in hotels", id)
		}
	}
	if len(optedIn) > 0 {
		b.noteRequireAttestation(strings.Join(optedIn, ", "))
	}
	guests, byKey, err := buildGuests(c)
	if err != nil {
		return nil, err
	}
	b.guests, b.byKey = guests, byKey
	if err := c.AMDVerifier.validate(); err != nil {
		return nil, fmt.Errorf("config: amd_verifier: %w", err)
	}
	if err := c.ACMEDNS.validate(); err != nil {
		return nil, fmt.Errorf("config: acme_dns: %w", err)
	}
	for _, h := range b.hotelList() {
		if r := h.cfg.ReservedFor; r != "" && b.guests[r] == nil {
			return nil, fmt.Errorf("config: hotel %q is reserved_for unknown guest %q", h.cfg.ID, r)
		}
		if h.cfg.LentFrom != "" || h.cfg.LentReportID != "" || h.cfg.DrainLaunchID != "" {
			return nil, fmt.Errorf("config: hotel %q: lent_from and lent_report_id are set by PATCH {\"lend\": true} and kept in state_dir, not in the config file", h.cfg.ID)
		}
		if h.cfg.ReservationGeneration != 0 || h.cfg.ReservationRef != "" {
			return nil, fmt.Errorf("config: hotel %q: reservation_generation and reservation_ref are set by PATCH and kept in state_dir, not in the config file", h.cfg.ID)
		}
		if h.cfg.CustomGuestHold != nil {
			return nil, fmt.Errorf("config: hotel %q: custom_guest_hold is set by PATCH and kept in state_dir, not in the config file", h.cfg.ID)
		}
		if err := pinOnlyConfigError(h.cfg, c.StateDir); err != nil {
			return nil, fmt.Errorf("config: hotel %q: %w", h.cfg.ID, err)
		}
		h.roomsUnchecked = true
	}
	b.loadConfigDrains()   // PATCHed drains of config file hotels (drains.go, AB#946)
	b.loadConfigMaxSlots() // PATCHed max_slots of config file hotels (max_slots.go)
	b.initSettingsStore()  // GET /v1/broker/settings scaffold (settings_store.go)
	b.loadHoldPressure()   // create/fork wait pressure across restart (hold_persist.go)
	b.loadListSilent()     // listSilent hotels across restart (list_silence_persist.go)
	b.loadAutopilotPause() // per-hotel remediate pause (autopilot_remediate.go)
	b.loadRefillLists()    // the images to pull back after a reboot (refill.go)
	// PATCHed reservations of config file hotels (reservations.go, AB#982),
	// before the lend state below, which wins over reserved_for.
	b.loadConfigReservations()
	fc := c
	b.fileCfg.Store(&fc)
	// The lend state in state_dir wins over reserved_for in the config file.
	if err := b.loadConfigLends(); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	// Retired fresh slot launches stay refused across a restart (escape_destroy.go).
	if err := b.loadEscapeSlots(); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	// After the config file guests (the file wins an id) and before the
	// allowances (a self-serve guest is metered).
	if err := b.loadSelfServe(); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	// After the config file and self-serve guests: either one wins an id.
	if err := b.loadDedications(); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	if err := b.loadAllowances(); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	if err := b.loadUsageMeter(); err != nil {
		return nil, fmt.Errorf("usage meter: %w", err)
	}
	if err := b.loadReadyRooms(); err != nil {
		return nil, err
	}
	if err := b.loadVMs(); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	noteStrictWithoutList(c.StrictSignedMeasurements.mode(), c.SignedMeasurementsURL) // strict_admission.go
	return b, nil
}

// validateTopConfig is the start's check of the config file's top-level
// fields. A live reload (reload.go) runs it on the new file too.
func validateTopConfig(c config) error {
	if err := checkMemStrategy(c.PlacementMemStrategy); err != nil {
		return err
	}
	if err := checkFairSharePlacement(c); err != nil {
		return err
	}
	if err := checkSnapshotHold(c.SnapshotHold); err != nil {
		return err
	}
	if err := checkCreateHold(c.CreateHold); err != nil {
		return err
	}
	if err := validateVMConfig(c); err != nil {
		return err
	}
	if _, err := loadViewerGrantKeys(c); err != nil {
		return err
	}
	guestIDs := map[string]bool{}
	for _, gc := range c.Guests {
		guestIDs[gc.ID] = true
	}
	if err := c.AutopilotAlarms.validate(guestIDs); err != nil {
		return err
	}
	if err := c.AutopilotRemediate.validate(guestIDs); err != nil {
		return err
	}
	if err := validateFreshMeasurements(c); err != nil {
		return err
	}
	if err := refusePlaintextEscapeNonce(c.EscapeNonceAllowPlaintext); err != nil {
		return err
	}
	if err := validateMinerFreshAttest(c.MinerFreshAttestSeconds); err != nil {
		return err
	}
	if c.CreateBudgetSeconds < 0 || c.CreateBudgetSeconds > maxCreateTimeoutSeconds {
		return fmt.Errorf("config: create_budget_seconds must be absent (120) or 1 to %d", maxCreateTimeoutSeconds)
	}
	if c.MinGenoaSNPSPL < 0 || c.MinGenoaSNPSPL > 255 {
		return errors.New("config: min_genoa_snp_spl must be an 8-bit SNP component value")
	}
	if err := validateStrictConfig(c); err != nil {
		return err
	}
	if c.MinGenoaMicrocodeSPL < 0 || c.MinGenoaMicrocodeSPL > 255 {
		return errors.New("config: min_genoa_microcode_spl must be an 8-bit microcode component value")
	}
	if c.MinerEnrollKeySHA256 != "" {
		hash, err := hex.DecodeString(c.MinerEnrollKeySHA256)
		if err != nil || len(hash) != sha256.Size {
			return errors.New("config: miner_enroll_key_sha256 must be a SHA-256 hex digest")
		}
	}
	if c.MinerEnrollKeySHA256 != "" && strings.EqualFold(c.MinerEnrollKeySHA256, c.OperatorKeySHA256) {
		return errors.New("config: miner enrollment key must differ from the operator key")
	}
	if c.OperatorReadKeySHA256 != "" {
		hash, err := hex.DecodeString(c.OperatorReadKeySHA256)
		if err != nil || len(hash) != sha256.Size {
			return errors.New("config: operator_read_key_sha256 must be a SHA-256 hex digest")
		}
		if strings.EqualFold(c.OperatorReadKeySHA256, c.OperatorKeySHA256) || strings.EqualFold(c.OperatorReadKeySHA256, c.MinerEnrollKeySHA256) {
			return errors.New("config: operator read key must differ from the operator key and the miner enrollment key")
		}
	}
	if c.MeterKeySHA256 != "" {
		hash, err := hex.DecodeString(c.MeterKeySHA256)
		if err != nil || len(hash) != sha256.Size {
			return errors.New("config: meter_key_sha256 must be a SHA-256 hex digest")
		}
		if strings.EqualFold(c.MeterKeySHA256, c.OperatorKeySHA256) || strings.EqualFold(c.MeterKeySHA256, c.OperatorReadKeySHA256) || strings.EqualFold(c.MeterKeySHA256, c.MinerEnrollKeySHA256) {
			return errors.New("config: meter key must differ from the operator key, the operator read key and the miner enrollment key")
		}
	}
	for hotkey, cap := range c.MinerHotkeyCaps {
		if !ss58RE.MatchString(hotkey) || cap < 1 {
			return fmt.Errorf("config: miner_hotkey_caps requires an SS58 hotkey and a positive machine cap")
		}
	}
	if c.MinerMaxHotels < 0 {
		return errors.New("config: miner_max_hotels must be positive when miner hotels are allowed")
	}
	if err := validateProbationConfig(c); err != nil {
		return err
	}
	if c.MinerMaxRoomsPerHotkey < 0 {
		return errors.New("config: miner_max_rooms_per_hotkey must be 0 (no cap) or more")
	}
	if c.MinerPoolShare != 0 && !(c.MinerPoolShare > 0 && c.MinerPoolShare < 1) {
		return errors.New("config: miner_pool_share must be 0 (no cap) or between 0 and 1, exclusive")
	}
	if err := validateMinCommitment(c.MinerMinCommitment); err != nil {
		return err
	}
	for _, id := range c.TerminalHotels {
		if id == "" || strings.Contains(id, ".") {
			return fmt.Errorf("config: terminal_hotels entry %q must be a hotel id (non-empty, no dot)", id)
		}
	}
	if err := validateSelfServe(c); err != nil {
		return err
	}
	switch c.SealedAdmission {
	case "", "on":
	case sealedAdmissionOff:
		return errors.New(`config: top-level "sealed_admission": "off" is refused (AB#596): joined and miner hotels are always gated; to skip the gate for one operator hotel, set "sealed_admission": "off" on its entry in hotels`)
	default:
		return fmt.Errorf(`config: sealed_admission %q: the top-level value can only be "on" (or absent)`, c.SealedAdmission)
	}
	return nil
}

// prepareConfigHotel checks one config file hotel entry and builds its hotel
// (key read, install signer). The start and a live reload (reload.go) both
// use it, so a hotel the reload adds passes exactly the start's checks.
func prepareConfigHotel(c config, hc hotelConfig) (*hotel, error) {
	// AB#776: every Cathedral room is sealed, so a hotel that is not
	// sealed has no class to serve. Refuse at load rather than run it.
	if !hc.Sealed {
		return nil, fmt.Errorf(`config: hotel %q: every hotel must be "sealed": true (AB#776: there is no unsealed hotel class; remove the hotel or seal it)`, hc.ID)
	}
	if err := validateSealedAdmission(hc); err != nil {
		return nil, err
	}
	if c.MinGenoaSNPSPL > 0 && hc.Sealed && hc.SealedAdmission == sealedAdmissionOff {
		return nil, fmt.Errorf("config: hotel %q: sealed_admission off bypasses min_genoa_snp_spl", hc.ID)
	}
	if c.MinGenoaMicrocodeSPL > 0 && hc.Sealed && hc.SealedAdmission == sealedAdmissionOff {
		return nil, fmt.Errorf("config: hotel %q: sealed_admission off bypasses min_genoa_microcode_spl", hc.ID)
	}
	if hc.MinerHotkey != "" {
		return nil, fmt.Errorf("config: miner hotel %q must join with attested guest TLS", hc.ID)
	}
	if hc.Commitment != nil {
		return nil, fmt.Errorf("config: hotel %q: only a miner hotel declares a commitment, and miner hotels join at runtime", hc.ID)
	}
	if err := validateGuestTLS(hc, c.RequireSealedGuestTLS); err != nil {
		return nil, err
	}
	if strings.Contains(hc.ID, ".") || hc.ID == "" {
		return nil, fmt.Errorf("hotel id %q: must be non-empty and have no dot", hc.ID)
	}
	if !validAlertChat(hc.AlertChatID) {
		return nil, fmt.Errorf("config: hotel %q: alert_chat_id must be a Telegram chat id (digits) or @channel", hc.ID)
	}
	if err := checkDataConnConfig(hc); err != nil {
		return nil, fmt.Errorf("config: hotel %q: %w", hc.ID, err)
	}
	if err := checkDiskConfig(hc); err != nil {
		return nil, fmt.Errorf("config: hotel %q: %w", hc.ID, err)
	}
	if err := checkRefillConfig(hc); err != nil {
		return nil, fmt.Errorf("config: hotel %q: %w", hc.ID, err)
	}
	if err := checkPoolTierConfig(hc, c.ReadyRooms); err != nil {
		return nil, fmt.Errorf("config: hotel %q: %w", hc.ID, err)
	}
	if err := checkMemFullPct(hc.MemFullPct); err != nil {
		return nil, fmt.Errorf("config: hotel %q: %w", hc.ID, err)
	}
	if err := checkMemLimitReserve(hc); err != nil {
		return nil, fmt.Errorf("config: hotel %q: %w", hc.ID, err)
	}
	if err := checkGuardKeySHA256(hc); err != nil {
		return nil, fmt.Errorf("config: hotel %q: %w", hc.ID, err)
	}
	hc.GuardKeySHA256 = strings.ToLower(strings.TrimSpace(hc.GuardKeySHA256))
	if err := checkAutoSlotsConfig(hc); err != nil {
		return nil, fmt.Errorf("config: hotel %q: %w", hc.ID, err)
	}
	k, err := os.ReadFile(hc.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("hotel %s key: %w", hc.ID, err)
	}
	if hc.Concurrency <= 0 {
		hc.Concurrency = 16
	}
	installer, err := loadInstallSigner(hc)
	if err != nil {
		return nil, err
	}
	h := newHotel(hc, strings.TrimSpace(string(k)))
	h.installer = installer
	return h, nil
}

// buildGuests checks the config file guests and builds them with their key
// index. The start and a live reload (reload.go) both use it.
func buildGuests(c config) (map[string]*guestState, map[string]*guestState, error) {
	guests, byKey := map[string]*guestState{}, map[string]*guestState{}
	for _, gc := range c.Guests {
		if c.MinerEnrollKeySHA256 != "" && (strings.EqualFold(c.MinerEnrollKeySHA256, gc.KeySHA256) || strings.EqualFold(c.MinerEnrollKeySHA256, gc.NextKeySHA256) || strings.EqualFold(c.MinerEnrollKeySHA256, gc.ViewTokenSHA256)) {
			return nil, nil, errors.New("config: miner enrollment key must differ from guest keys and view tokens")
		}
		if c.OperatorReadKeySHA256 != "" && (strings.EqualFold(c.OperatorReadKeySHA256, gc.KeySHA256) || strings.EqualFold(c.OperatorReadKeySHA256, gc.NextKeySHA256) || strings.EqualFold(c.OperatorReadKeySHA256, gc.ViewTokenSHA256)) {
			return nil, nil, errors.New("config: operator read key must differ from guest keys and view tokens")
		}
		if c.MeterKeySHA256 != "" && (strings.EqualFold(c.MeterKeySHA256, gc.KeySHA256) || strings.EqualFold(c.MeterKeySHA256, gc.NextKeySHA256) || strings.EqualFold(c.MeterKeySHA256, gc.ViewTokenSHA256)) {
			return nil, nil, errors.New("config: meter key must differ from guest keys and view tokens")
		}
		if gc.ID == "" {
			return nil, nil, errors.New("config: a guest has no id (rooms with no broker_guest label would be its own)")
		}
		if guests[gc.ID] != nil {
			return nil, nil, fmt.Errorf("config: guest id %q appears twice", gc.ID)
		}
		if gc.ID == freshGuestID {
			return nil, nil, fmt.Errorf("config: guest id %q is reserved for the broker's fresh attestation checks (AB#947)", freshGuestID)
		}
		if gc.Policy != nil {
			if err := gc.Policy.validate(); err != nil {
				return nil, nil, fmt.Errorf("config: guest %q: %w", gc.ID, err)
			}
		}
		if err := validateFreshGuestConfig(gc); err != nil {
			return nil, nil, err
		}
		if err := validateYield(gc.Yield); err != nil {
			return nil, nil, fmt.Errorf("config: guest %q: %w", gc.ID, err)
		}
		g := &guestState{cfg: gc, limits: gc.guestLimits}
		g.limits.Hotels = append([]string(nil), gc.Hotels...)
		guests[gc.ID] = g
		if gc.KeySHA256 != "" {
			k := strings.ToLower(gc.KeySHA256)
			if other := byKey[k]; other != nil {
				return nil, nil, fmt.Errorf("config: guests %q and %q share one key hash", other.cfg.ID, gc.ID)
			}
			byKey[k] = g
		}
		if gc.NextKeySHA256 != "" {
			k := strings.ToLower(gc.NextKeySHA256)
			if raw, err := hex.DecodeString(k); err != nil || len(raw) != sha256.Size {
				return nil, nil, fmt.Errorf("config: guest %q: next_key_sha256 must be a SHA-256 hex digest", gc.ID)
			}
			if gc.KeySHA256 == "" {
				return nil, nil, fmt.Errorf("config: guest %q: next_key_sha256 needs key_sha256 (it is a rotation, not a first key)", gc.ID)
			}
			if strings.EqualFold(k, gc.KeySHA256) {
				return nil, nil, fmt.Errorf("config: guest %q: next_key_sha256 equals key_sha256", gc.ID)
			}
			if strings.EqualFold(k, c.OperatorKeySHA256) {
				return nil, nil, fmt.Errorf("config: guest %q: next_key_sha256 must differ from the operator key", gc.ID)
			}
			if other := byKey[k]; other != nil {
				return nil, nil, fmt.Errorf("config: guests %q and %q share one key hash", other.cfg.ID, gc.ID)
			}
			byKey[k] = g
		}
	}
	return guests, byKey, nil
}

// ---------------------------------------------------------------- hotel calls

func (h *hotel) do(ctx context.Context, method, path string, query url.Values, body []byte, timeout time.Duration) (int, http.Header, []byte, error) {
	return h.doBase(ctx, h.cfg.API, method, path, query, body, timeout)
}

func (h *hotel) doBase(ctx context.Context, base, method, path string, query url.Values, body []byte, timeout time.Duration) (int, http.Header, []byte, error) {
	return h.doHeaders(ctx, base, method, path, query, body, timeout, nil)
}

// doHeaders is doBase with extra request headers (the guest id of
// guestcalls.go).
func (h *hotel) doHeaders(ctx context.Context, base, method, path string, query url.Values, body []byte, timeout time.Duration, extra http.Header) (int, http.Header, []byte, error) {
	status, hdr, out, _, err := h.doHeadersMax(ctx, base, method, path, query, body, timeout, extra, answerRead{})
	return status, hdr, out, err
}

// errAnswerTooLarge is a hotel answer longer than its caller reads (AB#752).
var errAnswerTooLarge = errors.New("the hotel answer is over its size limit")

// answerRead bounds one answer read (AB#752): at most maxBytes (0: no limit),
// and, with a pool, only once the answer's size is reserved in it for owner.
type answerRead struct {
	noRedirect bool // one destination only; no redirect or cookie replay
	maxBytes   int64
	pool       *answerPool
	owner      string
}

// doHeadersMax is doHeaders under an answerRead. A longer answer is an error,
// never a cut-off body to parse. The release it returns gives the reserved
// bytes back; the caller calls it once it no longer holds the body.
func (h *hotel) doHeadersMax(ctx context.Context, base, method, path string, query url.Values, body []byte, timeout time.Duration, extra http.Header, lim answerRead) (int, http.Header, []byte, func(), error) {
	sent := time.Now()
	var reached bool // client.Do was called: a refusal before it sent nothing (errHotelBusy, errCreateDeadline)
	status, hdr, out, release, err := h.doHeadersMaxSend(ctx, base, method, path, query, body, timeout, extra, lim, &reached)
	if method == "POST" && path == "/v1/sandboxes" && reached && (err != nil || status < 200 || status >= 500 || (status < 300 && !hasRoomID(out))) {
		// The one choke point of every room start (a create, a pool create,
		// a probe): a create with no usable answer may still start its room,
		// whoever sent it and whatever forgets it (lend.go noteLostCreate).
		h.noteLostCreate(sent.Add(hotelCreateTimeout + lostMargin))
	}
	return status, hdr, out, release, err
}

func (h *hotel) doHeadersMaxSend(ctx context.Context, base, method, path string, query url.Values, body []byte, timeout time.Duration, extra http.Header, lim answerRead, reached *bool) (int, http.Header, []byte, func(), error) {
	noop := func() {}
	if err := trialHotelCall(h.cfg.ID, method, path); err != nil {
		return 0, nil, nil, noop, err
	}
	if err := h.keyedCallErr(base); err != nil {
		return 0, nil, nil, noop, err
	}
	u := base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, noop, err
	}
	for k, v := range extra {
		req.Header[k] = v
	}
	req.Header.Set("Authorization", "Bearer "+h.key)
	// A guest port dial carries the guest's own Content-Type (guestPortHeaders).
	if body != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	// Room calls (/v1/...) take a data connection slot (hotelconns.go); the
	// /room/... calls (attestation, receipts, escape nonce) go to the Health
	// port, which has its own connections, and are not gated. The slot is held
	// until the body below is read and closed (defers run last in, first out).
	if !strings.HasPrefix(path, "/room/") {
		releaseConn, err := h.conns.acquireFor(ctx, h.cfg.ID, isLongHotelOp(method, path))
		if err != nil {
			return 0, nil, nil, noop, err
		}
		defer releaseConn()
	}
	client := h.client
	if lim.noRedirect {
		copy := *client
		copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		copy.Jar = nil
		client = &copy
	}
	*reached = true
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, noop, err
	}
	defer resp.Body.Close()
	var reader io.Reader = resp.Body
	release := noop
	if lim.maxBytes > 0 {
		if resp.ContentLength > lim.maxBytes {
			return 0, nil, nil, noop, errAnswerTooLarge
		}
		reader = io.LimitReader(resp.Body, lim.maxBytes+1)
		if lim.pool != nil {
			size := lim.maxBytes // no length given: the most it may be
			if resp.ContentLength >= 0 {
				size = resp.ContentLength
			}
			if release, err = lim.pool.reserve(ctx, lim.owner, size); err != nil {
				return 0, nil, nil, noop, err
			}
		}
	}
	var out []byte
	if lim.maxBytes > 0 && resp.ContentLength >= 0 {
		// One buffer of the stated length: ReadAll would grow to about twice it.
		out = make([]byte, resp.ContentLength)
		_, err = io.ReadFull(reader, out)
		if err == nil {
			// Ensure http.Transport observes io.EOF so the keep-alive socket is reused.
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1))
		}
	} else {
		out, err = io.ReadAll(reader)
	}
	if err != nil {
		release() // the caller gets no body to hold
		release = noop
	} else if lim.maxBytes > 0 && int64(len(out)) > lim.maxBytes {
		release()
		return 0, nil, nil, noop, errAnswerTooLarge
	}
	if err == nil && resp.StatusCode < 500 && resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		// Room replies keep a previously healthy hotel answering when health
		// is slow under load. Auth refusals cannot extend that fallback: a
		// keyless guest answers 401 too. Preserve any earlier eligible answer.
		h.lastAnswer.Store(time.Now().UnixNano())
	}
	return resp.StatusCode, resp.Header, out, release, err
}

const drainBodyLimit = 1 << 20

// drainAndClose reads any trailing body bytes up to drainBodyLimit before
// closing so Go's http.Transport returns the connection to its idle pool
// instead of tearing down and reopening a tunnel socket on every call.
func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, drainBodyLimit))
	_ = body.Close()
}

// closeIdle drops cached keep-alive connections to h immediately when a hotel
// leaves so its tunnel sockets do not linger until IdleConnTimeout.
func (h *hotel) closeIdle() {
	for _, client := range []*http.Client{h.client, h.ctl} {
		if client != nil {
			if tr, ok := client.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
		}
	}
}

func (h *hotel) getJSON(ctx context.Context, base, path string, query url.Values, v any) error {
	if err := h.keyedCallErr(base); err != nil {
		return err
	}
	u := base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	req.Header.Set("Authorization", "Bearer "+h.key)
	resp, err := h.ctl.Do(req) // its own connections: a guest's execs cannot starve the sync loop
	if err != nil {
		return err
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// ---------------------------------------------------------------- grid

func (h *hotel) resize(slots int) {
	if slots <= 0 || slots == h.slots {
		return
	}
	grid := make([]*room, slots)
	for _, r := range h.grid {
		if r != nil && r.slot >= 0 && r.slot < slots {
			grid[r.slot] = r
		} else if r != nil {
			r.slot = -1
		}
	}
	h.grid, h.slots = grid, slots
}

func (h *hotel) place(r *room) {
	r.slot = -1
	for i, x := range h.grid {
		if x == nil {
			h.grid[i], r.slot = r, i
			return
		}
	}
}

func (b *broker) release(h *hotel, r *room) {
	if r.uuid != "" && b.byUUID[r.uuid] == r {
		delete(b.byUUID, r.uuid)
		b.markDirty()
	}
	h.release(r)
	b.signalRoomFreedLocked()
}

func (h *hotel) release(r *room) {
	if r.slot >= 0 && r.slot < len(h.grid) && h.grid[r.slot] == r {
		h.grid[r.slot] = nil
	}
	r.slot = -1
	if r.hid != "" && h.rooms[r.hid] == r {
		delete(h.rooms, r.hid)
	}
}

func (h *hotel) used() int { return len(h.rooms) + h.creating + h.queued }

// pick a hotel at random among the hotels that pl allows. The weight is the
// free rooms times the hotel's headroom (placement.go). With a guest policy
// and no tier set, the preferred hotels come first: the allowed hotels are a
// candidate only when no preferred hotel has a free room (capacity.go).
// Caller holds b.mu.
func (b *broker) pick(exclude map[*hotel]bool, pl placement) *hotel {
	mb := b.minerBudgetNow() // the miner caps (placement.go), read once
	if pl.policy != nil && pl.tier == "" {
		for _, t := range []string{tierPrefer, tierAllow} {
			tp := pl
			tp.tier = t
			if h := b.pickReserving(exclude, tp, mb); h != nil {
				return h
			}
		}
		return nil
	}
	return b.pickReserving(exclude, pl, mb)
}

// pickReserving: a create that may go to any hotel first tries the hotels
// without leaving their fork reserve (snapshot_hold.go), then all as before.
func (b *broker) pickReserving(exclude map[*hotel]bool, pl placement, mb *minerBudget) *hotel {
	if pl.only == nil && pl.hotelSnap == "" {
		rp := pl
		rp.forkReserve = true
		if h := b.pickIn(exclude, rp, mb); h != nil {
			return h
		}
	}
	return b.pickIn(exclude, pl, mb)
}

// pickIn is pick inside one candidate set.
func (b *broker) pickIn(exclude map[*hotel]bool, pl placement, mb *minerBudget) *hotel {
	now := time.Now()
	hotels := b.hotelList()
	total := 0.0
	weight := make([]float64, len(hotels))
	for i, h := range hotels {
		if exclude[h] || !pl.allows(h) || !b.diskFitsPlaced(h, pl) || !pl.yieldAllows(h) {
			continue
		}
		if pl.snapshotFallback != nil && roomStorageEgressIP(h) == "" {
			continue
		}
		// require_chip_id is a hard constraint: a hotel on another chip never gets weight,
		// so neither preferWarm nor the soft preferChip fallback can place the room there.
		if pl.requireChipID && !strings.EqualFold(h.adm.chipFull, pl.preferChipID) {
			continue
		}
		f := h.capByMemQuota(b.admissibleFreeIn(h, now, mb), pl.memGiB, now)
		if pl.forkReserve {
			f -= b.reservedForForks(h, now) // keep rooms for forks (snapshot_hold.go)
		}
		if f = pl.yieldFree(f); f > 0 { // a yielding create (our CI) keeps min_free_rooms free (yield.go)
			weight[i] = b.placementWeight(h, f)
			total += weight[i]
		}
	}
	total = b.preferWarm(hotels, weight, total, pl.image, pl.guest)
	total = preferChip(hotels, weight, total, pl.preferChipID)
	total = b.packWeights(hotels, weight, total)
	total = b.memStrategyWeights(hotels, weight, total, pl.memGiB)
	if total <= 0 {
		return nil
	}
	n := rand.Float64() * total
	for i, w := range weight {
		if w > 0 && n < w {
			return hotels[i]
		}
		n -= w
	}
	for i := len(weight) - 1; i >= 0; i-- { // rounding: the last eligible hotel
		if weight[i] > 0 {
			return hotels[i]
		}
	}
	return nil
}

// ---------------------------------------------------------------- HTTP helpers

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

func (b *broker) guestFromKey(r *http.Request) *guestState {
	a := r.Header.Get("Authorization")
	if len(a) < 8 || !strings.EqualFold(a[:7], "bearer ") {
		return nil
	}
	return b.keyGuest(sha(strings.TrimSpace(a[7:])))
}

// downSince is when the hotel went down, for the hotel lists; nil while up.
func downSince(h *hotel) any {
	if h.ok || h.downSince.IsZero() {
		return nil
	}
	return h.downSince.UTC().Format(time.RFC3339)
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// ---------------------------------------------------------------- scatter

type createResult struct {
	status int
	header http.Header
	body   []byte
	doc    map[string]any
	// lost: hotels that got the create but never answered. Each may hold a
	// room this guest does not know about; handleCreate reaps them.
	lost []*hotel
	// lostUntil: when the hotel can no longer be working on the lost creates:
	// the latest send time plus hotelCreateTimeout and lostMargin. An empty
	// cleanup list before it proves nothing (pin_only.go).
	lostUntil time.Time
	// lostGuarded: the lost attempts (one entry each) that were guarded when
	// sent: they leave the quarantine and the hold (pin_only.go).
	lostGuarded []*hotel
	// sent: the create bytes the hotel that answered 202 received. createOne
	// sends one slice on every attempt, so these are the bytes of any retry
	// too; handleCreate returns them when the caller asks (returnCreateHeader).
	sent []byte
	// from: the hotel whose failure this answer passes on; its rest sets
	// the answer's Retry-After (retry_after.go). nil: a broker-made answer.
	from *hotel
}

// returnCreateHeader asks a native single create to answer with the exact
// bytes sent to the hotel, as create_request_b64. A header, not a body field:
// a body field would have to be removed before the bytes are marshaled.
const returnCreateHeader = "X-Broker-Return-Create-Request"

// batchLabel marks every room of one create request, so the rooms a hotel
// started for a request whose answer was lost can be found and removed.
const batchLabel = "broker_batch"

// createOne places one room. body is the create as the hotel receives it,
// marshaled once per request; labels are its labels, for the delete by label
// tombstones (inflight.go); tRecv is when the guest request arrived.
func (b *broker) createOne(ctx context.Context, g *guestState, body []byte, labels map[string]any, tRecv time.Time, pl placement) createResult {
	tried := map[*hotel]bool{}
	var last createResult
	var lost []*hotel
	var lostUntil time.Time
	var lostGuarded []*hotel
	// honest_refusals (refusal.go): read once per create. reasons: why each
	// hotel this create tried did not start the room.
	b.mu.Lock()
	honest, maxAttempts := g.limits.HonestRefusals, b.createMaxAttempts(g)
	b.mu.Unlock()
	reasons := map[*hotel]string{}
	// The create budget (refusal.go): with honest_refusals, a create that
	// sets its own deadline (create_timeout_seconds) gets the earlier of it
	// and the budget's end. Every wait before a send (pull, slot, connection)
	// ends at the deadline, and no other hotel is tried after it. A sent call
	// is never cut by it: it keeps hotelCreateTimeout, so a hotel that answers
	// late never leaves a second room. No deadline of its own (or a fresh
	// create's slot wait): no budget, the create waits as before.
	var budget time.Duration
	budgetBinds := false
	if honest && pl.fresh == nil && !pl.deadline.IsZero() {
		budget = b.createBudget()
		if end := time.Now().Add(budget); pl.deadline.IsZero() || end.Before(pl.deadline) {
			pl.deadline, budgetBinds = end, true
		}
	}
	finish := func(r createResult) createResult {
		r.lost, r.lostUntil, r.lostGuarded = lost, lostUntil, lostGuarded
		if honest && pl.fresh == nil && (r.status == 429 || r.status >= 500) {
			also := ""
			if e, _ := r.doc["error"].(map[string]string); e["code"] == "create_timeout" {
				also = refusalCreateTimeout
				if budgetBinds && !time.Now().Before(pl.deadline) {
					bt := budgetTimedOut(budget) // the budget, not the guest's own create_timeout_seconds, ran out
					r.status, r.header, r.doc, r.body = bt.status, bt.header, bt.doc, nil
				}
			}
			b.mu.Lock()
			refusal := b.refusalDoc(pl, reasons, also)
			b.mu.Unlock()
			r = withRefusal(r, refusal)
		}
		return r
	}
	asked, fellBack := pl, false
	wantTunables := createHasTunables(body)
	// hip: the Hippius fallback (room_storage.go) re-placed this create at a
	// local disk; body and pl are then the local ones, origBody the guest's.
	var hip *roomFallback
	origBody := body
	// size: read from body at the first retry of a metered create (allowance.go).
	var size *createSize
	for attempt := 0; attempt < maxAttempts; {
		if attempt > 0 && pl.fresh != nil {
			// A fresh create goes to its one hotel once (AB#683): what that
			// hotel answered, or that it was never sent, is the answer.
			if last.status != 0 {
				return finish(last)
			}
			return finish(freshUnavailable(pl.fresh))
		}
		if attempt > 0 && ctx.Err() != nil {
			// The guest went away after an earlier hotel failed: do not start
			// a room on another hotel.
			return finish(clientGone())
		}
		if attempt > 0 && createDeadlinePassed(pl) {
			// A retry (the first hotel refused or had no free connection)
			// would wait for a slot again past the create's own deadline.
			return finish(createTimedOut())
		}
		if attempt > 0 && size == nil && g.limits.Metered { // Metered is set once, at load
			s := createSizeOf(origBody) // the ordered size, also after a Hippius fallback
			size = &s
		}
		// Takes b.mu; a fork on a full hotel first waits its turn (snapshot_hold.go).
		if r := b.lockForkTurn(ctx, pl, tried); r != nil {
			if last.status != 0 {
				return finish(last)
			}
			// Source hotel could not take the fork within the hold: fall back to
			// another admissible hotel when a verified shared copy exists (snapshot_restore.go).
			if pl.isFork() {
				if entry := b.snapshotStoreReadyForRestore(g.cfg.ID, pl.snapshotRef); entry != nil {
					pl, fellBack = enterSnapshotFallback(pl, tried, entry)
					continue
				}
			}
			return finish(*r)
		}
		if size != nil {
			// A retry is a new admission for a metered guest (allowance.go).
			if e, retry := b.retryRefusalLocked(g, *size); e != nil {
				b.mu.Unlock()
				return finish(refusedRetry(last, e, retry))
			}
		}
		if b.dedicatedStaleLocked(pl) {
			// A retry of a dedicated create whose hotel moved on ends here,
			// however late it resumes (pin_only.go, B4).
			b.mu.Unlock()
			return finish(dedicatedStaleResult(pl))
		}
		h := b.pick(tried, pl)
		if h == nil && !fellBack {
			// "placement": "prefer": the named hotels are down or full.
			if fb, ok := b.fallbackFor(pl); ok {
				pl, fellBack = fb, true
				h = b.pick(tried, pl)
			}
		}
		if h != nil && !pl.isFork() && b.createLineAheadLocked(nil, h, pl) {
			// Earlier creates are waiting for h: join behind them (create_hold.go).
			h = nil
		}
		if h == nil && b.canEnterCreateHoldLocked(ctx, pl, tried, fellBack, time.Now()) {
			var res *createResult
			h, pl, fellBack, res = b.waitCreateTurnLocked(ctx, g, size, pl, tried, fellBack, last)
			if res != nil {
				return finish(*res)
			}
		}
		if h == nil {
			if last.status >= 500 {
				g.failed++
			}
			// A hotel would take the room but for its disk: sold out of disk,
			// not of rooms.
			// The disk extra is held on the hotel (holdCreate) from pick until
			// the room is known or the create ends (disk.go).
			diskOnly := last.status == 0 && b.pick(tried, pl.withoutDisk()) != nil
			b.mu.Unlock()
			if last.status != 0 {
				return finish(last)
			}
			// Source hotel draining, down, silent or not admitted: if a verified
			// shared copy exists, widen to another admissible hotel (snapshot_restore.go).
			if pl.isFork() {
				if entry := b.snapshotStoreReadyForRestore(g.cfg.ID, pl.snapshotRef); entry != nil {
					pl, fellBack = enterSnapshotFallback(pl, tried, entry)
					continue
				}
			}
			if diskOnly {
				if hip == nil {
					// Disk short only: the rest of the disk from Hippius when
					// its gate is open, as the same attempt (room_storage.go).
					hp, needNet := b.roomStorageFallback(g, pl, body)
					if hp != nil {
						hip, pl, body = hp, hp.pl, hp.body
						continue
					}
					if needNet {
						return finish(diskSoldOutNeedsStorageNetwork(pl.diskGiB))
					}
					return finish(diskSoldOut(pl.diskGiB))
				}
				return finish(diskSoldOut(hip.ordered))
			}
			// After a restart that dropped live waiters, the plain all-full
			// answer (slots or memory) becomes capacity_recovering with a
			// longer Retry-After, so clients back off instead of storming.
			// Every specific answer above and in noRoom stays (hold_persist.go).
			return finish(b.holdGraceAnswer(b.noRoom(asked)))
		}
		tried[h] = true
		attempt++
		h.queued++
		g.queued++
		h.holdCreate(pl, 1)
		b.mu.Unlock()

		// Wait for a create slot. A create that waits too long moves to
		// another eligible hotel (placement.go).
		h = b.waitPullThenSlot(ctx, g, h, pl, tried)
		if h == nil {
			if ctx.Err() == nil && createDeadlinePassed(pl) {
				return finish(createTimedOut())
			}
			return finish(clientGone())
		}
		b.mu.Lock()
		// The hotel was admitted when the create was placed, but the create
		// may have queued for its slot past a refused or expired attestation,
		// a lapsed fresh proof (a miner hotel, fresh_attest.go), or a leave.
		// Give the slot back and place the create again.
		now := time.Now()
		stale := h.leaving || !b.admitted(h, now) || !b.freshAttestOK(h, now)
		// The selection changed while the create waited (for example the
		// hotel turned pin_only): a create that no longer qualifies is placed
		// again, and a dedicated create whose marker went stale ends here
		// (pin_only.go, AB#982). The create stays counted in h.queued, then
		// h.creating (one b.mu hold moves it), so a PATCH that would bump the
		// generation (B8) or change the owner sees it until it ends.
		if b.dedicatedStaleLocked(pl) {
			h.queued--
			g.queued--
			h.holdCreate(pl, -1)
			b.signalRoomFreedLocked()
			b.mu.Unlock()
			<-h.sem
			return finish(dedicatedStaleResult(pl))
		}
		stale = stale || !pl.selects(h)
		// A fresh create (AB#683) was pinned against the hotel's attestation
		// at that time. While it waited, the hotel may have re-attested on
		// another kit or binding (noteAttestation replaces h.adm), and an
		// older kit ignores the fresh headers: check both again before send.
		freshStale := pl.fresh != nil && (!b.freshKitAttested(h, now) || h.adm.bindingSHA != pl.fresh.binding)
		if stale || freshStale {
			h.queued--
			g.queued--
			h.holdCreate(pl, -1)
			b.signalRoomFreedLocked()
			b.mu.Unlock()
			<-h.sem
			if pl.fresh != nil {
				// Its one hotel no longer qualifies: refuse, never re-place.
				return finish(freshUnavailable(pl.fresh))
			}
			continue
		}
		gone, doomed := ctx.Err() != nil, b.tombstoned(g.cfg.ID, labels, tRecv)
		if gone || doomed {
			// The guest went away, or deleted this create by label, while it
			// waited for a slot: start no room.
			h.queued--
			g.queued--
			h.holdCreate(pl, -1)
			b.signalRoomFreedLocked()
			b.mu.Unlock()
			<-h.sem
			if gone {
				return finish(clientGone())
			}
			return finish(deletedDuringCreate())
		}
		b.mu.Unlock()
		tDispatch := time.Now()
		rm := &room{h: h, guest: g.cfg.ID, state: stCreating, since: tDispatch, diskGiB: pl.diskGiB, memGiB: pl.memGiB}
		b.mu.Lock()
		if h.drain() && h.lentFrom() != "" {
			// Drained while this create waited for its slot. A lent hotel's
			// reclaim counts on a drain that starts no room (lend.go): place
			// the create again.
			h.queued--
			g.queued--
			h.holdCreate(pl, -1)
			b.signalRoomFreedLocked()
			b.mu.Unlock()
			<-h.sem
			if pl.fresh != nil {
				return finish(freshUnavailable(pl.fresh))
			}
			continue
		}
		h.queued--
		g.queued--
		h.creating++
		// Decided once, at send time: whether this attempt must leave a fence if
		// its reply is lost, whatever the hotel's flag is by then (pin_only.go).
		guarded := h.pinGuardedLocked()
		h.place(rm)
		b.mu.Unlock()

		// Cross-hotel snapshot restore: ensure the picked target hotel holds the
		// snapshot imported from Hippius before sending POST /v1/sandboxes.
		if pl.snapshotFallback != nil {
			if rerr := b.restoreSnapshotToHotel(ctx, g, h, pl.snapshotFallback); rerr != nil {
				log.Printf("snapshots: cross-hotel restore of %s onto %s failed: %v", pl.snapshotFallback.SnapshotID, h.cfg.ID, rerr)
				b.mu.Lock()
				h.creating--
				h.holdCreate(pl, -1)
				h.release(rm)
				b.signalRoomFreedLocked()
				reasons[h] = refusalHotelError
				b.mu.Unlock()
				<-h.sem
				if ctx.Err() != nil {
					return finish(clientGone())
				}
				continue
			}
			if ctx.Err() != nil {
				b.mu.Lock()
				h.creating--
				h.holdCreate(pl, -1)
				h.release(rm)
				b.signalRoomFreedLocked()
				b.mu.Unlock()
				<-h.sem
				return finish(clientGone())
			}
		}

		// The hotel does not stop a create when the guest goes away. Keep the
		// call open, so the broker learns the room id and can delete the room.
		extra := ownerHeadersFrom(ctx)
		if pl.fresh != nil {
			// Both values byte for byte. pl.only is the hotel of the expected
			// binding: pick and waitSlot reach no other.
			extra = extra.Clone()
			if extra == nil {
				extra = http.Header{}
			}
			for k, v := range pl.fresh.headers() {
				extra[k] = v
			}
		}
		status, hdr, out, err := h.doHeaders(withCreateDeadline(context.WithoutCancel(ctx), pl), h.cfg.API, "POST", "/v1/sandboxes", nil, body, hotelCreateTimeout, extra)
		<-h.sem
		tDone := time.Now()
		// A Hippius room's folder is recorded before the room is placed, outside
		// b.mu (a durable write); hipID stays "" when it could not be, and the
		// room is then reaped below.
		hipID := ""
		if hip != nil && err == nil && (status == 200 || status == 202) {
			var started struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(out, &started) == nil && started.ID != "" {
				if ferr := b.vms.newRoomStorage(h.cfg.ID+"."+started.ID, g.cfg.ID, hip.ordered, hip.local, hip.netAdded); ferr != nil {
					log.Printf("sandboxes: Hippius room %s.%s not kept: %v", h.cfg.ID, started.ID, ferr)
				} else {
					hipID = h.cfg.ID + "." + started.ID
				}
			}
		}

		b.mu.Lock()
		h.creating--
		h.holdCreate(pl, -1) // a started room counts in h.rooms from here (same b.mu hold)
		if createMayHoldRoom(status, err) {
			h.noteMemSent(pl.memGiB, tDone) // until a quota read asked after the answer (quota_mem.go)
		}
		if errors.Is(err, errCreateDeadline) {
			// The create's deadline passed while it waited for a data
			// connection: never sent, so as errHotelBusy nothing to reap.
			h.release(rm)
			b.signalRoomFreedLocked()
			b.mu.Unlock()
			return finish(createTimedOut())
		}
		if errors.Is(err, errHotelBusy) {
			// No data connection came free in time (AB#819). The create was
			// never sent, so no room can exist there: not lost, nothing to
			// reap, and the hotel is not resting. Try another hotel.
			h.release(rm)
			b.signalRoomFreedLocked()
			reasons[h] = refusalHotelBusy
			b.mu.Unlock()
			last = createResult{status: 503, header: http.Header{"Retry-After": {strconv.Itoa(hotelBusyRetryAfter)}},
				doc: errDoc("sold_out", "hotel "+h.cfg.ID+hotelBusyMessage)}
			continue
		}
		var doc map[string]any
		if err == nil {
			_ = json.Unmarshal(out, &doc)
		}
		hid, _ := doc["id"].(string)
		started := err == nil && (status == 200 || status == 202) && hid != ""
		if started && (ctx.Err() != nil || b.tombstoned(g.cfg.ID, labels, tRecv)) {
			gone := ctx.Err() != nil
			h.release(rm)
			rm.hid, rm.id = hid, h.cfg.ID+"."+hid
			turned := b.registerReapedLocked(h, rm) // same hold as creating--: the hotel is never seen empty
			b.mu.Unlock()
			b.finishReap(h, rm, turned)
			b.dropRoomStorage(hipID)
			if gone {
				return finish(clientGone())
			}
			return finish(deletedDuringCreate())
		}
		if started && wantTunables && !tunablesApplied(doc) {
			// The create carried per-room tunables and the hotel started the
			// room without reporting them (a room kit older than per-room
			// tunables ignores the field). That room did not run what was
			// asked: remove it and try another hotel, without resting this one.
			h.release(rm)
			rm.hid, rm.id = hid, h.cfg.ID+"."+hid
			turned := b.registerReapedLocked(h, rm) // same hold as creating--: the hotel is never seen empty
			b.mu.Unlock()
			b.finishReap(h, rm, turned)
			b.dropRoomStorage(hipID)
			reasons[h] = refusalKitMismatch
			last = createResult{status: 409, doc: errDoc("tunables_unavailable",
				"hotel "+h.cfg.ID+" does not apply per-room tunables (room kit without them)")}
			continue
		}
		if started && hip != nil && hipID == "" {
			// The room holds only its local disk and its folder was not
			// recorded: the guest never gets it, and the answer is the one a
			// shut gate gives.
			h.release(rm)
			rm.hid, rm.id = hid, h.cfg.ID+"."+hid
			turned := b.registerReapedLocked(h, rm) // same hold as creating--: the hotel is never seen empty
			b.mu.Unlock()
			b.finishReap(h, rm, turned)
			return finish(diskSoldOut(hip.ordered))
		}
		switch {
		case started:
			rm.hid, rm.id, rm.state, rm.since, rm.born = hid, h.cfg.ID+"."+hid, stRunning, tDone, tDone
			if old := h.rooms[hid]; old != nil && old != rm { // the sync loop saw it first
				b.release(h, old)
			}
			h.rooms[hid] = rm
			b.register(rm)
			b.usageMeter.seen(usageSightingOf(h, rm, createdResources(doc, body)), tDone) // the run's first reading (usage_meter.go)
			h.created++
			g.created++
			g.recent = append(g.recent, tDone)
			b.noteCreateImage(ctx, h, g, pl) // pulled back after a reboot (refill.go)
			doc["id"] = rm.id
			doc["hotel"] = h.cfg.ID
			// A fallback create can still end on a named hotel (waitSlot,
			// or a retry once it recovers); only a room elsewhere is a fallback.
			fellBack = fellBack && !asked.ids[h.cfg.ID]
			if fellBack {
				doc["placement_fallback"] = true
			}
			tier := ""
			if pl.policy != nil {
				tier = pl.policy.tier(h)
				doc["placement_tier"] = tier
			}
			doc["isolation"] = isolationDoc(h, doc)
			if pl.snapshotRef != "" {
				doc["snapshot_id"] = pl.snapshotRef
			}
			if pl.snapshotFallback != nil {
				doc["snapshot_restored"] = true
			}
			queue, call := tDispatch.Sub(tRecv), tDone.Sub(tDispatch)
			h.lat.queue = append(h.lat.queue, ms(queue))
			h.lat.hotel = append(h.lat.hotel, ms(call))
			h.noteCreate(call)
			b.mu.Unlock()
			if hipID != "" {
				b.roomStorageDocs([]map[string]any{doc}) // the ordered disk_gib and storage
				go b.roomStorageStart(hipID)             // its first key and rclone, off the answer
			}
			hdrs := http.Header{}
			copyRoomHeaders(hdrs, hdr)
			hdrs.Set("X-Broker-Hotel", h.cfg.ID)
			if fellBack {
				hdrs.Set("X-Broker-Fallback", "true")
			}
			if pl.snapshotFallback != nil {
				hdrs.Set("X-Broker-Snapshot-Restored", "true")
			}
			if tier != "" {
				hdrs.Set("X-Broker-Placement-Tier", tier)
			}
			hdrs.Set("X-Broker-Queue-Ms", strconv.FormatFloat(ms(queue), 'f', 1, 64))
			hdrs.Set("X-Broker-Hotel-Ms", strconv.FormatFloat(ms(call), 'f', 1, 64))
			return finish(createResult{status: 202, header: hdrs, doc: doc, sent: body})
		case err == nil && status == 429:
			h.release(rm)
			b.signalRoomFreedLocked()
			h.rejected++
			ra, _ := strconv.Atoi(hdr.Get("Retry-After"))
			if ra <= 0 {
				ra = 2
			}
			if ra > maxHotelRetryAfter {
				ra = maxHotelRetryAfter
			}
			b.restHotelLocked(h, time.Duration(ra)*time.Second, g, "answered 429")
			reasons[h] = hotelRefusalReason(429, out, nil)
			h.restReason = reasons[h]
			b.mu.Unlock()
			last = createResult{status: 429, header: http.Header{"Retry-After": {strconv.Itoa(ra)}}, body: out}
			continue // try another hotel
		default:
			// The hotel could not start the room (for example a full bridge).
			// Rest it for a short time and try another hotel.
			rm.state, rm.since = stFailed, tDone
			// A 4xx usually means the request is wrong, not the hotel:
			// resting the hotel would turn one guest's bad input into a 503
			// for the next create of every guest. 401 and 403 are the
			// exception: the hotel rejects the broker's own key (or a proxy in
			// front of it refuses the broker), so it is broken for every guest
			// and must rest; a 4xx ends the create at this hotel with no
			// failover, so without the rest the next creates would land on it
			// too. Only a 403 the front is known to answer for this one create
			// (perRequestRefusal) leaves the hotel unrested. A rest takes the
			// hotel out of every guest's placement and every ready-room claim
			// for hotelFailBackoff; on 2 Dec 2026 failed creates rested
			// nc-sealed-2 and nc-sealed-3 together and three creates in 60 s
			// got 503 hotels_unavailable.
			// image_pull_failed (502) is the guest's error only when the
			// registry says the image is missing or denied; a hotel that
			// cannot reach the registry (DNS, network, rate limit, disk) is
			// at fault and must rest so the create moves on.
			// With the guest's own registry login, the registry's rate limit is
			// the guest's quota, not the hotel's (AB#817).
			guestImage := status == 502 && errCodeOf(out) == "image_pull_failed" &&
				(guestImageFault(out) || (pl.registryAuth && registryRateLimited(out)))
			code := ""
			if err == nil {
				code = errCodeOf(out)
			}
			if err != nil || (status >= 500 && !guestImage) || status == 401 || (status == 403 && !perRequestRefusal(code)) {
				h.failed++
				why := "got no answer: " + fmt.Sprint(err)
				if err == nil {
					why = "answered " + strconv.Itoa(status)
					if code != "" {
						why += " " + code
					}
				}
				b.restHotelLocked(h, hotelFailBackoff, g, why)
				h.restReason = hotelRefusalReason(status, out, err)
			}
			reasons[h] = hotelRefusalReason(status, out, err)
			// The hotel may hold a room it did not report: its answer was
			// lost, or it (or a proxy in front of it, as on a miner hotel)
			// failed after the room started. Its rooms of this request are
			// reaped before the guest gets an answer, so a create that moves
			// on to another hotel never leaves a second billed room. A 4xx or
			// the guest's own image fault is a refusal: no room was started.
			if err != nil || ((status < 400 || status >= 500) && !guestImage) {
				lost = append(lost, h)
				if guarded { // b.mu held: close it to unmarked placement until the deadline
					h.noteQuarantine(tDispatch.Add(hotelCreateTimeout + lostMargin))
					h.guardedLost++
					lostGuarded = append(lostGuarded, h)
				}
				h.lostPending++ // same hold as creating--: until createMany's cleanup confirms (reapOrphans)
				if u := tDispatch.Add(hotelCreateTimeout + lostMargin); u.After(lostUntil) {
					lostUntil = u
				}
				b.noteUncertainLocked(g) // counts for a metered guest until reaped (allowance.go)
			}
			if err != nil {
				last = createResult{status: 502, doc: map[string]any{"error": map[string]string{"code": "hotel_unreachable", "message": "hotel " + h.cfg.ID + " did not answer"}}, from: h}
			} else {
				last = createResult{status: status, body: out, header: passedHeader(h, status, hdr), from: h}
			}
			if (status >= 400 && status < 500) || guestImage { // the request itself is wrong: no retry
				g.failed++
				b.mu.Unlock()
				if pl.snapshotFallback != nil && status == 404 {
					b.invalidateImportedOnHotel(h.cfg.ID, pl.snapshotFallback.SnapshotID)
				}
				return finish(last)
			}
			b.mu.Unlock()
			continue
		}
	}
	if last.status >= 500 {
		b.mu.Lock()
		g.failed++
		b.mu.Unlock()
	}
	return finish(last)
}

// createMany places count rooms for one request. The hotel's copy of the
// request is marshaled once: every room of a batch sends the same bytes (a
// 1 MiB body times count stays 1 MiB). A hotel that got a create and never
// answered may hold a room the guest does not know about: what this request
// did not receive is reaped.
func (b *broker) createMany(ctx context.Context, g *guestState, payload map[string]any, count int, tRecv time.Time, pl placement) []createResult {
	labels, _ := payload["labels"].(map[string]any)
	if labels == nil {
		labels = map[string]any{}
	}
	batchID := newUUID()
	labels[guestLabel] = g.cfg.ID
	labels[batchLabel] = batchID
	payload["labels"] = labels
	delete(payload, "count")
	pl.diskGiB = diskGiBOf(payload["resources"])
	pl.memGiB = memGiBOf(payload["resources"])
	body, _ := json.Marshal(payload)
	results := make([]createResult, count)
	if count == 1 {
		results[0] = b.createOne(ctx, g, body, labels, tRecv, pl)
		b.unreserve(g, 1)
	} else {
		// Batch: one create per room, all in parallel; the hotel semaphores bound the load.
		var wg sync.WaitGroup
		for i := 0; i < count; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				results[i] = b.createOne(ctx, g, body, labels, tRecv, pl)
				b.unreserve(g, 1)
			}(i)
		}
		wg.Wait()
	}
	lost := map[*hotel]int{}     // the lost attempts per hotel, each counted in h.lostPending
	guardedN := map[*hotel]int{} // of those, the attempts guarded when sent (h.guardedLost)
	keep := map[*hotel]map[string]bool{}
	var lostUntil time.Time
	for _, res := range results {
		for _, h := range res.lostGuarded {
			guardedN[h]++
		}
		if res.lostUntil.After(lostUntil) {
			lostUntil = res.lostUntil
		}
		for _, h := range res.lost {
			lost[h]++
		}
		if res.status == 202 {
			if hid, ok := res.doc["id"].(string); ok {
				if hotelID, id, ok := strings.Cut(hid, "."); ok {
					if h := b.hotelByID(hotelID); h != nil {
						if keep[h] == nil {
							keep[h] = map[string]bool{}
						}
						keep[h][id] = true
					}
				}
			}
		}
	}
	for h, n := range lost {
		if b.reapOrphans(h, g, batchID, keep[h], n, guardedN[h], lostUntil) {
			continue
		}
		// The failed hotel may still run a room of this request: the guest
		// is told, and the room stays recorded for the reaper (never adopted
		// as the guest's room) until its removal is confirmed.
		log.Printf("create of guest %s: rooms on failed hotel %s (batch %s) not confirmed removed; recorded for the reaper", g.cfg.ID, h.cfg.ID, batchID)
		for i := range results {
			if !slices.Contains(results[i].lost, h) {
				continue
			}
			if results[i].header == nil {
				results[i].header = http.Header{}
			}
			results[i].header.Add("X-Broker-Orphan-Cleanup", "pending; hotel="+h.cfg.ID)
			if results[i].doc != nil {
				results[i].doc["orphan_cleanup"] = map[string]any{"state": "pending", "hotel": h.cfg.ID}
			}
		}
	}
	b.settleUncertain(g, batchID, results, keep) // allowance.go
	b.fillRetryAfter(results)                    // a hotel's 5xx says when to retry (retry_after.go)
	return results
}

// reapOrphans removes the rooms of one create request that hotel h started
// although its answer never reached the broker. keep holds the hotel room
// ids this request did receive on h. The first pass runs before the guest
// gets its answer and its result is returned: true only when h confirmed
// every such room gone. Otherwise the request is recorded in h.unreaped and
// later passes retry in the background, then from the sync loop.
//
// pending is the number of lost attempts this request counted in
// h.lostPending: they end here, with the request either confirmed gone or
// recorded in h.unreaped in the same b.mu hold, so the hotel never looks empty.
//
// An empty list proves absence only once the hotel can no longer be working
// on the create (until, from the send time and the create timeout): before
// that the request is retained in h.unreaped with a hold to until, in the
// same b.mu hold that drops the pending count, and the sync loop ends it with
// a list asked after until (pin_only.go, Astra r3).
func (b *broker) reapOrphans(h *hotel, g *guestState, batchID string, keep map[string]bool, pending, guarded int, until time.Time) bool {
	asked := time.Now()
	if b.reapPass(h, g.cfg.ID, batchID, keep, 3*time.Second) {
		b.mu.Lock()
		h.lostPending -= pending
		h.guardedLost -= guarded
		// Only attempts guarded when sent keep the post-deadline record (B8
		// needs it), whatever the flag is now; an ordinary hotel clears on an
		// empty list, as on main.
		if guarded > 0 && asked.Before(until) && h.unreaped[batchID] == nil {
			if h.unreaped == nil {
				h.unreaped = map[string]*unreapedBatch{}
			}
			h.unreaped[batchID] = &unreapedBatch{guest: g.cfg.ID, keep: keep, holdUntil: until, unsettled: true, lostHold: true}
		}
		b.mu.Unlock()
		return true
	}
	b.mu.Lock()
	h.lostPending -= pending
	h.guardedLost -= guarded
	if h.unreaped == nil {
		h.unreaped = map[string]*unreapedBatch{}
	}
	// The deadline goes on this record too: a retry that lists nothing while
	// the hotel is still starting the create proves nothing (pin_only.go).
	ub := &unreapedBatch{guest: g.cfg.ID, keep: keep, busy: true, unsettled: true}
	if guarded > 0 {
		ub.holdUntil, ub.lostHold = until, true
	}
	h.unreaped[batchID] = ub
	b.mu.Unlock()
	go func() {
		for _, wait := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second} {
			time.Sleep(wait)
			if b.reapPass(h, g.cfg.ID, batchID, keep, 10*time.Second) {
				b.reaped(h, batchID, ub)
				return
			}
		}
		b.mu.Lock()
		ub.busy = false
		b.mu.Unlock()
		log.Printf("orphan rooms of guest %s on hotel %s (batch %s) could not be reaped yet; the sync loop retries", g.cfg.ID, h.cfg.ID, batchID)
	}()
	return false
}

// reaped clears a recorded request once its rooms on h are confirmed gone.
// ub is the record the finished pass worked on: the pass ends (busy) and the
// record's fate is decided in one b.mu step, so no second pass starts in
// between.
func (b *broker) reaped(h *hotel, batchID string, ub *unreapedBatch) {
	b.mu.Lock()
	ub.busy = false
	if h.unreaped[batchID] != ub { // removed meanwhile
		b.mu.Unlock()
		return
	}
	if b.holdsLocked(h, batchID, ub, b.cleanupListedAtLocked(h, batchID)) {
		b.mu.Unlock() // a metered guest's lost create may still start its room (allowance.go)
		return
	}
	delete(h.unreaped, batchID)
	b.mu.Unlock()
	log.Printf("orphan rooms on hotel %s (batch %s) confirmed removed", h.cfg.ID, batchID)
}

// reapPass lists the rooms of one create request on h and deletes those the
// request did not receive. True when the list and every delete succeeded.
func (b *broker) reapPass(h *hotel, guestID, batchID string, keep map[string]bool, timeout time.Duration) bool {
	if trialSkips("orphan reap") {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	q := url.Values{}
	q.Add("label", batchLabel+"="+batchID)
	q.Add("label", guestLabel+"="+guestID)
	asked := time.Now() // when the list was asked for: a hold ends only on a list asked for after it (allowance.go)
	status, _, out, err := h.do(ctx, "GET", "/v1/sandboxes", q, nil, timeout)
	if err != nil || status != 200 {
		return false
	}
	listedAt := time.Now()
	var list struct {
		Sandboxes []struct {
			ID     string         `json:"id"`
			Labels map[string]any `json:"labels"`
		} `json:"sandboxes"`
	}
	if json.Unmarshal(out, &list) != nil {
		return false
	}
	b.mu.Lock()
	b.noteCleanupListLocked(h, batchID, asked) // allowance.go
	b.mu.Unlock()
	ok := true
	for _, s := range list.Sandboxes {
		if keep[s.ID] {
			continue
		}
		// A hotel that ignores the label filter (a miner hotel is
		// third-party code) must not get another request's rooms deleted.
		if s.Labels[batchLabel] != batchID || s.Labels[guestLabel] != guestID {
			continue
		}
		b.mu.Lock()
		turned := b.usageMeterOrphan(h, s.ID, guestID, listedAt, false) // not billable from here on (usage_meter.go)
		b.mu.Unlock()
		if turned { // durable before the delete, outside b.mu, bounded
			b.usageMeter.awaitDurable(usageTurnWait)
		}
		st, _, _, derr := h.do(waitForConnUntilDeadline(ctx), "DELETE", "/v1/sandboxes/"+url.PathEscape(s.ID), nil, nil, timeout)
		if derr != nil || (st != 204 && st != 404) {
			ok = false
			continue
		}
		b.mu.Lock()
		if rm := h.rooms[s.ID]; rm != nil { // the sync loop adopted it meanwhile
			b.release(h, rm)
		}
		b.noteOrphanRemovedLocked(h, batchID, s.ID) // counted once per room id (allowance.go)
		b.usageMeterOrphan(h, s.ID, guestID, listedAt, true)
		b.mu.Unlock()
		log.Printf("orphan room %s.%s of guest %s removed (create answer lost)", h.cfg.ID, s.ID, guestID)
	}
	return ok
}

// createHasTunables: the create body carries a non-null "tunables" object.
// The broker never reads or changes it; it goes to the one hotel that starts
// the room, in that room's own create body.
func createHasTunables(body []byte) bool {
	if !bytes.Contains(body, []byte(`"tunables"`)) {
		return false
	}
	var probe struct {
		Tunables json.RawMessage `json:"tunables"`
	}
	if json.Unmarshal(body, &probe) != nil {
		return false
	}
	t := bytes.TrimSpace(probe.Tunables)
	return len(t) > 0 && !bytes.Equal(t, []byte("null"))
}

// tunablesApplied: the hotel's create answer reports the room's tunables as applied.
func tunablesApplied(doc map[string]any) bool {
	t, ok := doc["tunables"].(map[string]any)
	if !ok {
		return false
	}
	sha, _ := t["sha256"].(string)
	return t["status"] == "applied" && len(sha) == 64
}

// hotelFailBackoff rests a hotel after a failed room start.
const hotelFailBackoff = 10 * time.Second

// perRequestRefusal reports a 403 code the hotel's front answers for one
// create, not for the hotel, so the hotel is not rested for it. An allow
// list: any other 403, coded or not, rests the hotel, because a front that
// refused every create with a code the broker does not know would otherwise
// take every guest's create at the first hotel, with no failover.
//   - owner_signature_*: the owner gate of a dedicated machine
//     (room-kit/room_receipts.py owner_gate and launch_gate; LAUNCH_MISMATCH
//     is owner_signature_launch_mismatch). The broker never rested for these.
//   - escape_fresh_disabled: a fresh Escape create (X-Escape-Fresh) on a
//     hotel whose plant is closed (room_receipts.py fresh_create_check). Only
//     such a create gets it, and it goes to its one hotel (pl.only), so no
//     other create is turned away by not resting.
func perRequestRefusal(code string) bool {
	return strings.HasPrefix(code, "owner_signature_") || code == "escape_fresh_disabled"
}

// restHotelLocked rests h for d after create answer why to guest g. A resting
// hotel takes no create and no ready-room claim from any guest, so the start
// of a rest is logged with the hotel, the guest and the answer (before 2 Dec
// 2026 a rest left no trace, and a 503 hotels_unavailable could not be traced
// to the create that caused it). A rest extended while it runs is not logged
// again. Caller holds b.mu.
func (b *broker) restHotelLocked(h *hotel, d time.Duration, g *guestState, why string) {
	now := time.Now()
	if !now.Before(h.backoffUntil) {
		log.Printf("hotel %s resting %s: a create for guest %s %s", h.cfg.ID, d, g.cfg.ID, why)
	}
	h.backoffUntil = now.Add(d)
}

// hotelCreateTimeout bounds one create call to a hotel. The hotel docker
// pull itself is 600s (sandbox_guest.py). A cold LFM3 pull on a sealed
// hotel (GHCR, about 1.2 GiB onto LUKS scratch) was dying as
// hotel_unreachable when this was 5 minutes. Prefetch is 30 minutes
// (images.go). 12 minutes covers the hotel pull plus start. A variable,
// not a constant, so a test can shorten it.
var hotelCreateTimeout = 12 * time.Minute

// nativeNetworkModes are the modes a native create may name. The hotel knows
// "public" (the old name of internet) and "none" as well (sandbox_api.py
// NETWORK_MODES), so those still pass through as before.
var nativeNetworkModes = map[string]bool{"internet": true, "deny_all": true, "allowlist": true, "public": true, "none": true}

// nativeNetwork is the network a native create sends the hotel. Same rule as
// the compat path (compatNetwork): a create that names no mode fails closed to
// deny_all. That covers no network, null, "", {} and an object whose mode is
// missing, null or "". Without this the hotel's own default (internet)
// applies, because sandbox_server.py reads a missing mode as "public" (AB#574).
// A mode the hotel does not know is refused before any hotel is asked. An
// object keeps its other fields; the hotel checks them.
func nativeNetwork(v any) (any, *apiErr) {
	switch n := v.(type) {
	case nil:
		return map[string]any{"mode": "deny_all", "allow": []any{}}, nil
	case string:
		if n == "" {
			return map[string]any{"mode": "deny_all", "allow": []any{}}, nil
		}
		if !nativeNetworkModes[n] {
			return nil, &apiErr{400, "invalid_network_mode", fmt.Sprintf("network must be internet, deny_all or allowlist, not %q", n)}
		}
		return n, nil
	case map[string]any:
		mode, ok := n["mode"]
		if !ok || mode == nil || mode == "" {
			out := make(map[string]any, len(n)+2)
			for k, x := range n {
				out[k] = x
			}
			out["mode"] = "deny_all"
			if out["allow"] == nil {
				out["allow"] = []any{}
			}
			return out, nil
		}
		if s, ok := mode.(string); !ok || !nativeNetworkModes[s] {
			return nil, &apiErr{400, "invalid_network_mode", fmt.Sprintf("network mode must be internet, deny_all or allowlist, not %v", mode)}
		}
		return n, nil
	}
	return nil, &apiErr{400, "invalid_network_mode", "network must be an object {\"mode\", \"allow\"} or a mode name"}
}

func (b *broker) handleCreate(w http.ResponseWriter, r *http.Request, g *guestState) {
	tRecv := time.Now()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeErr(w, 400, "bad_body", "cannot read body")
		return
	}
	if b.nativeIdemFirst(g, r) {
		b.nativeIdemCreate(w, r, g, raw, tRecv) // a key held by the native idempotency store (native_idem.go)
		return
	}
	if b.nativeReplays(g, r) {
		// A keyed create on the native door's replay (spec 2c section 2,
		// native_claim.go): the runner owns the key, and its owner runs
		// the create below past its caller.
		b.idemRun(w, r, g, raw, true, idemDoorNative, func(w http.ResponseWriter, body []byte, rq *claimRequest) {
			b.createNative(w, r, g, body, rq, true, tRecv)
		})
		return
	}
	if b.nativeIdemOn(g, r) {
		b.nativeIdemCreate(w, r, g, raw, tRecv) // a guest with native_idempotency on (native_idem.go)
		return
	}
	b.createNative(w, r, g, raw, b.nativeUnkeyedRequest(g, r, raw), false, tRecv)
}

// createNative runs one native create. rq: its request record when it may
// claim a ready room (spec 2c; nil otherwise). keyed: it runs under the
// native runner and outlives its caller (keyedCreateContext).
func (b *broker) createNative(w http.ResponseWriter, r *http.Request, g *guestState, raw []byte, rq *claimRequest, keyed bool, tRecv time.Time) {
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		// A JSON null is no object either: it would fail the first write
		// to payload, and under the runner leave its key in flight.
		writeErr(w, 400, "invalid_json", "request body is not JSON")
		return
	}
	named := nativeNamed(payload) // before the template is expanded (would-claim counter)
	// The dedicated marker (pin_only.go) is checked against the hotel as it is
	// now, before anything is placed; placement.selects holds it from here on.
	mark, present, merr := parseDedicatedHeader(r)
	if present && merr == nil {
		merr = b.checkDedicated(g, mark, payload)
	}
	if merr != nil {
		writeAPIErr(w, merr)
		return
	}
	// AB#683: either fresh header needs the #659 opt-in (default off). It is
	// refused before the headers are read or the replay table is asked, so a
	// guest without it learns nothing and nothing is sent.
	if hasFreshHeader(r) && !freshGuestOptedIn(g) {
		writeAPIErr(w, &apiErr{403, "escape_fresh_not_enabled", "this guest does not hold the fresh guest capability; the create was not sent"})
		return
	}
	// Both fresh headers or neither (escape_fresh_create.go).
	fresh, ferr := parseFreshCreate(r, raw)
	if ferr != nil {
		writeAPIErr(w, ferr)
		return
	}
	if fresh != nil {
		// A repeat of a create already made answers its first answer, before
		// any check that the room it made could now fail (the room limit).
		rec, e := b.freshReplays.lookup(g.cfg.ID, fresh)
		if e != nil {
			writeAPIErr(w, e)
			return
		}
		if rec != nil {
			if res, ok := b.freshReplays.await(r.Context(), rec); ok {
				b.finishCreate(w, res, tRecv)
			}
			return
		}
	}
	// The object form {"image", "registry_auth"} names its reference inside:
	// the same refusal applies to it (AB#817).
	if ref := createImageRef(payload); ref != "" {
		if e := imageRefRefusal(ref, true); e != nil {
			writeErr(w, e.status, e.code, e.msg)
			return
		}
	}
	authErr, withAuth := createRegistryAuth(payload)
	if authErr != nil {
		writeErr(w, authErr.status, authErr.code, authErr.msg)
		return
	}
	if e := applyCatalogTemplate(payload); e != nil {
		writeErr(w, e.status, e.code, e.msg)
		return
	}
	net, nerr := nativeNetwork(payload["network"])
	if nerr != nil {
		writeErr(w, nerr.status, nerr.code, nerr.msg)
		return
	}
	payload["network"] = net
	// storage_network is the broker's own field: the hotel never sees it.
	storageNet, serr := takeStorageNetwork(payload)
	if serr != nil {
		writeErr(w, serr.status, serr.code, serr.msg)
		return
	}
	// The fields as the customer sent them, template expanded, for the
	// native rule: the clamps and pl.apply below change the payload.
	view := make(map[string]any, len(payload))
	for k, v := range payload {
		view[k] = v
	}
	deadline, derr := createDeadline(payload, tRecv)
	if derr != nil {
		writeErr(w, derr.status, derr.code, derr.msg)
		return
	}
	count := 1
	if c, ok := payload["count"].(float64); ok {
		count = int(c)
	}
	if count < 1 || count > 10000 {
		writeErr(w, 400, "invalid_count", "count must be between 1 and 10000")
		return
	}
	wantBytes := r.Header.Get(returnCreateHeader) == "1"
	if wantBytes && count != 1 {
		writeErr(w, 400, "create_request_batch_unsupported", "the create bytes can be returned for a single create only (count 1)")
		return
	}
	if wantBytes && withAuth {
		// The bytes hold the registry login: they never travel back.
		writeErr(w, 400, "create_request_with_registry_auth", "the create bytes are not returned for a create with registry_auth")
		return
	}
	// A metered guest: allowance, size and lifetime before any hotel call (allowance.go).
	if e, retry := b.meteredCreate(g, payload, count); e != nil {
		writeLimitErr(w, e, retry)
		return
	}
	if fresh != nil {
		if e := freshPlainCreate(payload, count, wantBytes); e != nil {
			writeAPIErr(w, e)
			return
		}
	}
	pl, perr := b.placementFor(r.Context(), g, payload, mark)
	if perr != nil {
		writeAPIErr(w, perr)
		return
	}
	pl.storageNet = storageNet
	if fresh != nil {
		if e := b.pinFresh(g, fresh, &pl); e != nil {
			writeAPIErr(w, e)
			return
		}
	}
	pl.apply(payload)
	pl.image = createImageRef(payload)
	pl.deadline = deadline
	if e, retry := b.admitCreate(g, count, payload); e != nil {
		writeLimitErr(w, e, retry)
		return
	}
	ctx := withOwnerHeaders(r.Context(), r)
	var rec *freshRecord
	if fresh != nil {
		var isNew bool
		var e *apiErr
		rec, isNew, e = b.freshReplays.claim(g.cfg.ID, fresh)
		if !isNew {
			b.unreserve(g, 1) // admitCreate's reservation: no create runs here
			if e != nil {
				writeAPIErr(w, e)
			} else if res, ok := b.freshReplays.await(r.Context(), rec); ok {
				b.finishCreate(w, res, tRecv)
			}
			return
		}
		// The answer must not depend on whether the caller stayed: a lost
		// reply is recovered by a repeat, so the create runs to its end.
		ctx = context.WithoutCancel(ctx)
		if pl.deadline.IsZero() {
			// Bounded without the caller: wait for the pinned hotel's slot
			// at most this long, then answer create_timeout (nothing sent).
			pl.deadline = tRecv.Add(freshSlotWait)
		}
	}
	if keyed {
		ctx = keyedCreateContext(ctx, &pl, tRecv)
	}
	if b.pool != nil {
		// Spec 2c: the native rule, counted for every guest (the
		// would-claim counter); a match claims only for a request on the
		// claim path (rq: the guest has ready_rooms on) while the claim
		// journal takes wons. The claim path's reservation owner holds
		// admitCreate's reservation and hands it to createMany when it
		// gives up.
		k, rule := b.nativeReadyKeyOf(nativeClaimInput{view: view, payload: payload, count: count,
			header: present || fresh != nil || wantBytes || ownerHeadersFrom(ctx) != nil, key: r.Header.Get("Idempotency-Key")})
		flagOff, noPoolHotel := b.nativeGates(g, pl)
		b.pool.would.record(g.cfg.ID, gatesOf(flagOff, noPoolHotel, k == nil), k, rule, named)
		if k != nil && rq != nil && b.claimsOpen() {
			if b.claimReady(ctx, w, g, rq, payload, payload, k, pl, tRecv, &claimReservation{b: b, g: g}) {
				return
			}
		}
	}
	results := b.createMany(ctx, g, payload, count, tRecv, pl)
	if rec != nil {
		b.freshReplays.finish(rec, results[0])
	}
	if count == 1 {
		if wantBytes && results[0].status == 202 && results[0].doc != nil {
			results[0].doc["create_request_b64"] = base64.StdEncoding.EncodeToString(results[0].sent)
		}
		b.finishCreate(w, results[0], tRecv)
		return
	}
	var docs []any
	errs := map[string]int{}
	for _, res := range results {
		if res.status == 202 {
			docs = append(docs, res.doc)
			continue
		}
		code := strconv.Itoa(res.status)
		if e, ok := res.doc["error"].(map[string]string); ok {
			code += " " + e["code"]
		}
		errs[code]++
	}
	status := 202
	if len(docs) == 0 {
		status = results[0].status
		if ra := results[0].header.Get("Retry-After"); status >= 500 && ra != "" {
			w.Header().Set("Retry-After", ra) // sold_out: no hotel connection (AB#819); a hotel's 5xx (retry_after.go)
		} else if e, _ := results[0].doc["error"].(map[string]string); status == 429 && e["code"] == "disk_sold_out" {
			w.Header().Set("Retry-After", strconv.Itoa(diskSoldOutRetryAfter))
		} else if status == 429 {
			w.Header().Set("Retry-After", "5")
		}
	}
	out := map[string]any{"sandboxes": docs, "count": len(docs), "errors": errs}
	if ra, err := strconv.Atoi(w.Header().Get("Retry-After")); err == nil && status != 202 {
		out["retry_after"] = ra
	}
	writeJSON(w, status, out)
}

func (b *broker) finishCreate(w http.ResponseWriter, res createResult, tRecv time.Time) {
	res = withRetryAfterField(res) // Retry-After also as retry_after in the body (retry_after.go)
	for k, v := range res.header {
		w.Header()[k] = v
	}
	if res.status == 202 {
		q, _ := strconv.ParseFloat(res.header.Get("X-Broker-Queue-Ms"), 64)
		c, _ := strconv.ParseFloat(res.header.Get("X-Broker-Hotel-Ms"), 64)
		over := ms(time.Since(tRecv)) - q - c
		w.Header().Set("X-Broker-Overhead-Ms", strconv.FormatFloat(over, 'f', 2, 64))
		b.mu.Lock()
		if h := b.hotelByID(res.header.Get("X-Broker-Hotel")); h != nil {
			h.lat.overhead = append(h.lat.overhead, over)
		}
		b.mu.Unlock()
	}
	if res.doc != nil {
		writeJSON(w, res.status, res.doc)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(res.status)
	_, _ = w.Write(res.body)
}

// ---------------------------------------------------------------- route

// terminalsRefused says why the terminal routes of room bid stay closed, or
// "" when they may go on to its hotel. The broker cannot see which room kit a
// hotel runs, so only operator hotels named in terminal_hotels pass. A miner
// runs a kit the operator did not install, so a miner hotel never passes.
func (b *broker) terminalsRefused(bid string) string {
	hotelID, _, _ := strings.Cut(bid, ".")
	if h := b.hotelByID(hotelID); h != nil && isMinerHotel(h) {
		return "room terminals are disabled on miner hotels; use exec"
	}
	if !slices.Contains(b.cfg.TerminalHotels, hotelID) {
		return "room terminals are disabled on this hotel (not on the broker terminal allowlist); use exec"
	}
	return ""
}

// isMinerHotel reports whether an SN94 miner runs h. The hotkey is the mark;
// the miner label and the id prefix of miner joins (miner-<hex>) also count,
// so a miner machine joined without a hotkey stays closed.
func isMinerHotel(h *hotel) bool {
	return h.cfg.MinerHotkey != "" || h.labels()["miner"] == "true" || strings.HasPrefix(h.cfg.ID, "miner-")
}

func (b *broker) handleRoom(w http.ResponseWriter, r *http.Request, g *guestState, rest string) {
	tRecv := time.Now()
	bid, tail, _ := strings.Cut(rest, "/")
	// The tail is decoded and goes to the hotel by string concatenation, so a
	// decoded "?" or "#" would turn the rest into a query or fragment there and
	// slip past the gates below ("desktop%3F" reaches the hotel's /desktop).
	// No hotel route works with one, so refuse it before any gate.
	if strings.ContainsAny(tail, "?#") {
		writeErr(w, 400, "invalid_path", "a sandbox path cannot contain an encoded ? or #")
		return
	}
	// The gates below key on the first tail segment without any ";params":
	// the hotel's router (urlparse) drops ";params" from the last segment, so
	// "desktop;x" or "terminals;x" reaches the same hotel route as the bare name.
	gate, _, _ := strings.Cut(tail, "/")
	gate, _, _ = strings.Cut(gate, ";")
	// Room terminals open only on hotels known to run a package where a
	// terminal line goes through the runtime's exec (B154).
	if gate == "terminals" {
		if why := b.terminalsRefused(bid); why != "" {
			writeErr(w, 403, "terminals_disabled", why)
			return
		}
	}
	// The hotel's own desktop routes stay closed on every hotel: the broker
	// pumps a WebSocket for terminals (terminal_ws.go) and guest port dials
	// (guest_port_ws.go); the availability answer names the hotel's internal
	// address. A desktop runs over exec. This sits before the WebSocket branch
	// below on purpose.
	if gate == "desktop" {
		writeErr(w, 403, "desktop_disabled", "room desktop routes are disabled on every hotel; drive a desktop over exec")
		return
	}
	// The tail goes to the hotel as part of its path. A dot segment would
	// climb out of this room if anything between us and the hotel normalized it.
	for _, seg := range strings.Split(tail, "/") {
		if seg == "." || seg == ".." {
			writeErr(w, 400, "invalid_path", "a sandbox path cannot contain . or .. segments")
			return
		}
	}
	// A background exec's result outlives its room (AB#733): read and stop it
	// by the guest and room stored on the exec, not the live room list.
	if strings.HasPrefix(tail, "execs/") && (r.Method == "GET" || r.Method == "DELETE") && !strings.Contains(strings.TrimPrefix(tail, "execs/"), "/") {
		b.nativeExecPoll(w, r, g, bid, strings.TrimPrefix(tail, "execs/"))
		return
	}
	hotelID, hid, ok := strings.Cut(bid, ".")
	h := b.hotelByID(hotelID)
	// A room of this guest that ended answers 410 with why (ended.go); a
	// wrong id or another guest's room stays 404. After the exec poll above,
	// so exec results of a gone room still read.
	if !ok || h == nil {
		if !b.writeGone(w, g, bid) {
			writeErr(w, 404, "sandbox_not_found", "no sandbox "+bid)
		}
		return
	}
	b.mu.Lock()
	rm := h.rooms[hid]
	owned := rm != nil && rm.guest != "" && rm.guest == g.cfg.ID // an unlabeled room belongs to no guest
	b.mu.Unlock()
	if !owned {
		if r.Method == "DELETE" && tail == "" && b.revokedAndRemoved(g, bid) {
			// A repeated delete of a claimed room that is gone answers from
			// the completion the broker kept (claims_revoke.go).
			w.WriteHeader(204)
			return
		}
		if !b.writeGone(w, g, bid) {
			writeErr(w, 404, "sandbox_not_found", "no sandbox "+bid)
		}
		return
	}
	// Every room route enters the room (claims_revoke.go): a revoked claimed
	// room answers 409 sandbox_deleting except to a DELETE of itself, and a
	// revoke cancels a claimed room's calls. Other rooms: today's path.
	del := r.Method == "DELETE" && tail == ""
	reqCtx := r.Context() // the guest's request alone: a revoke does not cancel it (the snapshot route)
	ectx, leave, refusal := b.enterRoom(reqCtx, rm, del)
	defer leave()
	if refusal != nil {
		writeErr(w, refusal.status, refusal.code, refusal.msg)
		return
	}
	r = r.WithContext(ectx)
	b.mu.Lock()
	claimed := rm.mapping != nil
	b.mu.Unlock()
	if del && claimed {
		writeNativeRevokeAnswer(w, bid, b.revokeClaimed(rm, nil))
		return
	}
	// A Hippius room's storage for its own guest (room_storage.go); no
	// hotel has this route.
	if gate == "storage" && tail == "storage" && r.Method == "GET" {
		b.handleRoomStorage(w, bid)
		return
	}
	// The proof lives on the guest's receipts front, not its sandbox API.
	// Resolve the route's room under this guest before selecting that endpoint.
	if gate == "release-proof" {
		// On a claimed room written only if complete before a revoke (claims_revoke.go).
		b.fenceAnswer(w, rm, claimed, false, func(w http.ResponseWriter) { b.handleRoomReleaseProof(w, r, g, h, hid, tail) })
		return
	}
	// A terminal or guest-port WebSocket goes to the hotel as a raw byte pump
	// (terminal_ws.go, guest_port_ws.go), after the allowlist and ownership
	// checks above. A plain GET on the same path takes the normal route below.
	if isWebSocketUpgrade(r) && terminalWSTail(tail) {
		b.proxyTerminalWS(w, r, h, hid, bid, tail)
		return
	}
	if isWebSocketUpgrade(r) && guestPortWSTail(tail) {
		b.proxyGuestPortWS(w, r, h, g.cfg.ID, hid, bid, tail)
		return
	}
	if b.networkFixedRefusal(w, rm, gate, r.Method) { // a claimed room's expose (ready_rooms.go)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 256<<20+1))
	if len(body) > 256<<20 {
		// Forwarding the first 256 MiB would write a short file and answer 200.
		writeErr(w, 413, "request_too_large", "the body is over 256 MiB")
		return
	}
	// A live network change on a room whose disk is on Hippius (room_storage.go):
	// refused when it would cut the storage host unless storage_network is
	// false. The flag is the broker's own and never reaches the hotel.
	// The hotel reads the route without ";params", so this does too.
	if routeTail, _, _ := strings.Cut(tail, ";"); routeTail == "network" && (r.Method == "PUT" || r.Method == "POST" || r.Method == "PATCH") {
		var nreq map[string]any
		if json.Unmarshal(body, &nreq) == nil && nreq != nil {
			if msg := b.roomStorageNetworkGuard(bid, nreq, nreq["storage_network"]); msg != "" {
				writeErr(w, 409, "storage_network_needed", msg)
				return
			}
			if _, has := nreq["storage_network"]; has {
				delete(nreq, "storage_network")
				body, _ = json.Marshal(nreq)
			}
		}
	}
	// A claimed room's lifetime change takes the room's turn before its
	// allowance check and holds it until its answer; its granted record is
	// written before the call (claims_deadline.go).
	var life *claimLifetime
	if claimed && lifetimeRoute(r.Method, gate, tail) {
		l, err := b.beginLifetime(r.Context(), rm)
		if err != nil {
			e := b.lifetimeRefusal(rm)
			writeErr(w, e.status, e.code, e.msg)
			return
		}
		life = l
		defer life.end()
	}
	// A metered guest: a lifetime route is a new admission (allowance.go).
	body, pass := b.meteredRoomRoute(w, r, g, h, hid, gate, tail, body)
	if !pass {
		return
	}
	if life != nil {
		var e *apiErr
		if body, e = life.prepare(body); e != nil {
			writeErr(w, e.status, e.code, e.msg)
			return
		}
	}
	if r.Method == "POST" && tail == "snapshot" {
		// On a claimed room written only if complete before a revoke
		// (claims_revoke.go); a snapshot the hotel made for a withheld answer
		// is deleted there, since the client never learns its id. The hotel
		// call runs on reqCtx, not the room call a revoke cancels: the hotel
		// captures a snapshot inside the request and finishes it when the
		// broker goes away, so a cancel would stop nothing there and only
		// lose the id the delete needs. A client that goes away still ends it.
		var saved savedSnapshot
		fenced := b.fenceAnswer(w, rm, claimed, false, func(w http.ResponseWriter) { saved = b.roomSnapshot(w, r, reqCtx, g, h, hid, body) })
		if fenced && saved.sid != "" {
			b.deleteFencedSnapshot(rm, g, saved.sid)
		} else if !fenced && saved.sid != "" {
			b.onSnapshotSaved(g, h, saved)
		}
		return
	}
	if b.routeNativeExec(w, r, g, rm, bid, tail, body) {
		return
	}
	// Hotel ids (nc-sealed.sbx_…) proxy the body as-is. Reject a string cmd
	// here so the hotel path matches the client UUID path and the docs.
	if r.Method == "POST" && tail == "exec" {
		if err := requireExecCmdList(body); err != nil {
			writeErr(w, 400, "invalid_exec", err.Error())
			return
		}
	}
	path := "/v1/sandboxes/" + url.PathEscape(hid)
	if tail != "" {
		path += "/" + tail
	}
	timeout := 2 * time.Minute
	if strings.HasSuffix(tail, "exec") || strings.HasSuffix(tail, "wait") {
		timeout = 20 * time.Minute
		// A long exec must not lose its answer: wait for its own limit plus a margin.
		var req struct {
			Timeout float64 `json:"timeout_seconds"`
		}
		if json.Unmarshal(body, &req) == nil && req.Timeout > 0 {
			if t := time.Duration(req.Timeout)*time.Second + 2*time.Minute; t > timeout {
				timeout = t
			}
		}
	}
	if life != nil {
		timeout = claimLifetimeTimeout // the turn is held until the answer or this
	}
	var bodyArg []byte
	if r.Method != "GET" && r.Method != "DELETE" {
		bodyArg = body
	}
	tDispatch := time.Now()
	callCtx := r.Context()
	if r.Method == "DELETE" && tail == "" {
		// A room delete that gave up would leave the room running on a full
		// hotel: it waits for a connection until its deadline, as before.
		callCtx = waitForConnUntilDeadline(callCtx)
	}
	status, hdr, out, err := h.doHeaders(callCtx, h.cfg.API, r.Method, path, r.URL.Query(), bodyArg, timeout, guestPortHeaders(r, tail))
	if life != nil {
		life.answered(status, out, err)
	}
	if claimed {
		// An answer already read is written only if it arrived before a
		// revoke of the room (design 4, claims_revoke.go).
		readAt := time.Now()
		if err != nil {
			readAt = time.Time{}
		}
		if b.fenced(rm, readAt) {
			writeErr(w, 409, "sandbox_deleting", "this sandbox is being deleted")
			return
		}
	}
	// AB#741: the same split as a create (X-Broker-Queue-Ms, X-Broker-Hotel-Ms) on
	// every answer that went to the hotel, failures included, so a burst of execs
	// can be split into broker and hotel time per request. Here the "queue" is the
	// broker's own time before the hotel call (reading the body, the room lookup);
	// this path has no wait slot. An answer without them was refused by the broker
	// before the hotel was asked.
	setBrokerTiming(w.Header(), h.cfg.ID, tDispatch.Sub(tRecv), time.Since(tDispatch))
	if err != nil {
		writeHotelErr(w, h, err)
		return
	}
	if r.Method == "DELETE" && tail == "" && (status == 204 || status == 404) {
		b.roomDeleteAnswered(rm, status)
		b.roomStorageDeleted(bid)    // a Hippius room's folder ends (room_storage.go)
		b.dropNativeExecsOfRoom(bid) // its saved command output ends with it (nativeexec.go)
	}
	for _, k := range []string{"Content-Type", "Content-Range", "Content-Length", "Retry-After", "Accept-Ranges"} {
		if v := hdr.Get(k); v != "" {
			w.Header().Set(k, v)
		}
	}
	copyRoomHeaders(w.Header(), hdr)
	// Signed receipts must reach the guest byte for byte: no id rewrite there.
	if strings.HasPrefix(hdr.Get("Content-Type"), "application/json") && tail != "receipts" {
		out = bytes.ReplaceAll(out, []byte(`"`+hid+`"`), []byte(`"`+bid+`"`))
		if tail == "exec" && status == 200 {
			out = truncateExecJSON(out)
		}
		w.Header().Del("Content-Length")
		// The room document itself says what its placement isolates.
		if r.Method == "GET" && tail == "" && status == 200 {
			var doc map[string]any
			if json.Unmarshal(out, &doc) == nil {
				doc["hotel"] = h.cfg.ID
				doc["isolation"] = isolationDoc(h, doc)
				b.claimedView(doc, rm) // a claimed room: the customer's labels and the win time
				b.roomStorageDocs([]map[string]any{doc})
				if re, err := json.Marshal(doc); err == nil {
					out = re
				}
			}
		} else if status < 300 && b.roomHasStorage(bid) {
			// Any other answer that carries the room's resources keeps the
			// ordered disk_gib of a Hippius room (room_storage.go).
			var doc map[string]any
			if json.Unmarshal(out, &doc) == nil && doc["resources"] != nil {
				b.roomStorageDocAs(bid, doc)
				if re, err := json.Marshal(doc); err == nil {
					out = re
				}
			}
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(out)
}

// setBrokerTiming names the hotel and splits the broker's time into the wait
// before the hotel call (queue) and the hotel call itself, in milliseconds.
func setBrokerTiming(dst http.Header, hotelID string, queue, call time.Duration) {
	dst.Set("X-Broker-Hotel", hotelID)
	dst.Set("X-Broker-Queue-Ms", strconv.FormatFloat(ms(queue), 'f', 1, 64))
	dst.Set("X-Broker-Hotel-Ms", strconv.FormatFloat(ms(call), 'f', 1, 64))
}

// copyRoomHeaders passes the hotel's X-Room-* headers (for example the signed
// receipt of a sealed hotel, X-Room-Receipt) to the guest unchanged.
// guestPortForward is what a guest port dial (POST ports/<n>/http, AB#605)
// passes on to the hotel: the guest method and target, and the request
// headers the API forwards to a guest (e2b_envd_proxy _FORWARD_REQUEST).
// Credentials, cookies and Host never go on.
var guestPortForward = []string{
	"X-Guest-Method", "X-Guest-Target",
	// Not Accept-Encoding: forwarding it turns off Go's transparent gunzip, and the
	// answer's Content-Encoding is not copied back, so a gzipping guest app would
	// reach the browser as compressed bytes labelled plain.
	"Accept", "Content-Type", "Content-Encoding", "User-Agent", "Range",
}

// guestPortHeaders is the extra hotel request header set for a guest port
// dial, nil for every other room route. Without X-Guest-Method and
// X-Guest-Target the hotel dials GET / whatever the caller asked (AB#772).
func guestPortHeaders(r *http.Request, tail string) http.Header {
	parts := strings.Split(tail, "/")
	if r.Method != "POST" || len(parts) != 3 || parts[0] != "ports" || parts[2] != "http" {
		return nil
	}
	extra := http.Header{}
	for _, k := range guestPortForward {
		if v := r.Header.Values(k); len(v) > 0 {
			extra[k] = v
		}
	}
	return extra
}

func copyRoomHeaders(dst, src http.Header) {
	for k, v := range src {
		if strings.HasPrefix(k, "X-Room-") {
			dst[k] = v
		}
	}
}

// requireExecCmdList enforces the published contract: cmd / command must be a
// non-empty list of non-empty strings. A shell string is refused.
func requireExecCmdList(raw []byte) error {
	var req map[string]any
	if json.Unmarshal(raw, &req) != nil {
		return fmt.Errorf("request body is not JSON")
	}
	cmd := req["command"]
	if cmd == nil {
		cmd = req["cmd"]
	}
	if cmd == nil {
		return fmt.Errorf("cmd is required")
	}
	list, ok := cmd.([]any)
	if !ok || len(list) == 0 {
		return fmt.Errorf("cmd must be a non-empty list of strings")
	}
	for _, x := range list {
		s, ok := x.(string)
		if !ok || s == "" {
			return fmt.Errorf("cmd must be a non-empty list of strings")
		}
	}
	return nil
}

// execOutputCapBytes is the maximum stdout/stderr the broker returns on an
// exec. Matches the hotel guest cap; a hotel that forgets to truncate is
// clipped here and marked truncated.
const execOutputCapBytes = 16 << 20

// clipExecDoc caps stdout/stderr on an exec JSON object and sets truncated
// when either stream was longer than the cap.
func clipExecDoc(doc map[string]any) {
	for _, k := range []string{"stdout", "stderr"} {
		s, ok := doc[k].(string)
		if !ok {
			continue
		}
		b := []byte(s)
		if len(b) > execOutputCapBytes {
			doc[k] = string(b[:execOutputCapBytes])
			doc["truncated"] = true
		}
	}
}

// truncateExecJSON caps stdout/stderr in an exec JSON answer and sets
// truncated when either stream was longer than the cap.
func truncateExecJSON(out []byte) []byte {
	var doc map[string]any
	if json.Unmarshal(out, &doc) != nil {
		return out
	}
	before, _ := json.Marshal(doc)
	clipExecDoc(doc)
	re, err := json.Marshal(doc)
	if err != nil || bytes.Equal(before, re) {
		return out
	}
	return re
}

// handleHotelDoc passes a hotel's attestation or receipt chain to a guest:
// GET /v1/hotels/<id>/attestation and GET /v1/hotels/<id>/receipts.
// The hotel chain is one list per boot. A guest sees only receipts for rooms
// they have owned. An ops key sees the whole chain.
func (b *broker) handleHotelDoc(w http.ResponseWriter, r *http.Request, rest string, g *guestState) {
	id, doc, _ := strings.Cut(rest, "/")
	h := b.hotelByID(id)
	if h != nil && doc == "attest" && r.Method == "POST" {
		b.handleHotelAttest(w, r, h, g)
		return
	}
	if h == nil || (doc != "attestation" && doc != "receipts") || r.Method != "GET" {
		writeErr(w, 404, "route_not_found", "no such hotel document")
		return
	}
	// The receipt chain of a hotel outside the guest's list (for example one
	// dedicated to another guest) is not this guest's, ops included. The
	// attestation stays public: it proves the machine, not anyone's work.
	if doc == "receipts" && !g.limitsAllow(b, h.cfg.ID) {
		writeErr(w, 404, "route_not_found", "no such hotel document")
		return
	}
	if doc == "receipts" && !g.cfg.Ops {
		// Walk the hotel chain so a busy hotel's oldest page does not hide
		// this guest's newer receipts (CONST / Affinities empty /receipts).
		filtered, ferr := b.filterGuestHotelReceipts(r.Context(), h, g.cfg.ID, r.URL.Query())
		if ferr != nil {
			writeErr(w, 502, "receipts_unreadable", "hotel receipt chain could not be filtered")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Del("Content-Length")
		w.WriteHeader(200)
		_, _ = w.Write(filtered)
		return
	}
	status, hdr, out, err := h.doBase(r.Context(), h.cfg.Health, "GET", "/room/"+doc, r.URL.Query(), nil, time.Minute)
	if err != nil {
		writeHotelErr(w, h, err)
		return
	}
	if status == 200 && doc == "receipts" {
		after, _ := strconv.Atoi(r.URL.Query().Get("after"))
		b.archiveHotelPage(h, after, out)
	}
	if v := hdr.Get("Content-Type"); v != "" {
		w.Header().Set("Content-Type", v)
	}
	w.Header().Del("Content-Length")
	w.WriteHeader(status)
	_, _ = w.Write(out)
}

// hotelAttestBodyMax caps POST /v1/hotels/<id>/attest. The body is 128 hex
// characters, plus for an Escape rd-claims-v1 report the receipt claims in
// escape_claims_b64 (the hotel takes up to 12 KiB of claims, about 2 KiB today).
const hotelAttestBodyMax = 20480

// handleHotelAttest passes POST /v1/hotels/<id>/attest to the hotel's
// POST /room/attest: a fresh SEV-SNP report whose REPORT_DATA is the 64
// bytes the caller sent. Like GET attestation, a fresh chip report proves
// the machine, not a room — so guest hotel lists do not gate this route
// (creates, receipts, and secrets still do). Optional sandbox_id in the
// body is still checked against this guest's rooms on h. The hotel
// validates the body and rate-limits per guest.
func (b *broker) handleHotelAttest(w http.ResponseWriter, r *http.Request, h *hotel, g *guestState) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, hotelAttestBodyMax))
	if err != nil {
		writeErr(w, 413, "body_too_large", "attest body over 20480 bytes")
		return
	}
	// "sandbox_id" asks for that room's signed create receipt too. Only a
	// room of this guest on this hotel: another guest's room is a 404, as on
	// the receipts route. The broker id <hotel>.<id> becomes the hotel's id.
	if body, err = b.attestRoom(body, h, g); err != nil {
		writeErr(w, 404, "room_not_found", err.Error())
		return
	}
	// Pass the guest id so the hotel rate-limits attest per guest, not per
	// hotel (shared hotels serve many Escape / capacity callers).
	status, hdr, out, err := h.doHeaders(
		r.Context(), h.cfg.Health, "POST", "/room/attest", nil, body, time.Minute,
		http.Header{guestHeader: {g.cfg.ID}},
	)
	if err != nil {
		writeHotelErr(w, h, err)
		return
	}
	for _, k := range []string{"Content-Type", "Retry-After"} {
		if v := hdr.Get(k); v != "" {
			w.Header().Set(k, v)
		}
	}
	w.Header().Del("Content-Length")
	w.WriteHeader(status)
	_, _ = w.Write(out)
}

// attestRoom checks the attest body's optional "sandbox_id" against the
// guest's rooms on h and rewrites it to the hotel's room id. A body without
// it, or that is not JSON, goes to the hotel unchanged (the hotel validates).
func (b *broker) attestRoom(body []byte, h *hotel, g *guestState) ([]byte, error) {
	var doc map[string]any
	if json.Unmarshal(body, &doc) != nil {
		return body, nil
	}
	raw, ok := doc["sandbox_id"]
	if !ok || raw == nil {
		return body, nil
	}
	id, _ := raw.(string)
	hid := strings.TrimPrefix(id, h.cfg.ID+".")
	if id == "" || !b.guestRoomIDs(g.cfg.ID, h.cfg.ID)[hid] {
		return nil, fmt.Errorf("no room %q of this guest on hotel %s", id, h.cfg.ID)
	}
	doc["sandbox_id"] = hid
	return json.Marshal(doc)
}

// ---------------------------------------------------------------- gather

// fanout asks every hotel in the guest's list. A hotel outside the list is
// not asked: it may hang, and its id and totals are not the guest's.
func (b *broker) fanout(ctx context.Context, g *guestState, path string, q url.Values) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, h := range b.hotelList() {
		if !g.limitsAllow(b, h.cfg.ID) {
			continue
		}
		wg.Add(1)
		go func(h *hotel) {
			defer wg.Done()
			status, _, body, err := h.do(ctx, "GET", path, q, nil, 30*time.Second)
			mu.Lock()
			defer mu.Unlock()
			if err != nil || status != 200 {
				out[h.cfg.ID] = json.RawMessage(`{"error":"unavailable"}`)
				return
			}
			out[h.cfg.ID] = body
		}(h)
	}
	wg.Wait()
	return out
}

func (b *broker) handleList(w http.ResponseWriter, r *http.Request, g *guestState) {
	q := r.URL.Query()
	q.Add("label", guestLabel+"="+g.cfg.ID)
	parts := b.fanout(r.Context(), g, "/v1/sandboxes", q)
	all := []map[string]any{}
	errs := map[string]string{}
	for hid, raw := range parts {
		var doc struct {
			Sandboxes []map[string]any `json:"sandboxes"`
			Error     any              `json:"error"`
		}
		if json.Unmarshal(raw, &doc) != nil || doc.Error != nil {
			errs[hid] = "unavailable"
			continue
		}
		for _, s := range doc.Sandboxes {
			if id, ok := s["id"].(string); ok {
				s["id"] = hid + "." + id
			}
			s["hotel"] = hid
			if h := b.hotelByID(hid); h != nil {
				s["isolation"] = isolationDoc(h, s)
			}
			all = append(all, s)
		}
	}
	// Claimed rooms carry the pool's hotel labels: listed from the broker's
	// mapping (claims_state.go). Nothing more is asked with none.
	claimed, cerrs := b.claimedRoomDocs(r.Context(), g, r.URL.Query())
	for hid, list := range claimed {
		for _, s := range list {
			if id, ok := s["id"].(string); ok {
				s["id"] = hid + "." + id
			}
			s["hotel"] = hid
			if h := b.hotelByID(hid); h != nil {
				s["isolation"] = isolationDoc(h, s)
			}
			all = append(all, s)
		}
	}
	for hid, e := range cerrs {
		if _, ok := errs[hid]; !ok {
			errs[hid] = e
		}
	}
	b.roomStorageDocs(all) // Hippius rooms: the ordered disk_gib and storage (room_storage.go)
	sort.Slice(all, func(i, j int) bool { return fmt.Sprint(all[i]["id"]) < fmt.Sprint(all[j]["id"]) })
	writeJSON(w, 200, map[string]any{"sandboxes": all, "count": len(all), "hotel_errors": errs})
}

func sumInto(dst map[string]any, src map[string]any) {
	for k, v := range src {
		switch x := v.(type) {
		case float64:
			d, _ := dst[k].(float64)
			dst[k] = d + x
		case map[string]any:
			sub, _ := dst[k].(map[string]any)
			if sub == nil {
				sub = map[string]any{}
				dst[k] = sub
			}
			sumInto(sub, x)
		}
	}
}

func (b *broker) handleQuota(w http.ResponseWriter, r *http.Request, g *guestState) {
	parts := b.fanout(r.Context(), g, "/v1/quota", nil)
	total := map[string]any{}
	hotels := map[string]any{}
	for hid, raw := range parts {
		var doc map[string]any
		if json.Unmarshal(raw, &doc) != nil || doc["error"] != nil {
			hotels[hid] = "unavailable"
			continue
		}
		sumInto(total, map[string]any{"limits": doc["limits"], "usage": doc["usage"]})
		hotels[hid] = map[string]any{"limits": doc["limits"], "usage": doc["usage"]}
	}
	b.mu.Lock()
	mine := 0
	for _, h := range b.hotelList() {
		for _, rm := range h.rooms {
			if rm.guest == g.cfg.ID && rm.state == stRunning {
				mine++
			}
		}
	}
	lim := g.limits
	fresh := b.freshGuestAdvertisement(g, lim)
	b.mu.Unlock()
	allowed := lim.Hotels
	if allowed == nil {
		allowed = []string{}
	}
	total["hotels"] = hotels
	total["guest"] = map[string]any{"id": g.cfg.ID, "running_sandboxes": mine, "max_rooms": lim.maxRooms(),
		"max_creates_per_minute": lim.MaxCreatesPerMinute, "default_sealed": lim.DefaultSealed, "allowed_hotels": allowed}
	if fresh != nil {
		total["escape_fresh_guest"] = fresh
	}
	// The fresh guest capability must not outlive a broker downgrade (AB#683).
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, total)
}

// A hotel's /v1/usage prices its hours with an illustrative rate card (cathedral/sandbox_api.py
// Pricing), about 8x the list price on 21 Nov 2026 (AB#870). The broker holds no price, so a guest
// gets hours only: each hotel part keeps an allowlist of fields, and the answer says where prices are.
const usageCostNote = "not_priced_here"
const usagePriceDoc = "https://cathedral.computer/pricing/"

func usageHoursOnly(raw json.RawMessage) any {
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return map[string]any{"error": "unavailable"}
	}
	if e, ok := doc["error"]; ok {
		return map[string]any{"error": e}
	}
	out := map[string]any{}
	if v, ok := doc["group_by"].(string); ok {
		out["group_by"] = v
	}
	if v, ok := doc["snapshot_gib_months"].(float64); ok {
		out["snapshot_gib_months"] = v
	}
	groups := map[string]any{}
	if gs, ok := doc["groups"].(map[string]any); ok {
		for name, gv := range gs {
			gm, ok := gv.(map[string]any)
			if !ok {
				continue
			}
			kept := map[string]any{}
			for _, k := range []string{"sandbox_hours", "vcpu_hours", "gib_hours"} {
				if v, ok := gm[k].(float64); ok {
					kept[k] = v
				}
			}
			groups[name] = kept
		}
	}
	out["groups"] = groups
	return out
}

func (b *broker) usageParts(r *http.Request, g *guestState) map[string]any {
	q := r.URL.Query()
	q.Add("label", guestLabel+"="+g.cfg.ID)
	parts := map[string]any{}
	for hid, raw := range b.fanout(r.Context(), g, "/v1/usage", q) {
		parts[hid] = usageHoursOnly(raw)
	}
	b.addClaimedUsage(parts, g, r.URL.Query()) // claimed rooms count from the win (claims_state.go)
	return parts
}

func (b *broker) handleUsage(w http.ResponseWriter, r *http.Request, g *guestState) {
	writeJSON(w, 200, map[string]any{"hotels": b.usageParts(r, g), "cost": usageCostNote, "price_doc": usagePriceDoc})
}

func (b *broker) handleBulkDelete(w http.ResponseWriter, r *http.Request, g *guestState) {
	q := r.URL.Query()
	if len(q["label"]) == 0 {
		writeErr(w, 400, "invalid_label", "bulk delete requires a label filter")
		return
	}
	// Creates in flight that match this filter are deleted too (inflight.go).
	b.mu.Lock()
	b.addTombstone(g.cfg.ID, q["label"], time.Now())
	b.mu.Unlock()
	q.Add("label", guestLabel+"="+g.cfg.ID)
	res := map[string]int{}
	claimBusy := false
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, h := range b.hotelList() {
		if !g.limitsAllow(b, h.cfg.ID) { // a guest has no rooms outside its list
			continue
		}
		wg.Add(1)
		go func(h *hotel) {
			defer wg.Done()
			gone := b.bulkDeleteTargets(r.Context(), h, q) // sighted now, ended on success (usage_meter.go)
			status, busy := bulkDeleteFromHotel(r.Context(), h, q)
			if status >= 200 && status < 300 {
				b.usageMeterBulkDeleted(gone)
			}
			mu.Lock()
			res[h.cfg.ID] = status
			claimBusy = claimBusy || busy
			mu.Unlock()
		}(h)
	}
	wg.Wait()
	// The guest's claimed rooms carry the pool's hotel labels, so the hotel
	// bulk delete never reaches them: each one whose customer labels match is
	// revoked on its own (claims_revoke.go), and the answer gains a claimed
	// map, present only when the filter matched a claimed room.
	claimed, notRecorded := b.revokeClaimedRooms(g, customerFilters(g, r.URL.Query()), isCompat(r))
	if notRecorded {
		w.Header().Set("Retry-After", "1")
		writeJSON(w, 503, map[string]any{"error": map[string]string{
			"code": "bulk_delete_not_recorded", "message": "a claimed room's delete could not be recorded in time; it is fenced and no longer billed; retry the bulk delete",
		}, "hotels": res, "claimed": claimed})
		return
	}
	if claimBusy {
		doc := map[string]any{"error": map[string]string{
			"code": "bulk_delete_claim_busy", "message": "bulk deletion may be incomplete after a room claim; retry it",
		}, "hotels": res}
		if len(claimed) > 0 {
			doc["claimed"] = claimed
		}
		writeJSON(w, 409, doc)
		return
	}
	doc := map[string]any{"hotels": res}
	if len(claimed) > 0 {
		doc["claimed"] = claimed
	}
	writeJSON(w, 200, doc)
}

// roomDeleteAnswered applies a room delete the hotel answered 204 or 404:
// the room is on its way out and its run ends (usage_meter.go; a claimed
// room's run is its customer's). The caller does not hold b.mu.
func (b *broker) roomDeleteAnswered(rm *room, status int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	live := rm.state == stRunning // not already marked gone by the sync loop
	if live {
		rm.state, rm.vanished = stDeleting, time.Now()
	}
	rm.deleteSent = true
	b.usageMeter.end(rm.runID(), time.Now(), status == 204 && live) // the run's ended reading (usage_meter.go)
}

// A claim's lifetime call is bounded at the hotel. Retry only its explicit
// refusal; another 409 can mean a permanent problem and must keep its status.
func bulkDeleteFromHotel(ctx context.Context, h *hotel, q url.Values) (int, bool) {
	deadline := time.Now().Add(12 * time.Second)
	sawClaimBusy := false
	for {
		status, _, body, err := h.do(waitForConnUntilDeadline(ctx), "DELETE", "/v1/sandboxes", q, nil, 30*time.Minute)
		if err != nil {
			if sawClaimBusy {
				return 409, true
			}
			return 502, false
		}
		if status != 409 || errCodeOf(body) != "bulk_delete_claim_busy" {
			return status, sawClaimBusy && (status < 200 || status >= 300)
		}
		sawClaimBusy = true
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 409, true
		}
		wait := min(100*time.Millisecond, remaining)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 409, true
		case <-timer.C:
		}
	}
}

// ---------------------------------------------------------------- stats

func pct(xs []float64) map[string]float64 {
	if len(xs) == 0 {
		return map[string]float64{"n": 0}
	}
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	at := func(p float64) float64 { return s[int(p*float64(len(s)-1))] }
	return map[string]float64{"n": float64(len(s)), "p50": at(0.5), "p95": at(0.95), "p99": at(0.99), "max": s[len(s)-1]}
}

func (b *broker) handleStats(w http.ResponseWriter, r *http.Request, g *guestState) {
	if r.Method == "POST" && !g.cfg.Ops {
		writeErr(w, 403, "forbidden", "this key may not reset the broker counters")
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if r.Method == "POST" {
		for _, h := range b.hotelList() {
			h.created, h.failed, h.rejected, h.lat = 0, 0, 0, latencies{}
			h.conns.waits.Store(0)
			h.conns.refused.Store(0)
		}
		for _, x := range b.guests {
			x.created, x.failed, x.rejected = 0, 0, 0
		}
		writeJSON(w, 200, map[string]string{"reset": "ok"})
		return
	}
	hotels := []any{}
	now := time.Now()
	for _, h := range b.hotelList() {
		running := 0
		for _, rm := range h.rooms {
			if rm.state == stRunning {
				running++
			}
		}
		pullsUsed, refillPulls := h.createPulls.slotUse()
		row := map[string]any{
			"id": h.cfg.ID, "ok": h.ok, "drain": h.drain(), "list_silent": h.listSilent, "sealed": h.cfg.Sealed, "slots": h.slots, "broker_running": running, "queued": h.queued, "creating": h.creating,
			"api_running": h.apiRunning, "api_deleting": h.apiDeleting, "containers": h.containers,
			"runtime": h.hotelRuntime(), "kernel_isolation": h.kernelIsolation, "guest_port_ws": h.guestPortWS.Load(),
			"cpu_pct": h.cpuPct, "mem_pct": h.memPct, "mem_gib": h.memGiB, "load1": h.load1, "mem_full": b.memFull(h), "mem_full_pct": b.memFullLimit(h),
			"created": h.created, "failed": h.failed, "rejected_429": h.rejected,
			"hotel_ms": pct(h.lat.hotel), "queue_ms": pct(h.lat.queue), "overhead_ms": pct(h.lat.overhead),
			"conns": h.conns.stats(), "pull_slots_used": pullsUsed, "refill_pulls": refillPulls,
		}
		// AB#1104: the disk line and the rooms a create can get now, so a
		// reader of the stats alone (the API's status and catalogue) never
		// counts a hotel open that refuses every create on its disk line.
		// Added fields only: every field above is as before.
		b.diskFullDoc(h, row)
		row["free_rooms"] = b.reportedFree(h, now)
		hotels = append(hotels, row)
	}
	writeJSON(w, 200, map[string]any{"guest": g.cfg.ID, "created": g.created, "failed": g.failed, "rejected_429": g.rejected,
		"create_hold_waiting": len(b.createLine), "guest_create_hold_waiting": b.createLineByGuest[g.cfg.ID], "hotels": hotels})
}

// ---------------------------------------------------------------- sync loop

type healthDoc struct {
	Slots            int    `json:"slots"`
	SandboxesRunning *int   `json:"sandboxes_running"`
	Runtime          string `json:"runtime"`
	KernelIsolation  *bool  `json:"kernel_isolation"`
	GuestPortWS      *int   `json:"guest_port_ws"` // version of private-port WebSocket forwarding; absent: none
	Live             struct {
		CPU    *float64 `json:"host_cpu_pct"`
		MemPct float64  `json:"host_mem_used_pct"`
		MemGiB float64  `json:"host_mem_used_gib"`
		Load1  float64  `json:"load1"`
		// RoomDataPct: use of the scratch that holds the room disks (disk.go).
		RoomDataPct *float64 `json:"room_data_used_pct"`
		// The image store as the hotel reports it (guest_images.go shows it to tenants).
		ImagesBytes    *int64 `json:"images_bytes"`
		ImagesCount    *int   `json:"images_count"`
		DataTotalBytes *int64 `json:"room_data_total_bytes"`
	} `json:"live"`
	// ImageGC: the cleanup rule the hotel runs; absent on an older room kit.
	ImageGC *imageGCRule `json:"image_gc"`
	// Resources: real guest RAM and the data disk split (AB#1186), kept as
	// sent; absent when the kit's ROOM_HEALTH_RESOURCES is off.
	Resources json.RawMessage `json:"resources"`

	// PoolStart: the hotel takes a pool create with start and a ready probe
	// (spec 2a); absent: no.
	PoolStart *int `json:"pool_start"`
}

// syncHotel runs one full synchronous hotel tick (guest TLS pin, health/quota/
// room-list sync, and attestation/fresh/lent/probation steps). Direct unit test
// callers use it for deterministic single-step ticks; the live syncLoop runs
// syncHotelHealth on the 2 s ticker and decouples the slow attestation steps
// onto a per-hotel single-flight async worker (SB-05).
func (b *broker) syncHotel(ctx context.Context, h *hotel) {
	b.syncGuestPin(ctx, h)
	healthOK := b.syncHotelHealth(ctx, h)
	b.syncHotelAttest(ctx, h, healthOK)
}

// syncHotelAttest runs the slow attestation/admission steps for h in order:
// admission -> fresh report -> lent baseline -> probation sample. Caller must
// not hold b.mu.
func (b *broker) syncHotelAttest(ctx context.Context, h *hotel, healthOK bool) {
	b.syncAdmission(ctx, h, healthOK)
	b.syncFresh(ctx, h, healthOK)
	b.fillLentBaseline(ctx, h, healthOK)
	b.sampleProbation(h)
}

// syncHotelHealth runs one fast health, quota, and room-list poll for h. It
// never runs AMD KDS verification, signed-list HTTP fetches, or fresh
// attestation, so external verifier stalls cannot age h.lastOK past okWindow.
func (b *broker) syncHotelHealth(ctx context.Context, h *hotel) bool {
	var hd healthDoc
	t0 := time.Now()
	herr := h.getJSON(ctx, h.cfg.Health, "/room/health", nil, &hd)
	healthMs := ms(time.Since(t0))
	var quota struct {
		Limits map[string]float64 `json:"limits"`
		Usage  map[string]float64 `json:"usage"`
	}
	quotaAsked := time.Now() // a create answered before this is in the answer's usage (quota_mem.go)
	qerr := h.getJSON(ctx, h.cfg.API, "/v1/quota", nil, &quota)
	var list struct {
		Sandboxes []struct {
			ID     string            `json:"id"`
			State  string            `json:"state"`
			Labels map[string]string `json:"labels"`
			// A map, so a hotel that sends an odd field does not fail the list.
			Resources map[string]any `json:"resources"`
			// AB#864: end record inputs. EndReason is set by a hotel with
			// Change B on a listed room whose container died.
			ExpiresAt string `json:"expires_at"`
			EndReason string `json:"end_reason"`
		} `json:"sandboxes"`
		// AB#864 Change B: rooms the hotel ended lately, and when its API
		// started. A hotel without them sends neither.
		Ended []struct {
			ID        string `json:"id"`
			EndReason string `json:"end_reason"`
		} `json:"ended"`
		APIStartedAt string `json:"api_started_at"`
	}
	listAsked := time.Now() // a hold ends only on a list asked for after it (allowance.go)
	lerr := h.getJSON(ctx, h.cfg.API, "/v1/sandboxes", nil, &list)
	listedAt := time.Now()
	forced := false // the fail-closed check below made the hotel lent: save it once b.mu is free
	defer func() {
		if forced {
			b.saveLendStateLogged(h)
		}
	}()
	listSilentChanged := false // listSilent transitioned below: write hotel-list-silent.json once b.mu is free
	defer func() {
		if listSilentChanged {
			b.saveListSilent()
		}
	}()

	// A run this pass turned not billable is made durable after b.mu is
	// released, with a bound (usage_meter.go): no disk I/O under b.mu.
	usageMeterTurned := false
	defer func() {
		if usageMeterTurned {
			b.usageMeter.awaitDurable(usageTurnWait)
		}
	}()
	b.mu.Lock()
	defer b.mu.Unlock()
	defer func() {
		if len(b.createLine) > 0 {
			b.signalRoomFreedLocked()
		}
	}()
	// The usage meter sees the rooms this list showed, then ends the runs
	// the room map no longer holds. Deferred after the lock, so it runs
	// under b.mu once every change below is made (usage_meter.go).
	var listed []usageSighting
	defer func() { usageMeterTurned = b.usageMeterHotel(h, listed, listedAt, lerr == nil) }()
	now := time.Now()
	h.lastErr = ""
	if err := errors.Join(herr, qerr, lerr); err != nil {
		h.lastErr = err.Error()
	}
	h.listOK = lerr == nil
	wasListSilent := h.listSilent
	h.noteList(lerr == nil, listAsked, listedAt) // before the meter's pass, deferred above, reads it
	if h.listSilent != wasListSilent {
		b.recordListSilentLocked(h) // list_silence_persist.go; saved outside b.mu by defer above
		listSilentChanged = true
	}
	hadHealth := !h.lastOK.IsZero()
	if herr == nil {
		h.lastOK, h.healthMs = now, healthMs
	}
	healthOK := !h.lastOK.IsZero() && now.Sub(h.lastOK) < okWindow
	// A slow health endpoint does not take a hotel out of placement while
	// the hotel still answers room calls (a sealed guest at full CPU answered
	// rooms but not health at about 1,000 rooms).
	callsOK := now.Sub(time.Unix(0, h.lastAnswer.Load())) < okWindow
	wasOK := h.ok
	h.ok = healthOK || (callsOK && !h.lastOK.IsZero())
	h.healthLate = !healthOK && h.ok
	cameUp := h.ok && !wasOK
	switch {
	case h.ok:
		if !h.downSince.IsZero() {
			log.Printf("hotel %s up again after %s down", h.cfg.ID, now.Sub(h.downSince).Round(time.Second))
		}
		h.downSince = time.Time{}
	case h.downSince.IsZero():
		h.downSince = now
		b.hotelWentDown(h)
		b.noteMinerDown(h, now)
		// A hotel that comes back must pass attestation again: it may have
		// rebooted into another binding.
		h.adm.attestedAt, h.adm.checkedAt = time.Time{}, time.Time{}
		if wasOK {
			log.Printf("hotel %s down: %s", h.cfg.ID, h.lastErr)
		}
	}
	b.alertHealth(h, herr, hadHealth)
	if cameUp {
		b.noteMinerUp(h, now)
	}
	pull := cameUp
	if cameUp && h.installNeeded() {
		// The guest holds no hotel key yet, so every pull would answer 401.
		// Hold them until the install lands (AB#896).
		h.pullsOwed, pull = true, false
	}
	if h.pullsOwed && herr == nil && !h.installNeeded() {
		// The install landed after the come-up and health answered with
		// the key. Started here, as at a come-up, the pulls read the disk
		// use this pass stores below, not the one from before the reboot.
		h.pullsOwed, pull = false, true
		log.Printf("hotel %s: starting the image pulls held for the key install", h.cfg.ID)
	}
	if pull && b.prewarms(h) {
		go b.prewarmHotel(h)
	}
	if pull {
		go b.replayGuestPrefetch(h)
	}
	offered := h.slots // health late: the slots placement still uses
	slotsTrusted := herr == nil
	if slotsTrusted {
		slots := hd.Slots
		if h.cfg.MaxSlots > 0 && slots > h.cfg.MaxSlots {
			slots = h.cfg.MaxSlots
		}
		offered = max(slots, 0) // this tick's answer, even 0, which resize ignores
		h.resize(slots)
		if hd.Live.CPU != nil {
			h.cpuPct = *hd.Live.CPU
		}
		h.memPct, h.memGiB, h.load1 = hd.Live.MemPct, hd.Live.MemGiB, hd.Live.Load1
		h.roomDataPct = hd.Live.RoomDataPct
		b.noteDiskTiersLocked(h)
		h.imageStore = imageStoreOf(hd)
		h.resources = resourcesOf(hd.Resources)
		if h.resources != nil {
			h.resourcesAt = now
		} else {
			h.resourcesAt = time.Time{}
		}
		// Auto slots after resources are stored so the report is this tick's.
		if lim, applied := h.applyAutoSlotsLocked(slots, now); applied {
			offered = max(lim.Limit, 0)
		} else if h.cfg.AutoSlots.mode() != autoSlotsModeOff {
			_ = lim // shadow/off: computed on h.autoSlots for GET /settings
		}
		if hd.SandboxesRunning != nil {
			h.containers = *hd.SandboxesRunning
		}
		// Only a good health answer moves the runtime: a failed fetch keeps
		// the last known value, and a good answer without one clears it (the
		// hotel may have rebooted into a kit that does not report it).
		h.healthRuntime.Store(hd.Runtime)
		h.healthIsolated.Store(hd.KernelIsolation != nil && *hd.KernelIsolation)
		h.kernelIsolation = hd.KernelIsolation
		// A good answer without the field clears it: a hotel that rebooted into
		// a kit without the route must stop being offered the socket.
		h.guestPortWS.Store(guestPortWSVersion(hd.GuestPortWS))
		// Likewise: a hotel rolled back to a kit without pool_start gets no
		// start key's pool create.
		h.poolStart.Store(guestPortWSVersion(hd.PoolStart))
	}
	if qerr == nil {
		h.apiRunning = int(quota.Usage["running_sandboxes"] + quota.Usage["frozen_sandboxes"])
		h.apiDeleting = int(quota.Usage["deleting_sandboxes"])
		h.removingDiskGiB = int(quota.Usage["removing_disk_gib"])
		h.deletes = deletesOf(quota.Usage)
	}
	h.noteQuotaMem(quota.Limits, quota.Usage, qerr == nil, quotaAsked, now)
	// Slot delivery credits only a trusted health report this tick (AB#331).
	b.recordDelivery(h, offered, now, slotsTrusted) // before the room list return: a failed list does not stop the count
	if lerr != nil {
		return herr == nil
	}
	seen := make(map[string]bool, len(list.Sandboxes))
	leftover := map[string]bool{} // recorded unreaped requests that still list a room
	// A new API start time means the hotel API restarted and forgot its
	// rooms: those this list misses went with it (AB#864).
	apiRestarted := list.APIStartedAt != "" && h.apiStartedAt != "" && list.APIStartedAt != h.apiStartedAt
	if list.APIStartedAt != "" {
		h.apiStartedAt = list.APIStartedAt
	}
	for _, s := range list.Sandboxes {
		seen[s.ID] = true
		// A room a failed create left behind is not the guest's room: the
		// guest got its room elsewhere or an error. It is never adopted (or
		// billed) under the guest label; it waits for its removal.
		if h.recordedLeftover(s.ID, s.Labels) {
			leftover[s.Labels[batchLabel]] = true
			if rm := h.rooms[s.ID]; rm != nil { // adopted before the request was recorded
				b.release(h, rm)
			}
			continue
		}
		if rm := h.rooms[s.ID]; rm != nil {
			if d := diskGiBOf(s.Resources); d > 0 {
				rm.diskGiB = d
			}
			if m := memGiBOf(s.Resources); m > 0 {
				rm.memGiB = m
			}
			rm.noteListed(s.Labels, s.ExpiresAt, s.State, s.EndReason)
			b.noteListedExpiryLocked(rm, s.ExpiresAt, listAsked) // a claimed room's billing deadline (claims_deadline.go)
			if rm.state == stDeleting && !rm.deleteSent {
				// A list that missed the room (built before its create landed)
				// marked it deleting; the hotel lists it, so it runs.
				rm.state, rm.since, rm.vanished, rm.hotelRestarted = stRunning, now, time.Time{}, false
				if rm.slot < 0 {
					h.place(rm)
				}
			}
			continue
		}
		rm := &room{hid: s.ID, id: h.cfg.ID + "." + s.ID, h: h, guest: s.Labels[guestLabel], state: stRunning, since: now, born: now, diskGiB: diskGiBOf(s.Resources), memGiB: memGiBOf(s.Resources)}
		rm.noteListed(s.Labels, s.ExpiresAt, s.State, s.EndReason)
		h.rooms[s.ID] = rm
		if b.adoptMappedLocked(h, rm) { // a claimed room after a restart: the journal's customer (claims_state.go)
			b.noteListedExpiryLocked(rm, s.ExpiresAt, listAsked)
		} else {
			b.poolPeriodLocked(rm, false, now) // once claimed and the pool's again: its own run
			b.register(rm)
		}
		h.place(rm)
		b.forgetEnded(rm.guest, rm.id) // a late list: the room is back
	}
	for _, s := range list.Sandboxes {
		// Every listed room uses compute. After the loop above, one not in
		// the room map is a recorded leftover of a failed create (usage_meter.go).
		listed = append(listed, b.usageSightingOfListed(h, s.ID, s.Labels, s.Resources))
	}
	for batchID, ub := range h.unreaped {
		switch {
		case ub.busy:
		case !leftover[batchID] && b.holdsLocked(h, batchID, ub, listAsked): // a lost create may still start its room (allowance.go)
		case !leftover[batchID]:
			delete(h.unreaped, batchID) // the hotel lists none of its rooms
			log.Printf("orphan rooms on hotel %s (batch %s) no longer listed", h.cfg.ID, batchID)
		default:
			ub.busy = true
			go func() {
				ok := b.reapPass(h, ub.guest, batchID, ub.keep, 10*time.Second)
				runAfterCleanupPass(h, batchID) // allowance.go
				if ok {
					b.reaped(h, batchID, ub) // ends the pass and decides the record in one step
					return
				}
				b.mu.Lock()
				ub.busy = false
				b.mu.Unlock()
			}()
		}
	}
	b.checkMinerExitRooms(h, seen)
	var hotelEnded map[string]string
	for _, e := range list.Ended {
		if hotelEndReasons[e.EndReason] {
			if hotelEnded == nil {
				hotelEnded = map[string]string{}
			}
			hotelEnded[e.ID] = e.EndReason
		}
	}
	var deleting []*room
	for hid, rm := range h.rooms {
		if !seen[hid] && rm.state == stRunning && now.Sub(rm.since) > 5*time.Second {
			rm.state, rm.vanished = stDeleting, now
			rm.hotelRestarted = apiRestarted
		}
		if why := hotelEnded[hid]; why != "" {
			rm.hotelEnd = why
		}
		if rm.state == stDeleting {
			deleting = append(deleting, rm)
		}
	}
	// The hotel keeps a gone room in a hidden "deleting" state until its
	// container is removed. Show that many of the most recently gone rooms
	// as deleting; free the rest.
	sort.Slice(deleting, func(i, j int) bool { return deleting[i].vanished.After(deleting[j].vanished) })
	for i, rm := range deleting {
		if seen[rm.hid] {
			continue // DELETE sent, record still listed
		}
		if rm.revoke != nil {
			continue // a revoked claimed room leaves only at its hotel GET's 404 (claims_revoke.go)
		}
		if i >= h.apiDeleting && now.Sub(rm.vanished) > 2*time.Second {
			b.endOfVanished(h, rm, now)
			b.release(h, rm)
		}
	}
	for i, rm := range h.grid {
		if rm != nil && rm.state == stFailed && now.Sub(rm.since) > 30*time.Second {
			h.grid[i] = nil
		}
	}
	forced = b.checkReservedRooms(h)
	h.roomsUnchecked = false
	b.listedLocked(h) // the metered recount of a joined hotel (allowance.go)
	return herr == nil
}

// syncLoopIntervalNs overrides syncLoop's 2 s poll interval in tests (0 -> 2 s).
var syncLoopIntervalNs atomic.Int64

func syncLoopInterval() time.Duration {
	if ns := syncLoopIntervalNs.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return 2 * time.Second
}

func (b *broker) syncLoop(ctx context.Context, h *hotel) {
	defer close(h.syncDone)
	// Per-hotel single-flight async attestation worker (SB-05). Health polling
	// stays on the 2 s ticker while AMD KDS, signed-list HTTP fetches, or fresh
	// reports run asynchronously, so slow external verification can never age
	// h.lastOK past okWindow and cause false hotel-down cascades.
	attestCh := make(chan bool, 1)
	var attestWG sync.WaitGroup
	attestWG.Add(1)
	go func() {
		defer attestWG.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case healthOK := <-attestCh:
				if ctx.Err() != nil {
					return
				}
				b.syncGuestPin(ctx, h)
				b.syncHotelAttest(ctx, h, healthOK)
			}
		}
	}()
	defer attestWG.Wait()

	triggerAttest := func(healthOK bool) {
		// Coalesce into at most one queued trigger so health ticks never block.
		select {
		case attestCh <- healthOK:
		default:
			select {
			case <-attestCh:
			default:
			}
			select {
			case attestCh <- healthOK:
			default:
			}
		}
	}

	t := time.NewTicker(syncLoopInterval())
	defer t.Stop()
	for {
		healthOK := b.syncHotelHealth(ctx, h)
		b.sampleProbation(h)
		triggerAttest(healthOK)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ---------------------------------------------------------------- live view

// viewAuth is how a live view request got in.
type viewAuth struct {
	freshView  string     // ?token= view token to move into the bv_ cookie
	freshShare string     // ?share= token to move into the bvs_ cookie
	shareHash  string     // set when a share link let the request in; the stream rechecks it
	share      *liveShare // that link
	triedShare bool       // a share link or cookie was offered and did not work
}

// viewGuest checks the view token (?token= or the bv_<guest> cookie) and then
// a share link (?share= or the bvs_<guest> cookie, AB#584). A share link works
// for a guest with no view token.
func (b *broker) viewGuest(r *http.Request, guestID string) (*guestState, viewAuth) {
	var a viewAuth
	g := b.guestByID(guestID)
	if g == nil {
		return nil, a
	}
	if g.cfg.ViewTokenSHA256 != "" {
		want := []byte(strings.ToLower(g.cfg.ViewTokenSHA256))
		if t := r.URL.Query().Get("token"); t != "" && subtle.ConstantTimeCompare([]byte(sha(t)), want) == 1 {
			a.freshView = t
			return g, a
		}
		if c, err := r.Cookie("bv_" + guestID); err == nil && subtle.ConstantTimeCompare([]byte(sha(c.Value)), want) == 1 {
			return g, a
		}
	}
	if !g.cfg.LiveShares {
		return nil, a
	}
	if t := r.URL.Query().Get("share"); t != "" {
		a.triedShare = true
		if s := b.shareFor(sha(t), guestID); s != nil {
			a.freshShare, a.shareHash, a.share = t, sha(t), s
			return g, a
		}
	}
	if c, err := r.Cookie(liveShareCookiePfx + guestID); err == nil && c.Value != "" {
		a.triedShare = true
		if s := b.shareFor(sha(c.Value), guestID); s != nil {
			a.shareHash, a.share = sha(c.Value), s
			return g, a
		}
	}
	return nil, a
}

// writeSignIn answers 401 with a form that asks for the view token. The form posts the token in the body,
// so it does not stay in the browser history like a ?token= link.
func writeSignIn(w http.ResponseWriter, guestID, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(401)
	note := "Enter the view token, or open the link that has the token."
	if msg != "" {
		note = msg
	}
	_, _ = fmt.Fprintf(w, `<!doctype html><meta name="viewport" content="width=device-width"><title>Central booking</title>
<body style="font:16px system-ui;background:#0A0A1A;color:#F0F0F5;padding:24px">
<form method="post" action="/%s/live/sign-in" style="display:flex;flex-direction:column;gap:12px;max-width:420px">
<label for="token">%s</label>
<input id="token" name="token" type="password" autocomplete="current-password" required style="font:16px system-ui;padding:8px">
<button type="submit" style="font:16px system-ui;padding:8px">Sign in</button>
</form></body>`, url.PathEscape(guestID), html.EscapeString(note))
}

// handleSignIn: POST /<guest>/live/sign-in with form field "token" sets the
// view cookie and redirects to the live view.
func (b *broker) handleSignIn(w http.ResponseWriter, r *http.Request, guestID string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	token := ""
	if r.ParseForm() == nil {
		token = r.PostForm.Get("token")
	}
	g := b.guestByID(guestID)
	if g == nil || g.cfg.ViewTokenSHA256 == "" || token == "" ||
		subtle.ConstantTimeCompare([]byte(sha(token)), []byte(strings.ToLower(g.cfg.ViewTokenSHA256))) != 1 {
		writeSignIn(w, guestID, "The token is not correct. Try again.")
		return
	}
	b.setViewCookie(w, guestID, token)
	http.Redirect(w, r, "/"+guestID+"/live", http.StatusSeeOther)
}

func (b *broker) setViewCookie(w http.ResponseWriter, guestID, token string) {
	// Lax, not Strict: a link opened from another app (for example a
	// terminal) is a cross-site navigation, and Strict would drop the
	// cookie on the redirect that follows.
	http.SetCookie(w, &http.Cookie{Name: "bv_" + guestID, Value: token, Path: "/" + guestID + "/", MaxAge: 30 * 86400,
		HttpOnly: true, Secure: !b.cfg.InsecureCookie, SameSite: http.SameSiteLaxMode})
}

func (b *broker) handleLive(w http.ResponseWriter, r *http.Request, guestID, tail string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	g, a := b.viewGuest(r, guestID)
	if g == nil {
		msg := ""
		if a.triedShare {
			msg = "This share link has ended or was revoked. Ask the person who sent it for a new one."
		}
		writeSignIn(w, guestID, msg)
		return
	}
	if a.freshView != "" {
		b.setViewCookie(w, guestID, a.freshView)
		http.Redirect(w, r, "/"+guestID+"/live", http.StatusSeeOther)
		return
	}
	if a.freshShare != "" {
		// Move the token out of the address bar and into a cookie that ends with the link.
		b.setShareCookie(w, guestID, a.freshShare, a.share.Expires)
		http.Redirect(w, r, "/"+guestID+"/live", http.StatusSeeOther)
		return
	}
	switch tail {
	case "live":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline'")
		_, _ = w.Write(liveHTML)
	case "live/events":
		b.stream(w, r, g, a.shareHash)
	default:
		http.NotFound(w, r)
	}
}

func (b *broker) snapshot(g *guestState) map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	cut := 0
	for cut < len(g.recent) && now.Sub(g.recent[cut]) > 60*time.Second {
		cut++
	}
	g.recent = g.recent[cut:]
	perSec := 0
	for _, t := range g.recent {
		if now.Sub(t) <= 5*time.Second {
			perSec++
		}
	}
	tot := map[string]int{"running": 0, "creating": 0, "deleting": 0, "failed_now": 0}
	hotels := []any{}
	for _, h := range b.hotelList() {
		grid := make([]byte, len(h.grid))
		mine := map[byte]int{}
		seen := map[*room]bool{}
		for i, rm := range h.grid {
			switch {
			case rm == nil:
				grid[i] = stFree
			case rm.guest == g.cfg.ID:
				grid[i] = rm.state
				seen[rm] = true
				mine[rm.state]++
			default:
				grid[i] = stOther
			}
		}
		// A room can be in h.rooms with no square (slot -1 after a grid
		// shrink or a failed place). It still counts as the guest's, once
		// (AB#577).
		for _, rm := range h.rooms {
			if rm.guest == g.cfg.ID && !seen[rm] {
				seen[rm] = true
				mine[rm.state]++
			}
		}
		owned := mine[stRunning] + mine[stCreating] + mine[stDeleting] + mine[stFailed]
		// Same reach rule as the guest capacity view (allowed list,
		// reservation, lend, miner opt-in), except a hotel that still holds
		// the guest's rooms stays visible after the operator narrows the
		// guest's list (AB#577).
		if owned == 0 && g.tierOf(h) == "" {
			continue
		}
		tot["running"] += mine[stRunning]
		tot["creating"] += mine[stCreating]
		tot["deleting"] += mine[stDeleting]
		tot["failed_now"] += mine[stFailed]
		doc := map[string]any{
			"id": h.cfg.ID, "name": h.cfg.Name, "threads": h.cfg.Threads, "ram_gib": h.cfg.RAMGiB, "slots": h.slots, "ok": h.ok, "drain": h.drain(), "sealed": h.cfg.Sealed,
			"grid": string(grid), "cpu": h.cpuPct, "mem_pct": h.memPct, "mem_gib": h.memGiB, "load1": h.load1,
			"containers": h.containers,
			"queued":     h.queued, "creating": h.creating,
			"seen_age_s": seenAge(h.lastOK, now), "down_since": downSince(h), "health_late": h.healthLate, "health_ms": h.healthMs, "list_ok": h.listOK, "list_silent": h.listSilent, "caps": h.caps,
			"mine": map[string]int{"running": mine[stRunning], "creating": mine[stCreating], "deleting": mine[stDeleting], "failed": mine[stFailed]},
		}
		// All-guest counts only where this guest owns a room (AB#577).
		if owned > 0 {
			doc["rooms_all"], doc["deleting_all"] = h.apiRunning, h.apiDeleting
		}
		hotels = append(hotels, doc)
	}
	return map[string]any{
		"t": now.UnixMilli(), "guest": g.cfg.ID, "hotels": hotels,
		"totals": map[string]any{"running": tot["running"], "creating": tot["creating"], "deleting": tot["deleting"],
			"queued": g.queued, "created": g.created, "failed": g.failed, "rejected": g.rejected, "creates_per_s": float64(perSec) / 5},
	}
}

func seenAge(t, now time.Time) float64 {
	if t.IsZero() {
		return -1
	}
	return float64(now.Sub(t).Milliseconds()) / 1000
}

// stream sends a snapshot each second. shareHash is set when a share link let
// the request in: the stream ends once that link is revoked or expires.
func (b *broker) stream(w http.ResponseWriter, r *http.Request, g *guestState, shareHash string) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "no streaming", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	t := time.NewTicker(time.Second)
	defer t.Stop()
	endSeq := b.endedStreamStart(g.cfg.ID, time.Now())
	for {
		if shareHash != "" && b.shareFor(shareHash, g.cfg.ID) == nil {
			return
		}
		data, _ := json.Marshal(b.snapshot(g))
		if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
			return
		}
		// One room_gone per end record since the last tick (AB#864).
		var gone []map[string]any
		gone, endSeq = b.endedSince(g.cfg.ID, endSeq)
		for _, ev := range gone {
			raw, _ := json.Marshal(ev)
			if _, err := fmt.Fprintf(w, "event: room_gone\ndata: %s\n\n", raw); err != nil {
				return
			}
		}
		fl.Flush()
		select {
		case <-r.Context().Done():
			return
		case <-b.stopping():
			return // the page's EventSource reconnects to the next broker
		case <-t.C:
		}
	}
}

// ---------------------------------------------------------------- routing

func (b *broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/healthz" {
		if trialMode.Load() { // the swap verdict requires "trial": true (trial.go)
			writeJSON(w, 200, map[string]any{"status": "ok", "trial": true, "trial_refused": trialState.refused.Load()})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ok"})
		return
	}
	if trialMode.Load() && r.Method != "GET" && r.Method != "HEAD" {
		// The swap trial only reads (healthz, hotels, quota): no request may start a write.
		writeErr(w, 503, "trial_mode", "a trial broker serves reads only")
		return
	}
	if (p == "/v1/broker/hotels" && r.Method != "GET") || strings.HasPrefix(p, "/v1/broker/hotels/") {
		b.handleHotelAdmin(w, r, strings.TrimPrefix(strings.TrimPrefix(p, "/v1/broker/hotels"), "/"))
		return
	}
	if p == "/v1/broker/capacity" && r.Method == "GET" && b.isOperator(r) {
		b.handleCapacity(w, nil, false) // every hotel; a guest key gets its own view (serveNative)
		return
	}
	if p == "/v1/broker/capacity" && r.Method == "GET" && b.isMinerEnroller(r) {
		b.handleCapacity(w, nil, true) // miner hotels only
		return
	}
	if p == "/v1/broker/capacity" && r.Method == "GET" && b.isOperatorReader(r) {
		b.handleCapacity(w, nil, false) // read-only key: operator view, no other route
		return
	}
	if strings.HasPrefix(p, "/v1/broker/bindings/") && r.Method == "GET" && b.isOperator(r) {
		id := strings.TrimPrefix(p, "/v1/broker/bindings/")
		if sha, ok := strings.CutSuffix(id, "/receipts"); ok {
			b.handleChainGet(w, sha) // operator key only
			return
		}
		b.handleBindingGet(w, id) // operator key only
		return
	}
	if p == "/v1/broker/acme-challenge" {
		b.handleACMEChallenge(w, r) // signed by the hotel's attested receipt key, no Bearer key
		return
	}
	if p == "/v1/broker/miner-exits" && r.Method == "GET" && (b.isOperator(r) || b.isOperatorReader(r)) {
		b.handleMinerExits(w, r) // miner hotels that went down with customer rooms
		return
	}
	if p == "/v1/broker/usage-meter" {
		b.handleUsageMeter(w, r) // operator key only
		return
	}
	if p == "/v1/broker/ready-rooms" {
		b.handleReadyRooms(w, r) // operator key only (pool_settings.go)
		return
	}
	if p == "/v1/broker/viewer-grants/revoke" {
		b.handleViewerGrantRevoke(w, r) // operator key only; 503 when disabled (viewer_grants.go)
		return
	}
	if p == "/v1/broker/settings" {
		b.handleBrokerSettings(w, r) // operator key; settings_store.go
		return
	}
	if id, action, ok := meterRoute(p); ok {
		b.handleMeter(w, r, id, action) // meter key only (meter.go)
		return
	}
	if p == "/v1/broker/config/reload" && b.isOperator(r) {
		b.handleConfigReload(w, r) // AB#946
		return
	}
	if p == "/v1/broker/self-serve" || strings.HasPrefix(p, "/v1/broker/self-serve/") {
		b.handleSelfServe(w, r, strings.TrimPrefix(p, "/v1/broker/self-serve")) // operator key only (self_serve.go)
		return
	}
	if b.resvRoute(p) {
		b.handleResvOperator(w, r, p) // operator key only, journal on only (vm_reservations_routes.go)
		return
	}
	if p == "/v1/broker/vms" || strings.HasPrefix(p, "/v1/broker/vms/") {
		b.handleVMs(w, r, strings.TrimPrefix(p, "/v1/broker/vms")) // operator key only (vms.go)
		return
	}
	if strings.HasPrefix(p, "/v1/broker/storage/") {
		b.handleStorageAdmin(w, r, strings.TrimPrefix(p, "/v1/broker/storage/")) // operator key; the read key GETs (vm_storage_admin.go)
		return
	}
	if p == "/v1/broker/dedications" || strings.HasPrefix(p, "/v1/broker/dedications/") {
		b.handleDedications(w, r, strings.TrimPrefix(p, "/v1/broker/dedications")) // operator key only (dedications.go)
		return
	}
	if p == "/v1/broker/hotels" && r.Method == "GET" && b.isOperator(r) {
		b.handleOperatorHotels(w) // every hotel with its owner; a guest key gets its own list (handleHotels)
		return
	}
	if p == "/v1/broker/guests" || strings.HasPrefix(p, "/v1/broker/guests/") {
		b.handleGuestAdmin(w, r, strings.TrimPrefix(strings.TrimPrefix(p, "/v1/broker/guests"), "/"))
		return
	}
	if strings.HasPrefix(p, "/v1/") {
		g := b.guestFromKey(r)
		if g == nil {
			// A console room token on one room's command routes (room_token_route.go).
			if tg, rest := b.roomTokenGuest(r); tg != nil {
				if refuseDedicatedHeader(w, r) {
					return
				}
				b.handleRoom(w, r, tg, rest)
				return
			}
			if isCompat(r) {
				compatErr(w, 401, "unauthorized", "missing or unknown Bearer key", 0)
				return
			}
			writeErr(w, 401, "unauthorized", "missing or unknown Bearer key")
			return
		}
		if refuseDedicatedHeader(w, r) {
			return
		}
		if isCompat(r) {
			b.serveCompat(w, r, g)
			return
		}
		b.serveNative(w, r, g)
		return
	}
	// /<guest>/live and /<guest>/live/events
	parts := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 2)
	if len(parts) == 2 && parts[1] == "live/sign-in" && r.Method == "POST" {
		b.handleSignIn(w, r, parts[0])
		return
	}
	if len(parts) == 2 && (parts[1] == "live" || parts[1] == "live/events") {
		b.handleLive(w, r, parts[0], parts[1])
		return
	}
	http.NotFound(w, r)
}

func (b *broker) serveNative(w http.ResponseWriter, r *http.Request, g *guestState) {
	p := r.URL.Path
	{
		switch {
		case p == "/v1/sandboxes" && r.Method == "POST":
			b.handleCreate(w, r, g)
		case p == "/v1/sandboxes/catalog" && r.Method == "GET":
			b.compatCatalog(w, g)
		case p == "/v1/sandboxes" && r.Method == "GET":
			b.handleList(w, r, g)
		case p == "/v1/sandboxes" && r.Method == "DELETE":
			b.handleBulkDelete(w, r, g)
		case p == "/v1/sandboxes/ended" && r.Method == "GET":
			// Before the room route. No room id collides: a broker id is
			// always <hotel>.<hotel room id>, with a dot.
			b.handleEnded(w, r, g)
		case strings.HasPrefix(p, "/v1/sandboxes/"):
			b.handleRoom(w, r, g, strings.TrimPrefix(p, "/v1/sandboxes/"))
		case strings.HasPrefix(p, "/v1/hotels/"):
			b.handleHotelDoc(w, r, strings.TrimPrefix(p, "/v1/hotels/"), g)
		case p == "/v1/quota" && r.Method == "GET":
			b.handleQuota(w, r, g)
		case p == "/v1/usage" && r.Method == "GET":
			b.handleUsage(w, r, g)
		case p == "/v1/images" && r.Method == "GET":
			b.handleImageList(w, r, g) // guest_images.go
		case p == "/v1/images/pins" && r.Method == "DELETE":
			b.handleUnpin(w, r, g)
		case strings.HasPrefix(p, "/v1/images/") && r.Method == "DELETE" && p != "/v1/images/prefetch" && !strings.HasPrefix(p, "/v1/images/prefetch/"):
			b.handleImageDelete(w, r, g, strings.TrimPrefix(p, "/v1/images/"))
		case p == "/v1/images/prefetch" && r.Method == "POST":
			b.handlePrefetch(w, r, g)
		case strings.HasPrefix(p, "/v1/images/prefetch/") && r.Method == "GET":
			b.handlePrefetchStatus(w, g, strings.TrimPrefix(p, "/v1/images/prefetch/"))
		case p == "/v1/snapshots" && r.Method == "GET":
			b.handleSnapshotList(w, r, g)
		case strings.HasPrefix(p, "/v1/snapshots/"):
			b.handleSnapshot(w, r, g, strings.TrimPrefix(p, "/v1/snapshots/"))
		case p == "/v1/workspaces" && (r.Method == "GET" || r.Method == "POST"):
			b.handleWorkspaces(w, r, g)
		case strings.HasPrefix(p, "/v1/workspaces/"):
			b.handleWorkspace(w, r, g, strings.TrimPrefix(p, "/v1/workspaces/"))
		case p == "/v1/secrets" || strings.HasPrefix(p, "/v1/secrets/"):
			name, ok := secretRoute(p)
			if !ok {
				writeErr(w, 404, "route_not_found", "central booking does not route "+r.Method+" "+p)
				return
			}
			b.handleSecrets(w, r, g, name)
		case p == "/v1/live/shares" || strings.HasPrefix(p, "/v1/live/shares/"):
			b.handleLiveShares(w, r, g, strings.TrimPrefix(strings.TrimPrefix(p, "/v1/live/shares"), "/"))
		case p == "/v1/broker/hotels" && r.Method == "GET":
			b.handleHotels(w, g)
		case p == "/v1/broker/capacity" && r.Method == "GET":
			b.handleCapacity(w, g, false)
		case p == "/v1/broker/stats":
			b.handleStats(w, r, g)
		case p == "/v1/broker/probe" && r.Method == "POST":
			if !g.cfg.Ops {
				writeErr(w, 403, "forbidden", "this key may not run the probe")
				return
			}
			b.handleProbe(w, r, g)
		case p == "/v1/status":
			// A guest counts its own hotels (AB#869); an ops key the fleet.
			b.mu.Lock()
			n, up := 0, 0
			for _, h := range b.hotelList() {
				if !g.cfg.Ops && (!g.guestReaches(h) || h.closedToShared()) { // pin_only: listed, not counted (B7)
					continue
				}
				n++
				if h.ok {
					up++
				}
			}
			b.mu.Unlock()
			writeJSON(w, 200, map[string]any{"service": "central-booking", "hotels": n, "hotels_up": up, "uptime_s": int(time.Since(b.started).Seconds())})
		default:
			writeErr(w, 404, "route_not_found", "central booking does not route "+r.Method+" "+p)
		}
	}
}

// count 429s sent to guests (no free rooms) for the live counters.
type countingWriter struct {
	http.ResponseWriter
	status int
}

func (c *countingWriter) WriteHeader(s int) { c.status = s; c.ResponseWriter.WriteHeader(s) }
func (c *countingWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the server's writer, so the
// terminal WebSocket can hijack the connection (terminal_ws.go).
func (c *countingWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// handler is the broker as served: ServeHTTP plus the 429 counter.
func (b *broker) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cw := &countingWriter{ResponseWriter: w, status: 200}
		b.ServeHTTP(cw, r)
		if cw.status == 429 && r.URL.Path == "/v1/sandboxes" && r.Method == "POST" {
			if g := b.guestFromKey(r); g != nil {
				b.mu.Lock()
				g.rejected++
				b.mu.Unlock()
			}
		}
	})
}

func main() {
	cfgPath := flag.String("config", "/etc/thin-broker/config.json", "private config file")
	printDigest := flag.Bool("print-catalog-digest", false, "print the compiled-in catalog digest and exit; reads no config (AB#546 swap check)")
	checkOnly := flag.Bool("check-config", false, "check the config file as a start would and exit 0 (ok) or 1; touches no state and calls no hotel (AB#946)")
	trial := flag.Bool("trial", false, "swap trial: write nothing outside the state dir (no hotel writes, no ssh, no Cloudflare, writing loops not started); loopback listen only (trial.go)")
	flag.Parse()
	trialMode.Store(*trial) // before the config loads: loadVMs picks the VM runner by it
	if *checkOnly {
		if err := checkConfigFile(*cfgPath); err != nil {
			log.Fatal(err)
		}
		fmt.Println("config ok")
		return
	}
	if *printDigest {
		if err := printCatalogDigest(os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	b, err := loadBroker(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	if strings.TrimSpace(b.cfg.Listen) == "" {
		log.Fatal("config: listen is required (an empty listen would bind :http on every interface)")
	}
	if trialMode.Load() {
		if err := trialListenOK(b.cfg.Listen); err != nil {
			log.Fatal(err)
		}
		log.Print(trialLogLine)
	}
	ctx, stopLoops := context.WithCancel(context.Background())
	b.loopsCtx.Store(&ctx) // hotels added by a live reload stop with the rest at SIGTERM
	if b.vms != nil {
		go b.vms.replay(ctx) // closed runs without a receipt, pending history (vm_history.go)
		if b.vms.poolOn() {
			go b.runVMPoolKeeper(ctx) // premade pool: prep, renew, retire (vm_pool_keeper.go)
		}
		if b.vms.resv != nil {
			go b.vms.resvLoop(ctx) // reservation journal: settle, retry, reconcile (vm_reservations_recovery.go)
		}
		if b.cfg.VMReservationOpenAttest && b.vms.resv != nil {
			go b.vms.resvOpenAttestLoop(ctx)
		}
		if b.cfg.HostProbeSeconds > 0 {
			go b.runHostProbes(ctx) // operator view of each host's memory (host_probe.go)
		}
		if b.vms.st != nil {
			go b.vms.storageLoop(ctx) // Hippius folders: tokens, teardown, master key, balance (vm_storage_wiring.go)
			go b.roomStorageLoop(ctx) // sandbox folders: keys and gone rooms (room_storage.go)
			go b.snapshotStoreLoop(ctx)
		}
	}
	if err := b.loadCompat(); err != nil {
		log.Printf("client state not loaded: %v", err)
	}
	b.loadNativeExecs()
	if err := b.loadRuntimeHotels(); err != nil {
		log.Printf("runtime hotels not loaded: %v", err)
	}
	b.loadCaps()          // after the runtime hotels, or their probe results are dropped
	b.resumeNativeExecs() // after every hotel is known: re-attach execs that ran across the restart (AB#756)
	saved := make(chan struct{})
	go func() {
		b.saveLoop(ctx)
		close(saved)
	}()
	go b.alerts.run(ctx)
	go b.runAlarms(ctx)    // autopilot alarms; idle without the config block (autopilot_alarms.go)
	go b.runRemediate(ctx) // safe closed-loop refill; idle without autopilot_remediate
	go b.usageMeter.run(ctx)
	for _, h := range b.hotelList() {
		b.startSync(ctx, h)
	}
	go b.runPool(ctx) // after the sync loops: it waits for each hotel's first list (pool.go)
	handler := b.handler()
	// No WriteTimeout: an exec may run for hours. IdleTimeout closes kept-alive
	// connections that send nothing, so they cannot pile up to the fd limit.
	srv := &http.Server{Addr: b.cfg.Listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	// A restart (systemctl sends SIGTERM) stops taking requests, lets the ones
	// in flight finish for a short while, then writes the client state: ids
	// and idempotency answers from the last second must not be lost.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		sig := <-stop
		log.Printf("%s: stopping, saving client state", sig)
		b.stopNativeResume() // re-attach loops end now; the next broker picks them up
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		b.drainNativeExecs(nativeExecDrain) // background execs get time to finish and be saved
		stopLoops()
		<-saved // saveLoop writes dirty state on its way out
		b.usageMeter.checkpoint(time.Now())
		if err := b.usageMeter.flush(); err != nil {
			log.Printf("usage meter: readings not written at stop: %v", err)
		}
		b.pool.close()
		os.Exit(0)
	}()
	log.Printf("central booking on %s: %d hotels, %d guests", b.cfg.Listen, len(b.hotelList()), len(b.guests))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	select {} // the signal goroutine exits the process
}

// errCodeOf reads error.code from a hotel's JSON error body.
func errCodeOf(body []byte) string {
	var doc struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &doc)
	return doc.Error.Code
}

// guestImageFault reports whether a hotel's image_pull_failed message names
// a missing or denied image (the guest's error) rather than a hotel fault.
// registryRateLimited reports a pull the registry refused for its rate limit.
func registryRateLimited(body []byte) bool {
	var doc struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &doc)
	return strings.Contains(strings.ToLower(doc.Error.Message), "toomanyrequests")
}

func guestImageFault(body []byte) bool {
	var doc struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &doc)
	m := strings.ToLower(doc.Error.Message)
	for _, s := range []string{"manifest unknown", "not found", "pull access denied", "repository does not exist", "invalid reference format", "unauthorized"} {
		if strings.Contains(m, s) {
			return true
		}
	}
	return false
}

// hasRoomID reports whether a create answer names the room it started: the
// only 2xx answer that leaves no create uncertain (lend.go).
func hasRoomID(out []byte) bool {
	var doc struct {
		ID string `json:"id"`
	}
	return json.Unmarshal(out, &doc) == nil && doc.ID != ""
}
