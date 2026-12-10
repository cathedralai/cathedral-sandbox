// Admin routes for VM storage on Hippius (AB#1145; storage spec r5 section
// 6). Operator key for all; the read key for the GETs only.
//
//	GET  /v1/broker/storage/spaces    spaces with folder counts and use, the switch, Hippius VMs
//	POST /v1/broker/storage/spaces    {name, action: create|open|close}
//	POST /v1/broker/storage/assign    {vm, space}: only before the folder has a token
//	POST /v1/broker/storage/revoke    {vm}: end every key of the VM, deliver a new one
//	POST /v1/broker/storage/fallback  {on}: the switch (spec 9); no restart, no config.json write
//	POST /v1/broker/storage/sandbox-fallback {on, guests}: the sandbox switch, apart from the VM switch, and who may take it (room_storage.go); either or both
//	GET  /v1/broker/storage/balance   the signed balance, the floor, the signer's count and cap
//	POST /v1/broker/storage/topup     {usd, by}: a request for Fred; the broker never spends Gamma
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

var hippiusTopupByRe = regexp.MustCompile(`^[A-Za-z0-9@._+-]{1,64}$`)

func (b *broker) handleStorageAdmin(w http.ResponseWriter, r *http.Request, rest string) {
	if b.vms == nil || b.vms.st == nil {
		writeErr(w, 404, "route_not_found", "central booking does not route "+r.Method+" "+r.URL.Path)
		return
	}
	if !b.isOperator(r) && !(r.Method == "GET" && b.isOperatorReader(r)) {
		writeErr(w, 401, "unauthorized", "operator key required (the read key may only GET)")
		return
	}
	s := b.vms
	s.mu.Lock()
	fenced := s.st.err
	s.mu.Unlock()
	if fenced != nil {
		writeErr(w, 503, "storage_state_not_loaded", "a storage state file did not read at start; fix it and restart the broker")
		return
	}
	switch {
	case rest == "spaces" && r.Method == "GET":
		b.storageSpacesGet(w, r)
	case rest == "spaces" && r.Method == "POST":
		b.storageSpacesPost(w, r)
	case rest == "assign" && r.Method == "POST":
		b.storageAssign(w, r)
	case rest == "revoke" && r.Method == "POST":
		b.storageRevokeRoute(w, r)
	case rest == "fallback" && r.Method == "POST":
		b.storageFallbackSwitch(w, r)
	case rest == "sandbox-fallback" && r.Method == "POST":
		b.storageRoomFallbackSwitch(w, r) // room_storage.go
	case rest == "snapshots" && r.Method == "GET":
		b.storageSnapshotsGet(w, r) // snapshot_store.go
	case rest == "snapshots" && r.Method == "POST":
		b.storageSnapshotsSwitch(w, r) // snapshot_store.go
	case rest == "snapshots/move-out" && r.Method == "POST":
		b.storageSnapshotsMoveOut(w, r) // snapshot_move.go
	case rest == "snapshots/bring-back" && r.Method == "POST":
		b.storageSnapshotsBringBack(w, r) // snapshot_move.go
	case rest == "balance" && r.Method == "GET":
		b.storageBalanceGet(w, r)
	case rest == "topup" && r.Method == "POST":
		b.storageTopup(w, r)
	default:
		writeErr(w, 404, "route_not_found", "no such storage route")
	}
}

func (b *broker) storageSpacesGet(w http.ResponseWriter, r *http.Request) {
	s := b.vms
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	s.storageSizes(ctx, true) // gib_used cached 10 min
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	folders := map[string]int{}
	vms, rooms := 0, 0
	for id, e := range st.entries {
		folders[e.Bucket]++
		if e.State != vmStorageDeleting && s.recs[id] != nil {
			vms++
		}
		if e.State != vmStorageDeleting && e.Room {
			rooms++
		}
	}
	spaces := []map[string]any{}
	for _, bk := range st.buckets.Buckets {
		var used int64
		for _, n := range st.sizes[bk.Name] {
			used += n
		}
		var readAt any
		if at := st.sizesAt[bk.Name]; at > 0 {
			readAt = at
		}
		spaces = append(spaces, map[string]any{"name": bk.Name, "open": bk.Open, "created": bk.Created,
			"folders": folders[bk.Name], "gib_used": float64(used) / (1 << 30), "read_at": readAt})
	}
	writeJSON(w, 200, map[string]any{"spaces": spaces, "fallback_on": st.buckets.FallbackOn, "hippius_vms": vms,
		"sandbox_fallback_on": st.roomOn, "sandbox_fallback_guests": append([]string{}, st.roomGuests...), "hippius_sandboxes": rooms})
}

func (b *broker) storageSpacesPost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		Action string `json:"action"`
	}
	if !readVMBody(w, r, &req, false) {
		return
	}
	if !hippiusSpaceNameRe.MatchString(req.Name) || !hippiusBucketRe.MatchString(req.Name) {
		writeErr(w, 400, "invalid_space", "name must match "+hippiusSpaceNameRe.String())
		return
	}
	s := b.vms
	switch req.Action {
	case "create":
		s.mu.Lock()
		client := s.st.client
		s.mu.Unlock()
		if err := client.createBucket(r.Context(), req.Name); err != nil {
			s.noteHippiusErr(err)
			writeErr(w, 502, "hippius_refused", err.Error()) // hippius.go errors name the call and status only
			return
		}
	case "open", "close":
	default:
		writeErr(w, 400, "invalid_action", "action must be create, open or close")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	idx := -1
	for i, bk := range st.buckets.Buckets {
		if bk.Name == req.Name {
			idx = i
		}
	}
	prev := append([]hippiusBucket(nil), st.buckets.Buckets...)
	switch {
	case req.Action == "create" && idx < 0:
		st.buckets.Buckets = append(st.buckets.Buckets, hippiusBucket{Name: req.Name, Open: true, Created: s.now().Unix()})
		idx = len(st.buckets.Buckets) - 1
	case idx < 0:
		writeErr(w, 404, "space_not_found", "no such space; create it first")
		return
	default:
		st.buckets.Buckets[idx].Open = req.Action != "close"
	}
	if err := s.saveBucketsLocked(); err != nil {
		st.buckets.Buckets = prev
		log.Printf("vms: %s not saved: %v", hippiusBucketsFile, err)
		writeErr(w, 500, "state_not_saved", "the space change could not be recorded")
		return
	}
	bk := st.buckets.Buckets[idx]
	writeJSON(w, 200, map[string]any{"name": bk.Name, "open": bk.Open, "created": bk.Created})
}

func (b *broker) storageAssign(w http.ResponseWriter, r *http.Request) {
	var req struct {
		VM    string `json:"vm"`
		Space string `json:"space"`
	}
	if !readVMBody(w, r, &req, false) {
		return
	}
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	e := st.entries[req.VM]
	if e == nil {
		writeErr(w, 404, "vm_not_found", "no Hippius folder for this VM")
		return
	}
	open := false
	for _, bk := range st.buckets.Buckets {
		if bk.Name == req.Space {
			open = bk.Open
		}
	}
	if !open {
		writeErr(w, 409, "space_not_open", "no open space of that name")
		return
	}
	// Only before any token: a token is scoped to its bucket, and the data
	// already written would stay behind.
	if e.State != vmStorageAttaching || e.TokenID != "" || e.PendingTokenID != "" || e.PrevTokenID != "" || st.busy[req.VM] {
		writeErr(w, 409, "folder_exists", "the folder already has a key; a VM's space is fixed from its first key")
		return
	}
	prev := e.Bucket
	e.Bucket = req.Space
	if err := s.saveStorageLocked(); err != nil {
		e.Bucket = prev
		writeErr(w, 500, "state_not_saved", "the assignment could not be recorded")
		return
	}
	writeJSON(w, 200, map[string]any{"vm": req.VM, "space": req.Space})
}

func (b *broker) storageRevokeRoute(w http.ResponseWriter, r *http.Request) {
	var req struct {
		VM string `json:"vm"`
	}
	if !readVMBody(w, r, &req, false) {
		return
	}
	if !vmIDRE.MatchString(req.VM) {
		writeErr(w, 404, "vm_not_found", "no Hippius folder for this VM")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	err := b.vms.storageRevoke(ctx, req.VM)
	switch {
	case errors.Is(err, errStorageNoEntry):
		writeErr(w, 404, "vm_not_found", "no Hippius folder for this VM")
		return
	case errors.Is(err, errStorageOff):
		writeErr(w, 503, "storage_off", "Hippius storage is not loaded")
		return
	case err != nil:
		writeErr(w, 502, "revoke_incomplete", "the keys were not all revoked or no new key was delivered; repeat it ("+err.Error()+")")
		return
	}
	writeJSON(w, 200, map[string]any{"vm": req.VM, "revoked": true})
}

func (b *broker) storageFallbackSwitch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		On *bool `json:"on"`
	}
	if !readVMBody(w, r, &req, false) {
		return
	}
	if req.On == nil {
		writeErr(w, 400, "invalid_json", "need {\"on\": true|false}")
		return
	}
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.st.buckets.FallbackOn
	s.st.buckets.FallbackOn = *req.On
	if err := s.saveBucketsLocked(); err != nil {
		s.st.buckets.FallbackOn = prev
		writeErr(w, 500, "state_not_saved", "the switch could not be recorded")
		return
	}
	log.Printf("vms: Hippius fallback switched %v", *req.On)
	if *req.On && !prev {
		// Off, the loop reads no balance (and with no Hippius VM, no signer
		// status or master key either), so the gate's inputs are read now,
		// not at the next tick.
		select {
		case s.st.kick <- struct{}{}:
		default:
		}
	}
	writeJSON(w, 200, map[string]any{"fallback_on": *req.On})
}

func (b *broker) storageBalanceGet(w http.ResponseWriter, _ *http.Request) {
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	doc := map[string]any{"remaining_usd": nil, "read_at": nil, "floor_usd": st.cfg.BalanceFloorUSD,
		"daily_use_usd": nil, "days_left": nil, "signed_calls_today": nil, "cap": nil}
	if st.balanceOK {
		doc["remaining_usd"], doc["read_at"] = st.balanceUSD, st.balanceAt
	}
	if use := s.storageDailyUseLocked(); use > 0 {
		doc["daily_use_usd"] = use
		if st.balanceOK {
			doc["days_left"] = st.balanceUSD / use
		}
	}
	if st.signerAt > 0 {
		doc["signed_calls_today"], doc["cap"] = st.signer.PaidCallsToday, st.signer.Cap
	}
	writeJSON(w, 200, doc)
}

func (b *broker) storageTopup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		USD float64 `json:"usd"`
		By  string  `json:"by"`
	}
	if !readVMBody(w, r, &req, false) {
		return
	}
	s := b.vms
	if !hippiusTopupByRe.MatchString(req.By) {
		writeErr(w, 400, "invalid_by", "by must be 1 to 64 of letters, digits and @._+-")
		return
	}
	s.mu.Lock()
	limit := s.st.cfg.TopupMaxUSD
	s.mu.Unlock()
	if !(req.USD > 0) {
		writeErr(w, 400, "invalid_usd", "usd must be over 0")
		return
	}
	if req.USD > limit {
		writeErr(w, 409, "topup_over_limit", fmt.Sprintf("a top-up request is at most $%s", strconv.FormatFloat(limit, 'f', -1, 64)))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	s.storageBalance(ctx, true) // balance_before, so the sampler can tell when it lands
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	if st.topup != nil {
		writeErr(w, 409, "topup_pending", "a top-up request is still open; Fred gets one command at a time")
		return
	}
	if !st.balanceOK {
		writeErr(w, 503, "balance_unknown", "the Hippius balance could not be read; repeat the request")
		return
	}
	t := hippiusTopup{At: s.now().Unix(), By: req.By, USD: req.USD, BalanceBefore: st.balanceUSD, State: "requested"}
	if err := s.appendTopupLocked(t); err != nil {
		log.Printf("vms: %s not written: %v", hippiusTopupsFile, err)
		writeErr(w, 500, "state_not_saved", "the request could not be recorded")
		return
	}
	st.topup = &t
	amount := strconv.FormatFloat(req.USD, 'f', -1, 64)
	// Amounts go to Fred's own chat only (topup_chat_id): Fred keeps the money,
	// and figures stay out of the group. Core hears that a request waits.
	if st.post != nil && st.cfg.TopupChatID != "" {
		// "by" is the panel user; the operator key is shared, so it is recorded, not proven.
		st.post(st.cfg.TopupChatID, fmt.Sprintf("Hippius top-up requested by %s: $%s (balance $%.2f). To fund it, run on your machine: gamma_topup_plan.py hippius %s --hotkey-name gamma_pay", req.By, amount, t.BalanceBefore, amount))
	} else {
		s.opsAlert("vms: a Hippius top-up request is recorded in " + hippiusTopupsFile + " but topup_chat_id is not set, so Fred was not sent it")
	}
	if st.post != nil && st.cfg.CoreChatID != "" && st.cfg.CoreChatID != st.cfg.TopupChatID {
		st.post(st.cfg.CoreChatID, "A Hippius top-up request is waiting for Fred.")
	}
	writeJSON(w, 201, map[string]any{"at": t.At, "usd": t.USD, "by": t.By, "balance_before": t.BalanceBefore, "state": t.State})
}

// addStorageBlock adds "storage" to the operator capacity view (spec 7):
// Hippius VMs, the switch and the last balance read. Called without b.mu.
func (b *broker) addStorageBlock(doc map[string]any) {
	if b.vms == nil || b.vms.st == nil {
		return
	}
	s := b.vms
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	vms := 0
	for id, e := range st.entries {
		if e.State != vmStorageDeleting && s.recs[id] != nil {
			vms++
		}
	}
	var balance any
	if st.balanceOK {
		balance = st.balanceUSD
	}
	doc["storage"] = map[string]any{"hippius_vms": vms, "fallback_on": st.err == nil && st.buckets.FallbackOn, "balance_usd": balance}
}
