// GET /v1/broker/vm-reservation-events (operator key) serves the VM
// reservation journal for billing consumers (polariscomputer feed contract v1).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
)

const vmResvFeedDefaultLimit = 500

type vmResvFeedPage struct {
	Events    []json.RawMessage `json:"events"`
	NextAfter int64             `json:"next_after"`
	HighWater int64             `json:"high_water"`
}

// resvFeedUnavailable is why the feed answers 503 instead of an empty page.
func (s *vmStore) resvFeedUnavailable() error {
	if s == nil || s.resv == nil {
		return errResvNotLoaded
	}
	if s.resv.Dirty() {
		return errResvDirty
	}
	_, err := s.resv.HighWater()
	return err
}

func resvLineMatchesAccount(raw []byte, account string) bool {
	if account == "" {
		return true
	}
	var head struct {
		Event   string `json:"event"`
		Account string `json:"account"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return false
	}
	return head.Event == "control" || head.Account == account
}

func (b *broker) handleVMReservationEvents(w http.ResponseWriter, r *http.Request) {
	if !b.isOperator(r) {
		writeErr(w, 401, "unauthorized", "operator key required")
		return
	}
	if r.Method != "GET" {
		writeErr(w, 405, "method_not_allowed", "the VM reservation feed is read with GET")
		return
	}
	if err := b.vms.resvFeedUnavailable(); err != nil {
		writeErr(w, 503, "reservation_journal_unavailable", "the reservation journal is not available")
		return
	}
	q := r.URL.Query()
	after, limit := int64(0), vmResvFeedDefaultLimit
	if v := q.Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeErr(w, 400, "invalid_after", "after must be a seq: an integer, 0 or more")
			return
		}
		after = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > vmResvMaxPage {
			writeErr(w, 400, "invalid_limit", fmt.Sprintf("limit must be an integer from 1 to %d", vmResvMaxPage))
			return
		}
		limit = n
	}
	account := q.Get("account")
	if account != "" {
		if len(account) > vmResvMaxAccount || !vmAccountRE.MatchString(account) {
			writeErr(w, 400, "invalid_account", "account must match the broker's account id form")
			return
		}
	}
	hw, err := b.vms.resv.HighWater()
	if err != nil {
		log.Printf("vms: reservation feed: high water: %v", err)
		writeErr(w, 503, "reservation_journal_unavailable", "the reservation journal is not available")
		return
	}
	lines, next, err := b.vms.resv.Page(after, limit)
	if err != nil {
		if errors.Is(err, errResvNotLoaded) || errors.Is(err, errResvDirty) {
			writeErr(w, 503, "reservation_journal_unavailable", "the reservation journal is not available")
			return
		}
		log.Printf("vms: reservation feed: page: %v", err)
		writeErr(w, 503, "reservation_journal_unavailable", "the reservation journal is not available")
		return
	}
	out := vmResvFeedPage{Events: []json.RawMessage{}, NextAfter: next, HighWater: hw}
	for _, ln := range lines {
		if resvLineMatchesAccount(ln.Raw, account) {
			out.Events = append(out.Events, json.RawMessage(ln.Raw))
		}
	}
	writeJSON(w, 200, out)
}
