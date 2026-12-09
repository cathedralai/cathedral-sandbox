// Restart guard for hotel restarts and rolls (AB#875).
//
//	GET /v1/broker/hotels/<id>/restart-check   operator key
//
// A hotel restart ends every room and local snapshot on it (and a re-seal
// locks its workspaces), so a restart may go only when the hotel is drained
// AND the broker counts nothing on it: no room it holds (customer or ready
// pool room), no create queued or in flight (pool creates included), no pool
// claim in flight, no unreaped room, the hotel's own last count of running
// rooms is 0, 0 snapshots across every configured guest (unless explicitly
// bypassed via ?accept_snapshot_loss=1), and 0 workspaces across every
// configured guest. A count the broker cannot trust (no room list answered
// since start, the last list failed, or any guest's snapshot/workspace list
// failed) refuses too: an unknown count is not 0.
//
// 200 {"restart_ok": true, ...} when the restart may go; 409 restart_refused
// with every reason otherwise. The roll scripts call it right before they
// restart the hotel. The check reads; it changes nothing. The drain keeps new
// rooms off between the check and the restart.
package main

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
)

type restartCheck struct {
	Hotel                     string   `json:"hotel"`
	RestartOK                 bool     `json:"restart_ok"`
	Drain                     bool     `json:"drain"`
	Rooms                     int      `json:"rooms"`                                 // rooms the broker holds on the hotel, ready pool rooms included
	Creating                  int      `json:"creating"`                              // creates in flight, pool creates included
	Queued                    int      `json:"queued"`                                // creates waiting for a slot
	PoolClaims                int      `json:"pool_claims"`                           // pool claims in flight (poolClaimBegin; no claim path calls it yet)
	Unreaped                  int      `json:"unreaped"`                              // failed create batches whose rooms are not yet confirmed gone
	Claims                    int      `json:"claims"`                                // prefetch, workspace create and prewarm calls (h.claims); not in restart_ok (custom_guest_hold.go)
	HotelRooms                int      `json:"hotel_rooms"`                           // running plus frozen rooms in the hotel's last health answer
	CountKnown                bool     `json:"count_known"`                           // a room list answered since start and the last one did
	Snapshots                 int      `json:"snapshots"`                             // snapshots across every configured guest on the hotel (audit R1d)
	SnapshotsKnown            bool     `json:"snapshots_known"`                       // the hotel answered /v1/snapshots for every configured guest
	Workspaces                int      `json:"workspaces"`                            // workspaces across every configured guest on the hotel (audit R1d)
	WorkspacesKnown           bool     `json:"workspaces_known"`                      // the hotel answered /v1/workspaces (or 501) for every configured guest
	UnansweredSnapshotGuests  []string `json:"unanswered_snapshot_guests,omitempty"`  // guests for which /v1/snapshots failed
	UnansweredWorkspaceGuests []string `json:"unanswered_workspace_guests,omitempty"` // guests for which /v1/workspaces failed
	Reasons                   []string `json:"reasons"`
}

// restartCheckLocked counts h's in-memory broker state. Caller holds b.mu.
// Snapshot and workspace counts perform hotel HTTP I/O, so handleRestartCheck
// runs them outside b.mu and merges them into the returned restartCheck.
func (b *broker) restartCheckLocked(h *hotel) restartCheck {
	c := restartCheck{Hotel: h.cfg.ID, Drain: h.drain(), Rooms: len(h.rooms), Creating: h.creating,
		Queued: h.queued, Unreaped: len(h.unreaped), Claims: h.claims, HotelRooms: h.apiRunning,
		CountKnown: !h.roomsUnchecked && h.listOK, Reasons: []string{}}
	if b.pool != nil {
		if ph := b.pool.hotels[h.cfg.ID]; ph != nil {
			c.PoolClaims = ph.claims
		}
	}
	if !c.Drain {
		c.Reasons = append(c.Reasons, "the hotel is not drained")
	}
	if !c.CountKnown {
		c.Reasons = append(c.Reasons, "the room count is not known (no good room list from the hotel)")
	}
	for _, n := range []struct {
		v    int
		what string
	}{{c.Rooms, "room(s) on the hotel"}, {c.Creating, "create(s) in flight"}, {c.Queued, "create(s) queued"},
		{c.PoolClaims, "pool claim(s) in flight"}, {c.Unreaped, "unreaped create batch(es)"},
		{c.HotelRooms, "room(s) running by the hotel's own count"}} {
		if n.v > 0 {
			c.Reasons = append(c.Reasons, fmt.Sprintf("%d %s", n.v, n.what))
		}
	}
	c.RestartOK = len(c.Reasons) == 0
	return c
}

func (b *broker) handleRestartCheck(w http.ResponseWriter, r *http.Request, id string) {
	h := b.hotelByID(id)
	if h == nil {
		writeErr(w, 404, "hotel_not_found", "no hotel "+id)
		return
	}
	// Query live snapshot and workspace counts outside b.mu (never hold b.mu across HTTP).
	var (
		snaps, workspaces             []map[string]any
		unansweredSnaps, unansweredWS []string
		wg                            sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		snaps, unansweredSnaps = b.hotelAllSnapshots(r.Context(), h)
	}()
	go func() {
		defer wg.Done()
		workspaces, unansweredWS = b.hotelAllWorkspaces(r.Context(), h)
	}()
	wg.Wait()

	b.mu.Lock()
	c := b.restartCheckLocked(h)
	b.mu.Unlock()

	c.Snapshots = len(snaps)
	c.SnapshotsKnown = len(unansweredSnaps) == 0
	if len(unansweredSnaps) > 0 {
		c.UnansweredSnapshotGuests = unansweredSnaps
	}
	c.Workspaces = len(workspaces)
	c.WorkspacesKnown = len(unansweredWS) == 0
	if len(unansweredWS) > 0 {
		c.UnansweredWorkspaceGuests = unansweredWS
	}

	acceptSnapLoss := r.URL.Query().Get("accept_snapshot_loss") == "1" || r.URL.Query().Get("accept_snapshot_loss") == "true"
	if !acceptSnapLoss {
		if !c.SnapshotsKnown {
			c.Reasons = append(c.Reasons, "the snapshot count is not known (hotel did not answer for guest(s): "+strings.Join(unansweredSnaps, ", ")+")")
		} else if c.Snapshots > 0 {
			c.Reasons = append(c.Reasons, fmt.Sprintf("%d snapshot(s) on the hotel", c.Snapshots))
		}
	}
	if !c.WorkspacesKnown {
		c.Reasons = append(c.Reasons, "the workspace count is not known (hotel did not answer for guest(s): "+strings.Join(unansweredWS, ", ")+")")
	} else if c.Workspaces > 0 {
		c.Reasons = append(c.Reasons, fmt.Sprintf("%d workspace(s) on the hotel", c.Workspaces))
	}
	c.RestartOK = len(c.Reasons) == 0

	if c.RestartOK {
		writeJSON(w, 200, c)
		return
	}
	writeJSON(w, 409, map[string]any{"error": map[string]any{"code": "restart_refused",
		"message": "restart of hotel " + id + " refused: " + strings.Join(c.Reasons, "; ") +
			". A hotel restarts only when it is drained and holds 0 rooms, 0 snapshots and 0 workspaces; drain it and wait for them to leave."},
		"check": c})
}
