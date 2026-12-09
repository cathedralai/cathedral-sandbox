// The workspaces a hotel holds, for the drain guard.
//
//	GET /v1/broker/hotels/<id>/workspaces   operator key
//
// A hotel lists a workspace only to the guest that owns it (the
// X-Cathedral-Guest header, workspaces.go), so the hotel's own API cannot
// answer "which customer workspaces sit on this hotel" for an operator. This
// route asks the hotel once per configured guest, as that guest, and joins
// the answers, like hotel_snapshots.go. The broker makes each call with the
// hotel key and the guest header, so no guest key is needed. A re-seal loses
// the hotel's data volume, so the drain guard reads this before it re-seals.
//
// count_known is false when the hotel did not answer for some guest; that
// guest is named in unanswered_guests and the caller must not read the count
// as 0. A hotel that answers 501 has no workspaces: that is an answer.
//
// Each entry has ids and state only (guest, id, name, created_at, in_use,
// persistent, version_count): never files, rooms or keys.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"
)

// hotelAllWorkspaces asks h for every configured guest's workspaces, outside b.mu.
// A 501 answer means the hotel has no workspaces and counts as a known empty list.
func (b *broker) hotelAllWorkspaces(ctx context.Context, h *hotel) ([]map[string]any, []string) {
	b.mu.Lock()
	guests := make([]*guestState, 0, len(b.guests))
	for _, g := range b.guests {
		guests = append(guests, g)
	}
	b.mu.Unlock()
	sort.Slice(guests, func(i, j int) bool { return guests[i].cfg.ID < guests[j].cfg.ID })

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	list := []map[string]any{}
	unanswered := []string{}
	for _, g := range guests {
		wg.Add(1)
		go func(g *guestState) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			docs, err := b.hotelGuestWorkspaces(ctx, g, h)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				unanswered = append(unanswered, g.cfg.ID)
				return
			}
			for _, d := range docs {
				list = append(list, hotelWorkspaceEntry(g, h, d))
			}
		}(g)
	}
	wg.Wait()
	sort.Slice(list, func(i, j int) bool {
		if list[i]["guest"] != list[j]["guest"] {
			return list[i]["guest"].(string) < list[j]["guest"].(string)
		}
		return fmt.Sprint(list[i]["id"]) < fmt.Sprint(list[j]["id"])
	})
	sort.Strings(unanswered)
	return list, unanswered
}

func (b *broker) handleHotelWorkspaces(w http.ResponseWriter, r *http.Request, id string) {
	h := b.hotelByID(id)
	if h == nil {
		writeErr(w, 404, "hotel_not_found", "no hotel "+id)
		return
	}
	list, unanswered := b.hotelAllWorkspaces(r.Context(), h)
	writeJSON(w, 200, map[string]any{"hotel": id, "count": len(list), "count_known": len(unanswered) == 0,
		"workspaces": list, "unanswered_guests": unanswered})
}

// hotelGuestWorkspaces is the hotel's GET /v1/workspaces for guest g, the
// same call listWorkspaces makes. 501 (no workspaces on this hotel) is an
// empty answer; any other failure is an error.
func (b *broker) hotelGuestWorkspaces(ctx context.Context, g *guestState, h *hotel) ([]map[string]any, error) {
	status, _, out, err := h.doGuest(ctx, g, "GET", "/v1/workspaces", nil, nil, 30*time.Second)
	if err != nil {
		return nil, err
	}
	if status == 501 {
		return nil, nil
	}
	if status != 200 {
		return nil, fmt.Errorf("HTTP %d", status)
	}
	var doc struct {
		Workspaces []map[string]any `json:"workspaces"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, err
	}
	return doc.Workspaces, nil
}

// hotelWorkspaceEntry keeps only an allowlist of fields of a hotel workspace doc.
func hotelWorkspaceEntry(g *guestState, h *hotel, d map[string]any) map[string]any {
	name, _ := d["name"].(string)
	e := map[string]any{"guest": g.cfg.ID, "id": h.cfg.ID + "." + name, "name": name}
	if v, ok := d["created_at"]; ok {
		e["created_at"] = v
	}
	if v, ok := d["in_use"].(bool); ok {
		e["in_use"] = v
	}
	if v, ok := d["persistent"].(bool); ok {
		e["persistent"] = v
	}
	if v, ok := d["versions"].([]any); ok {
		e["version_count"] = len(v)
	}
	return e
}
