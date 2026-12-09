// The snapshots a hotel holds, for the roll tool.
//
//	GET /v1/broker/hotels/<id>/snapshots   operator key
//
// A hotel lists a snapshot only to the guest that owns it (AB#650), so the
// hotel's own API cannot answer "what does this hotel hold" for an operator.
// This route asks the hotel once per configured guest, as that guest, and
// joins the answers. A roll or a guest restart loses every snapshot on the
// hotel's data volume that is not exported (4 snapshots on 3 Dec, 4 more on
// 5 Dec), so ops/roll/roll.sh reads this before it drains.
//
// count_known is false when the hotel did not answer for some guest; that guest
// is named in unanswered_guests and the caller must not read the count as 0.
// A snapshot with no recorded owner (legacy, AB#650) is hidden by the hotel
// from every guest, so it is not listed here: that is a gap of this route.
package main

import (
	"context"
	"net/http"
	"sort"
	"sync"
)

// hotelAllSnapshots asks h for every configured guest's snapshots, outside b.mu.
// unanswered lists guests for which the hotel did not answer 200 OK.
func (b *broker) hotelAllSnapshots(ctx context.Context, h *hotel) ([]map[string]any, []string) {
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
	snaps := []map[string]any{}
	unanswered := []string{}
	for _, g := range guests {
		wg.Add(1)
		go func(g *guestState) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			list, err := b.hotelSnapshots(ctx, g, h)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				unanswered = append(unanswered, g.cfg.ID)
				return
			}
			for _, s := range list {
				guestSnapshot(g, h, s)
				row := map[string]any{"guest": g.cfg.ID, "snapshot_id": s["snapshot_id"], "name": s["name"]}
				if sid, _ := s["snapshot_id"].(string); sid != "" {
					if copyState := b.snapshotCopyState(sid); copyState != "" {
						row["shared_copy"] = copyState
					}
				}
				snaps = append(snaps, row)
			}
		}(g)
	}
	wg.Wait()
	sort.Slice(snaps, func(i, j int) bool {
		if snaps[i]["guest"] != snaps[j]["guest"] {
			return snaps[i]["guest"].(string) < snaps[j]["guest"].(string)
		}
		a, _ := snaps[i]["snapshot_id"].(string)
		c, _ := snaps[j]["snapshot_id"].(string)
		return a < c
	})
	sort.Strings(unanswered)
	return snaps, unanswered
}

func (b *broker) handleHotelSnapshots(w http.ResponseWriter, r *http.Request, id string) {
	h := b.hotelByID(id)
	if h == nil {
		writeErr(w, 404, "hotel_not_found", "no hotel "+id)
		return
	}
	snaps, unanswered := b.hotelAllSnapshots(r.Context(), h)
	writeJSON(w, 200, map[string]any{"hotel": id, "count": len(snaps), "count_known": len(unanswered) == 0,
		"snapshots": snaps, "unanswered_guests": unanswered})
}
