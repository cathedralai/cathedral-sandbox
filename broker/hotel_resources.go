package main

// AB#1186: the hotel's real resources, passed through to the operator hotel view.
//
// A room kit with ROOM_HEALTH_RESOURCES=1 adds a "resources" object to
// /room/health: guest RAM (total, free, kernel-held CMA, headroom, the sum of
// room memory limits) and the data volume split into rooms, images,
// snapshots, other and free, with idle image and snapshot counts
// (room-kit/room_health.py). The broker keeps the object as the hotel sent it
// and shows it in GET /v1/broker/capacity for the operator key only. It
// decides nothing from it yet: placement, admission and the pool read what
// they read before.
//
// The hotel API's /v1/quota already counts open deletes (AB#1162):
// deleting_sandboxes, deleting_stuck_sandboxes and oldest_deleting_seconds.
// They are shown beside it as "deletes".

import (
	"bytes"
	"encoding/json"
)

// maxResourcesBytes bounds what one hotel's block may hold in broker memory.
// The kit's block is about 1 KiB; a larger one is dropped, not cut.
const maxResourcesBytes = 16 << 10

// resourcesOf returns the hotel's resources block when it is a JSON object
// within the bound, else nil. A good health answer without one gives nil too:
// a hotel rolled back to an older kit stops showing stale numbers.
func resourcesOf(raw json.RawMessage) json.RawMessage {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || len(raw) > maxResourcesBytes || raw[0] != '{' {
		return nil
	}
	return append(json.RawMessage(nil), raw...)
}

// hotelDeletes is the open-delete part of the hotel's last good /v1/quota.
type hotelDeletes struct {
	Open             int  `json:"open"`
	Stuck            *int `json:"stuck"`              // nil: the hotel API does not count it (before AB#1162)
	OldestAgeSeconds *int `json:"oldest_age_seconds"` // nil: as above; 0 with none open
}

func deletesOf(usage map[string]float64) *hotelDeletes {
	d := &hotelDeletes{Open: int(usage["deleting_sandboxes"])}
	if v, ok := usage["deleting_stuck_sandboxes"]; ok {
		n := int(v)
		d.Stuck = &n
	}
	if v, ok := usage["oldest_deleting_seconds"]; ok {
		n := int(v)
		d.OldestAgeSeconds = &n
	}
	return d
}

// resourcesDoc adds the operator view's "resources" and "deletes" keys.
// Both are always present, null when the hotel has not sent them. Caller
// holds b.mu.
func resourcesDoc(h *hotel, d map[string]any) {
	var res any
	if h.resources != nil {
		res = h.resources
	}
	var del any
	if h.deletes != nil {
		del = h.deletes
	}
	d["resources"], d["deletes"] = res, del
}
