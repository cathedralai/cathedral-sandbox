// Cached images per hotel and image pins for a guest (AB#860).
//
// GET /v1/images?hotel=<id> asks that hotel for the images this guest pulled
// or was granted there (the hotel scopes the list by owner, AB#650) and
// passes the answer on with "hotel" added. Without ?hotel it asks every hotel
// in the guest's scope that is up, 4 at a time, 10 s each, and answers
// {"hotels": [one entry per hotel]}. A hotel with an older room kit has no
// list route; its entry says "images_list": "not_supported".
//
// Pins: a prefetch with "pin": true asks the hotels to keep the images from
// their image GC. The guest limit pin_max_gib (config, 0 by default) is the
// byte cap the broker sends with it in X-Pin-Max-Bytes; at 0 a pin answers
// 403 pins_not_enabled. DELETE /v1/images/pins?ref=<ref>&hotel=<id> unpins.
//
// Each hotel entry carries "store": the bytes the images take, the data volume
// size and use, and the cleanup rule, all as the hotel's last good health
// reported them. DELETE /v1/images/<ref>?hotel=<id> removes one of the
// guest's images from a hotel's store when no room and no other guest needs
// it (409 otherwise).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pinMaxHeader       = "X-Pin-Max-Bytes"
	imageListInFlight  = 4
	imageListNotKitted = "not_supported"
)

// imageListTimeout bounds one hotel's answer to a list. A variable for tests.
var imageListTimeout = 10 * time.Second

// imageDeleteTimeout bounds a hotel's image removal. Longer than the hotel's
// worst case (cathedral/sandbox_guest.py: a 90 s budget, one 30 s inspect
// past it, at least 5 s per docker image rm), so the broker does not answer
// 502 and keep the replay marks while the hotel still removes the image.
var imageDeleteTimeout = 180 * time.Second

// pinMaxBytes is the guest's pin cap in bytes, 0 when pins are off.
func (l guestLimits) pinMaxBytes() int64 {
	if l.PinMaxGiB <= 0 {
		return 0
	}
	return int64(l.PinMaxGiB) << 30
}

// imageGCRule is the hotel's cleanup rule from its health (room_health.py).
type imageGCRule struct {
	Enabled        bool    `json:"enabled"`
	HighPct        float64 `json:"high_pct"`
	LowPct         float64 `json:"low_pct"`
	MinIdleMinutes float64 `json:"min_idle_minutes"`
}

// imageStoreView is what the broker keeps of a hotel's image store. Nil
// pointers are readings the hotel did not give.
type imageStoreView struct {
	ImagesBytes *int64
	ImagesCount *int
	TotalBytes  *int64
	UsedPct     *float64
	GC          *imageGCRule
}

func imageStoreOf(hd healthDoc) *imageStoreView {
	return &imageStoreView{
		ImagesBytes: hd.Live.ImagesBytes,
		ImagesCount: hd.Live.ImagesCount,
		TotalBytes:  hd.Live.DataTotalBytes,
		UsedPct:     hd.Live.RoomDataPct,
		GC:          hd.ImageGC,
	}
}

// storeDoc is the "store" block of a hotel's list entry. Without a reading
// every field is null; without a cleanup rule from the hotel there is none
// shown (no number is made up here).
func storeDoc(v *imageStoreView) map[string]any {
	doc := map[string]any{"images_bytes": nil, "images_count": nil, "volume_total_bytes": nil, "volume_used_pct": nil, "cleanup": nil}
	if v == nil {
		return doc
	}
	if v.ImagesBytes != nil {
		doc["images_bytes"] = *v.ImagesBytes
	}
	if v.ImagesCount != nil {
		doc["images_count"] = *v.ImagesCount
	}
	if v.TotalBytes != nil {
		doc["volume_total_bytes"] = *v.TotalBytes
	}
	if v.UsedPct != nil {
		doc["volume_used_pct"] = *v.UsedPct
	}
	if gc := v.GC; gc != nil {
		c := map[string]any{"enabled": gc.Enabled, "starts_at_used_pct": gc.HighPct, "frees_down_to_used_pct": gc.LowPct, "min_idle_minutes": gc.MinIdleMinutes}
		if gc.Enabled {
			c["rule"] = fmt.Sprintf("When the data volume is %s%% used, images no room uses and none used in the last %s minutes are removed, least recently used first, until it is %s%% used. Pinned images stay.",
				strconv.FormatFloat(gc.HighPct, 'f', -1, 64), strconv.FormatFloat(gc.MinIdleMinutes, 'f', -1, 64), strconv.FormatFloat(gc.LowPct, 'f', -1, 64))
		} else {
			c["rule"] = "Image cleanup is off on this hotel."
		}
		doc["cleanup"] = c
	}
	return doc
}

// imageHotel is hotel id when g may reach it, as placement does (tierOf and
// own_hosts_only), else nil.
func (b *broker) imageHotel(g *guestState, id string) *hotel {
	h := b.hotelByID(id)
	if h == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if g.tierOf(h) == "" || (g.limits.OwnHostsOnly && isMinerHotel(h)) {
		return nil
	}
	return h
}

// imageListOn is one hotel's entry of a list.
func (b *broker) imageListOn(ctx context.Context, g *guestState, h *hotel) (int, map[string]any) {
	status, _, out, err := h.doGuest(ctx, g, "GET", "/v1/images", nil, nil, imageListTimeout)
	if err != nil {
		e := hotelAPIErr(h, err)
		return e.status, map[string]any{"hotel": h.cfg.ID, "error": map[string]any{"code": e.code, "message": e.msg}}
	}
	var doc map[string]any
	if json.Unmarshal(out, &doc) != nil || doc == nil {
		doc = map[string]any{}
	}
	b.mu.Lock()
	store := storeDoc(h.imageStore)
	b.mu.Unlock()
	switch {
	case status == 404:
		// A room kit before AB#860 has no list route.
		return 200, map[string]any{"hotel": h.cfg.ID, "images_list": imageListNotKitted, "images": []any{}, "store": store}
	case status != 200:
		e, _ := doc["error"].(map[string]any)
		if e == nil {
			e = map[string]any{"code": "images_list_failed", "message": "hotel answered " + strconv.Itoa(status)}
		}
		return status, map[string]any{"hotel": h.cfg.ID, "error": e}
	}
	doc["hotel"] = h.cfg.ID
	doc["store"] = store
	return 200, doc
}

// GET /v1/images[?hotel=<id>]
func (b *broker) handleImageList(w http.ResponseWriter, r *http.Request, g *guestState) {
	if id := r.URL.Query().Get("hotel"); id != "" {
		h := b.imageHotel(g, id)
		if h == nil {
			writeErr(w, 404, "hotel_not_found", "no hotel "+id+" for this key")
			return
		}
		status, doc := b.imageListOn(r.Context(), g, h)
		writeJSON(w, status, doc)
		return
	}
	var targets []*hotel
	for _, h := range b.hotelList() {
		b.mu.Lock()
		up := h.ok
		b.mu.Unlock()
		if up && b.imageHotel(g, h.cfg.ID) != nil {
			targets = append(targets, h)
		}
	}
	out := make([]map[string]any, len(targets))
	sem := make(chan struct{}, imageListInFlight)
	var wg sync.WaitGroup
	for i, h := range targets {
		wg.Add(1)
		go func(i int, h *hotel) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			_, out[i] = b.imageListOn(r.Context(), g, h)
		}(i, h)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i]["hotel"].(string) < out[j]["hotel"].(string) })
	writeJSON(w, 200, map[string]any{"hotels": out})
}

// DELETE /v1/images/pins?ref=<ref>&hotel=<id>. Allowed with pins off, so a
// guest can still drop pins after its cap went to 0.
func (b *broker) handleUnpin(w http.ResponseWriter, r *http.Request, g *guestState) {
	q := r.URL.Query()
	ref, id := q.Get("ref"), q.Get("hotel")
	if ref == "" || id == "" {
		writeErr(w, 400, "invalid_unpin", "ref and hotel are required")
		return
	}
	h := b.imageHotel(g, id)
	if h == nil {
		writeErr(w, 404, "hotel_not_found", "no hotel "+id+" for this key")
		return
	}
	status, _, out, err := h.doGuest(r.Context(), g, "DELETE", "/v1/images/pins/"+url.PathEscape(ref), nil, nil, imageListTimeout)
	if err != nil {
		writeHotelErr(w, h, err)
		return
	}
	if status == 200 || status == 404 {
		b.forgetPinned(h, g.cfg.ID, ref) // a replay after a reboot must not pin it again
	}
	writeRaw(w, status, out)
}

// DELETE /v1/images/<ref>?hotel=<id>. The hotel decides: it answers 409 while
// a room uses the image or another guest holds or pinned it. The ref is the
// rest of the path (it may hold slashes); a replay after a reboot must not
// pull or pin it again once it is gone.
func (b *broker) handleImageDelete(w http.ResponseWriter, r *http.Request, g *guestState, ref string) {
	id := r.URL.Query().Get("hotel")
	if ref == "" || id == "" {
		writeErr(w, 400, "invalid_delete", "an image ref in the path and ?hotel=<id> are required")
		return
	}
	h := b.imageHotel(g, id)
	if h == nil {
		writeErr(w, 404, "hotel_not_found", "no hotel "+id+" for this key")
		return
	}
	status, _, out, err := h.doGuest(r.Context(), g, "DELETE", "/v1/images/"+url.PathEscape(ref), nil, nil, imageDeleteTimeout)
	if err != nil {
		writeHotelErr(w, h, err)
		return
	}
	if status == 404 && errCodeOf(out) == "route_not_found" {
		// A room kit before this route has none.
		writeErr(w, 501, "image_delete_not_supported", "hotel "+id+" has an older room kit that cannot delete images")
		return
	}
	switch status {
	case 200:
		b.forgetImage(h, g.cfg.ID, append([]string{ref}, removedImageNames(out)...)...)
	case 404:
		b.forgetImage(h, g.cfg.ID, ref)
	}
	writeRaw(w, status, out)
}

// removedImageNames is every name the hotel's 200 body says went with the
// image: its "names" (tags and digests) and its "image_id". A delete by id
// or by one of two tags must also forget the other names. An older hotel
// sends neither: nothing beyond the ref.
func removedImageNames(body []byte) []string {
	var doc struct {
		Names   []string `json:"names"`
		ImageID string   `json:"image_id"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return nil
	}
	out := doc.Names
	if doc.ImageID != "" {
		out = append(out, doc.ImageID)
	}
	return out
}

// normalizeImageRef is Docker's reference normalization, so two spellings of
// one image compare equal: "alpine:3.20" and "docker.io/library/alpine:3.20"
// both give "docker.io/library/alpine:3.20"; a name with no tag or digest
// gets ":latest" (normalize_image_name in cathedral/sandbox_guest.py).
func normalizeImageRef(ref string) string {
	if ref == "" || strings.HasPrefix(ref, "sha256:") {
		return ref
	}
	rest, digest, hasDigest := strings.Cut(ref, "@")
	domain, path := "docker.io", rest
	if first, p, ok := strings.Cut(rest, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		domain, path = first, p
		if domain == "index.docker.io" {
			domain = "docker.io"
		}
	}
	if domain == "docker.io" && !strings.Contains(path, "/") {
		path = "library/" + path
	}
	if !hasDigest && !strings.Contains(path[strings.LastIndex(path, "/")+1:], ":") {
		path += ":latest"
	}
	out := domain + "/" + path
	if hasDigest {
		out += "@" + digest
	}
	return out
}

// forgetImage drops each of refs, under any spelling, from guest's replay
// list, pin marks and warm marks on h after the hotel removed the image (or
// no longer has it), so a hotel-up replay or a refill does not pull or pin
// it again.
func (b *broker) forgetImage(h *hotel, guest string, refs ...string) {
	want := map[string]bool{}
	for _, ref := range refs {
		if ref != "" {
			want[normalizeImageRef(ref)] = true
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for r := range h.guestWant[guest] {
		if want[normalizeImageRef(r)] {
			delete(h.guestWant[guest], r)
		}
	}
	for r := range h.guestPinned[guest] {
		if want[normalizeImageRef(r)] {
			delete(h.guestPinned[guest], r)
		}
	}
	for r := range h.guestWarm[guest] {
		if want[normalizeImageRef(r)] {
			delete(h.guestWarm[guest], r)
		}
	}
	if h.refillImages() > 0 {
		b.refill.dirty.Store(true) // the saved lists (refill.go)
	}
}
