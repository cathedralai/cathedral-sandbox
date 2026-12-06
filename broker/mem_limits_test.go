package main

import (
	"strings"
	"testing"
	"time"
)

// Memory admission by room limits (mem_limits.go).

// limitRuleOn gives hotel id a guest of ramGiB and the rule's reserve.
func limitRuleOn(tc *testChain, id string, ramGiB int, reserveGiB float64) {
	setHotel(tc, id, func(h *hotel) {
		h.cfg.RAMGiB = ramGiB
		h.cfg.MemLimitReserveGiB = &reserveGiB
	})
	syncQuota(tc, id) // one sync step reads the room list, as the loop does
}

func limitsHeld(tc *testChain, id string) int {
	tc.b.mu.Lock()
	defer tc.b.mu.Unlock()
	return tc.b.hotelByID(id).memLimitsHeld()
}

// nc-sealed-2 on 4 Dec 2026: 35 rooms with 228 GiB of limits on a 128 GiB
// guest. Off, the broker takes all of them; on, it stops where ram_gib less
// the reserve ends, and the other hotels still take rooms.
func TestMemLimitRuleStopsThe4DecBurstAtTheGuestMemory(t *testing.T) {
	// 35 rooms, 228 GiB: 22 of 8 GiB, 8 of 4 GiB and 5 with no size (hotel default 4 GiB).
	sizes := []int{}
	for i := 0; i < 22; i++ {
		sizes = append(sizes, 8) // 176 GiB
	}
	for i := 0; i < 8; i++ {
		sizes = append(sizes, 4) // 32 GiB
	}
	for i := 0; i < 5; i++ {
		sizes = append(sizes, 0)
	}
	total := 0
	for _, s := range sizes {
		total += roomMemGiB(s)
	}
	if len(sizes) != 35 || total != 228 {
		t.Fatalf("burst shape: %d rooms %d GiB", len(sizes), total)
	}

	t.Run("off keeps taking rooms", func(t *testing.T) {
		tc := newChain(t)
		setHotel(tc, "b", func(h *hotel) { h.cfg.RAMGiB = 128 })
		for i, s := range sizes {
			body := map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}}
			if s > 0 {
				body = memBody(s, "b")
			}
			if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", body); status != 202 {
				t.Fatalf("rule off, room %d: %d %v", i+1, status, doc)
			}
		}
		if got := limitsHeld(tc, "b"); got != total || got <= 128 {
			t.Fatalf("rule off holds %d GiB of limits on 128 GiB, want %d", got, total)
		}
	})

	t.Run("on refuses past the line", func(t *testing.T) {
		tc := newChain(t)
		limitRuleOn(tc, "b", 128, 8) // 120 GiB for limits: 15 rooms of 8 GiB
		n := 0
		for _, s := range sizes {
			if s != 8 {
				continue
			}
			if n == 15 {
				break
			}
			tc.room(t, "key1", memBody(8, "b"))
			n++
		}
		if n != 15 {
			t.Fatalf("placed %d rooms of 8 GiB, want 15", n)
		}
		wantMemRefused(t, tc, memBody(8, "b"))
		wantMemRefused(t, tc, map[string]any{"image": "alpine:3.20", "hotels": []string{"b"}}) // default 4 GiB
		if got := limitsHeld(tc, "b"); got != 120 {
			t.Fatalf("limits held %d GiB, want 120", got)
		}
		// A hotel with no rule takes the room.
		if id := tc.room(t, "key1", memBody(8)); strings.HasPrefix(id, "b.") {
			t.Fatalf("room %q placed on b past its memory", id)
		}
	})
}

// The line is exact: a room that fits to the GiB is taken, one GiB more is not,
// and a delete gives the memory back.
func TestMemLimitRuleLineIsExactAndDeleteFreesIt(t *testing.T) {
	tc := newChain(t)
	limitRuleOn(tc, "b", 20, 4) // 16 GiB
	first := tc.room(t, "key1", memBody(8, "b"))
	tc.room(t, "key1", memBody(8, "b"))
	wantMemRefused(t, tc, memBody(1, "b"))
	if status, doc := tc.call(t, "key1", "DELETE", "/v1/sandboxes/"+first, nil); status != 204 {
		t.Fatalf("delete: %d %v", status, doc)
	}
	// The delete is sent in the background; a room still listed holds its
	// memory. Sync until the hotel stops listing it.
	for i := 0; i < 100 && limitsHeld(tc, "b") > 8; i++ {
		time.Sleep(20 * time.Millisecond)
		syncQuota(tc, "b")
	}
	if got := limitsHeld(tc, "b"); got != 8 {
		t.Fatalf("after the delete the hotel holds %d GiB, want 8", got)
	}
	tc.room(t, "key1", memBody(8, "b"))
	wantMemRefused(t, tc, memBody(1, "b"))
}

// With the rule on and the room list unread since a start, or no ram_gib, the
// hotel takes no room: the rule never switches itself off.
func TestMemLimitRuleFailsClosed(t *testing.T) {
	tc := newChain(t)
	limitRuleOn(tc, "b", 128, 8)
	tc.room(t, "key1", memBody(1, "b")) // a read list: the rule takes rooms
	setHotel(tc, "b", func(h *hotel) { h.roomsUnchecked = true })
	wantMemRefused(t, tc, memBody(1, "b"))
	setHotel(tc, "b", func(h *hotel) { h.roomsUnchecked = false; h.cfg.RAMGiB = 0 })
	wantMemRefused(t, tc, memBody(1, "b"))
}

// Both rules on: the smaller room count wins.
func TestMemLimitRuleStacksWithTheQuotaRule(t *testing.T) {
	tc := newChain(t)
	limitRuleOn(tc, "b", 128, 8) // 120 GiB
	setMemQuota(tc, "b", 16)
	memQuotaOn(tc, "b")
	syncQuota(tc, "b")
	tc.room(t, "key1", memBody(8, "b"))
	tc.room(t, "key1", memBody(8, "b"))
	wantMemRefused(t, tc, memBody(8, "b")) // quota 16 GiB is the smaller
}

func TestMemLimitReserveConfigChecked(t *testing.T) {
	neg, big, ok := -1.0, 2000.0, 8.0
	for name, tc := range map[string]struct {
		hc   hotelConfig
		want bool
	}{
		"absent":     {hotelConfig{}, true},
		"ok":         {hotelConfig{RAMGiB: 128, MemLimitReserveGiB: &ok}, true},
		"negative":   {hotelConfig{RAMGiB: 128, MemLimitReserveGiB: &neg}, false},
		"too big":    {hotelConfig{RAMGiB: 128, MemLimitReserveGiB: &big}, false},
		"no ram_gib": {hotelConfig{MemLimitReserveGiB: &ok}, false},
	} {
		if got := checkMemLimitReserve(tc.hc) == nil; got != tc.want {
			t.Errorf("%s: accepted %v, want %v", name, got, tc.want)
		}
	}
}
