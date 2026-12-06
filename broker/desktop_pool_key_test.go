package main

import (
	"strings"
	"testing"
)

// The pool desktop's ready-room key (AB#894): the size customers order a Desktop at, pinned to the Sway pool
// variant the hotels allowlist (#967). The API claims only with a body equal to this key, so the numbers and
// the digest here are the contract with polariscomputer's POOL_DESKTOP_SIZE and CATHEDRAL_DESKTOP_POOL_START_PIN.
func TestDesktopPoolTemplateIsTheSwayVariantAtSealed4x8(t *testing.T) {
	tpl, ok := templateByName("desktop-pool-4x8")
	if !ok {
		t.Fatal("catalog has no desktop-pool-4x8")
	}
	want := "ghcr.io/cathedralai/cathedral-desktop@sha256:5807abd7b65996da5e8e31ce0c67d690a94a8c181ab6274394c2cc45e0360b39"
	if tpl.Image != want {
		t.Fatalf("image %q want %q", tpl.Image, want)
	}
	if tpl.CPU != 4 || tpl.MemoryGiB != 8 || tpl.DiskGiB != 10 {
		t.Fatalf("size %d vCPU %d GiB %d GiB disk, want 4 / 8 / 10", tpl.CPU, tpl.MemoryGiB, tpl.DiskGiB)
	}
	if !tpl.Live || tpl.Sealed != sealedReady || !tpl.SealedOnly || tpl.Start != "image" {
		t.Fatalf("template flags: %+v", tpl)
	}
	if tpl.DefaultNetwork != "" {
		t.Fatalf("the pool room is made deny_all and the API opens egress after the claim: %q", tpl.DefaultNetwork)
	}
}

// Only the two desktop pool templates carry a start, so no other template's create, catalog row or digest changes behaviour.
func TestOnlyTheDesktopPoolTemplateSetsStart(t *testing.T) {
	for _, tpl := range catalogTemplates {
		if tpl.Name != "desktop-pool-4x8" && tpl.Name != "desktop-x11-pool-4x8" && tpl.Start != "" {
			t.Fatalf("%s sets start %q", tpl.Name, tpl.Start)
		}
	}
}

// The key loads as a start key with an idle memory of its own, and its pool create body carries the start.
func TestDesktopPoolKeyLoadsAsAStartKey(t *testing.T) {
	sc := newSettingsChainWith(t, func(c *config) {
		c.ReadyRooms = &readyRoomsConfig{Guest: poolGuestID, Keys: []readyRoomKeyEntry{
			{Template: "node-22"}, {Template: "desktop-pool-4x8", IdleMiB: 400}}}
	})
	k := sc.b.pool.key("desktop-pool-4x8")
	if k == nil {
		t.Fatal("desktop-pool-4x8 did not load as a ready-rooms key")
	}
	if k.start != "image" || k.idleMiB != 400 || k.diskGiB != 10 || k.claimInternet {
		t.Fatalf("key: start %q idle %d disk %d claim_internet %v", k.start, k.idleMiB, k.diskGiB, k.claimInternet)
	}
	if body := string(poolCreateBody(*k)); !strings.Contains(body, `"start":"image"`) ||
		!strings.Contains(body, `"vcpu":4`) || !strings.Contains(body, `"memory_gib":8`) {
		t.Fatalf("pool create body: %s", body)
	}
	if other := sc.b.pool.key("node-22"); other == nil || other.bodySHA == k.bodySHA {
		t.Fatal("the desktop key must make a different pool create than node-22")
	}
}

// The X11 pool key (spec 6.2): same size and flags as the Sway key, pinned to the TigerVNC pool image, and a
// different image so a claim for one never matches the other.
func TestDesktopX11PoolTemplateIsTheTigerVNCVariantAtSealed4x8(t *testing.T) {
	tpl, ok := templateByName("desktop-x11-pool-4x8")
	if !ok {
		t.Fatal("catalog has no desktop-x11-pool-4x8")
	}
	want := "ghcr.io/cathedralai/cathedral-desktop@sha256:2bbb6194a63caba5448ff5d42bca369100aa77cc275725cef094cc4e53eca24c"
	if tpl.Image != want {
		t.Fatalf("image %q want %q", tpl.Image, want)
	}
	if tpl.CPU != 4 || tpl.MemoryGiB != 8 || tpl.DiskGiB != 10 {
		t.Fatalf("size %d vCPU %d GiB %d GiB disk, want 4 / 8 / 10", tpl.CPU, tpl.MemoryGiB, tpl.DiskGiB)
	}
	if !tpl.Live || tpl.Sealed != sealedReady || !tpl.SealedOnly || tpl.Start != "image" || tpl.DefaultNetwork != "" {
		t.Fatalf("template flags: %+v", tpl)
	}
	sway, _ := templateByName("desktop-pool-4x8")
	if sway.Image == tpl.Image {
		t.Fatal("the Sway and X11 keys must pin different images")
	}
}

// Inert until configured: with only the Sway key in ready_rooms the X11 key is not a pool key, and with both it
// loads next to Sway as its own pool create.
func TestDesktopX11PoolKeyIsInertUntilConfigured(t *testing.T) {
	sc := newSettingsChainWith(t, func(c *config) {
		c.ReadyRooms = &readyRoomsConfig{Guest: poolGuestID, Keys: []readyRoomKeyEntry{
			{Template: "desktop-pool-4x8", IdleMiB: 400}}}
	})
	if sc.b.pool.key("desktop-x11-pool-4x8") != nil {
		t.Fatal("the X11 key loaded without a ready_rooms entry")
	}
	sc = newSettingsChainWith(t, func(c *config) {
		c.ReadyRooms = &readyRoomsConfig{Guest: poolGuestID, Keys: []readyRoomKeyEntry{
			{Template: "desktop-pool-4x8", IdleMiB: 400}, {Template: "desktop-x11-pool-4x8", IdleMiB: 1024}}}
	})
	x, sw := sc.b.pool.key("desktop-x11-pool-4x8"), sc.b.pool.key("desktop-pool-4x8")
	if x == nil || sw == nil {
		t.Fatal("both desktop keys should load")
	}
	if x.start != "image" || x.idleMiB != 1024 || x.diskGiB != 10 || x.claimInternet {
		t.Fatalf("key: start %q idle %d disk %d claim_internet %v", x.start, x.idleMiB, x.diskGiB, x.claimInternet)
	}
	if x.bodySHA == sw.bodySHA || sw.idleMiB != 400 {
		t.Fatal("the X11 key must make a different pool create and leave the Sway key as configured")
	}
	if body := string(poolCreateBody(*x)); !strings.Contains(body, "2bbb6194") || !strings.Contains(body, `"start":"image"`) {
		t.Fatalf("pool create body: %s", body)
	}
}
