// Catalog templates for self-serve sandbox create.
//
// GET /v1/sandboxes/catalog lists these. POST /v1/sandboxes with
// "template": "<name>" maps to the template's image and size, the same
// path Harbor and ctcli already use for room-1x4 / room-2x8 / room-4x16.
//
// LFM3 names and images match the API's SEALED_SUITE catalog (polaris
// cathedral_lfm3_standard.py). Base, VL, Omni, d1 and d1-Omni are the main 3339b9f builds
// (publish run 43467170286, 13 Nov 2026); Audio is the main 62686dd build (run 43862309556,
// 16 Nov 2026) with example turns so it stops calling a tool for every message (#506, AB#545).
// All six carry lfm3-agent --events streaming chat events (#440, ADO 541) and the static Go
// chat gateway (#478, ADO 539) on top of per-model sampling and the loop guard (#392, ADO 523),
// liquid --speak one sentence per /tts request (#407, ADO 552), the warm cache saved in the
// image (#403, #405), liquid --json for Audio (ADO 547) and --swa-full with sampled answers
// for Omni (ADO 549, 550).
// A suite model is sealed ready only once its image is prefetched on every shared sealed hotel.
// All six exact digests: prefetched and read back on c46-sealed-2, nc-sealed-2 and nc-sealed-3
// (prefetch pf_1dab9af0e8857ebb as guest cathedral-customer-sealed, 18 Nov 2026, AB#732).
// LFM templates are sealed-only (AMD SEV-SNP). A pending sealed offer refuses
// every create. There is no unsealed path and no Standard path.
package main

import (
	"fmt"
	"regexp"
	"strings"
)

// sealedOffer is whether a template may run on a sealed hotel.
type sealedOffer string

const (
	sealedReady   sealedOffer = "ready"
	sealedPending sealedOffer = "pending"

	// Live sealed hotels are AMD SEV-SNP.
	sealedHardwareClass = "amd_sev_snp"
)

// catalogTemplate is one self-serve offer. Name is the create "template" field.
type catalogTemplate struct {
	Name        string
	DisplayName string
	Description string
	CPU         int
	MemoryGiB   int
	DiskGiB     int
	// Image is the hotel create image. Live model templates are pinned by
	// digest (repository@sha256:hex). Unpublished suite templates keep a
	// GHCR tag until those images exist.
	Image  string
	Live   bool        // listed and, for room sizes, creatable
	Sealed sealedOffer // sealed create: ready or pending
	// SealedOnly is true for LFM. Creates always go to the sealed pool.
	// If Sealed is not ready, every create is refused.
	SealedOnly bool
	// Start is the hotel create's start: "image" runs the image's
	// ENTRYPOINT and CMD when the hotel's per-digest allowlist names them
	// (spec 2a). "" sends no start, so the room runs sleep infinity.
	Start string
	// DefaultNetwork is the network a create that names neither network
	// nor network_allow gets (spec 2a 3.4). "" keeps the fail-closed
	// deny_all.
	DefaultNetwork string
}

// LFM3-1.7B image. llama.cpp b11960, Q4_K_M GGUF. Published from #488
// (9bb0f1cc, AB#589, publish run 44324981481): #574's image (dd39ce17, AB#763:
// llama-server, llama-bench, python and curl next to llama-cli) plus lfm3-ask
// printing only the answer for long prompts.
const (
	lfm31_7bRepo   = "ghcr.io/cathedralai/room-lfm3-1.7b"
	lfm31_7bDigest = "sha256:0c5757f472f61228e66e34555cda07f7ac5e2eb8a4edf1707b3a6810242398d2"
)

var digestPin = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// catalogTemplates is the catalog in listing order. Room sizes stay first so
// existing Harbor clients keep seeing them at the front.
//
// Any change here also updates broker/catalog.digest (go run . -print-catalog-digest >
// catalog.digest); swaps refuse a binary whose catalog differs from it (AB#546).
//
// LFM rollout order (publish, then pin the digest, then flip Sealed to ready):
// 1.7B, VL, Omni, d1, Audio, d1-Omni, Base.
var catalogTemplates = []catalogTemplate{
	{
		Name: "room-1x4", DisplayName: "room-1x4",
		Description: "1 vCPU, 4 GiB room",
		CPU:         1, MemoryGiB: 4, DiskGiB: 10,
		Image: "alpine:3.20", Live: true, Sealed: sealedReady,
	},
	{
		Name: "room-2x8", DisplayName: "room-2x8",
		Description: "2 vCPU, 8 GiB room",
		CPU:         2, MemoryGiB: 8, DiskGiB: 10,
		Image: "alpine:3.20", Live: true, Sealed: sealedReady,
	},
	{
		Name: "room-4x16", DisplayName: "room-4x16",
		Description: "4 vCPU, 16 GiB room",
		CPU:         4, MemoryGiB: 16, DiskGiB: 10,
		Image: "alpine:3.20", Live: true, Sealed: sealedReady,
	},
	{
		Name: "lfm3-1.7b", DisplayName: "LFM3 1.7B (CPU)",
		Description: "LFM3 1.73B on CPU via llama.cpp (LFM3-1.7B-Q4_K_M.gguf). Sandbox inputs: text. Sandbox outputs: text. GPU is not required. Sealed AMD SEV-SNP only.",
		CPU:         2, MemoryGiB: 4, DiskGiB: 10,
		Image: pinnedImage(lfm31_7bRepo, lfm31_7bDigest), Live: true, Sealed: sealedReady, SealedOnly: true,
	},
	{
		Name: "lfm3-vl-2b", DisplayName: "LFM3 VL 2B (CPU)",
		Description: "LFM3 1.92B on CPU via llama.cpp b11960 (LFM3-VL-2B-Q4_K_M.gguf). Sandbox inputs: text, image. Sandbox outputs: text. Sealed AMD SEV-SNP only.",
		CPU:         2, MemoryGiB: 4, DiskGiB: 10,
		Image: pinnedImage("ghcr.io/cathedralai/room-lfm3-vl-2b", "sha256:d787ed7937cf0b1dad424bb614fd655ccd66ec635d21ac85f72d7a6f77c6583d"), Live: true, Sealed: sealedReady, SealedOnly: true,
	},
	{
		Name: "lfm3-omni-2b", DisplayName: "LFM3 Omni 2B (CPU)",
		Description: "LFM3 2.17B on CPU via llama.cpp b11960 (LFM3-Omni-2B-Q4_K_M.gguf). Sandbox inputs: text, image, audio. Sandbox outputs: text. Sealed AMD SEV-SNP only.",
		CPU:         2, MemoryGiB: 4, DiskGiB: 10,
		Image: pinnedImage("ghcr.io/cathedralai/room-lfm3-omni-2b", "sha256:4fc6e0682a2f563c5e0fb862c7a4968cdfd509a4d7bc73fee860c3592d214b41"), Live: true, Sealed: sealedReady, SealedOnly: true,
	},
	{
		Name: "d1-2b", DisplayName: "d1 2B (CPU)",
		Description: "d1 1.92B on CPU via llama.cpp b11960 (d1-2B-Q8_0.gguf). Sandbox outputs: decision (yes/no, choice, score). Sealed AMD SEV-SNP only.",
		CPU:         2, MemoryGiB: 4, DiskGiB: 10,
		Image: pinnedImage("ghcr.io/cathedralai/room-d1-2b", "sha256:4aed662bc5292e6c8813fefb178a471630d6122994b0cb2e4371f2439e18895f"), Live: true, Sealed: sealedReady, SealedOnly: true,
	},
	{
		Name: "lfm3-audio-2b", DisplayName: "LFM3 Audio 2B (CPU)",
		Description: "LFM3 2B on CPU via llama.cpp b11960 (LFM3-Audio-2B-Q4_K_M.gguf). Sandbox inputs: text, audio. Sandbox outputs: text. Sealed AMD SEV-SNP only.",
		CPU:         2, MemoryGiB: 4, DiskGiB: 10,
		Image: pinnedImage("ghcr.io/cathedralai/room-lfm3-audio-2b", "sha256:6deb0202dd65f56b4f77b55320b8cd6279105cbfc1cce2df5500309bec2b8a98"), Live: true, Sealed: sealedReady, SealedOnly: true,
	},
	{
		Name: "d1-omni-2b", DisplayName: "d1 Omni 2B (CPU)",
		Description: "d1 2.17B on CPU via llama.cpp b11960 (d1-Omni-2B-Q8_0.gguf). Sandbox outputs: decision (yes/no, choice, score). Sealed AMD SEV-SNP only.",
		CPU:         2, MemoryGiB: 4, DiskGiB: 10,
		Image: pinnedImage("ghcr.io/cathedralai/room-d1-omni-2b", "sha256:57f9038bf8198e6a9fa52e37260a48b56ddf6b6a89c83dbf84b9b74838168cfd"), Live: true, Sealed: sealedReady, SealedOnly: true,
	},
	{
		Name: "lfm3-1.7b-base", DisplayName: "LFM3 1.7B Base (CPU)",
		Description: "LFM3 1.73B on CPU via llama.cpp b11960 (converted from LiquidAI/LFM3-1.7B-Base safetensors to Q4_K_M). Sealed AMD SEV-SNP only.",
		CPU:         2, MemoryGiB: 4, DiskGiB: 10,
		Image: pinnedImage("ghcr.io/cathedralai/room-lfm3-1.7b-base", "sha256:b48013ae60249c18cc756d6b449e3320ec63e5861dd0e3cb87c38be11e775e08"), Live: true, Sealed: sealedReady, SealedOnly: true,
	},
	// node-22 is the ComputeSDK benchmark's template (AB#894). The digest is
	// the node:22-slim manifest list (holds linux/amd64) that the benchmark
	// participant names. Sealed-only keeps the pre-pull off unsealed hotels
	// (prewarmsTemplate) and forces every create onto the sealed pool.
	{
		Name: "node-22", DisplayName: "node-22",
		Description: "1 vCPU, 4 GiB room with Node.js 22 (node:22-slim)",
		CPU:         1, MemoryGiB: 4, DiskGiB: 10,
		Image: pinnedImage("node", nodeDigest), Live: true, Sealed: sealedReady, SealedOnly: true,
	},
	// desktop-pool-4x8 is the pool desktop's ready-room key (AB#894), the size customers order a Desktop at
	// (sealed-4x8) with a 10 GiB disk. The image is cathedral-desktop's Sway pool variant, the row #967 put on
	// the hotel start allowlist (argv /usr/local/bin/desktop-supervisor, ready probe on /run/desktop/state).
	// Start "image" makes its pool creates run that command, and only on hotels that report pool_start.
	// The API's desktop pool body (polariscomputer CATHEDRAL_DESKTOP_POOL_START_PIN) must name this digest and
	// this size: a claim is matched field for field. Not a room-* name, so no existing template changes.
	{
		Name: "desktop-pool-4x8", DisplayName: "Desktop pool 4x8",
		Description: "4 vCPU, 8 GiB room that boots the Cathedral desktop (Sway) at start. Ready-room key for Desktop orders.",
		CPU:         4, MemoryGiB: 8, DiskGiB: 10,
		Image: pinnedImage(desktopRepo, desktopPoolSwayDigest), Live: true, Sealed: sealedReady, SealedOnly: true,
		Start: "image",
	},
	// desktop-x11-pool-4x8 is the X11 twin of desktop-pool-4x8: the TigerVNC pool image (:pool-e8821b0d, publish
	// run 47067342595) the hotels allowlist with its ready probe (start_commands.json, kit 0a3ef4d or later).
	// Same size, same start mode, so a customer pinned to it claims a room whose desktop speaks X11. It is inert:
	// no ready-rooms key names it until an operator adds one (keys load at start, targets are runtime), and the
	// API pin (CATHEDRAL_DESKTOP_POOL_START_PIN) must name this digest and size before any claim matches it.
	// Both keys stay so a rollback to Sway is an API pin change only.
	{
		Name: "desktop-x11-pool-4x8", DisplayName: "Desktop X11 pool 4x8",
		Description: "4 vCPU, 8 GiB room that boots the Cathedral desktop (X11, TigerVNC) at start. Ready-room key for Desktop orders that need X11.",
		CPU:         4, MemoryGiB: 8, DiskGiB: 10,
		Image: pinnedImage(desktopRepo, desktopPoolX11Digest), Live: true, Sealed: sealedReady, SealedOnly: true,
		Start: "image",
	},
}

// desktopRepo and desktopPoolSwayDigest: cathedral-desktop's Sway pool variant (:pool-sway-b857953c, publish
// run 47277787208), allowlisted on the hotels by cathedral-sandbox #967.
const (
	desktopRepo           = "ghcr.io/cathedralai/cathedral-desktop"
	desktopPoolSwayDigest = "sha256:5807abd7b65996da5e8e31ce0c67d690a94a8c181ab6274394c2cc45e0360b39"
	// desktopPoolX11Digest: the TigerVNC pool variant (:pool-e8821b0d, publish run 47067342595).
	desktopPoolX11Digest = "sha256:2bbb6194a63caba5448ff5d42bca369100aa77cc275725cef094cc4e53eca24c"
)

// nodeDigest is node:22-slim (22-bookworm-slim).
const nodeDigest = "sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee"

// pinnedImage is repository@sha256:hex. The hotel image grammar is a tag or a
// digest, not both. Live model templates use this for the published digest.
func pinnedImage(repo, digest string) string {
	if !digestPin.MatchString(digest) {
		panic("catalog image digest must be sha256: and 64 lowercase hex digits")
	}
	if repo == "" || strings.ContainsAny(repo, "@:") {
		panic("catalog image repository must be a name without a tag or digest")
	}
	return repo + "@" + digest
}

func templateByName(name string) (catalogTemplate, bool) {
	for _, t := range catalogTemplates {
		if t.Name == name {
			return t, true
		}
	}
	return catalogTemplate{}, false
}

func (t catalogTemplate) catalogView() map[string]any {
	view := map[string]any{
		"name":          t.Name,
		"display_name":  t.DisplayName,
		"description":   t.Description,
		"image":         t.Image,
		"resources":     map[string]any{"cpu": t.CPU, "memory_gib": t.MemoryGiB},
		"disk_gib":      t.DiskGiB,
		"network_modes": []string{"internet", "deny_all", "allowlist"},
		"egress_allow":  []string{},
		"live":          t.Live,
		"sealed":        string(t.Sealed),
	}
	if t.SealedOnly {
		view["sealed_only"] = true
		view["hardware_class"] = sealedHardwareClass
	}
	// Only when set, as sealed_only: the catalog of a template without them
	// reads as it always did, and the digest readback stays the same.
	if t.Start != "" {
		view["start"] = t.Start
	}
	if t.DefaultNetwork != "" {
		view["default_network"] = t.DefaultNetwork
	}
	return view
}

func catalogTemplateViews() []any {
	out := make([]any, 0, len(catalogTemplates))
	for _, t := range catalogTemplates {
		out = append(out, t.catalogView())
	}
	return out
}

func (t catalogTemplate) resources() map[string]any {
	return map[string]any{"vcpu": t.CPU, "memory_gib": t.MemoryGiB, "disk_gib": t.DiskGiB}
}

// templateCreateErr is the refusal for a template create, or nil when it may run.
func templateCreateErr(t catalogTemplate, sealedField, sealed bool) *apiErr {
	if t.SealedOnly {
		if sealedField && !sealed {
			return &apiErr{409, "template_sealed_only",
				"template " + t.Name + " runs only on the sealed pool; do not send sealed: false"}
		}
		if t.Sealed != sealedReady {
			return &apiErr{503, "template_sealed_pending",
				"sealed sandbox for " + t.Name + " is not available yet. Cathedral runs this model only on the sealed pool. There is no unsealed path"}
		}
		if !t.Live {
			return &apiErr{503, "template_unavailable",
				"template " + t.Name + " is not published for self-serve create yet"}
		}
		return nil
	}
	if !t.Live {
		return &apiErr{503, "template_unavailable",
			"template " + t.Name + " is not published for self-serve create yet"}
	}
	if sealedField && sealed {
		switch t.Sealed {
		case sealedReady:
		case sealedPending:
			return &apiErr{503, "template_sealed_pending",
				"sealed sandbox for " + t.Name + " is not available yet"}
		default:
			return &apiErr{503, "template_unavailable",
				"template " + t.Name + " has no sealed offer"}
		}
	}
	return nil
}

// applyCatalogTemplate turns a create body that names a catalog template into
// an image create at that template's size. Image and image_id already in the
// body win, as on the existing Harbor path.
//
// LFM templates are sealed-only. A pending sealed offer refuses the create.
// There is no fallback to an unsealed hotel.
func applyCatalogTemplate(req map[string]any) *apiErr {
	if id, _ := req["image_id"].(string); id != "" {
		return nil
	}
	if createImageRef(req) != "" {
		return nil
	}
	name, _ := req["template"].(string)
	if name == "" {
		return nil
	}
	t, ok := templateByName(name)
	if !ok {
		return &apiErr{404, "template_not_found", "no template " + name + "; see /v1/sandboxes/catalog"}
	}
	sealed, sealedField := req["sealed"].(bool)
	if e := templateCreateErr(t, sealedField, sealed); e != nil {
		return e
	}
	req["image"] = t.Image
	if req["resources"] == nil {
		req["resources"] = t.resources()
	}
	if t.SealedOnly {
		req["sealed"] = true
	}
	if t.Start != "" {
		req["start"] = t.Start
	}
	// A create that names no network gets the template's default; one that
	// names any network, or an allow list, keeps its own (spec 2a 3.4).
	if t.DefaultNetwork != "" && req["network"] == nil && req["network_allow"] == nil {
		req["network"] = t.DefaultNetwork
	}
	delete(req, "template")
	return nil
}

func (t catalogTemplate) String() string {
	return fmt.Sprintf("%s image=%s live=%v sealed=%s sealed_only=%v", t.Name, t.Image, t.Live, t.Sealed, t.SealedOnly)
}
