# Review of PLAN r3.1 (#911 at e44ce7e3), 3 Dec 02:30Z

**Reviewer:** me. Fred, 3 Dec, verbatim: "review yourself, progress both items". This review replaces the wait for Reviewbot, which gave no verdict on two asks (22:30Z, 00:36Z).

**Mode and scope:**
- Mode: plan review.
- Question: is the work order right, and is each gate right, for "every size opens an Omarchy-style desktop in under 1 s, sold to every customer"?
- Code read: cathedral-sandbox main 1b3f2c03 (3 Dec).
- Out of scope: Omarchy versus Sway (Fred chose Sway first on 2 Dec).

## Findings

| # | Sev | Finding | Evidence | Fix in r4 |
|---|---|---|---|---|
| F1 | P1 | **Only compat callers ever get a ready room.** A native `/v1` create never claims, so a customer on the console or a native client gets a cold create (about 1.2 s) even with the pool full. | `readyKeyOf` has one caller, `broker/compat.go:706`. `main.go` routes only `isCompat(r)` requests to `serveCompat`, and compat means the agent prefixes `cathedral-harbor/`, `ctcli/` and `computesdk-cathedral/` (`compat.go:40`). The console's user agent is UNVERIFIED. | A new step: native creates (or the console's path) claim too. It sits on the critical path for "every customer". |
| F2 | P1 | **The order puts the critical path last.** The specs for a desktop at boot in a pool room (step 5) and the viewer (step 6) wait on Fred's pick (step 4). Neither depends on S versus F: both need a start command on a pool create, a VNC server, and the port WebSocket. Under 1 s is impossible without both (S cold first frame 1.25 s ARM64, 2.67 s runner 1x4). | PLAN r3.1 lines 33, 68-70 | Start both specs now, alongside the hotel bench. |
| F3 | P2 | **Stale state.** "Instant hand-out" is PARTLY and steps 1 and 2 are open, but the claim stack has merged, ready rooms are on, and M1 is measured (25 of 25 under 1 s at 25 concurrent). | r4-foldin.md; AB#894 comment 33027101 | Update section 2 and the order. |
| F4 | P2 | **The two "under 1 s" definitions differ.** The mission says "measured server-side, n of at least 25 per size"; section 4 says browser click to first frame, with server numbers as the breakdown only. | Mission text; PLAN line 86 | Keep both. The gate is server-side n of at least 25 per size (claim plus viewer first frame). The browser sample (n of at least 5 per size) confirms what a person sees. |
| F5 | P2 | **The freeze citation is loose.** AB#1115 is "Agent harnesses preinstalled in the default image"; the freeze is Toby's 29 Nov comment on it. Guest image and broker rolls ran on 2 Dec, so whether the kit freeze still holds is UNVERIFIED. | `az boards work-item show 1115` | Cite it as "Toby's 29 Nov comment on AB#1115" and ask Toby whether it still holds. |
| F6 | P2 | **Risks missing from the pool math (step 10):** the disk dead band (pool stops at 80%, cleanup at 85% until #940's 75/60 rolls, admit 86%), hotel rests that refuse claims (three 503s in M1), and guest runtime limits that survive a broker swap. | r4-foldin.md | Add them to step 10 and the risks list. |
| F7 | P3 | **The viewer has one candidate.** tryomarchy.dev streams H.264 over a WebSocket, decoded with WebCodecs. That uses less bandwidth than noVNC and has a smoother cursor. Not measured by us. | r4-foldin.md (outside work) | Step 6 spec compares noVNC with H.264 plus WebCodecs. noVNC stays the default until measured. |
| F8 | P3 | The section 3 header says "Reviewbot is down"; it is not, it was silent on this plan. | Spock, 3 Dec | Replace with Fred's 3 Dec waiver. |

## Counterexample pass

- **F1:** could the console call the broker as `ctcli/`? Even if it does, native API customers still go cold. Kept at P1 for "every customer".
- **F2:** if the hotel bench showed Sway failing in a sealed room, the step 5 spec would still serve F (the X11 desktop), which needs the same start command and viewer. Kept.
- **F4:** without a decision, the done gate is ambiguous. Kept at P2.

**Verdict:** PASS-WITH-FIXES. Fold F1 to F8 into r4, then start the step 5 and step 6 specs.
