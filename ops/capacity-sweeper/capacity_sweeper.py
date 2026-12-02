"""Cathedral capacity sweeper, propose only (sweeper spec PR 9).

Reads the broker every 60 s, finds hotels that have been near empty for an
hour on a big touched guest, and proposes to Fred and Toby (Telegram) that
the hotel be drained so its rooms finish and its memory can be freed. This
PR never acts: no drain, no undrain, no restart, no PATCH, no write to the
broker. It reads with the broker's operator READ key (GET
/v1/broker/capacity only). PR 10 will add acting on an approved word, off
by default.

Environment variables:
  SWEEPER_BROKER_URL       broker base URL, required for run
  SWEEPER_BROKER_READ_KEY  operator read key, required for run
  SWEEPER_STATE            state file path (default /var/lib/capacity-sweeper/state.json)
  SWEEPER_INTERVAL         seconds between rounds (default 60, 10 to 120: READ_GAP is 300 s)
  SWEEPER_TELEGRAM_TOKEN   Telegram bot token (both or neither with CHAT)
  SWEEPER_TELEGRAM_CHAT    Telegram chat id (both or neither with TOKEN)
  SWEEPER_FEED_BIND        feed bind address (default 127.0.0.1:8787)
  SWEEPER_FEED_KEY_SHA256  sha256 hex of the feed key (feed off when unset)
  SWEEPER_ACT               1 lets an allowlisted /approve drain and restart
  SWEEPER_APPROVERS         comma separated Telegram user ids whose word counts
  SWEEPER_BROKER_OPERATOR_KEY_FILE  operator key file for drain and restart
  SWEEPER_RESTART_CMD       command run with <hotel> <GiB> after the restart check passes
  SWEEPER_TELEGRAM_BOT_USERNAME  optional: this bot's username, so /approve@<it> counts too
  SWEEPER_DRAIN_GUARD_CMD   no-drain guard run with <hotel> before every drain; exit 0 allows
                            (required with SWEEPER_ACT=1; the release train's
                            python3 -I /root/spock/drain_guard.py, Toby 24 Nov)

Acting is off unless SWEEPER_ACT=1.

Commands:
  run [--dry-run]  loop forever, propose via Telegram unless --dry-run
  once             one round, Telegram off, prints messages
  replay FILE      replay a JSON list of readings, prints messages
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

GIB = 1 << 30
LOW_SHARE = 0.02          # a hotel at or under max(LOW_MIN, 2% of slots) rooms is near empty
LOW_MIN = 2
LOW_SECONDS = 60 * 60     # ... for this long before a proposal
MIN_TOUCHED_GIB = 32      # smaller guests are not worth a drain
PROPOSAL_TTL = 30 * 60    # a proposal id is good for 30 min
COOLDOWN = 6 * 60 * 60    # after a proposal expires, that hotel is not proposed again for 6 h
BROKER_SILENT = 180       # the broker unread this long is a warning
READ_GAP = 300            # no good read for this long: the low clocks start again (a gap is not a reading)
KEEP_PROPOSALS = 50
# Only these are dropped when the list is over KEEP_PROPOSALS: a draining, empty, restarting or
# restarted record is the sweeper's own work in flight and is kept until it ends.
FINISHED = frozenset({"expired", "cancelled", "stale", "refused", "failed", "verified", "ended"})
DRAIN_STUCK = 24 * 60 * 60   # draining this long without becoming empty: ask once
MIN_RESTART_GIB = 16         # the smallest guest a restart may ask for
HOOK_TIMEOUT = 45 * 60       # a restart command running longer is killed and failed
GUARD_TIMEOUT = 300          # the no-drain guard reads every guest that may use the hotel
BACK_TIMEOUT = 30 * 60       # a restarted hotel not admitted at its size by then has failed
ACT_STUCK = 120              # an id marked used this long ago with no outcome: the act was cut off
COMMAND_RE = re.compile(r"^/(approve|cancel)(?:@(\w+))?\s+([A-Za-z]+\d+)(?:\s+(\d+))?\s*$")
# Restart commands this process started, by proposal id. Memory only: after a
# sweeper restart a "restarting" proposal has no handle and is failed loudly.
RUNNING: dict[str, tuple[subprocess.Popen, float]] = {}


def low_line(slots: int) -> float:
    return max(LOW_MIN, LOW_SHARE * slots)


def hotel_guest(watch: dict | None, hotel_id: str) -> dict | None:
    if not watch or not isinstance(watch, dict):
        return None
    guests = watch.get("guests")
    if not isinstance(guests, list):
        return None
    want = f"room-sealed-{hotel_id}.service"
    for g in guests:
        if not isinstance(g, dict):
            continue
        cg = g.get("cgroup")
        if not isinstance(cg, str):
            continue
        last = cg.rstrip("/").rsplit("/", 1)[-1]
        if last == want:
            return g
    return None


def read_rows(doc: dict) -> list[dict]:
    rows = []
    hotels = doc.get("hotels")
    if not isinstance(hotels, list):
        return rows
    hosts = doc.get("hosts")
    host_map = {}
    if isinstance(hosts, list):
        for h in hosts:
            if isinstance(h, dict):
                hid = h.get("id")
                if isinstance(hid, str):
                    host_map[hid] = h
    for h in hotels:
        if not isinstance(h, dict):
            continue
        hid = h.get("id")
        if not isinstance(hid, str):
            continue
        host = h.get("host")
        if not isinstance(host, str):
            host = None
        up = bool(h.get("up"))
        drain = bool(h.get("drain"))
        rooms = h.get("rooms_in_use")
        if not isinstance(rooms, int):
            rooms = None
        slots = h.get("slots")
        if not isinstance(slots, int):
            slots = 0
        dedicated = bool(h.get("reserved_for")) or bool(h.get("pin_only"))
        host_entry = host_map.get(host) if host else None
        fresh = False
        if host_entry:
            fresh = not (host_entry.get("stale") or host_entry.get("watch_stale"))
        touched_gib = None
        declared_gib = None
        if host_entry:
            g = hotel_guest(host_entry.get("watch"), hid)
            if g:
                t = g.get("touched")
                if isinstance(t, (int, float)):
                    touched_gib = t / GIB
                d = g.get("declared")
                if isinstance(d, (int, float)):
                    declared_gib = d / GIB
        admission = h.get("admission")
        if not isinstance(admission, dict):
            admission = {}
        rows.append({
            "id": hid,
            "host": host,
            "up": up,
            "drain": drain,
            "rooms": rooms,
            "slots": slots,
            "dedicated": dedicated,
            "fresh": fresh,
            "touched_gib": touched_gib,
            "declared_gib": declared_gib,
            "admitted": admission.get("state") == "admitted",
        })
    return rows


def row_low(row: dict) -> bool:
    """The proposal rule: an ordinary, fresh, big-guest hotel at or under the low line."""
    eligible = (row["up"] and not row["drain"] and not row["dedicated"] and row["fresh"]
                and row["rooms"] is not None and row["touched_gib"] is not None
                and row["touched_gib"] >= MIN_TOUCHED_GIB)
    return eligible and row["rooms"] <= low_line(row["slots"])


def new_state() -> dict:
    return {"seq": 0, "low_since": {}, "proposals": [], "cooldown": {}, "warned": {},
            "broker_fail_since": None, "last_read": None, "tg_offset": 0}


def tick(state: dict, doc: dict, now: float, act: bool = False) -> list[str]:
    messages = []
    last = state["last_read"]
    if last is not None and now - last > READ_GAP:
        # The rooms were not seen during the gap (sweeper down, broker silent):
        # a hotel must be seen low for a full LOW_SECONDS again.
        state["low_since"] = {}
    state["last_read"] = now
    if state["broker_fail_since"] is not None:
        state["broker_fail_since"] = None
        if "broker" in state["warned"]:
            del state["warned"]["broker"]
            messages.append("OK capacity sweeper: reading the broker again.")
    for p in state["proposals"]:
        if p["status"] == "open" and now >= p["expires"]:
            p["status"] = "expired"
            state["cooldown"][p["hotel"]] = now + COOLDOWN
    hosts = doc.get("hosts")
    if isinstance(hosts, list):
        for entry in hosts:
            if not isinstance(entry, dict):
                continue
            hid = entry.get("id")
            if not isinstance(hid, str):
                continue
            stale = bool(entry.get("stale") or entry.get("watch_stale"))
            key = f"host:{hid}"
            if stale and key not in state["warned"]:
                state["warned"][key] = now
                messages.append(
                    f"WARN capacity: host {hid} has no fresh memory reading. "
                    "The sweeper proposes nothing for its hotels until it reads again. "
                    "The host timer sends its own alert."
                )
            elif not stale and key in state["warned"]:
                del state["warned"][key]
                messages.append(f"OK capacity: host {hid} has a fresh memory reading again.")
    rows = read_rows(doc)
    for row in rows:
        rid = row["id"]
        low = row_low(row)
        if low:
            state["low_since"].setdefault(rid, now)
        else:
            state["low_since"].pop(rid, None)
    candidates = []
    for row in rows:
        rid = row["id"]
        if rid not in state["low_since"]:
            continue
        if now - state["low_since"][rid] < LOW_SECONDS:
            continue
        if any(p["hotel"] == rid and p["status"] == "open" for p in state["proposals"]):
            continue
        if state["cooldown"].get(rid, 0) > now:
            continue
        score = row["touched_gib"] / max(row["rooms"], 1)
        candidates.append((score, rid, row))
    candidates.sort(key=lambda x: (-x[0], x[1]))
    for score, rid, row in candidates:
        state["seq"] += 1
        pid = (row["host"][:1] or "X").upper() + str(state["seq"])
        p = {
            "id": pid,
            "kind": "drain",
            "hotel": rid,
            "host": row["host"],
            "rooms": row["rooms"],
            "slots": row["slots"],
            "touched_gib": round(row["touched_gib"], 1),
            "declared_gib": round(row["declared_gib"], 1) if row["declared_gib"] is not None else None,
            "score": round(score, 1),
            "created": now,
            "expires": now + PROPOSAL_TTL,
            "status": "open",
        }
        state["proposals"].append(p)
        minutes = int((now - state["low_since"][rid]) // 60)
        messages.append(proposal_message(p, minutes, act))
    state["proposals"] = trim_proposals(state["proposals"])
    return messages


def trim_proposals(proposals: list) -> list:
    """Drop the oldest finished records while the list is over KEEP_PROPOSALS. Records still in
    flight stay, however many: dropping one would orphan its drain or its restart."""
    extra = len(proposals) - KEEP_PROPOSALS
    out = []
    for p in proposals:
        if extra > 0 and p.get("status") in FINISHED:
            extra -= 1
            continue
        out.append(p)
    return out


def proposal_message(p: dict, minutes: int, act: bool = False) -> str:
    expires_utc = time.gmtime(p["expires"])
    hhmm = time.strftime("%H:%M", expires_utc)
    if act:
        # The tail changes only: with acting on, one word is enough.
        return (
            f"Capacity proposal {p['id']}: hotel {p['hotel']} on {p['host']} has {p['rooms']} rooms "
            f"and has been near empty for {minutes} min. Its guest holds {p['touched_gib']:.0f} GiB of "
            f"host memory. Drain it so its rooms finish, then stop it or restart it smaller: this frees "
            f"up to {p['touched_gib']:.0f} GiB. If nobody acts, the memory stays held. Reply /approve "
            f"{p['id']} by {hhmm}Z to drain it, or ignore it. The drain runs only if the no-drain guard "
            f"finds no customer work on it."
        )
    return (
        f"Capacity proposal {p['id']}: hotel {p['hotel']} on {p['host']} has {p['rooms']} rooms "
        f"and has been near empty for {minutes} min. Its guest holds {p['touched_gib']:.0f} GiB of "
        f"host memory. Drain it so its rooms finish, then stop it or restart it smaller: this frees "
        f"up to {p['touched_gib']:.0f} GiB. If nobody acts, the memory stays held. Proposal only: "
        f"the sweeper does nothing. Expires {hhmm}Z."
    )


def broker_unreachable(state: dict, now: float) -> list[str]:
    if state["broker_fail_since"] is None:
        state["broker_fail_since"] = now
    if now - state["broker_fail_since"] >= BROKER_SILENT and "broker" not in state["warned"]:
        state["warned"]["broker"] = now
        return ["WARN capacity sweeper: the broker has not answered for 3 min. No proposals until it answers."]
    return []


def feed_doc(state: dict, now: float, act: bool = False) -> dict:
    proposals = sorted(state["proposals"], key=lambda p: p["created"], reverse=True)
    watching = []
    for hid, t in state["low_since"].items():
        watching.append({"hotel": hid, "low_since": t, "minutes": int((now - t) // 60)})
    watching.sort(key=lambda w: w["hotel"])
    return {"at": now, "act": act, "proposals": [dict(p) for p in proposals], "watching": watching}


# ---- acting on the word (sweeper spec PR 10): off unless SWEEPER_ACT=1 ----


def http_json(method: str, url: str, key: str, body: dict | None = None, timeout: float = 20) -> tuple[int, dict]:
    headers = {"Authorization": f"Bearer {key}", "User-Agent": "capacity-sweeper/1"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            parsed = json.load(resp)
            return (resp.getcode(), parsed if isinstance(parsed, dict) else {})
    except urllib.error.HTTPError as e:
        try:
            parsed = json.load(e)
            return (e.code, parsed if isinstance(parsed, dict) else {})
        except Exception:
            return (e.code, {})
    except Exception:
        # Never raises, never logs: the URL and key are secret.
        return (0, {})


class BrokerIO:
    def __init__(self, url: str, read_key: str, op_key: str, guard_cmd: list[str] | None = None):
        self.url = url
        self.read_key = read_key
        self.op_key = op_key
        self.guard_cmd = guard_cmd

    def drain_guard(self, hotel: str) -> str:
        """The release train's no-drain guard (Toby 24 Nov: never drain a hotel that holds customer
        work of any guest but Cathedral's own test, CI and proof guests). "" when the drain may go,
        else the refusal line. Fail closed: no command, a failed run or a timeout refuses."""
        if not self.guard_cmd:
            return "fail closed: no drain guard command is set"
        try:
            r = subprocess.run(self.guard_cmd + [hotel], stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, timeout=GUARD_TIMEOUT)
        except (OSError, subprocess.SubprocessError) as e:
            return f"fail closed: the drain guard did not run ({type(e).__name__})"
        if r.returncode == 0:
            return ""
        lines = [x for x in r.stdout.splitlines() if x.strip()]
        return (lines[-1] if lines else f"the drain guard exited {r.returncode}")[:300]

    def capacity(self) -> dict:
        return read_capacity(self.url, self.read_key)

    def drain(self, hotel: str, on: bool) -> tuple[int, dict]:
        url = self.url.rstrip("/") + "/v1/broker/hotels/" + urllib.parse.quote(hotel, safe="")
        return http_json("PATCH", url, self.op_key, {"drain": on})

    def restart_check(self, hotel: str) -> tuple[int, dict]:
        url = self.url.rstrip("/") + "/v1/broker/hotels/" + urllib.parse.quote(hotel, safe="") + "/restart-check"
        return http_json("GET", url, self.op_key)


def error_code(body: dict) -> str:
    err = body.get("error")
    if isinstance(err, dict) and isinstance(err.get("code"), str):
        return err["code"]
    return "unknown"


def find_proposal(state: dict, pid: str) -> dict | None:
    for p in state["proposals"]:
        if p["id"].upper() == pid.upper():
            return p
    return None


def parse_command(text: str, bot: str | None = None) -> tuple[str, str, int | None] | None:
    """A command addressed to another bot (/approve@OtherBot F1) is not ours. With no bot
    username configured, only the bare form counts."""
    m = COMMAND_RE.match(text.strip())
    if not m:
        return None
    if m.group(2) and (not bot or m.group(2).lower() != bot.lower()):
        return None
    return (m.group(1), m.group(3).upper(), int(m.group(4)) if m.group(4) else None)


def handle_updates(state: dict, updates: list, approvers: set[int], chat: str, broker: BrokerIO,
                   restart_cmd: list[str] | None, now: float, persist=None, since: float = 0,
                   bot: str | None = None) -> list[str]:
    """persist(), when given, saves the state; approve calls it after marking an id used and
    before acting, so a crash mid-act can never make Telegram's redelivery act twice.
    since: when this process started acting. A word sent before it is never acted on (a yes
    must be fresh): it may have been typed while acting was off."""
    replies: list[str] = []
    for upd in updates:
        if not isinstance(upd, dict):
            continue
        uid = upd.get("update_id")
        if not isinstance(uid, int):
            continue
        # Consume the update first so a bad one is never read twice.
        state["tg_offset"] = max(state["tg_offset"], uid + 1)
        try:
            msg = upd.get("message")
            if not isinstance(msg, dict):
                continue
            chat_obj = msg.get("chat")
            if not isinstance(chat_obj, dict) or str(chat_obj.get("id")) != str(chat):
                continue
            frm = msg.get("from")
            if not isinstance(frm, dict) or frm.get("is_bot"):
                continue
            if not isinstance(frm.get("id"), int) or frm["id"] not in approvers:
                continue
            text = msg.get("text")
            if not isinstance(text, str):
                continue
            cmd = parse_command(text, bot)
            if not cmd:
                continue
            verb, pid, size = cmd
            who = str(frm.get("first_name") or frm["id"])[:32]
            sent = msg.get("date")
            if not isinstance(sent, (int, float)) or sent < since:
                replies.append(f"{pid}: that word was sent before the sweeper started acting. Nothing done;"
                               " send it again if it still stands.")
                continue
            try:
                if verb == "approve":
                    replies.extend(approve(state, pid, size, who, broker, restart_cmd, now, persist))
                else:
                    replies.extend(cancel(state, pid, who, broker, now))
            except Exception as e:  # a person asked: answer, never stay silent
                print(f"acting on {pid} failed: {type(e).__name__}", file=sys.stderr)
                replies.append(f"{pid}: the sweeper hit an error ({type(e).__name__}). Check the hotel by hand.")
        except Exception:
            continue
    return replies


def mark_used(p: dict, who: str, now: float, persist) -> None:
    """Single use: the id is used before anything is done, and saved when persist is given."""
    p["status"] = "approved"
    p["approved_by"] = who
    p["approved_at"] = now
    if persist is not None:
        persist()


def approve(state: dict, pid: str, size: int | None, who: str, broker: BrokerIO,
            restart_cmd: list[str] | None, now: float, persist=None) -> list[str]:
    p = find_proposal(state, pid)
    if p is None:
        return [f"{pid}: no such proposal. Nothing done."]
    if p["status"] != "open":
        return [f"{pid} is {p['status']}: each id works once. Nothing done."]
    if now >= p["expires"]:
        p["status"] = "expired"
        if p["kind"] == "drain":
            state["cooldown"][p["hotel"]] = now + COOLDOWN
        hhmm = time.strftime("%H:%M", time.gmtime(p["expires"]))
        return [f"{pid} expired at {hhmm}Z. Nothing done."]
    if p["kind"] == "drain":
        if size is not None:
            return [f"{pid}: a drain takes no size. Nothing done."]
        # Mark the id used before acting: a crash mid-act must not act twice.
        mark_used(p, who, now, persist)
        # Re-read right before acting: the rule may have gone stale since the proposal.
        try:
            doc = broker.capacity()
        except Exception:
            p["status"] = "failed"
            return [f"{pid}: the sweeper could not read the broker. Nothing done; no retry."]
        row = None
        for r in read_rows(doc):
            if r["id"] == p["hotel"]:
                row = r
                break
        if row is None or not row_low(row):
            p["status"] = "stale"
            return [f"{pid}: {p['hotel']} no longer fits the rule (rooms, drain or memory changed). Nothing done."]
        if row["rooms"] > p["rooms"]:
            # The person approved the room count they were shown, not a busier hotel.
            p["status"] = "stale"
            return [f"{pid}: {p['hotel']} has {row['rooms']} rooms now, {p['rooms']} when proposed. Nothing done."]
        # The same guard the release train runs before any drain: customer work blocks it.
        why = broker.drain_guard(p["hotel"])
        if why:
            p["status"] = "refused"
            return [f"{pid}: the no-drain guard refused: {why}. Nothing done."]
        code, body = broker.drain(p["hotel"], True)
        if code == 200:
            p["status"] = "draining"
            p["drained"] = True
            p["drain_at"] = now
            return [f"{pid} approved by {who}: {p['hotel']} is draining. No new rooms go there; "
                    f"its {row['rooms']} rooms finish on their own. When it is empty the sweeper asks again."]
        if code == 409:
            p["status"] = "refused"
            return [f"{pid}: the broker refused the drain (409 {error_code(body)}). Nothing done."]
        p["status"] = "failed"
        return [f"{pid}: the drain failed (HTTP {code}). Nothing done; no retry."]
    # kind "restart"
    if size is None:  # "/approve F2 0" is a size, and a wrong one, not "no size"
        size = p.get("size_gib")
    declared = p.get("declared_gib")
    top = int(declared) if isinstance(declared, (int, float)) else None
    if top is None or size is None or size < MIN_RESTART_GIB or size > top:
        return [f"{pid}: the size must be {MIN_RESTART_GIB} to {top} GiB. Nothing done."]
    if restart_cmd is None:
        return [f"{pid}: no restart command is set. Nothing done."]
    mark_used(p, who, now, persist)
    # The broker only allows a restart on a hotel it counts nothing on.
    code, body = broker.restart_check(p["hotel"])
    if code != 200:
        p["status"] = "refused"
        return [f"{pid}: the restart check refused ({code} {error_code(body)}). Nothing done; {p['hotel']} stays drained."]
    try:
        proc = subprocess.Popen(restart_cmd + [p["hotel"], str(size)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        p["status"] = "failed"
        return [f"{pid}: the restart command did not start. {p['hotel']} stays drained."]
    RUNNING[p["id"]] = (proc, now)
    p["status"] = "restarting"
    p["size_gib"] = size
    p["restart_at"] = now
    return [f"{pid} approved by {who}: restarting {p['hotel']} at {size} GiB."]


def cancel(state: dict, pid: str, who: str, broker: BrokerIO, now: float) -> list[str]:
    p = find_proposal(state, pid)
    if p is None:
        return [f"{pid}: no such proposal. Nothing done."]
    if p["kind"] == "restart":
        if p["status"] == "restarting":
            return [f"{pid}: a restart is running and cannot be cancelled. The sweeper reports when it ends."]
        # Only an open restart becomes cancelled: a finished record keeps its outcome.
        if p["status"] == "open":
            p["status"] = "cancelled"
        # The drain is what holds the hotel, so the parent is what gets cancelled.
        parent = find_proposal(state, p.get("parent", ""))
        if parent is not None:
            return cancel(state, parent["id"], who, broker, now)
        return [f"{pid} is {p['status']}: nothing to cancel."]
    if p["status"] == "open":
        p["status"] = "cancelled"
        return [f"{pid} cancelled by {who}. Nothing was done."]
    if p["status"] in ("draining", "empty") and p.get("drained"):
        # Only the sweeper's own drain is undone here; human drains stay.
        code, _ = broker.drain(p["hotel"], False)
        if code == 200:
            p["status"] = "cancelled"
            p["drained"] = False
            for child in state["proposals"]:
                if child.get("parent") == p["id"] and child["status"] == "open":
                    child["status"] = "cancelled"  # no restart of a hotel that takes rooms again
            return [f"{pid} cancelled by {who}: {p['hotel']} is undrained and takes rooms again."]
        return [f"{pid}: the undrain failed (HTTP {code}). {p['hotel']} stays drained; undrain it by hand."]
    if p["status"] == "restarting":
        return [f"{pid}: a restart is running and cannot be cancelled. The sweeper reports when it ends."]
    return [f"{pid} is {p['status']}: nothing to cancel."]


def follow(state: dict, doc: dict, broker: BrokerIO, restart_cmd: list[str] | None, now: float) -> list[str]:
    messages: list[str] = []
    rows = {r["id"]: r for r in read_rows(doc)}
    hotels = {}
    raw_hotels = doc.get("hotels")
    if isinstance(raw_hotels, list):
        for h in raw_hotels:
            if isinstance(h, dict) and isinstance(h.get("id"), str):
                hotels[h["id"]] = h
    hosts = {}
    raw_hosts = doc.get("hosts")
    if isinstance(raw_hosts, list):
        for h in raw_hosts:
            if isinstance(h, dict) and isinstance(h.get("id"), str):
                hosts[h["id"]] = h
    for p in state["proposals"]:
        if p["kind"] == "drain" and p["status"] == "draining":
            row = rows.get(p["hotel"])
            if row is None:
                continue
            if not row["drain"]:
                p["status"] = "ended"
                messages.append(f"{p['id']}: {p['hotel']} was undrained by someone else. The sweeper stops here.")
                continue
            if row["rooms"] == 0:
                code, _ = broker.restart_check(p["hotel"])
                if code == 200:
                    p["status"] = "empty"
                    if restart_cmd:
                        state["seq"] += 1
                        rid = (p["host"][:1] or "X").upper() + str(state["seq"])
                        size = int(p["declared_gib"]) if p["declared_gib"] is not None else MIN_RESTART_GIB
                        np = {
                            "id": rid,
                            "kind": "restart",
                            "parent": p["id"],
                            "hotel": p["hotel"],
                            "host": p["host"],
                            "rooms": 0,
                            "slots": p["slots"],
                            "touched_gib": p["touched_gib"],
                            "declared_gib": p["declared_gib"],
                            "size_gib": size,
                            "score": 0,
                            "created": now,
                            "expires": now + PROPOSAL_TTL,
                            "status": "open",
                        }
                        state["proposals"].append(np)
                        hhmm = time.strftime("%H:%M", time.gmtime(now + PROPOSAL_TTL))
                        messages.append(
                            f"Capacity proposal {rid}: {p['hotel']} on {p['host']} is drained and empty "
                            f"(the restart check passed). Restart it to free up to {p['touched_gib']:.0f} GiB "
                            f"of touched memory. If nobody acts, it stays drained. Reply /approve {rid} to "
                            f"restart it at {size} GiB, or /approve {rid} <GiB> for a smaller guest "
                            f"({MIN_RESTART_GIB} to {size}), by {hhmm}Z. "
                            f"Reply /cancel {p['id']} to undrain it instead."
                        )
                    else:
                        messages.append(
                            f"{p['id']}: {p['hotel']} is drained and empty (the restart check passed). "
                            f"The sweeper has no restart command: restart or stop it by hand. "
                            f"Reply /cancel {p['id']} to undrain it instead."
                        )
            elif (row["rooms"] is not None and row["rooms"] > 0
                  and now - p["drain_at"] >= DRAIN_STUCK and not p.get("stuck_told")):
                # Ask once, not every round.
                p["stuck_told"] = True
                messages.append(
                    f"{p['id']}: {p['hotel']} has drained for 24 h and still has {row['rooms']} rooms. "
                    f"Reply /cancel {p['id']} to undrain it, or leave it draining."
                )
    for p in state["proposals"]:
        if p["status"] == "approved" and now - p.get("approved_at", now) > ACT_STUCK:
            # Marked used, then the sweeper stopped before the outcome was saved.
            p["status"] = "failed"
            messages.append(f"{p['id']}: the sweeper stopped while acting on it. Nothing more is done; "
                            f"check {p['hotel']} by hand.")
    for p in state["proposals"]:
        if p["kind"] == "restart" and p["status"] == "expired" and not p.get("told"):
            p["told"] = True
            messages.append(f"{p['id']} expired: {p['hotel']} stays drained and empty. "
                            f"Reply /cancel {p['parent']} to undrain it.")
    for p in state["proposals"]:
        if p["kind"] == "restart" and p["status"] == "restarting":
            entry = RUNNING.get(p["id"])
            if entry is None:
                p["status"] = "failed"
                messages.append(f"{p['id']}: the sweeper restarted while {p['hotel']} was restarting. "
                                f"It stays drained; check it by hand.")
                continue
            proc, started = entry
            rc = proc.poll()
            if rc is None:
                if now - started > HOOK_TIMEOUT:
                    try:
                        # The command runs in its own session: stop all of it.
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        proc.kill()
                    del RUNNING[p["id"]]
                    p["status"] = "failed"
                    messages.append(f"{p['id']}: the restart command ran over 45 min and was stopped. "
                                    f"{p['hotel']} stays drained. No retry without a new word.")
                continue
            del RUNNING[p["id"]]
            if rc != 0:
                p["status"] = "failed"
                messages.append(f"{p['id']}: the restart command failed (exit {rc}). "
                                f"{p['hotel']} stays drained. No retry without a new word.")
            else:
                p["status"] = "restarted"
                p["restarted_at"] = now
    for p in state["proposals"]:
        if p["kind"] == "restart" and p["status"] == "restarted":
            row = rows.get(p["hotel"])
            hotel_entry = hotels.get(p["hotel"])
            if row is None or hotel_entry is None:
                continue
            host_entry = hosts.get(row["host"]) if row["host"] else None
            guest = hotel_guest(host_entry.get("watch") if host_entry else None, p["hotel"])
            declared = None
            if guest and isinstance(guest.get("declared"), (int, float)):
                declared = guest["declared"] / GIB
            if row["up"] and row["admitted"] and declared is not None and abs(declared - p["size_gib"]) <= 0.5:
                code, _ = broker.drain(p["hotel"], False)
                if code == 200:
                    p["status"] = "verified"
                    parent = find_proposal(state, p.get("parent", ""))
                    if parent is not None:
                        parent["status"] = "verified"
                        parent["drained"] = False
                    messages.append(f"{p['id']}: {p['hotel']} is back at {p['size_gib']} GiB, admitted and undrained. Done.")
                else:
                    p["status"] = "failed"
                    messages.append(f"{p['id']}: {p['hotel']} is back but the undrain failed (HTTP {code}). Undrain it by hand.")
            elif now - p["restarted_at"] > BACK_TIMEOUT:
                p["status"] = "failed"
                messages.append(f"{p['id']}: {p['hotel']} is not back at {p['size_gib']} GiB after 30 min. "
                                f"It stays drained; check it by hand.")
    return messages


def telegram_updates(token: str, offset: int, timeout: float = 10) -> list:
    query = urllib.parse.urlencode({
        "offset": offset,
        "timeout": 0,
        "allowed_updates": json.dumps(["message"]),
    })
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/getUpdates?{query}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.load(resp)
        if isinstance(data, dict) and isinstance(data.get("result"), list):
            return data["result"]
    except Exception as e:
        # Only the error class: the URL carries the bot token.
        print(f"telegram getUpdates failed: {type(e).__name__}", file=sys.stderr)
    return []


def load_state(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        return new_state()
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            raise ValueError("not a dict")
    except (OSError, ValueError, json.JSONDecodeError):
        try:
            p.rename(str(p) + ".corrupt")
        except OSError:
            pass
        print(f"capacity sweeper: state file {path} corrupt, moved aside", file=sys.stderr)
        return new_state()
    st = new_state()
    for k, v in data.items():
        # A value of the wrong type keeps the fresh default, so a hand-edited
        # file cannot crash every round.
        if k in st and (st[k] is None or isinstance(v, type(st[k]))):
            st[k] = v
    return st


def save_state(path: str, state: dict) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def read_capacity(url: str, key: str, timeout: float = 15) -> dict:
    full = url.rstrip("/") + "/v1/broker/capacity"
    req = urllib.request.Request(full, headers={
        "Authorization": f"Bearer {key}",
        "User-Agent": "capacity-sweeper/1",
        "Accept": "application/json",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        code = resp.getcode()
        if code != 200:
            raise RuntimeError(f"broker answered HTTP {code}")
        data = json.load(resp)
    if not isinstance(data, dict):
        raise RuntimeError("broker answered a non-object")
    return data


def send_telegram(token: str, chat: str, text: str, timeout: float = 10) -> bool:
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    body = json.dumps({"chat_id": chat, "text": text, "disable_web_page_preview": True}).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.load(resp)
            return bool(data.get("ok"))
    except urllib.error.HTTPError as e:
        print(f"telegram send failed: HTTPError {e.code}", file=sys.stderr)
        return False
    except Exception as e:
        print(f"telegram send failed: {type(e).__name__}", file=sys.stderr)
        return False


def serve_feed(bind: str, key_sha256: str, state: dict, lock: threading.Lock, act: bool = False) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            if self.path != "/proposals":
                self.send_error(404, "not found")
                return
            auth = self.headers.get("Authorization", "")
            token = ""
            if auth.startswith("Bearer "):
                token = auth[7:]
            digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
            if not hmac.compare_digest(digest, key_sha256.lower()):
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error": "unauthorized"}')
                return
            with lock:
                doc = feed_doc(state, time.time(), act)
            body = json.dumps(doc).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self.send_error(404, "not found")

    host, port = bind.rsplit(":", 1)
    server = ThreadingHTTPServer((host, int(port)), Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


def _round(state: dict, lock: threading.Lock, dry_run: bool, telegram: tuple | None,
           act: dict | None = None) -> None:
    url = os.environ["SWEEPER_BROKER_URL"]
    key = os.environ["SWEEPER_BROKER_READ_KEY"]
    state_path = os.environ.get("SWEEPER_STATE", "/var/lib/capacity-sweeper/state.json")
    replies: list[str] = []
    if act is not None:
        updates = telegram_updates(act["token"], state["tg_offset"])
        with lock:
            replies = handle_updates(state, updates, act["approvers"], act["chat"],
                                     act["broker"], act["restart_cmd"], time.time(),
                                     persist=lambda: save_state(state_path, state),
                                     since=act["since"], bot=act["bot"])
            # The new offset and every outcome are on disk before the broker read.
            save_state(state_path, state)
    doc = None
    try:
        doc = read_capacity(url, key)
    except urllib.error.HTTPError as e:
        print(f"broker read failed: HTTPError {e.code}", file=sys.stderr)
    except Exception as e:  # never str(e): keep the log to the error class
        print(f"broker read failed: {type(e).__name__}", file=sys.stderr)
    # The feed thread reads state under the same lock.
    with lock:
        if doc is None:
            messages = replies + broker_unreachable(state, time.time())
        else:
            now = time.time()
            messages = replies + tick(state, doc, now, act=act is not None)
            if act is not None:
                messages += follow(state, doc, act["broker"], act["restart_cmd"], now)
        save_state(os.environ.get("SWEEPER_STATE", "/var/lib/capacity-sweeper/state.json"), state)
    for msg in messages:
        print(f"{time.strftime('%H:%M:%S', time.gmtime())}Z {msg}")
        if not dry_run and telegram:
            send_telegram(telegram[0], telegram[1], msg)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="capacity_sweeper")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run")
    p_run.add_argument("--dry-run", action="store_true")

    sub.add_parser("once")
    p_replay = sub.add_parser("replay")
    p_replay.add_argument("file")

    args = parser.parse_args(argv)

    if args.cmd == "replay":
        with open(args.file, "r", encoding="utf-8") as f:
            events = json.load(f)
        state = new_state()
        for ev in events:
            at = ev["at"]
            if "error" in ev:
                for msg in broker_unreachable(state, at):
                    print(f"{time.strftime('%H:%M:%S', time.gmtime(at))}Z {msg}")
            else:
                for msg in tick(state, ev["capacity"], at):
                    print(f"{time.strftime('%H:%M:%S', time.gmtime(at))}Z {msg}")
        return 0

    if args.cmd in ("run", "once"):
        url = os.environ.get("SWEEPER_BROKER_URL")
        key = os.environ.get("SWEEPER_BROKER_READ_KEY")
        if not url or not key:
            print("usage: capacity_sweeper run requires SWEEPER_BROKER_URL and SWEEPER_BROKER_READ_KEY", file=sys.stderr)
            return 2
        token = os.environ.get("SWEEPER_TELEGRAM_TOKEN")
        chat = os.environ.get("SWEEPER_TELEGRAM_CHAT")
        if bool(token) != bool(chat):
            print("SWEEPER_TELEGRAM_TOKEN and SWEEPER_TELEGRAM_CHAT must be set together", file=sys.stderr)
            return 2
        telegram = (token, chat) if token and chat else None
        try:
            interval = int(os.environ.get("SWEEPER_INTERVAL", "60"))
        except ValueError:
            interval = 0
        if not 10 <= interval <= 120:  # a longer round would trip READ_GAP every time
            print("SWEEPER_INTERVAL must be between 10 and 120", file=sys.stderr)
            return 2
        feed_bind = os.environ.get("SWEEPER_FEED_BIND", "127.0.0.1:8787")
        feed_key_sha = os.environ.get("SWEEPER_FEED_KEY_SHA256", "")
        if feed_key_sha:
            if len(feed_key_sha) != 64:
                print("SWEEPER_FEED_KEY_SHA256 must be 64 hex chars", file=sys.stderr)
                return 2
            try:
                bytes.fromhex(feed_key_sha)
            except ValueError:
                print("SWEEPER_FEED_KEY_SHA256 must be 64 hex chars", file=sys.stderr)
                return 2
        act_on = os.environ.get("SWEEPER_ACT", "") == "1"
        act = None
        if act_on and args.cmd == "run" and not args.dry_run:
            if not token or not chat:
                print("acting on SWEEPER_ACT=1 needs SWEEPER_TELEGRAM_TOKEN and SWEEPER_TELEGRAM_CHAT", file=sys.stderr)
                return 2
            raw = os.environ.get("SWEEPER_APPROVERS", "")
            try:
                approvers = {int(x) for x in raw.split(",") if x.strip()}
            except ValueError:
                approvers = set()
            if not approvers:
                print("acting on SWEEPER_ACT=1 needs SWEEPER_APPROVERS: comma separated Telegram user ids", file=sys.stderr)
                return 2
            key_file = os.environ.get("SWEEPER_BROKER_OPERATOR_KEY_FILE")
            if not key_file and os.environ.get("CREDENTIALS_DIRECTORY"):
                # systemd LoadCredential hands over the secret without a readable file.
                key_file = os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "operator-key")
            if not key_file:
                print("acting on SWEEPER_ACT=1 needs SWEEPER_BROKER_OPERATOR_KEY_FILE or CREDENTIALS_DIRECTORY", file=sys.stderr)
                return 2
            try:
                with open(key_file, "r", encoding="utf-8") as f:
                    op_key = f.read().strip()
            except OSError:
                op_key = ""
            if not op_key:
                print("acting on SWEEPER_ACT=1 needs a readable, non-empty operator key file", file=sys.stderr)
                return 2
            raw_guard = os.environ.get("SWEEPER_DRAIN_GUARD_CMD", "")
            try:
                guard_cmd = shlex.split(raw_guard)
            except ValueError:
                guard_cmd = []
            if not guard_cmd:
                print("acting on SWEEPER_ACT=1 needs SWEEPER_DRAIN_GUARD_CMD: the release train's no-drain guard",
                      file=sys.stderr)
                return 2
            restart_cmd = None
            raw_cmd = os.environ.get("SWEEPER_RESTART_CMD", "")
            if raw_cmd:
                try:
                    restart_cmd = shlex.split(raw_cmd)
                except ValueError:
                    print("SWEEPER_RESTART_CMD is not a valid command line", file=sys.stderr)
                    return 2
            act = {"broker": BrokerIO(url, key, op_key, guard_cmd), "approvers": approvers,
                   "chat": chat, "token": token, "restart_cmd": restart_cmd,
                   "since": time.time(), "bot": os.environ.get("SWEEPER_TELEGRAM_BOT_USERNAME") or None}
        elif act_on:
            # Dry run and once never act, even with SWEEPER_ACT=1.
            print("SWEEPER_ACT=1 is ignored: acting is off for this run", file=sys.stderr)
        state_path = os.environ.get("SWEEPER_STATE", "/var/lib/capacity-sweeper/state.json")
        state = load_state(state_path)
        lock = threading.Lock()
        if feed_key_sha:
            serve_feed(feed_bind, feed_key_sha, state, lock, act=act is not None)
        if args.cmd == "once":
            _round(state, lock, True, None)
            return 0
        while True:
            start = time.time()
            _round(state, lock, args.dry_run, telegram, act)
            elapsed = time.time() - start
            time.sleep(max(1, interval - elapsed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
