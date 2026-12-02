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
import sys
import threading
import time
import urllib.error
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
        })
    return rows


def new_state() -> dict:
    return {"seq": 0, "low_since": {}, "proposals": [], "cooldown": {}, "warned": {},
            "broker_fail_since": None, "last_read": None}


def tick(state: dict, doc: dict, now: float) -> list[str]:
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
        eligible = (row["up"] and not row["drain"] and not row["dedicated"] and row["fresh"]
                    and row["rooms"] is not None and row["touched_gib"] is not None
                    and row["touched_gib"] >= MIN_TOUCHED_GIB)
        low = eligible and row["rooms"] <= low_line(row["slots"])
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
        messages.append(proposal_message(p, minutes))
    state["proposals"] = state["proposals"][-KEEP_PROPOSALS:]
    return messages


def proposal_message(p: dict, minutes: int) -> str:
    expires_utc = time.gmtime(p["expires"])
    hhmm = time.strftime("%H:%M", expires_utc)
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


def feed_doc(state: dict, now: float) -> dict:
    proposals = sorted(state["proposals"], key=lambda p: p["created"], reverse=True)
    watching = []
    for hid, t in state["low_since"].items():
        watching.append({"hotel": hid, "low_since": t, "minutes": int((now - t) // 60)})
    watching.sort(key=lambda w: w["hotel"])
    return {"at": now, "act": False, "proposals": [dict(p) for p in proposals], "watching": watching}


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


def serve_feed(bind: str, key_sha256: str, state: dict, lock: threading.Lock) -> ThreadingHTTPServer:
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
                doc = feed_doc(state, time.time())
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


def _round(state: dict, lock: threading.Lock, dry_run: bool, telegram: tuple | None) -> None:
    url = os.environ["SWEEPER_BROKER_URL"]
    key = os.environ["SWEEPER_BROKER_READ_KEY"]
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
            messages = broker_unreachable(state, time.time())
        else:
            messages = tick(state, doc, time.time())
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
        state_path = os.environ.get("SWEEPER_STATE", "/var/lib/capacity-sweeper/state.json")
        state = load_state(state_path)
        lock = threading.Lock()
        if feed_key_sha:
            serve_feed(feed_bind, feed_key_sha, state, lock)
        if args.cmd == "once":
            _round(state, lock, True, None)
            return 0
        while True:
            start = time.time()
            _round(state, lock, args.dry_run, telegram)
            elapsed = time.time() - start
            time.sleep(max(1, interval - elapsed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
