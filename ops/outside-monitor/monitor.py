#!/usr/bin/env python3
"""Outside monitor: runs on an ops box outside Railway and outside our hotels.

Checks the public site, the API, a real smallest-sandbox create and delete, and the
Railway workspace usage limit. Posts to Telegram only when a check changes state, and
once an hour while anything stays red. Standard library only.

Secrets are read from root-only files named by env vars. They never go in argv, logs,
stdout or alert text. Alerts never carry dollar amounts.
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid

GREEN, AMBER, RED = "green", "amber", "red"
REPEAT_RED_SECONDS = 3600
NEAR_LIMIT_FRACTION = 0.8
HOTEL_DISK_WARN_PCT = 70.0
HOTEL_DISK_HIGH_PCT = 80.0
HOTEL_DISK_CLEAR_PTS = 5.0
SITE = "https://cathedral.computer"
API_HEALTH = "https://api.polaris.computer/health"
RAILWAY_GQL = "https://backboard.railway.com/graphql/v2"
# Same request shape as the old Mac probe: smallest sealed sandbox, short life, tiny spend cap.
CREATE_BODY = {
    "required_hardware": "amd_sev_snp",
    "template": "sealed-1x2",
    "lifetime_seconds": 300,
    "max_spend_usd": 0.02,
}
LIMIT_QUERY = (
    "query($id: String!){ workspace(workspaceId: $id){ customer { usageLimit "
    "{ hardLimit softLimit isOverLimit } } } }"
)
# Asked separately: if Railway's schema has no such field the limit check still works.
USAGE_QUERY = (
    "query($id: String!){ workspace(workspaceId: $id){ customer { currentUsage } } }"
)
SAFE_TEXT = re.compile(r"[^A-Za-z0-9_ .:\-]")


class SendFailed(Exception):
    pass


def real_http(method, url, headers=None, body=None, timeout=30):
    """Return (status, lowercase header dict, body bytes). Raises OSError on network failure."""
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def read_secret(path_env, environ):
    path = environ.get(path_env, "")
    if not path:
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip() or None
    except OSError:
        return None


def clean(text, secrets=(), limit=80):
    """Short, safe text for alerts: allowlisted characters only, secrets scrubbed."""
    text = str(text)
    for secret in secrets:
        if secret:
            text = text.replace(secret, "")
    return SAFE_TEXT.sub("", text)[:limit]


def result(state, detail=""):
    return {"state": state, "detail": detail}


def check_page(http, url, label):
    try:
        status, headers, _ = http("GET", url, {"User-Agent": "Mozilla/5.0"}, None, 20)
    except OSError:
        return result(RED, label + " did not answer")
    if headers.get("x-railway-fallback", "").lower() == "true":
        return result(RED, label + " shows the hosting fallback page, so nothing is live behind it")
    if status != 200:
        return result(RED, "%s answered with status %d" % (label, status))
    return result(GREEN)


def check_health(http, url=API_HEALTH):
    try:
        status, headers, _ = http("GET", url, {"User-Agent": "Mozilla/5.0"}, None, 20)
    except OSError:
        return result(RED, "the API did not answer")
    if headers.get("x-railway-fallback", "").lower() == "true":
        return result(RED, "the API shows the hosting fallback page")
    if status != 200:
        return result(RED, "the API health check answered with status %d" % status)
    return result(GREEN)


def auth_headers(key_text):
    """The key file holds either a full 'Name: value' header line or a bare key."""
    if re.match(r"^[A-Za-z][A-Za-z0-9\-]*:\s*\S", key_text):
        name, value = key_text.split(":", 1)
        return {name.strip(): value.strip()}
    return {"Authorization": "Bearer " + key_text}


POLL_EVERY_SECONDS = 5
POLL_MAX_SECONDS = 90
FAILED_STATUSES = {"failed", "error", "errored", "stopped", "terminated", "deleted", "deleting",
                   "exited", "dead", "killed", "cancelled", "canceled", "expired", "crashed"}


def status_of(body):
    """Read the sandbox status defensively: 'status' or 'state', string only."""
    try:
        data = json.loads(body or b"{}")
    except ValueError:
        return ""
    if not isinstance(data, dict):
        return ""
    for field in ("status", "state"):
        if isinstance(data.get(field), str):
            return data[field].strip().lower()
    return ""


def wait_until_running(http, url, headers, sleep, clock, secrets):
    """Poll until running. An accepted create that never works is the failure we care about."""
    deadline = clock() + POLL_MAX_SECONDS
    status = ""
    while True:
        try:
            code, _, body = http("GET", url, headers, None, 10)
        except OSError:
            code, body = 0, b""
        if code == 404:
            return result(RED, "a test sandbox vanished before it was running")
        if code == 200:
            status = status_of(body)
            if status == "running":
                return result(GREEN)
            if status in FAILED_STATUSES:
                return result(RED, "a test sandbox was accepted but ended as: %s" % (
                    clean(status, secrets, 40) or "unknown"))
        if clock() + POLL_EVERY_SECONDS > deadline:
            return result(AMBER, "create accepted but not running after %d s" % POLL_MAX_SECONDS)
        sleep(POLL_EVERY_SECONDS)


def check_create(http, key_text, base=SITE, sleep=time.sleep, clock=time.monotonic):
    if not key_text:
        return result(AMBER, "the monitor has no probe key, so create is not being checked")
    headers = auth_headers(key_text)
    headers.update({"Content-Type": "application/json", "User-Agent": "Mozilla/5.0",
                    "Idempotency-Key": str(uuid.uuid4())})
    try:
        status, _, body = http("POST", base + "/v1/sandboxes", headers,
                               json.dumps(CREATE_BODY).encode(), 60)
    except OSError:
        return result(RED, "a live sandbox create did not answer")
    # A refused key is a fault of this monitor, not of production: amber, not red.
    if status in (401, 403):
        return result(AMBER, "the probe key was refused, so create is not being checked")
    try:
        data = json.loads(body or b"{}")
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    sandbox_id = data.get("id") if isinstance(data.get("id"), str) else ""
    if not sandbox_id:
        detail = data.get("detail")
        err = (detail.get("error") if isinstance(detail, dict) else None) or data.get("error") or ""
        return result(RED, "a live sandbox create was refused: %s" % (
            clean(err, [key_text]) or "status %d" % status))
    url = base + "/v1/sandboxes/" + clean(sandbox_id, [], 200)
    poll_headers = {k: v for k, v in headers.items() if k not in ("Content-Type", "Idempotency-Key")}
    outcome = None
    try:
        outcome = wait_until_running(http, url, poll_headers, sleep, clock, [key_text])
    finally:
        # Always delete, whatever the poll found, so a red or amber run leaves nothing behind.
        del_headers = dict(poll_headers)
        del_headers["Idempotency-Key"] = str(uuid.uuid4())
        try:
            dstatus, _, _ = http("DELETE", url, del_headers, None, 30)
        except OSError:
            dstatus = 0
    if outcome["state"] == GREEN and dstatus not in (200, 202, 204, 404):
        return result(AMBER, "a test sandbox was created but not removed (it ends on its own timer)")
    return outcome


def graphql(http, token, query, workspace_id):
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json",
               "User-Agent": "Mozilla/5.0"}
    body = json.dumps({"query": query, "variables": {"id": workspace_id}}).encode()
    status, _, raw = http("POST", RAILWAY_GQL, headers, body, 30)
    try:
        data = json.loads(raw or b"{}")
    except ValueError:
        data = {}
    return status, data if isinstance(data, dict) else {}


def check_railway(http, token, workspace_id):
    if not token or not workspace_id:
        return result(AMBER, "the monitor has no hosting token, so the hosting limit is not being checked")
    try:
        status, data = graphql(http, token, LIMIT_QUERY, workspace_id)
    except OSError:
        return result(AMBER, "the hosting API did not answer, so the hosting limit is not being checked")
    if status in (401, 403) or data.get("errors") or not data.get("data"):
        return result(AMBER, "the hosting API refused the check, so the hosting limit is not being checked")
    try:
        limit = data["data"]["workspace"]["customer"]["usageLimit"]
    except (KeyError, TypeError):
        return result(AMBER, "the hosting API answer had no limit data")
    if not isinstance(limit, dict):
        return result(AMBER, "the hosting API answer had no limit data")
    if limit.get("isOverLimit"):
        return result(RED, "hosting is over its usage limit, so services may be removed")
    # Current usage is optional: if the schema lacks it we report limit state only.
    try:
        ustatus, udata = graphql(http, token, USAGE_QUERY, workspace_id)
        usage = udata["data"]["workspace"]["customer"]["currentUsage"]
        ceiling = limit.get("softLimit") or limit.get("hardLimit")
        if ustatus == 200 and isinstance(usage, (int, float)) and isinstance(ceiling, (int, float)) \
                and ceiling > 0 and usage >= NEAR_LIMIT_FRACTION * ceiling:
            return result(AMBER, "near the hosting limit")
    except (OSError, KeyError, TypeError):
        pass
    return result(GREEN)


def _is_enabled(environ, key):
    return environ.get(key, "").strip().lower() in ("1", "true", "yes")


def _parse_pct(environ, key, default):
    raw = environ.get(key, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError:
        return None
    if val < 1.0 or val > 99.0:
        return None
    return val


def _is_shared_hotel(hotel):
    """True when hotel is a shared operator hotel (excludes reserved, lent/Const, dedicated, pin-only, miner)."""
    if not isinstance(hotel, dict):
        return False
    if hotel.get("reserved_for") or hotel.get("lent_from") or hotel.get("dedicated_to"):
        return False
    if hotel.get("miner_hotkey") or hotel.get("pin_only"):
        return False
    return True


def check_hotel_disk(http, broker_url, broker_key, warn_pct=HOTEL_DISK_WARN_PCT,
                     high_pct=HOTEL_DISK_HIGH_PCT, prev_hot=()):
    """Check GET /v1/broker/hotels for shared hotels with room_data_used_pct >= warn_pct.

    Returns (check_result, hot_hotel_ids). Hysteresis clears a hot hotel only once
    its disk drops HOTEL_DISK_CLEAR_PTS below warn_pct.
    """
    if warn_pct is None or high_pct is None:
        return result(AMBER, "hotel disk thresholds are invalid"), sorted(set(prev_hot))
    if not broker_url or not broker_key:
        return result(AMBER, "the monitor has no broker key, so hotel disk is not being checked"), sorted(set(prev_hot))
    url = broker_url.rstrip("/") + "/v1/broker/hotels"
    headers = auth_headers(broker_key)
    headers["User-Agent"] = "Mozilla/5.0"
    try:
        status, _, raw = http("GET", url, headers, None, 20)
    except OSError:
        return result(AMBER, "the broker did not answer, so hotel disk is not being checked"), sorted(set(prev_hot))
    if status in (401, 403):
        return result(AMBER, "the broker key was refused, so hotel disk is not being checked"), sorted(set(prev_hot))
    if status != 200:
        return result(AMBER, "the broker answered with status %d" % status), sorted(set(prev_hot))
    try:
        data = json.loads(raw or b"{}")
    except ValueError:
        return result(AMBER, "the broker hotel list was not valid JSON"), sorted(set(prev_hot))
    hotels = data.get("hotels") if isinstance(data, dict) else None
    if not isinstance(hotels, list):
        return result(AMBER, "the broker hotel list had no hotels array"), sorted(set(prev_hot))

    prev_set = set(prev_hot or ())
    clear_below = max(0.0, warn_pct - HOTEL_DISK_CLEAR_PTS)
    hot = []
    any_red = False
    for h in hotels:
        if not _is_shared_hotel(h):
            continue
        if h.get("up") is False:
            continue
        hid = h.get("id")
        pct = h.get("room_data_used_pct")
        if not isinstance(hid, str) or not hid:
            continue
        if isinstance(pct, bool) or not isinstance(pct, (int, float)):
            continue
        pct_f = float(pct)
        safe_hid = clean(hid, [broker_key], 40)
        if not safe_hid:
            continue
        if pct_f >= warn_pct or (safe_hid in prev_set and pct_f >= clear_below):
            hot.append((safe_hid, pct_f))
            if pct_f >= high_pct:
                any_red = True

    if not hot:
        return result(GREEN), []
    hot.sort(key=lambda item: (-item[1], item[0]))
    summary = " - ".join("%s %.1f pct" % (safe_hid, pct_f) for safe_hid, pct_f in hot)
    hot_ids = sorted(safe_hid for safe_hid, _ in hot)
    if any_red:
        return result(RED, "shared hotel disk high: " + summary), hot_ids
    return result(AMBER, "shared hotel disk at or over %.0f pct: %s" % (warn_pct, summary)), hot_ids


def run_checks(http, environ, prev_state=None):
    api_key = read_secret("OUTSIDE_MONITOR_API_KEY_FILE", environ)
    rw_token = read_secret("OUTSIDE_MONITOR_RAILWAY_TOKEN_FILE", environ)
    workspace = environ.get("OUTSIDE_MONITOR_RAILWAY_WORKSPACE_ID", "")
    base = environ.get("OUTSIDE_MONITOR_SITE", SITE)
    checks = {
        "site": check_page(http, base + "/", "the site"),
        "console": check_page(http, base + "/console/", "the console"),
        "api_health": check_health(http, environ.get("OUTSIDE_MONITOR_API_HEALTH", API_HEALTH)),
        "sandbox_create": check_create(http, api_key, base),
        "hosting_limit": check_railway(http, rw_token, workspace),
    }
    if _is_enabled(environ, "OUTSIDE_MONITOR_HOTEL_DISK_ENABLED"):
        broker_url = environ.get("OUTSIDE_MONITOR_BROKER_URL", "").strip()
        broker_key = read_secret("OUTSIDE_MONITOR_BROKER_KEY_FILE", environ)
        warn_pct = _parse_pct(environ, "OUTSIDE_MONITOR_HOTEL_DISK_WARN_PCT", HOTEL_DISK_WARN_PCT)
        high_pct = _parse_pct(environ, "OUTSIDE_MONITOR_HOTEL_DISK_HIGH_PCT", HOTEL_DISK_HIGH_PCT)
        prev_hot = (prev_state or {}).get("hotel_disk_hot", [])
        disk_res, hot_ids = check_hotel_disk(http, broker_url, broker_key, warn_pct=warn_pct,
                                             high_pct=high_pct, prev_hot=prev_hot)
        disk_res["_hot_ids"] = hot_ids
        checks["hotel_disk"] = disk_res
    return checks


def load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(path, state):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    os.replace(tmp, path)


def build_alert(results, previous, now, last_red_alert):
    """Return (message or None, red_alert_time). Alert on change, or hourly while red."""
    changed = [n for n, r in results.items() if previous.get(n, {}).get("state", GREEN) != r["state"]
               and not (n not in previous and r["state"] == GREEN)]
    reds = [n for n, r in results.items() if r["state"] == RED]
    repeat = bool(reds) and now - last_red_alert >= REPEAT_RED_SECONDS
    if not changed and not repeat:
        return None, last_red_alert
    lines = []
    for name in sorted(set(changed) | (set(reds) if repeat else set())):
        r = results[name]
        if r["state"] == GREEN:
            lines.append("Back to normal: %s" % name.replace("_", " "))
        else:
            tag = "RED" if r["state"] == RED else "WATCH"
            lines.append("%s, %s: %s" % (tag, name.replace("_", " "), r["detail"]))
    head = "Outside monitor: something is wrong" if reds else "Outside monitor update"
    stamp = time.strftime("%H:%M UTC", time.gmtime(now))
    return head + " (" + stamp + ")\n" + "\n".join(lines), (now if reds else last_red_alert)


def send_telegram(http, token, chat_id, text):
    url = "https://api.telegram.org/bot%s/sendMessage" % token
    body = json.dumps({"chat_id": chat_id, "text": text}).encode()
    try:
        status, _, _ = http("POST", url, {"Content-Type": "application/json"}, body, 20)
    except OSError:
        raise SendFailed("telegram unreachable")
    if status != 200:
        raise SendFailed("telegram status %d" % status)


def run(http=real_http, environ=None, now=None, out=None):
    environ = os.environ if environ is None else environ
    out = sys.stdout if out is None else out
    now = time.time() if now is None else now
    state_path = environ.get("OUTSIDE_MONITOR_STATE_FILE", "/var/lib/outside-monitor/state.json")
    state = load_state(state_path)
    results = run_checks(http, environ, prev_state=state)
    disk_hot = results["hotel_disk"].pop("_hot_ids", None) if "hotel_disk" in results else None
    # Last line of defence: no known secret survives into any detail text.
    known = [read_secret(v, environ) for v in (
        "OUTSIDE_MONITOR_API_KEY_FILE", "OUTSIDE_MONITOR_RAILWAY_TOKEN_FILE",
        "OUTSIDE_MONITOR_TELEGRAM_TOKEN_FILE", "OUTSIDE_MONITOR_BROKER_KEY_FILE")]
    for r in results.values():
        r["detail"] = clean(r["detail"], known, 200)
    for name, r in sorted(results.items()):
        out.write("%s %s\n" % (name, r["state"]))
    previous = state.get("checks", {})
    message, red_time = build_alert(results, previous, now, state.get("last_red_alert", 0))
    if message:
        tg_token = read_secret("OUTSIDE_MONITOR_TELEGRAM_TOKEN_FILE", environ)
        chat_id = environ.get("OUTSIDE_MONITOR_TELEGRAM_CHAT_ID", "")
        try:
            if not tg_token or not chat_id:
                raise SendFailed("telegram not configured")
            send_telegram(http, tg_token, chat_id, message)
        except SendFailed as err:
            # Keep the old state so the change is retried on the next run.
            out.write("alert not sent: %s\n" % clean(err))
            return 1
    next_state = {"checks": {n: {"state": r["state"]} for n, r in results.items()},
                  "last_red_alert": red_time}
    if disk_hot is not None:
        next_state["hotel_disk_hot"] = [clean(hid, known, 40) for hid in disk_hot]
    save_state(state_path, next_state)
    return 0


if __name__ == "__main__":
    sys.exit(run())
