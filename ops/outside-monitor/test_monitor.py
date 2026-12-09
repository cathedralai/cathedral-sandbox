"""Tests for the outside monitor. All HTTP is faked; nothing touches the network."""
import io
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
import monitor as m  # noqa: E402

KEY = "PROBE-KEY-SECRET-123"
RW = "RAILWAY-TOKEN-SECRET-456"
TG = "TELEGRAM-TOKEN-SECRET-789"


class Fake:
    """Routes by (method, url prefix). Records every call."""

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls = []

    def __call__(self, method, url, headers=None, body=None, timeout=30):
        self.calls.append((method, url, headers or {}, body))
        for (meth, prefix), resp in self.routes.items():
            if meth == method and url.startswith(prefix):
                if isinstance(resp, Exception):
                    raise resp
                if callable(resp):
                    return resp(body)
                return resp
        return 404, {}, b"{}"


def ok(body=b"{}", headers=None):
    return 200, headers or {}, body


def gql_ok(over=False, usage=None, soft=100, hard=200):
    def handler(body):
        q = json.loads(body)["query"]
        if "currentUsage" in q:
            if usage is None:
                return 200, {}, json.dumps({"errors": [{"message": "no such field"}]}).encode()
            return 200, {}, json.dumps({"data": {"workspace": {"customer": {"currentUsage": usage}}}}).encode()
        return 200, {}, json.dumps({"data": {"workspace": {"customer": {"usageLimit": {
            "hardLimit": hard, "softLimit": soft, "isOverLimit": over}}}}}).encode()
    return handler


def healthy_routes(over=None):
    routes = {
        ("GET", "https://cathedral.computer/v1/sandboxes/"): (200, {}, b'{"status": "running"}'),
        ("GET", "https://cathedral.computer/console/"): ok(),
        ("GET", "https://cathedral.computer/"): ok(),
        ("GET", "https://api.polaris.computer/health"): ok(),
        ("POST", "https://cathedral.computer/v1/sandboxes"): ok(b'{"id": "sbx_1"}'),
        ("DELETE", "https://cathedral.computer/v1/sandboxes/"): (204, {}, b""),
        ("POST", m.RAILWAY_GQL): gql_ok(),
        ("POST", "https://api.telegram.org/"): ok(),
    }
    routes.update(over or {})
    return routes


def make_env(tmp_path, with_secrets=True):
    env = {"OUTSIDE_MONITOR_STATE_FILE": str(tmp_path / "state.json"),
           "OUTSIDE_MONITOR_RAILWAY_WORKSPACE_ID": "ws1",
           "OUTSIDE_MONITOR_TELEGRAM_CHAT_ID": "-100123"}
    if with_secrets:
        for name, val, var in (("k", KEY, "API_KEY"), ("r", RW, "RAILWAY_TOKEN"), ("t", TG, "TELEGRAM_TOKEN")):
            p = tmp_path / name
            p.write_text(val + "\n")
            env["OUTSIDE_MONITOR_%s_FILE" % var] = str(p)
    return env


def tg_posts(fake):
    return [c for c in fake.calls if c[1].startswith("https://api.telegram.org/")]


# ---- page checks

def test_page_ok():
    assert m.check_page(Fake({("GET", "u"): ok()}), "u", "the site")["state"] == m.GREEN


def test_page_down_status():
    r = m.check_page(Fake({("GET", "u"): (502, {}, b"")}), "u", "the site")
    assert r["state"] == m.RED


def test_page_network_error():
    assert m.check_page(Fake({("GET", "u"): OSError("x")}), "u", "the site")["state"] == m.RED


def test_page_railway_fallback_is_down_even_with_200():
    r = m.check_page(Fake({("GET", "u"): ok(headers={"x-railway-fallback": "true"})}), "u", "the site")
    assert r["state"] == m.RED and "fallback" in r["detail"]


def test_health_cases():
    assert m.check_health(Fake({("GET", m.API_HEALTH): ok()}))["state"] == m.GREEN
    assert m.check_health(Fake({("GET", m.API_HEALTH): (503, {}, b"")}))["state"] == m.RED
    assert m.check_health(Fake({("GET", m.API_HEALTH): OSError()}))["state"] == m.RED
    fb = ok(headers={"x-railway-fallback": "true"})
    assert m.check_health(Fake({("GET", m.API_HEALTH): fb}))["state"] == m.RED


# ---- create check

class Clock:
    def __init__(self):
        self.t = 0.0
        self.sleeps = 0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s
        self.sleeps += 1


def create_with(routes, clock=None):
    clock = clock or Clock()
    f = Fake(routes)
    return f, m.check_create(f, KEY, sleep=clock.sleep, clock=clock.now), clock


class Seq:
    """GET answers one response per call, repeating the last."""

    def __init__(self, *bodies):
        self.bodies = list(bodies)

    def __call__(self, body):
        item = self.bodies.pop(0) if len(self.bodies) > 1 else self.bodies[0]
        if isinstance(item, Exception):
            raise item
        return item if isinstance(item, tuple) else (200, {}, json.dumps({"status": item}).encode())


GET_SB = ("GET", "https://cathedral.computer/v1/sandboxes/")
DEL_SB = ("DELETE", "https://cathedral.computer/v1/sandboxes/")


def deletes(f):
    return [c for c in f.calls if c[0] == "DELETE"]


def test_create_running_after_two_polls_is_green():
    f, r, clock = create_with(healthy_routes({GET_SB: Seq("pending", "starting", "running")}))
    assert r["state"] == m.GREEN
    assert [c[0] for c in f.calls] == ["POST", "GET", "GET", "GET", "DELETE"]
    assert clock.sleeps == 2


def test_create_state_field_also_read():
    f, r, _ = create_with(healthy_routes({GET_SB: (200, {}, b'{"state": "running"}')}))
    assert r["state"] == m.GREEN


def test_create_failed_is_red_and_still_deleted():
    f, r, _ = create_with(healthy_routes({GET_SB: Seq("pending", "failed")}))
    assert r["state"] == m.RED and "failed" in r["detail"]
    assert len(deletes(f)) == 1


def test_create_404_before_running_is_red_and_deleted():
    f, r, _ = create_with(healthy_routes({GET_SB: Seq((404, {}, b"{}"))}))
    assert r["state"] == m.RED
    assert len(deletes(f)) == 1


def test_create_never_running_is_amber_after_90s_and_deleted():
    f, r, clock = create_with(healthy_routes({GET_SB: Seq("starting")}))
    assert r["state"] == m.AMBER and "not running after 90 s" in r["detail"]
    assert 85 <= clock.t <= 90
    assert len(deletes(f)) == 1


def test_create_poll_network_errors_keep_polling():
    f, r, _ = create_with(healthy_routes({GET_SB: Seq(OSError("x"), "running")}))
    assert r["state"] == m.GREEN


def test_create_status_word_is_cleaned_and_secret_free():
    body = json.dumps({"status": "failed " + KEY + "<b>"}).encode()
    f, r, _ = create_with(healthy_routes({GET_SB: (200, {}, body)}))
    assert KEY not in r["detail"] and "<" not in r["detail"]


def test_create_poll_uses_same_auth_header():
    f, _, _ = create_with(healthy_routes())
    get = [c for c in f.calls if c[0] == "GET"][0]
    assert get[2]["Authorization"] == "Bearer " + KEY


def test_create_ok_creates_then_deletes():
    f, r, _ = create_with(healthy_routes())
    assert r["state"] == m.GREEN
    methods = [c[0] for c in f.calls]
    assert methods == ["POST", "GET", "DELETE"]
    assert json.loads(f.calls[0][3])["template"] == "sealed-1x2"
    assert f.calls[1][1].endswith("/v1/sandboxes/sbx_1")


def test_create_refused_is_red_without_delete():
    f = Fake(healthy_routes({}))
    f.routes[("POST", "https://cathedral.computer/v1/sandboxes")] = (
        409, {}, b'{"detail": {"error": "no_capacity"}}')
    r = m.check_create(f, KEY)
    assert r["state"] == m.RED and "no_capacity" in r["detail"]
    assert [c[0] for c in f.calls] == ["POST"]


def test_create_network_error_red():
    f = Fake({("POST", "https://cathedral.computer/v1/sandboxes"): OSError()})
    assert m.check_create(f, KEY)["state"] == m.RED


def test_create_key_refused_is_amber_not_red():
    f = Fake({("POST", "https://cathedral.computer/v1/sandboxes"): (401, {}, b"{}")})
    assert m.check_create(f, KEY)["state"] == m.AMBER


def test_create_no_key_is_amber():
    assert m.check_create(Fake(), None)["state"] == m.AMBER


def test_create_delete_failure_is_amber():
    f = Fake(healthy_routes({("DELETE", "https://cathedral.computer/v1/sandboxes/"): (500, {}, b"")}))
    assert m.check_create(f, KEY)["state"] == m.AMBER


def test_create_error_text_cannot_leak_key():
    body = json.dumps({"error": "bad " + KEY}).encode()
    f = Fake({("POST", "https://cathedral.computer/v1/sandboxes"): (400, {}, body)})
    assert KEY not in m.check_create(f, KEY)["detail"]


def test_auth_header_shapes():
    assert m.auth_headers("abc") == {"Authorization": "Bearer abc"}
    assert m.auth_headers("X-Api-Key: abc") == {"X-Api-Key": "abc"}


# ---- railway

def test_railway_ok_limit_only_when_schema_lacks_usage():
    f = Fake({("POST", m.RAILWAY_GQL): gql_ok(usage=None)})
    assert m.check_railway(f, RW, "ws1")["state"] == m.GREEN


def test_railway_over_limit_red_and_no_amounts():
    r = m.check_railway(Fake({("POST", m.RAILWAY_GQL): gql_ok(over=True, soft=111, hard=222)}), RW, "ws1")
    assert r["state"] == m.RED
    assert not any(ch.isdigit() for ch in r["detail"])


def test_railway_near_soft_limit_amber():
    r = m.check_railway(Fake({("POST", m.RAILWAY_GQL): gql_ok(usage=85, soft=100)}), RW, "ws1")
    assert r["state"] == m.AMBER and "near the hosting limit" in r["detail"]
    assert not any(ch.isdigit() for ch in r["detail"])


def test_railway_low_usage_green():
    assert m.check_railway(Fake({("POST", m.RAILWAY_GQL): gql_ok(usage=10)}), RW, "ws1")["state"] == m.GREEN


def test_railway_token_refused_amber():
    assert m.check_railway(Fake({("POST", m.RAILWAY_GQL): (401, {}, b"{}")}), RW, "ws1")["state"] == m.AMBER


def test_railway_unreachable_and_unconfigured_amber():
    assert m.check_railway(Fake({("POST", m.RAILWAY_GQL): OSError()}), RW, "ws1")["state"] == m.AMBER
    assert m.check_railway(Fake(), None, "ws1")["state"] == m.AMBER


# ---- alerting

def run_once(tmp_path, routes, now, env=None):
    fake = Fake(routes)
    out = io.StringIO()
    code = m.run(fake, env or make_env(tmp_path), now, out)
    return fake, out.getvalue(), code


def test_all_green_first_run_sends_nothing(tmp_path):
    fake, _, code = run_once(tmp_path, healthy_routes(), 1000)
    assert code == 0 and tg_posts(fake) == []


def test_alert_on_change_only(tmp_path):
    down = healthy_routes({("GET", "https://api.polaris.computer/health"): (500, {}, b"")})
    env = make_env(tmp_path)
    fake, _, _ = run_once(tmp_path, down, 1000, env)
    assert len(tg_posts(fake)) == 1
    # Same red state 5 minutes later: no new post.
    fake, _, _ = run_once(tmp_path, down, 1300, env)
    assert tg_posts(fake) == []


def test_hourly_repeat_while_red(tmp_path):
    down = healthy_routes({("GET", "https://api.polaris.computer/health"): (500, {}, b"")})
    env = make_env(tmp_path)
    run_once(tmp_path, down, 1000, env)
    fake, _, _ = run_once(tmp_path, down, 1000 + 3599, env)
    assert tg_posts(fake) == []
    fake, _, _ = run_once(tmp_path, down, 1000 + 3600, env)
    assert len(tg_posts(fake)) == 1


def test_recovery_posts_once_then_quiet(tmp_path):
    down = healthy_routes({("GET", "https://api.polaris.computer/health"): (500, {}, b"")})
    env = make_env(tmp_path)
    run_once(tmp_path, down, 1000, env)
    fake, _, _ = run_once(tmp_path, healthy_routes(), 1300, env)
    posts = tg_posts(fake)
    assert len(posts) == 1 and "Back to normal" in json.loads(posts[0][3])["text"]
    fake, _, _ = run_once(tmp_path, healthy_routes(), 1600, env)
    assert tg_posts(fake) == []


def test_amber_alerts_once_and_does_not_repeat_hourly(tmp_path):
    amber = healthy_routes({("POST", m.RAILWAY_GQL): gql_ok(usage=95)})
    env = make_env(tmp_path)
    fake, _, _ = run_once(tmp_path, amber, 1000, env)
    assert len(tg_posts(fake)) == 1
    fake, _, _ = run_once(tmp_path, amber, 1000 + 7200, env)
    assert tg_posts(fake) == []


def test_failed_send_keeps_state_so_change_retries(tmp_path):
    down = healthy_routes({("GET", "https://api.polaris.computer/health"): (500, {}, b""),
                             ("POST", "https://api.telegram.org/"): (500, {}, b"")})
    env = make_env(tmp_path)
    _, _, code = run_once(tmp_path, down, 1000, env)
    assert code == 1
    down[("POST", "https://api.telegram.org/")] = ok()
    fake, _, code = run_once(tmp_path, down, 1300, env)
    assert code == 0 and len(tg_posts(fake)) == 1


def test_message_has_no_em_dash_and_plain_words(tmp_path):
    down = healthy_routes({("POST", m.RAILWAY_GQL): gql_ok(over=True)})
    fake, _, _ = run_once(tmp_path, down, 1000)
    text = json.loads(tg_posts(fake)[0][3])["text"]
    assert chr(0x2014) not in text and "hosting is over its usage limit" in text


# ---- secrets

def test_no_secret_in_output_state_or_argv(tmp_path, capsys):
    routes = healthy_routes({
        ("POST", "https://cathedral.computer/v1/sandboxes"): (400, {}, json.dumps({"error": KEY + RW}).encode()),
        ("POST", m.RAILWAY_GQL): gql_ok(over=True)})
    env = make_env(tmp_path)
    fake, out, _ = run_once(tmp_path, routes, 1000, env)
    state = (tmp_path / "state.json").read_text()
    messages = " ".join(json.loads(c[3])["text"] for c in tg_posts(fake))
    for secret in (KEY, RW, TG):
        assert secret not in out and secret not in state and secret not in messages
        assert secret not in " ".join(sys.argv)
        assert secret not in " ".join(env.values())  # env holds file paths only
    assert capsys.readouterr().out == ""


def test_secrets_only_in_headers_or_telegram_url_never_in_bodies(tmp_path):
    fake, _, _ = run_once(tmp_path, healthy_routes({("POST", m.RAILWAY_GQL): gql_ok(over=True)}), 1000)
    for method, url, headers, body in fake.calls:
        assert KEY not in url and RW not in url
        assert KEY not in (body or b"").decode() and RW not in (body or b"").decode()
        assert TG not in (body or b"").decode()


# ---- hotel disk check (default OFF, opt-in via OUTSIDE_MONITOR_HOTEL_DISK_ENABLED=1)

BROKER_URL = "https://broker.example"
BROKER_KEY = "BROKER-OPERATOR-SECRET-999"


def hotels_body(*items):
    return ok(json.dumps({"hotels": list(items)}).encode())


def make_disk_env(tmp_path, enabled="1", warn="70", high="80"):
    env = make_env(tmp_path)
    p = tmp_path / "broker-key"
    p.write_text(BROKER_KEY + "\n")
    env["OUTSIDE_MONITOR_HOTEL_DISK_ENABLED"] = enabled
    env["OUTSIDE_MONITOR_BROKER_URL"] = BROKER_URL
    env["OUTSIDE_MONITOR_BROKER_KEY_FILE"] = str(p)
    if warn is not None:
        env["OUTSIDE_MONITOR_HOTEL_DISK_WARN_PCT"] = str(warn)
    if high is not None:
        env["OUTSIDE_MONITOR_HOTEL_DISK_HIGH_PCT"] = str(high)
    return env


def test_hotel_disk_default_off_makes_no_broker_call(tmp_path):
    fake, out, code = run_once(tmp_path, healthy_routes(), 1000, make_env(tmp_path))
    assert code == 0
    assert "hotel_disk" not in out
    assert not any(BROKER_URL in c[1] for c in fake.calls)
    state = json.loads((tmp_path / "state.json").read_text())
    assert "hotel_disk" not in state["checks"]
    assert "hotel_disk_hot" not in state


def test_hotel_disk_warns_at_70_escalates_at_80_hysteresis_and_clears_under_65(tmp_path):
    env = make_disk_env(tmp_path)

    # Under 70: GREEN, no alert.
    routes = healthy_routes({
        ("GET", BROKER_URL + "/v1/broker/hotels"): hotels_body(
            {"id": "nc-sealed-2", "up": True, "room_data_used_pct": 69.9},
            {"id": "nc-sealed-3", "up": True, "room_data_used_pct": 12.4},
        )
    })
    fake, out, code = run_once(tmp_path, routes, 1000, env)
    assert code == 0 and "hotel_disk green" in out and tg_posts(fake) == []

    # Crossing 70: AMBER immediate Telegram WATCH alert.
    routes[("GET", BROKER_URL + "/v1/broker/hotels")] = hotels_body(
        {"id": "nc-sealed-2", "up": True, "room_data_used_pct": 70.0},
        {"id": "nc-sealed-3", "up": True, "room_data_used_pct": 12.4},
    )
    fake, out, code = run_once(tmp_path, routes, 1300, env)
    assert code == 0 and "hotel_disk amber" in out
    posts = tg_posts(fake)
    assert len(posts) == 1
    text = json.loads(posts[0][3])["text"]
    assert "WATCH, hotel disk:" in text and "nc-sealed-2 70.0 pct" in text

    # Inside 5-point band (67.0 >= 65.0): stays AMBER (no flip-flop).
    routes[("GET", BROKER_URL + "/v1/broker/hotels")] = hotels_body(
        {"id": "nc-sealed-2", "up": True, "room_data_used_pct": 67.0},
    )
    fake, out, code = run_once(tmp_path, routes, 1600, env)
    assert code == 0 and "hotel_disk amber" in out and tg_posts(fake) == []

    # Crossing 80: escalates to RED Telegram alert.
    routes[("GET", BROKER_URL + "/v1/broker/hotels")] = hotels_body(
        {"id": "nc-sealed-2", "up": True, "room_data_used_pct": 84.4},
        {"id": "nc-sealed-4", "up": True, "room_data_used_pct": 84.7},
    )
    fake, out, code = run_once(tmp_path, routes, 1900, env)
    assert code == 0 and "hotel_disk red" in out
    posts = tg_posts(fake)
    assert len(posts) == 1
    text = json.loads(posts[0][3])["text"]
    assert "RED, hotel disk:" in text and "nc-sealed-4 84.7 pct" in text and "nc-sealed-2 84.4 pct" in text

    # Dropping below 65 (5 pts under 70): clears back to GREEN with recovery post.
    routes[("GET", BROKER_URL + "/v1/broker/hotels")] = hotels_body(
        {"id": "nc-sealed-2", "up": True, "room_data_used_pct": 64.9},
        {"id": "nc-sealed-4", "up": True, "room_data_used_pct": 40.0},
    )
    fake, out, code = run_once(tmp_path, routes, 2200, env)
    assert code == 0 and "hotel_disk green" in out
    posts = tg_posts(fake)
    assert len(posts) == 1 and "Back to normal: hotel disk" in json.loads(posts[0][3])["text"]


def test_hotel_disk_ignores_reserved_lent_dedicated_miner_and_down_hotels():
    f = Fake({
        ("GET", BROKER_URL + "/v1/broker/hotels"): hotels_body(
            {"id": "nc-sealed", "up": True, "reserved_for": "const", "room_data_used_pct": 95.0},
            {"id": "chi-sealed", "up": True, "lent_from": "const", "room_data_used_pct": 95.0},
            {"id": "ded-1", "up": True, "dedicated_to": "cust-1", "room_data_used_pct": 95.0},
            {"id": "pin-1", "up": True, "pin_only": True, "room_data_used_pct": 95.0},
            {"id": "miner-1", "up": True, "miner_hotkey": "5Abc", "room_data_used_pct": 95.0},
            {"id": "down-1", "up": False, "room_data_used_pct": 95.0},
            {"id": "no-reading", "up": True, "room_data_used_pct": None},
            {"id": "bool-val", "up": True, "room_data_used_pct": True},
            {"id": "nc-sealed-3", "up": True, "room_data_used_pct": 12.4},
        )
    })
    res, hot = m.check_hotel_disk(f, BROKER_URL, BROKER_KEY)
    assert res["state"] == m.GREEN and hot == []


def test_hotel_disk_errors_are_amber_and_never_leak_broker_key(tmp_path):
    assert m.check_hotel_disk(Fake(), "", BROKER_KEY)[0]["state"] == m.AMBER
    assert m.check_hotel_disk(Fake(), BROKER_URL, None)[0]["state"] == m.AMBER
    assert m.check_hotel_disk(Fake({("GET", BROKER_URL + "/v1/broker/hotels"): OSError()}),
                              BROKER_URL, BROKER_KEY)[0]["state"] == m.AMBER
    assert m.check_hotel_disk(Fake({("GET", BROKER_URL + "/v1/broker/hotels"): (401, {}, b"{}")}),
                              BROKER_URL, BROKER_KEY)[0]["state"] == m.AMBER

    env = make_disk_env(tmp_path)
    routes = healthy_routes({
        ("GET", BROKER_URL + "/v1/broker/hotels"): hotels_body(
            {"id": "bad-" + BROKER_KEY, "up": True, "room_data_used_pct": 85.0},
        )
    })
    fake, out, code = run_once(tmp_path, routes, 1000, env)
    assert code == 0
    state = (tmp_path / "state.json").read_text()
    messages = " ".join(json.loads(c[3])["text"] for c in tg_posts(fake))
    assert BROKER_KEY not in out and BROKER_KEY not in state and BROKER_KEY not in messages
    for _, url, _, body in fake.calls:
        assert BROKER_KEY not in url and BROKER_KEY not in (body or b"").decode()
