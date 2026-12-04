"""Tests for acting on the word: capacity sweeper PR 10."""

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _load(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


HERE = os.path.dirname(os.path.abspath(__file__))
module = _load("capacity_sweeper_act", os.path.join(HERE, "..", "ops", "capacity-sweeper", "capacity_sweeper.py"))
helpers = _load("test_capacity_sweeper_helpers", os.path.join(HERE, "test_capacity_sweeper.py"))

GIB = helpers.GIB
T0 = helpers.T0
guest = helpers.guest
hotel = helpers.hotel
tonight = helpers.tonight


class FakeBroker:
    def __init__(self, doc):
        self.doc, self.calls = doc, []
        self.drain_answer = (200, {})
        self.check_answer = (200, {"restart_ok": True})

    def capacity(self):
        self.calls.append(("capacity",))
        return self.doc

    def drain(self, hotel, on):
        self.calls.append(("drain", hotel, on))
        return self.drain_answer

    def restart_check(self, hotel):
        self.calls.append(("restart_check", hotel))
        return self.check_answer

    guard_answer = ""

    def drain_guard(self, hotel):
        self.calls.append(("drain_guard", hotel))
        return self.guard_answer


APPROVER = 111
CHAT = "-100"


def update(uid, text, user=APPROVER, chat=CHAT, bot=False, date=int(T0 + 3600)):
    return {"update_id": uid, "message": {"chat": {"id": int(chat)}, "date": date,
                                          "from": {"id": user, "is_bot": bot, "first_name": "Toby"}, "text": text}}


def proposed():
    """State with F1 open for nc-sealed-3, made at T0 + 3600 by the PR 9 rule."""
    state = module.new_state()
    for t in range(61):
        module.tick(state, tonight(), T0 + t * 60, act=True)
    return state


def drains(fb):
    return [c for c in fb.calls if c[0] == "drain"]


def with_hotel(doc, hid, **fields):
    doc = json.loads(json.dumps(doc))
    for h in doc["hotels"]:
        if h["id"] == hid:
            h.update(fields)
    return doc


def set_guest_declared(doc, hid, gib):
    for h in doc.get("hosts", []):
        g = module.hotel_guest(h.get("watch"), hid)
        if g is not None:
            g["declared"] = gib * GIB


class ActTests(unittest.TestCase):
    def test_proposal_text_off_and_on(self):
        state = proposed()
        p = state["proposals"][0]
        off = module.proposal_message(p, 60, False)
        on = module.proposal_message(p, 60, True)
        self.assertIn("Proposal only", off)
        self.assertNotIn("/approve", off)
        self.assertIn("Reply /approve F1 by 06:19Z", on)

    def test_approve_drains_once_and_a_replay_is_refused(self):
        state = proposed()
        fb = FakeBroker(tonight())
        r1 = module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        r2 = module.handle_updates(state, [update(2, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 20)
        self.assertEqual(drains(fb), [("drain", "nc-sealed-3", True)])
        self.assertEqual(state["proposals"][0]["status"], "draining")
        self.assertIn("works once", r2[0])
        self.assertEqual(state["tg_offset"], 3)

    def test_expired_id_is_refused(self):
        state = proposed()
        fb = FakeBroker(tonight())
        replies = module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 1801)
        self.assertEqual(drains(fb), [])
        self.assertEqual(state["proposals"][0]["status"], "expired")
        self.assertIn("expired", replies[0])

    def test_only_allowlisted_humans_in_the_chat_count(self):
        state = proposed()
        fb = FakeBroker(tonight())
        updates = [update(1, "/approve F1", user=222),
                   update(2, "/approve F1", bot=True),
                   update(3, "/approve F1", chat="-999"),
                   update(4, "approve F1")]
        replies = module.handle_updates(state, updates, {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        self.assertEqual(replies, [])
        self.assertEqual(fb.calls, [])
        self.assertEqual(state["tg_offset"], 5)

    def test_a_409_is_refused_and_not_retried(self):
        state = proposed()
        fb = FakeBroker(tonight())
        fb.drain_answer = (409, {"error": {"code": "hotel_reserved"}})
        r1 = module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        self.assertEqual(state["proposals"][0]["status"], "refused")
        self.assertIn("409 hotel_reserved", r1[0])
        n = len(fb.calls)
        r2 = module.handle_updates(state, [update(2, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 20)
        self.assertIn("works once", r2[0])
        self.assertEqual(len(fb.calls), n)

    def test_approve_rereads_the_broker_first(self):
        state = proposed()
        fb = FakeBroker(tonight(nc3_rooms=40))
        module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        self.assertEqual(drains(fb), [])
        self.assertEqual(state["proposals"][0]["status"], "stale")

    def test_empty_hotel_restart_on_a_second_word(self):
        state = proposed()
        fb = FakeBroker(tonight())
        module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        tmp = tempfile.mkdtemp()
        argv_file = os.path.join(tmp, "argv.txt")
        hook = os.path.join(tmp, "hook.py")
        with open(hook, "w", encoding="utf-8") as f:
            f.write("import sys\nwith open(%r, 'w') as fh:\n    fh.write(' '.join(sys.argv[1:3]))\n" % argv_file)
        restart_cmd = [sys.executable, "-I", hook]
        now = T0 + 3600 + 60
        doc = with_hotel(tonight(), "nc-sealed-3", rooms_in_use=0, drain=True)
        module.follow(state, doc, fb, restart_cmd, now)
        p2 = module.find_proposal(state, "F2")
        self.assertIsNotNone(p2)
        self.assertEqual(p2["kind"], "restart")
        self.assertEqual(p2["size_gib"], 128)
        self.assertEqual(p2["parent"], "F1")
        module.handle_updates(state, [update(2, "/approve F2 64")], {APPROVER}, CHAT, fb, restart_cmd, now + 10)
        self.assertIn(("restart_check", "nc-sealed-3"), fb.calls)
        self.assertEqual(p2["status"], "restarting")
        module.RUNNING["F2"][0].wait(10)
        module.follow(state, doc, fb, restart_cmd, now + 20)
        self.assertEqual(p2["status"], "restarted")
        with open(argv_file, encoding="utf-8") as f:
            self.assertEqual(f.read(), "nc-sealed-3 64")
        doc2 = with_hotel(tonight(), "nc-sealed-3", up=True, drain=True, admission={"state": "admitted"})
        set_guest_declared(doc2, "nc-sealed-3", 64)
        module.follow(state, doc2, fb, restart_cmd, now + 30)
        self.assertIn(("drain", "nc-sealed-3", False), drains(fb))
        self.assertEqual(p2["status"], "verified")
        self.assertEqual(module.find_proposal(state, "F1")["status"], "verified")

    def test_restart_check_refusal_runs_nothing(self):
        state = proposed()
        fb = FakeBroker(tonight())
        module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        hook = os.path.join(tempfile.mkdtemp(), "hook.py")
        restart_cmd = [sys.executable, "-I", hook]
        doc = with_hotel(tonight(), "nc-sealed-3", rooms_in_use=0, drain=True)
        module.follow(state, doc, fb, restart_cmd, T0 + 3600 + 60)
        p2 = module.find_proposal(state, "F2")
        self.assertIsNotNone(p2)
        fb.check_answer = (409, {"error": {"code": "restart_refused"}})
        module.handle_updates(state, [update(2, "/approve F2")], {APPROVER}, CHAT, fb, restart_cmd, T0 + 3600 + 70)
        self.assertEqual(p2["status"], "refused")
        self.assertFalse(os.path.exists(hook))

    def test_hook_failure_keeps_the_drain(self):
        state = proposed()
        fb = FakeBroker(tonight())
        module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        hook = os.path.join(tempfile.mkdtemp(), "hook.py")
        with open(hook, "w", encoding="utf-8") as f:
            f.write("import sys\nsys.exit(3)\n")
        restart_cmd = [sys.executable, "-I", hook]
        doc = with_hotel(tonight(), "nc-sealed-3", rooms_in_use=0, drain=True)
        module.follow(state, doc, fb, restart_cmd, T0 + 3600 + 60)
        module.handle_updates(state, [update(2, "/approve F2")], {APPROVER}, CHAT, fb, restart_cmd, T0 + 3600 + 70)
        module.RUNNING["F2"][0].wait(10)
        replies = module.follow(state, doc, fb, restart_cmd, T0 + 3600 + 80)
        self.assertEqual(module.find_proposal(state, "F2")["status"], "failed")
        self.assertTrue(any("exit 3" in m for m in replies))
        self.assertNotIn(("drain", "nc-sealed-3", False), drains(fb))

    def test_cancel_undrains_only_what_the_sweeper_drained(self):
        state = proposed()
        fb = FakeBroker(tonight())
        module.handle_updates(state, [update(1, "/cancel F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        self.assertEqual(state["proposals"][0]["status"], "cancelled")
        self.assertEqual(drains(fb), [])
        state = proposed()
        fb = FakeBroker(tonight())
        module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        module.handle_updates(state, [update(2, "/cancel F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 20)
        self.assertIn(("drain", "nc-sealed-3", False), drains(fb))
        self.assertEqual(state["proposals"][0]["status"], "cancelled")
        r = module.handle_updates(state, [update(3, "/cancel Z9")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 30)
        self.assertIn("no such proposal", r[0])
        self.assertEqual(len(drains(fb)), 2)

    def test_drain_stuck_24h_asks_once(self):
        state = proposed()
        fb = FakeBroker(tonight())
        module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        p = module.find_proposal(state, "F1")
        doc = with_hotel(tonight(), "nc-sealed-3", drain=True, rooms_in_use=3)
        m1 = module.follow(state, doc, fb, None, p["drain_at"] + module.DRAIN_STUCK)
        m2 = module.follow(state, doc, fb, None, p["drain_at"] + module.DRAIN_STUCK + 3600)
        stuck = [m for m in m1 + m2 if "24 h" in m]
        self.assertEqual(len(stuck), 1)

    def test_someone_else_undrained(self):
        state = proposed()
        fb = FakeBroker(tonight())
        module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        doc = with_hotel(tonight(), "nc-sealed-3", drain=False)
        replies = module.follow(state, doc, fb, None, T0 + 3600 + 60)
        self.assertEqual(module.find_proposal(state, "F1")["status"], "ended")
        self.assertIn("undrained by someone else", replies[0])

    def test_no_restart_cmd_hands_the_empty_hotel_to_people(self):
        state = proposed()
        fb = FakeBroker(tonight())
        module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        doc = with_hotel(tonight(), "nc-sealed-3", rooms_in_use=0, drain=True)
        replies = module.follow(state, doc, fb, None, T0 + 3600 + 60)
        self.assertIsNone(module.find_proposal(state, "F2"))
        self.assertTrue(any("restart or stop it by hand" in m for m in replies))

    def test_run_refuses_act_without_approvers_or_key(self):
        old = dict(os.environ)
        err = io.StringIO()
        try:
            os.environ["SWEEPER_BROKER_URL"] = "http://broker.example"
            os.environ["SWEEPER_BROKER_READ_KEY"] = "read-key"
            os.environ["SWEEPER_TELEGRAM_TOKEN"] = "sekrit-token"
            os.environ["SWEEPER_TELEGRAM_CHAT"] = "123"
            os.environ["SWEEPER_ACT"] = "1"
            os.environ.pop("SWEEPER_APPROVERS", None)
            os.environ.pop("SWEEPER_BROKER_OPERATOR_KEY_FILE", None)
            os.environ.pop("CREDENTIALS_DIRECTORY", None)
            with contextlib.redirect_stderr(err):
                code = module.main(["run"])
        finally:
            os.environ.clear()
            os.environ.update(old)
        self.assertEqual(code, 2)
        self.assertNotIn("sekrit-token", err.getvalue())

    def _empty_with_restart(self, restart_cmd):
        """F1 drained and empty, F2 (restart) open."""
        state = proposed()
        fb = FakeBroker(tonight())
        module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, restart_cmd, T0 + 3600 + 10)
        doc = with_hotel(tonight(), "nc-sealed-3", rooms_in_use=0, drain=True)
        module.follow(state, doc, fb, restart_cmd, T0 + 3600 + 60)
        return state, fb

    def test_the_id_is_saved_used_before_the_act(self):
        state = proposed()
        fb = FakeBroker(tonight())
        seen = []
        def persist():
            seen.append((module.find_proposal(state, "F1")["status"], len(drains(fb))))
        module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10, persist=persist)
        # Saved as used, before any drain call was made.
        self.assertEqual(seen, [("approved", 0)])
        self.assertEqual(len(drains(fb)), 1)

    def test_size_zero_is_refused_not_defaulted(self):
        state, fb = self._empty_with_restart([sys.executable, "-I", "-c", "pass"])
        replies = module.handle_updates(state, [update(2, "/approve F2 0")], {APPROVER}, CHAT, fb,
                                        [sys.executable, "-I", "-c", "pass"], T0 + 3600 + 70)
        self.assertIn("the size must be 16 to 128 GiB", replies[0])
        self.assertEqual(module.find_proposal(state, "F2")["status"], "open")
        self.assertNotIn("F2", module.RUNNING)

    def test_cancelling_the_drain_cancels_its_open_restart(self):
        state, fb = self._empty_with_restart([sys.executable, "-I", "-c", "pass"])
        module.handle_updates(state, [update(2, "/cancel F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 70)
        self.assertIn(("drain", "nc-sealed-3", False), drains(fb))
        self.assertEqual(module.find_proposal(state, "F2")["status"], "cancelled")

    def test_cancelling_a_finished_restart_keeps_its_outcome(self):
        state, fb = self._empty_with_restart([sys.executable, "-I", "-c", "pass"])
        p2 = module.find_proposal(state, "F2")
        p2["status"] = "failed"
        replies = module.handle_updates(state, [update(2, "/cancel F2")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 70)
        self.assertEqual(p2["status"], "failed")
        # The parent drain is still the sweeper's: cancelling undrains it.
        self.assertIn("undrained", replies[0])

    def test_an_act_cut_off_is_reported_failed(self):
        state = proposed()
        p = module.find_proposal(state, "F1")
        p["status"], p["approved_at"] = "approved", T0 + 3600
        msgs = module.follow(state, tonight(), FakeBroker(tonight()), None, T0 + 3600 + 121)
        self.assertEqual(p["status"], "failed")
        self.assertTrue(any("stopped while acting" in m for m in msgs))

    def test_an_error_while_acting_is_answered(self):
        state = proposed()
        fb = FakeBroker(tonight())
        def boom(hotel, on):
            raise ValueError("x")
        fb.drain = boom
        replies = module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        self.assertEqual(len(replies), 1)
        self.assertIn("ValueError", replies[0])
        self.assertEqual(module.find_proposal(state, "F1")["status"], "approved")

    def test_trimming_keeps_records_in_flight(self):
        # Reviewbot HOLD at 97ae75fb: 50 later proposals must not drop a draining record.
        state = proposed()
        fb = FakeBroker(tonight())
        module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        self.assertEqual(module.find_proposal(state, "F1")["status"], "draining")
        for i in range(60):
            state["proposals"].append({"id": f"X{100 + i}", "kind": "drain", "hotel": f"h{i}",
                                       "status": "expired" if i % 2 else "open"})
        state["proposals"] = module.trim_proposals(state["proposals"])
        self.assertEqual(len(state["proposals"]), module.KEEP_PROPOSALS)
        self.assertIsNotNone(module.find_proposal(state, "F1"))
        self.assertEqual(sum(1 for p in state["proposals"] if p["status"] == "open"), 30)
        replies = module.handle_updates(state, [update(2, "/cancel F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 30)
        self.assertNotIn("no such proposal", replies[0])

    def test_trimming_never_drops_in_flight_even_over_the_limit(self):
        live = [{"id": f"L{i}", "status": s} for i, s in
                enumerate(["draining", "empty", "restarting", "restarted", "approved", "open"] * 10)]
        self.assertEqual(module.trim_proposals(live), live)

    def test_a_word_sent_before_acting_started_is_not_acted_on(self):
        # Reviewbot HOLD at 97ae75fb: a yes typed while acting was off must not drain once it is on.
        state = proposed()
        fb = FakeBroker(tonight())
        since = T0 + 3600 + 5
        replies = module.handle_updates(state, [update(1, "/approve F1", date=int(since) - 1)], {APPROVER}, CHAT,
                                        fb, None, T0 + 3600 + 10, since=since)
        self.assertEqual(drains(fb), [])
        self.assertEqual(module.find_proposal(state, "F1")["status"], "open")
        self.assertIn("before the sweeper started acting", replies[0])
        replies = module.handle_updates(state, [update(2, "/approve F1", date=int(since) + 1)], {APPROVER}, CHAT,
                                        fb, None, T0 + 3600 + 10, since=since)
        self.assertEqual(len(drains(fb)), 1)

    def test_a_drain_refuses_when_the_rooms_grew_since_the_proposal(self):
        state = module.new_state()
        for t in range(61):
            module.tick(state, tonight(nc3_rooms=8), T0 + t * 60, act=True)
        fb = FakeBroker(tonight(nc3_rooms=9))
        replies = module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        self.assertEqual(drains(fb), [])
        self.assertEqual(module.find_proposal(state, "F1")["status"], "stale")
        self.assertIn("9 rooms now, 8 when proposed", replies[0])

    def test_a_command_for_another_bot_is_ignored(self):
        self.assertIsNone(module.parse_command("/approve@OtherBot F1"))
        self.assertIsNone(module.parse_command("/approve@OtherBot F1", "SweeperBot"))
        self.assertEqual(module.parse_command("/approve@sweeperbot F1", "SweeperBot"), ("approve", "F1", None))
        self.assertEqual(module.parse_command("/approve f1 48"), ("approve", "F1", 48))
        state = proposed()
        fb = FakeBroker(tonight())
        module.handle_updates(state, [update(1, "/approve@OtherBot F1")], {APPROVER}, CHAT, fb, None,
                              T0 + 3600 + 10, bot="SweeperBot")
        self.assertEqual(drains(fb), [])
        self.assertEqual(module.find_proposal(state, "F1")["status"], "open")

    def test_the_no_drain_guard_refuses_customer_work(self):
        state = proposed()
        fb = FakeBroker(tonight())
        fb.guard_answer = "DRAIN REFUSED nc-sealed-3: customer work: acct-1 (9 rooms)"
        replies = module.handle_updates(state, [update(1, "/approve F1")], {APPROVER}, CHAT, fb, None, T0 + 3600 + 10)
        self.assertEqual(drains(fb), [])
        self.assertIn(("drain_guard", "nc-sealed-3"), fb.calls)
        self.assertEqual(module.find_proposal(state, "F1")["status"], "refused")
        self.assertIn("no-drain guard refused", replies[0])
        self.assertIn("acct-1", replies[0])

    def test_brokerio_drain_guard_runs_the_command_and_fails_closed(self):
        tmp = tempfile.mkdtemp()
        script = os.path.join(tmp, "guard.py")
        with open(script, "w", encoding="utf-8") as f:
            f.write("import sys\nh = sys.argv[1]\n"
                    "if h == 'busy':\n    print('DRAIN REFUSED busy: customer work: acct-1 (2 rooms)'); sys.exit(3)\n"
                    "print('DRAIN OK ' + h)\n")
        io_ = module.BrokerIO("http://127.0.0.1:9", "r", "o", [sys.executable, "-I", script])
        self.assertEqual(io_.drain_guard("idle"), "")
        self.assertEqual(io_.drain_guard("busy"), "DRAIN REFUSED busy: customer work: acct-1 (2 rooms)")
        self.assertIn("fail closed", module.BrokerIO("http://127.0.0.1:9", "r", "o", None).drain_guard("idle"))
        missing = module.BrokerIO("http://127.0.0.1:9", "r", "o", [os.path.join(tmp, "nope")])
        self.assertIn("fail closed", missing.drain_guard("idle"))

    def test_run_refuses_act_without_the_drain_guard(self):
        tmp = tempfile.mkdtemp()
        key_file = os.path.join(tmp, "op")
        with open(key_file, "w", encoding="utf-8") as f:
            f.write("opkey\n")
        env = {"SWEEPER_BROKER_URL": "http://127.0.0.1:9", "SWEEPER_BROKER_READ_KEY": "r",
               "SWEEPER_TELEGRAM_TOKEN": "TOKVALUE", "SWEEPER_TELEGRAM_CHAT": CHAT, "SWEEPER_ACT": "1",
               "SWEEPER_APPROVERS": str(APPROVER), "SWEEPER_BROKER_OPERATOR_KEY_FILE": key_file,
               "SWEEPER_STATE": os.path.join(tmp, "state.json")}
        old = {k: os.environ.get(k) for k in list(env) + ["SWEEPER_DRAIN_GUARD_CMD"]}
        try:
            os.environ.update(env)
            os.environ.pop("SWEEPER_DRAIN_GUARD_CMD", None)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(module.main(["run"]), 2)
            self.assertIn("SWEEPER_DRAIN_GUARD_CMD", err.getvalue())
            self.assertNotIn("TOKVALUE", err.getvalue())
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_brokerio_against_a_local_server(self):
        seen = {}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_PATCH(self):
                length = int(self.headers.get("Content-Length", 0))
                seen["body"] = json.loads(self.rfile.read(length))
                seen["auth"] = self.headers.get("Authorization")
                body = json.dumps({"error": {"code": "busy"}}).encode()
                self.send_response(409)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path.endswith("/restart-check"):
                    body = json.dumps({"restart_ok": True}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_error(404)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}"
            bio = module.BrokerIO(url, "read", "op")
            code, body = bio.drain("x", True)
            self.assertEqual(code, 409)
            self.assertEqual(body, {"error": {"code": "busy"}})
            self.assertEqual(seen["body"], {"drain": True})
            self.assertEqual(seen["auth"], "Bearer op")
            self.assertEqual(bio.restart_check("x")[0], 200)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
