"""AB 1033 click_to_usable.py against a fake customer API on loopback. No real network, no ssh, no VM."""
from __future__ import annotations

import importlib.util
import json
import os
import signal
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("click_to_usable", ROOT / "scripts" / "click_to_usable.py")
ctu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ctu)

SENTINEL = "ctu-sentinel-" + "k3y" * 12


class Fake:
    """VM and sandbox routes. Each GET moves a create one state along its script."""

    def __init__(self, sandbox_script=None, pooled=None, drop_first_create=False):
        self.sandbox_script = sandbox_script or {}  # run number -> states its GETs answer
        self.pooled = pooled or {}
        self.drop_first_create = drop_first_create
        self.fail_replays, self.replays, self.no_id = 0, 0, False
        self.creates, self.deletes, self.auth, self.by_key = [], [], set(), {}
        self.gets: dict[str, int] = {}
        self.exec_status: dict[str, int] = {}

    def answer(self, method, path, idem):
        if method == "GET" and path == "/v1/vms/quote":
            return 200, {"sizes": [{"size": "vm-big", "vcpu": 4, "memory_gib": 16, "disk_gib": 50, "available": True},
                                   {"size": "vm-tiny", "vcpu": 1, "memory_gib": 1, "disk_gib": 10, "available": False},
                                   {"size": "vm-small", "vcpu": 2, "memory_gib": 4, "disk_gib": 20, "available": True}]}
        if method == "POST" and path in ("/v1/vms", "/v1/sandboxes"):
            replay = idem in self.by_key
            if not replay:
                self.creates.append(path)
                self.by_key[idem] = f"{'vm' if path == '/v1/vms' else 'sb'}{len(self.creates)}"
            vid = self.by_key[idem]
            self.replays += replay
            if self.drop_first_create and len(self.creates) == 1 and not replay:
                return 502, {"error": "bad_gateway"}
            if replay and self.fail_replays:
                self.fail_replays -= 1
                return 503, {"error": "overloaded"}
            if self.no_id:
                return 201, {"vm": {"state": "creating"}}
            return (201, {"vm": {"id": vid, "state": "creating"}}) if vid.startswith("vm") else (202, {"id": vid, "state": "pending"})
        kind, vid, *rest = path.split("/")[2:5] + [""]
        tail = rest[0]
        if method == "DELETE":
            self.deletes.append(vid)
            return 202, {}
        if kind == "vms" and method == "POST" and tail == "start":
            self.gets[vid] = 10
            return 202, {"vm": {"id": vid, "state": "starting"}}
        if kind == "vms" and method == "GET":
            n = self.gets.get(vid, 0)
            self.gets[vid] = n + 1
            if n < 10:
                return 200, {"vm": {"id": vid, "state": "creating" if n == 0 else "stopped", "ssh": None, "ssh_ready": None}}
            ssh = {"host": "127.0.0.1", "port": 2222, "user": "cathedral"}
            return 200, {"vm": {"id": vid, "state": "starting" if n == 10 else "running", "ssh": ssh, "ssh_ready": n >= 12}}
        if kind == "sandboxes" and method == "GET" and tail == "receipts":
            pooled = self.pooled.get(vid)
            return 200, {"room_receipt": {"checks": [{"check": "pooled", "result": "ok" if pooled else "failed"}]}}
        if kind == "sandboxes" and method == "GET":
            n = self.gets.get(vid, 0)
            self.gets[vid] = n + 1
            script = self.sandbox_script.get(vid, ["pending", "running"])
            return 200, {"id": vid, "state": script[min(n, len(script) - 1)]}
        if kind == "sandboxes" and method == "POST" and tail == "exec":
            if vid in self.exec_status:
                return self.exec_status[vid], {"error": "exec_failed"}
            return 200, {"exit_code": 0, "stdout": "", "stderr": ""}
        return 404, {"error": "not_found"}


@pytest.fixture
def api(monkeypatch):
    fake = Fake()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def handle_one(self):
            fake.auth.add(self.headers.get("Authorization"))
            if self.headers.get("Authorization") != f"Bearer {SENTINEL}":
                status, doc = 401, {"error": "not_signed_in"}
            else:
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                status, doc = fake.answer(self.command, self.path.split("?")[0], self.headers.get("Idempotency-Key"))
            raw = json.dumps(doc).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        do_GET = do_POST = do_DELETE = handle_one

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("CATHEDRAL_API_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("CATHEDRAL_API_KEY", SENTINEL)
    monkeypatch.setattr(ctu, "POLL_S", 0)
    monkeypatch.setattr(ctu, "STEP_TIMEOUT_S", 2)
    monkeypatch.setattr(ctu, "REPLAY_WAITS_S", (0, 0, 0, 0))
    monkeypatch.setattr(ctu, "new_key", lambda tmp: (f"{tmp}/k", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest test"))
    monkeypatch.setattr(ctu, "port_open", lambda host, port: True)
    monkeypatch.setattr(ctu, "ssh_login", lambda key, host, port, user: True)
    yield fake
    server.shutdown()


def run(tmp_path, *args):
    out = tmp_path / "report.json"
    code = ctu.main([*args, "--gap", "0", "--out", str(out)])
    return code, json.loads(out.read_text())


def test_vm_runs_report_every_step_and_run_1_apart(api, tmp_path, capsys):
    code, report = run(tmp_path, "vm", "--runs", "3")
    assert code == 0 and report["size"] == "vm-small"  # the smallest available size
    out = capsys.readouterr().out
    assert out.startswith("plan: 3 creates of vm size vm-small on 127.0.0.1")
    assert out.index("run 1: created vm1") < out.index('"run": 1')  # the id is out before the run ends
    assert all(list(r["ms"]) == ctu.STEPS["vm"] for r in report["runs"])
    assert [r["ms"]["ssh login"] >= r["ms"]["running"] for r in report["runs"]] == [True] * 3
    on_demand = report["summary_runs_2_to_n"]["on demand"]
    assert list(on_demand) == ctu.STEPS["vm"] and {v["n"] for v in on_demand.values()} == {2}
    assert report["run_1_view"]["run"] == 1 and report["measured"] is True and report["utc"].endswith("Z")
    assert sorted(api.deletes) == ["vm1", "vm2", "vm3"]


def test_failed_run_is_deleted_reported_and_left_out(api, tmp_path):
    api.sandbox_script = {"sb2": ["pending", "failed"]}
    code, report = run(tmp_path, "sandbox", "--runs", "3")
    assert code == 1 and report["failed"] == 1
    failed = report["runs"][1]
    assert failed["usable"] is False and failed["failed_after"] == "create answered" and "failed" in failed["error"]
    assert sorted(api.deletes) == ["sb1", "sb2", "sb3"]
    summary = report["summary_runs_2_to_n"]
    assert set(summary) == {"cold"} and {v["n"] for v in summary["cold"].values()} == {1}  # only run 3


def test_pooled_and_cold_runs_are_reported_apart(api, tmp_path):
    api.pooled = {"sb1": True, "sb2": True, "sb3": False}
    code, report = run(tmp_path, "sandbox", "--runs", "3")
    assert code == 0 and [r["pooled"] for r in report["runs"]] == [True, True, False]
    assert set(report["summary_runs_2_to_n"]) == {"pooled", "cold"}
    assert list(report["summary_runs_2_to_n"]["cold"]) == ctu.STEPS["sandbox"]


def test_a_lost_create_answer_is_replayed_and_deleted(api, tmp_path):
    api.drop_first_create = True
    code, report = run(tmp_path, "sandbox", "--runs", "1")
    assert code == 1 and report["runs"][0]["failed_after"] == "before create answered"
    assert api.creates == ["/v1/sandboxes"] and api.deletes == ["sb1"] and report["runs"][0]["deleted"] is True


@pytest.mark.parametrize("fail_replays", [2, 99])
def test_a_lost_create_is_replayed_with_backoff_then_named_by_its_key(api, tmp_path, capsys, fail_replays):
    api.drop_first_create, api.fail_replays = True, fail_replays
    code, report = run(tmp_path, "sandbox", "--runs", "1")
    err, (idem,) = capsys.readouterr().err, api.by_key
    assert code == 1 and api.creates == ["/v1/sandboxes"]  # one key, one sandbox, however many replays
    if fail_replays == 2:  # the third replay answers
        assert api.replays == 3 and api.deletes == ["sb1"] and report["runs"][0]["deleted"] is True
        assert "DELETE FAILED" not in err
    else:
        assert api.replays == len(ctu.REPLAY_WAITS_S) == 4 and api.deletes == [] and report["runs"][0]["deleted"] is False
        assert f"DELETE FAILED for run 1: sandbox (id unknown), created by POST /v1/sandboxes with Idempotency-Key {idem}" in err


def test_a_create_answered_without_an_id_failed_after_create_answered(api, tmp_path, capsys):
    api.no_id = True
    code, report = run(tmp_path, "vm", "--runs", "1")
    failed = report["runs"][0]
    assert code == 1 and failed["failed_after"] == "create answered" and "without an id" in failed["error"]
    assert failed["deleted"] is False and f"Idempotency-Key {next(iter(api.by_key))}" in capsys.readouterr().err


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP])
def test_a_signal_mid_run_deletes_the_create_and_stops(api, tmp_path, monkeypatch, sig):
    def port_open(host, port):
        os.kill(os.getpid(), sig)
        return True

    monkeypatch.setattr(ctu, "port_open", port_open)
    ignore = lambda signum, frame: None  # noqa: E731  without the tool's handler the signal is ignored, not fatal
    before = signal.signal(sig, ignore)
    try:
        code, report = run(tmp_path, "vm", "--runs", "3")
        assert signal.getsignal(sig) is ignore  # the tool put the old handler back
    finally:
        signal.signal(sig, before)
    stopped = report["runs"][0]
    assert code == 1 and len(report["runs"]) == 1 and api.creates == ["/v1/vms"] and api.deletes == ["vm1"]
    assert stopped["error"] == f"interrupted {sig.name}" and stopped["failed_after"] == "ssh ready"


def test_the_cleanup_survives_an_interrupt_during_the_delete_or_the_replay(capsys, monkeypatch):
    class Interrupted:
        def __init__(self, interrupts):
            self.interrupts, self.calls = interrupts, []

        def call(self, method, path, body=None, idem=None):
            self.calls.append(f"{method} {path}")
            if len(self.calls) <= self.interrupts:
                raise KeyboardInterrupt
            return {"id": "sb1"} if method == "POST" else {}

    monkeypatch.setattr(ctu, "REPLAY_WAITS_S", (0, 0))
    run, lost = ctu.Run(1), ctu.Run(2)
    run.id, run.create = "vm1", ("/v1/vms", {"size": "vm-small"}, "idem-1")
    lost.create = ("/v1/sandboxes", {"template": "sealed-1x2"}, "idem-2")  # its create answer never came
    once, twice, replayed = Interrupted(1), Interrupted(2), Interrupted(1)
    try:
        assert ctu.delete(once, "vm", run) is True and once.calls == ["DELETE /v1/vms/vm1"] * 2
        assert ctu.delete(twice, "vm", run) is False and len(twice.calls) == 2
        assert ctu.delete(replayed, "sandbox", lost) is True
        assert replayed.calls == ["POST /v1/sandboxes"] * 2 + ["DELETE /v1/sandboxes/sb1"]
    except KeyboardInterrupt:
        pytest.fail("an interrupt escaped the cleanup")
    err = capsys.readouterr().err
    assert err.count("DELETE FAILED") == 1
    assert "DELETE FAILED for run 1: vm vm1, created by POST /v1/vms with Idempotency-Key idem-1: delete it by hand" in err


@pytest.mark.parametrize("gap", ["-1", "nan", "inf"])
def test_a_bad_gap_is_a_usage_error(monkeypatch, capsys, gap):
    monkeypatch.setenv("CATHEDRAL_API_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("CATHEDRAL_API_KEY", SENTINEL)
    monkeypatch.setattr(ctu, "Api", lambda *a: pytest.fail("no call may be made"))
    with pytest.raises(SystemExit) as exc:
        ctu.main(["vm", f"--gap={gap}"])
    assert exc.value.code == 2 and "argument --gap: must be 0 or more seconds" in capsys.readouterr().err


def test_the_key_never_appears_in_output(api, tmp_path, capsys, monkeypatch):
    # Failing runs too: vm2 meets an exception that names the key, sb4 a refused state, sb5 an HTTP error.
    api.sandbox_script = {"sb4": ["failed"]}  # ids count every create: vm1, vm2, then sb3, sb4, sb5
    api.exec_status = {"sb5": 500}
    real_port_open = ctu.port_open

    def port_open(host, port):
        if api.creates[-1:] == ["/v1/vms"] and len(api.creates) == 2:
            raise OSError(f"connect failed with Bearer {SENTINEL}")
        return real_port_open(host, port)

    monkeypatch.setattr(ctu, "port_open", port_open)
    outputs, codes = [], []
    for args in (["vm", "--runs", "2"], ["sandbox", "--runs", "3"]):
        codes.append(run(tmp_path, *args)[0])
        outputs.append((tmp_path / "report.json").read_text())
    assert codes == [1, 1] and outputs[0].count('"usable": false') == 1 and outputs[1].count('"usable": false') == 2
    captured = capsys.readouterr()
    assert f"Bearer {SENTINEL}" in api.auth  # positive control: the key did reach the API
    for text in (captured.out, captured.err, *outputs):
        assert SENTINEL not in text and "k3yk3y" not in text


@pytest.mark.parametrize("url", ["https://cathedral.computer", "https://api.cathedral.computer",
                                 "https://api.polaris.computer", "https://example.com",
                                 "https://staging-api.example.com", "https://api-staging.cathedral.computer.example.com",
                                 "https://api.cathedral.computer.staging.example"])
def test_production_hosts_are_refused_without_production(monkeypatch, capsys, url):
    monkeypatch.setenv("CATHEDRAL_API_URL", url)
    monkeypatch.setenv("CATHEDRAL_API_KEY", SENTINEL)
    monkeypatch.setattr(ctu, "Api", lambda *a: pytest.fail("no call may be made"))
    assert ctu.main(["sandbox", "--runs", "1"]) == 2
    err = capsys.readouterr().err
    assert "counts as production" in err and SENTINEL not in err


def test_production_flag_and_staging_pass_the_guard(monkeypatch, capsys):
    made = []

    class NoApi:
        def __init__(self, base, key):
            made.append(base)

        def call(self, *a, **k):
            raise ctu.BenchError("offline")

    monkeypatch.setattr(ctu, "Api", NoApi)
    monkeypatch.setattr(ctu, "POLL_S", 0)
    monkeypatch.setattr(ctu, "REPLAY_WAITS_S", (0,))
    monkeypatch.setenv("CATHEDRAL_API_KEY", SENTINEL)
    for url, extra in (("https://api-staging.cathedral.computer", []), ("https://api.cathedral.computer", ["--production"])):
        monkeypatch.setenv("CATHEDRAL_API_URL", url)
        assert ctu.main(["sandbox", "--runs", "1", *extra]) == 1  # past the guard, then the run fails offline
    assert made == ["https://api-staging.cathedral.computer", "https://api.cathedral.computer"]
    assert "counts as production" not in capsys.readouterr().err


def test_a_quote_failure_names_no_key(monkeypatch, capsys):
    class KeyEcho:
        def __init__(self, base, key):
            self.key = key

        def call(self, *a, **k):
            raise ctu.BenchError(f"quote failed for {self.key}")

    monkeypatch.setattr(ctu, "Api", KeyEcho)
    monkeypatch.setenv("CATHEDRAL_API_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("CATHEDRAL_API_KEY", SENTINEL)
    assert ctu.main(["vm", "--runs", "1"]) == 1
    err = capsys.readouterr().err
    assert "quote failed for [key]" in err and SENTINEL not in err


def test_stats_use_nearest_rank_and_say_when_p95_is_the_max():
    assert ctu.stats([float(v) for v in range(1, 21)]) == {"n": 20, "median_ms": 10.5, "p95_ms": 19.0, "p95_is_max": False}
    assert ctu.stats([5.0, 1.0, 3.0]) == {"n": 3, "median_ms": 3.0, "p95_ms": 5.0, "p95_is_max": True}
