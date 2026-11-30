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
    """VM and sandbox routes with polariscomputer's rules at 80f3f99. Each GET moves a create one state along.

    VM: stop needs a created VM and changes nothing on a repeat; DELETE refuses (409) while the VM is
    creating or its run has not stopped; a deleted VM answers 404 and leaves the list; a create sells out
    (503 vm_sold_out, nothing stored) while another VM holds the room. Sandbox: DELETE needs an
    Idempotency-Key (422 without), in any state; the list leaves deleted ones out.
    """

    def __init__(self):
        self.sandbox_script, self.pooled, self.exec_status = {}, {}, {}  # run id -> states, pooled, exec status
        self.drop_first_create, self.fail_replays, self.replays, self.no_id = False, 0, 0, False
        self.creates, self.deletes, self.conflicts, self.auth, self.by_key = [], [], [], set(), {}
        self.vms: dict[str, list] = {}  # id -> [phase, GETs seen in it]: created, started, stopping, deleted
        self.creating_gets, self.stop_hangs, self.sold_out, self.echo = 1, False, 0, ""
        self.out_of_credit: set[str] = set()  # started VMs whose run is still active past its paid cutoff
        self.list_fails, self.vm_calls, self.delete_keys = False, [], []
        self.get_shows_deleted, self.vm_delete_status = False, None  # a GET of a deleted VM answers 200; DELETE refused
        self.listed_sandboxes: dict[str, str] = {}
        self.delete_sticks: set[str] = set()  # sandboxes a DELETE leaves listed as deleting
        self.gets: dict[str, int] = {}

    def vm_state(self, vid):
        phase, n = self.vms[vid]
        if phase == "created":
            return "creating" if n < self.creating_gets else "stopped"
        if phase == "started":
            return "out_of_credit" if vid in self.out_of_credit else ("starting" if n == 0 else "running")
        return "stopping" if n < 2 or self.stop_hangs else "stopped"

    def answer(self, method, path, idem):
        if method == "GET" and path == "/v1/vms/quote":
            return 200, {"sizes": [{"size": "vm-big", "vcpu": 4, "memory_gib": 16, "disk_gib": 50, "available": True},
                                   {"size": "vm-tiny", "vcpu": 1, "memory_gib": 1, "disk_gib": 10, "available": False},
                                   {"size": "vm-small", "vcpu": 2, "memory_gib": 4, "disk_gib": 20, "available": True}]}
        if method == "GET" and path in ("/v1/vms", "/v1/sandboxes") and self.list_fails:
            return 500, {"error": "internal"}
        if method == "GET" and path == "/v1/vms":
            return 200, {"vms": [{"id": v, "state": self.vm_state(v)} for v, (p, _) in self.vms.items() if p != "deleted"]}
        if method == "GET" and path == "/v1/sandboxes":
            return 200, {"sandboxes": [{"id": v, "state": st} for v, st in self.listed_sandboxes.items()], "has_more": False}
        if method == "POST" and path in ("/v1/vms", "/v1/sandboxes"):
            replay = idem in self.by_key
            if path == "/v1/vms" and not replay and any(p != "deleted" for p, _ in self.vms.values()):
                self.sold_out += 1
                return 503, {"error": "vm_sold_out" + self.echo, "message": "No VM capacity is available."}
            if not replay:
                self.creates.append(path)
                vid = self.by_key[idem] = f"{'vm' if path == '/v1/vms' else 'sb'}{len(self.creates)}"
                if path == "/v1/vms":
                    self.vms[vid] = ["created", 0]
                else:
                    self.listed_sandboxes[vid] = "creating"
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
        kind, vid, tail = (path.split("/") + ["", ""])[2:5]
        if kind == "vms":
            self.vm_calls.append(f"{method} {tail or vid}")
            if self.vms.get(vid, [""])[0] == "deleted" and method == "GET" and self.get_shows_deleted:
                return 200, {"vm": {"id": vid, "state": "deleted", "ssh": None, "ssh_ready": None}}
            if vid not in self.vms or (self.vms[vid][0] == "deleted" and method != "DELETE"):
                return 404, {"error": "not_found"}
            if self.vms[vid][0] == "deleted":
                return 202, {"vm": {"id": vid, "state": "deleted"}}  # a repeat answers the same
            state, n = self.vm_state(vid), self.vms[vid][1]
            if method == "GET":
                self.vms[vid][1] += 1
                ssh = {"host": "127.0.0.1", "port": 2222, "user": "cathedral"} if self.vms[vid][0] == "started" else None
                return 200, {"vm": {"id": vid, "state": state, "ssh": ssh, "ssh_ready": (n >= 2) if ssh else None}}
            if method == "POST" and tail == "start":
                if state != "stopped":
                    return 409, {"error": "vm_state_conflict", "message": f"The VM is {state}; it cannot start now."}
                self.vms[vid] = ["started", 0]
                return 202, {"vm": {"id": vid, "state": "starting"}}
            if method == "POST" and tail == "stop":
                if state == "creating":
                    return 409, {"error": "vm_state_conflict", "message": "The VM is creating; it cannot stop now."}
                if state in ("starting", "running", "out_of_credit"):
                    self.vms[vid] = ["stopping", 0]
                return 202, {"vm": {"id": vid, "state": self.vm_state(vid)}}
            if method == "DELETE":
                if self.vm_delete_status:
                    return self.vm_delete_status, {"error": "forbidden"}
                if state != "stopped":
                    self.conflicts.append(f"DELETE {vid} {state}")
                    return 409, {"error": "vm_state_conflict",
                                 "message": "Stop the VM and wait until it has stopped before deleting it."}
                self.vms[vid][0] = "deleted"
                self.deletes.append(vid)
                return 202, {"vm": {"id": vid, "state": "deleted"}}
        if kind == "sandboxes" and method == "DELETE":
            if not idem:
                return 422, {"detail": [{"loc": ["header", "Idempotency-Key"], "msg": "Field required"}]}
            self.delete_keys.append(idem)
            self.deletes.append(vid)
            if vid in self.delete_sticks:
                self.listed_sandboxes[vid] = "deleting"
            else:
                self.listed_sandboxes.pop(vid, None)
            return 202, {"id": vid, "state": "deleting"}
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
                return self.exec_status[vid], {"detail": {"error": "exec_failed" + self.echo}}  # FastAPI's shape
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
    monkeypatch.setattr(ctu, "CLEANUP_POLL_S", 0.01)
    monkeypatch.setattr(ctu, "GONE_TIMEOUT_S", 0.2)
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
    assert api.deletes == ["vm1", "vm2", "vm3"] and api.conflicts == [] and api.sold_out == 0  # each stopped first
    assert [r["deleted"] for r in report["runs"]] == [True] * 3 and [r["left_over"] for r in report["runs"]] == [None] * 3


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


def test_a_vm_still_creating_is_waited_out_then_deleted(api, capsys):
    api.creating_gets = 3  # the API refuses both stop and DELETE until the create has finished
    client, run = ctu.Api(os.environ["CATHEDRAL_API_URL"], SENTINEL), ctu.Run(1)
    ctu.send_create(client, run, "/v1/vms", {"size": "vm-small"})
    assert ctu.delete(client, "vm", run) is True and api.deletes == ["vm1"]
    assert api.conflicts[0] == "DELETE vm1 creating" and "DELETE FAILED" not in capsys.readouterr().err


def test_a_vm_that_never_stops_stops_the_whole_run(api, tmp_path, capsys):
    api.stop_hangs = True
    code, report = run(tmp_path, "vm", "--runs", "3")
    err = capsys.readouterr().err
    assert code == 1 and api.creates == ["/v1/vms"] and api.sold_out == 0 and api.deletes == []  # no second create
    assert len(report["runs"]) == 1 and report["runs"][0]["left_over"] == "not deleted"
    assert "DELETE FAILED for run 1: vm vm1" in err and "STOPPED after run 1: vm vm1 is still there (not deleted)" in err


def test_a_vm_out_of_credit_with_a_live_run_is_stopped_when_its_delete_is_refused(api, tmp_path):
    api.out_of_credit = {"vm1"}  # shown out_of_credit while its run is still active: the DELETE answers 409
    code, report = run(tmp_path, "vm", "--runs", "1")
    assert code == 1 and report["runs"][0]["error"] == "state out_of_credit" and report["runs"][0]["deleted"] is True
    assert api.conflicts == ["DELETE vm1 out_of_credit"] and api.deletes == ["vm1"]


@pytest.mark.parametrize("get_shows_deleted", [False, True])  # pc answers 404; a GET showing "deleted" is done too
def test_a_delete_whose_answer_was_lost_is_not_sent_twice(api, monkeypatch, get_shows_deleted):
    api.get_shows_deleted = get_shows_deleted
    client, run, real_call = ctu.Api(os.environ["CATHEDRAL_API_URL"], SENTINEL), ctu.Run(1), ctu.Api.call
    ctu.send_create(client, run, "/v1/vms", {"size": "vm-small"})

    def call(self, method, path, *a, **k):
        doc = real_call(self, method, path, *a, **k)
        if method == "DELETE":
            monkeypatch.setattr(ctu.Api, "call", real_call)
            raise KeyboardInterrupt  # the VM is deleted, but the answer never reached the tool
        return doc

    monkeypatch.setattr(ctu.Api, "call", call)
    assert ctu.delete(client, "vm", run) is True and api.deletes == ["vm1"]
    assert api.vm_calls[-2:] == ["DELETE vm1", "GET vm1"]  # the retry saw it gone and sent no second DELETE


def test_a_sandbox_delete_retry_reuses_its_key(api, monkeypatch):
    client, run, real_call = ctu.Api(os.environ["CATHEDRAL_API_URL"], SENTINEL), ctu.Run(1), ctu.Api.call
    ctu.send_create(client, run, "/v1/sandboxes", {"template": "sealed-1x2"})

    def call(self, method, path, *a, **k):
        doc = real_call(self, method, path, *a, **k)
        if method == "DELETE" and len(api.delete_keys) == 1:
            raise KeyboardInterrupt  # the first answer never reached the tool
        return doc

    monkeypatch.setattr(ctu.Api, "call", call)
    assert ctu.delete(client, "sandbox", run) is True
    assert api.delete_keys == [f"ctu-delete-{run.create[2]}"] * 2  # the retry is the same delete


def test_a_delete_refused_for_another_reason_is_tried_twice_then_named(api, capsys):
    api.vm_delete_status = 403  # only a 409 means "not yet"; anything else ends the try
    client, run = ctu.Api(os.environ["CATHEDRAL_API_URL"], SENTINEL), ctu.Run(1)
    ctu.send_create(client, run, "/v1/vms", {"size": "vm-small"})
    assert ctu.delete(client, "vm", run) is False and api.vm_calls.count("DELETE vm1") == 2
    assert "DELETE FAILED for run 1: vm vm1" in capsys.readouterr().err


def test_an_unreadable_list_stops_the_run(api, tmp_path, capsys):
    api.list_fails = True
    code, report = run(tmp_path, "sandbox", "--runs", "2")
    assert code == 1 and api.creates == ["/v1/sandboxes"] and report["runs"][0]["left_over"] == "list not read (BenchError)"
    assert "STOPPED after run 1" in capsys.readouterr().err


def test_a_sandbox_still_listed_after_its_delete_stops_the_run(api, tmp_path, capsys):
    api.delete_sticks = {"sb1"}
    code, report = run(tmp_path, "sandbox", "--runs", "3")
    assert code == 1 and api.creates == ["/v1/sandboxes"] and api.deletes == ["sb1"]
    assert report["runs"][0]["deleted"] is True and report["runs"][0]["left_over"] == "deleting"
    assert "STOPPED after run 1: sandbox sb1 is still there (deleting); no more creates" in capsys.readouterr().err


def test_a_refused_create_names_the_api_error_and_leaves_other_vms_alone(api, tmp_path, capsys):
    api.vms["vm0"] = ["started", 5]  # another VM holds the room: the create sells out and stores nothing
    code, report = run(tmp_path, "vm", "--runs", "2")
    failed = report["runs"][0]
    assert code == 1 and len(report["runs"]) == 1 and api.creates == [] and api.deletes == []
    assert failed["error"] == "POST /v1/vms failed: HTTP 503 vm_sold_out" and failed["failed_after"] == "before create answered"
    assert api.vms["vm0"][0] == "started" and "STOPPED after run 1" in capsys.readouterr().err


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
        def __init__(self, *interrupted):
            self.interrupted, self.calls = interrupted, []

        def call(self, method, path, body=None, idem=None):
            self.calls.append(f"{method} {path}")
            if len(self.calls) in self.interrupted:
                raise KeyboardInterrupt
            return {"id": "sb1"} if method == "POST" else {"vm": {"state": "stopped"}}

    monkeypatch.setattr(ctu, "REPLAY_WAITS_S", (0, 0))
    run, lost = ctu.Run(1), ctu.Run(2)
    run.id, run.create = "vm1", ("/v1/vms", {"size": "vm-small"}, "idem-1")
    lost.create = ("/v1/sandboxes", {"template": "sealed-1x2"}, "idem-2")  # its create answer never came
    once, twice, replayed = Interrupted(2), Interrupted(2, 4), Interrupted(1)  # Ctrl-C during the DELETE
    try:
        assert ctu.delete(once, "vm", run) is True and once.calls == ["GET /v1/vms/vm1", "DELETE /v1/vms/vm1"] * 2
        assert ctu.delete(twice, "vm", run) is False and len(twice.calls) == 4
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
    api.exec_status, api.echo = {"sb5": 500}, f" Bearer {SENTINEL}"  # an error code that echoes the key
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
    assert "HTTP 500 exec_failed Bearer [key]" in outputs[1]  # the API's error code, scrubbed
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
