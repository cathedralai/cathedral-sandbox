#!/usr/bin/env python3
"""Click to usable for a customer VM or a sealed sandbox, measured from the client (AB 1033, premade piece 12).

    CATHEDRAL_API_URL=https://api-staging.cathedral.computer CATHEDRAL_API_KEY=... \\
        python3 scripts/click_to_usable.py vm|sandbox [--runs 5] [--size SIZE] [--gap SECONDS] \\
        [--after-restart] [--production] [--out report.json]

Steps, in ms from the click (the moment before the create is sent). The names are stable so reports
compare across dates; the premade claim path will add "claim answered" and "assignment verified".

| step            | vm | sandbox | reached when                                                     |
|-----------------|----|---------|------------------------------------------------------------------|
| create answered | x  | x       | POST /v1/vms or POST /v1/sandboxes answers                       |
| created         | x  |         | the VM leaves "creating"                                         |
| start answered  | x  |         | POST /v1/vms/{id}/start answers                                  |
| running         | x  | x       | GET shows state "running"                                        |
| ssh ready       | x  |         | GET shows ssh_ready true (left out when the host reports none)   |
| ssh port open   | x  |         | a TCP connect to the VM's SSH port succeeds                      |
| ssh login       | x  |         | `ssh ... true` with this run's own key exits 0: usable           |
| first exec      |    | x       | POST /v1/sandboxes/{id}/exec of `true` answers exit 0: usable    |

A GET step is the first poll (every 0.2 s) that saw it, so it can be one interval plus one GET late.
A plain sandbox create takes a pre-made room when one is ready; after the timed path, the `pooled`
check of GET .../receipts/verify?claim=1 marks the run pooled or cold. Every create is deleted, also
when its run fails: a VM is stopped first, because the API deletes a VM only once its run has stopped.
After each run the list of VMs or sandboxes must no longer show the run's create; if it does, the
tool makes no more creates and exits 1. A failed run is reported with the last step it reached and
left out of the statistics. Run 1 is reported apart; with --after-restart it is "first after broker restart" (restart
the broker first: this tool cannot). The key and URL come from the environment; the key goes into the
Authorization header and nowhere else, and is scrubbed from any error text. A host not in NOT_PRODUCTION
counts as production and needs --production, which needs words from Toby or Fred.
A VM run has no lifetime cap. Ctrl-C, SIGTERM and SIGHUP stop the tool after the run's create is deleted
(the cleanup retries once, also after a second Ctrl-C); SIGKILL cannot be caught, so each create's id is
printed as soon as it is known. A create that cannot be deleted gets a DELETE FAILED line with its id,
path and Idempotency-Key: delete it by hand. Exit: 0 every run usable, 1 a run failed or was stopped, 2 usage.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import uuid

sys.path.append(os.path.dirname(os.path.abspath(__file__)))  # appended: shadows nothing in a shared test run
import sealed_bench  # noqa: E402  its Api never follows a redirect with the key and sends the edge's User-Agent
from sealed_bench import Api, BenchError  # noqa: E402

sealed_bench.USER_AGENT = "cathedral-click-to-usable/1"
STEPS = {"vm": ["create answered", "created", "start answered", "running", "ssh ready", "ssh port open", "ssh login"],
         "sandbox": ["create answered", "running", "first exec"]}
POLL_S, STEP_TIMEOUT_S = 0.2, 600
REPLAY_WAITS_S = (0, 1, 2, 4)  # backoff between replays of a create whose answer was lost
CLEANUP_POLL_S, GONE_TIMEOUT_S = 1.0, 120  # cleanup is not timed, so it polls gently
LISTS = {"vm": ("/v1/vms", "vms"), "sandbox": ("/v1/sandboxes?limit=100", "sandboxes")}  # newest first, no deleted
VM_BAD, SANDBOX_BAD = {"failed", "sold_out", "out_of_credit", "deleted"}, {"failed", "deleted"}
NOT_PRODUCTION = {"localhost", "127.0.0.1", "api-staging.cathedral.computer"}  # exact hosts only
MODE_NAMES = {"vm": "VM, on-demand path",
              "sandbox": "sealed sandbox, plain create (a pre-made room when one is ready)"}


class Run:
    def __init__(self, n: int):
        self.n, self.id, self.create, self.t0, self.ms = n, None, None, 0.0, {}
        self.error, self.pooled, self.deleted, self.left = None, None, None, None

    def mark(self, step: str) -> None:
        self.ms[step] = round((time.perf_counter() - self.t0) * 1000, 1)


def poll(get, done, bad=frozenset()):
    end = time.monotonic() + STEP_TIMEOUT_S
    while True:
        got = get()
        if isinstance(got, dict) and got.get("state") in bad:
            raise BenchError(f"state {got['state']}")
        if done(got):
            return got
        if time.monotonic() > end:
            raise BenchError("timed out")
        time.sleep(POLL_S)


def port_open(host: str, port: int) -> bool:
    try:
        socket.create_connection((host, port), timeout=2).close()
        return True
    except OSError:
        return False


def ssh_login(key: str, host: str, port: int, user: str) -> bool:
    cmd = ["ssh", "-i", key, "-p", str(port), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
           "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={os.devnull}", "-o", "ConnectTimeout=5",
           f"{user}@{host}", "true"]
    try:
        return subprocess.run(cmd, capture_output=True, timeout=30).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def new_key(tmp: str) -> tuple[str, str]:
    path = os.path.join(tmp, "id_ed25519")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "click-to-usable", "-f", path], check=True)
    with open(path + ".pub") as f:
        return path, f.read().strip()


def status_of(exc: BaseException) -> int | None:
    cause = exc.__cause__
    return cause.code if isinstance(cause, urllib.error.HTTPError) else None


def explain(exc: Exception, key: str) -> str:
    """The error text plus the API's error code when it answered one (VM routes, then FastAPI's detail)."""
    text = str(exc)
    if isinstance(exc.__cause__, urllib.error.HTTPError):
        try:
            doc = json.loads(exc.__cause__.read() or b"{}")
            code = doc.get("error") or (doc.get("detail") or {}).get("error")
        except (OSError, ValueError, AttributeError):
            code = None
        if isinstance(code, str):
            text += f" {code}"
    return text.replace(key, "[key]")[:200] or type(exc).__name__


def created_id(doc: dict) -> str:
    vid = (doc.get("vm") or doc).get("id")
    if not vid:
        raise BenchError("the create answered without an id")
    return vid


def send_create(api: Api, run: Run, path: str, body: dict) -> None:
    run.create = (path, body, str(uuid.uuid4()))
    run.t0 = time.perf_counter()
    doc = api.call("POST", path, body, idem=run.create[2])
    run.mark("create answered")  # before the id is read: an answer without one still answered
    run.id = created_id(doc)
    print(f"run {run.n}: created {run.id}", flush=True)  # the operator's handle if this tool dies


def vm_run(api: Api, run: Run, size: str) -> None:
    def get():
        return api.call("GET", f"/v1/vms/{run.id}")["vm"]
    with tempfile.TemporaryDirectory() as tmp:
        key, pub = new_key(tmp)
        send_create(api, run, "/v1/vms", {"size": size, "ssh_public_key": pub})
        poll(get, lambda v: v["state"] != "creating", VM_BAD)
        run.mark("created")
        api.call("POST", f"/v1/vms/{run.id}/start")
        run.mark("start answered")
        poll(get, lambda v: v["state"] == "running", VM_BAD)
        run.mark("running")
        vm = poll(get, lambda v: v.get("ssh_ready") is not False and v.get("ssh"), VM_BAD)
        if vm.get("ssh_ready") is True:
            run.mark("ssh ready")
        ssh = vm["ssh"]
        poll(lambda: port_open(ssh["host"], ssh["port"]), bool)
        run.mark("ssh port open")
        poll(lambda: ssh_login(key, ssh["host"], ssh["port"], ssh["user"]), bool)
        run.mark("ssh login")


def sandbox_run(api: Api, run: Run, size: str) -> None:
    def get():
        return api.call("GET", f"/v1/sandboxes/{run.id}")
    send_create(api, run, "/v1/sandboxes", {"template": size, "network": "deny_all", "lifetime_seconds": 600,
                                        "max_spend_usd": "0.05"})
    poll(get, lambda s: s["state"] == "running", SANDBOX_BAD)
    run.mark("running")
    if api.call("POST", f"/v1/sandboxes/{run.id}/exec", {"command": ["true"], "timeout_seconds": 30}).get("exit_code") != 0:
        raise BenchError("the first exec did not exit 0")
    run.mark("first exec")
    try:
        doc = api.call("GET", f"/v1/sandboxes/{run.id}/receipts/verify?claim=1")
        checks = (doc.get("room_receipt") or {}).get("checks") or []
        run.pooled = any(c.get("check") == "pooled" and c.get("result") == "ok" for c in checks)
    except BenchError:
        pass  # pooled stays unknown; the timing stands


def took(api: Api, method: str, path: str) -> bool:
    """True when the API took the call; False on 409, the VM is not in a state for it yet."""
    try:
        api.call(method, path)
        return True
    except BenchError as exc:
        if status_of(exc) != 409:
            raise
        return False


def remove(api: Api, mode: str, run: Run) -> None:
    path = f"{run.create[0]}/{run.id}"
    if mode == "sandbox":  # any state; the DELETE needs its own key, and the same key makes a retry the same delete
        api.call("DELETE", path, idem=f"ctu-delete-{run.create[2]}")
        return
    end = time.monotonic() + STEP_TIMEOUT_S
    while True:
        try:
            state = api.call("GET", path)["vm"]["state"]
        except BenchError as exc:
            if status_of(exc) == 404:
                return  # a deleted VM answers 404
            raise
        if state == "deleted":
            return
        if state in ("starting", "running"):
            took(api, "POST", f"{path}/stop")
        elif state != "stopping":
            if took(api, "DELETE", path):
                return
            took(api, "POST", f"{path}/stop")  # 409: out_of_credit or sold_out may still hold a run; creating waits
        if time.monotonic() > end:
            raise BenchError(f"the VM is still {state}")
        time.sleep(CLEANUP_POLL_S)


def left_over(api: Api, mode: str, run: Run) -> str | None:
    """None when the run left nothing: the list, which leaves deleted ones out, no longer shows its create."""
    if run.deleted is None:
        return None
    if run.deleted is False:
        return "not deleted"
    path, kind = LISTS[mode]
    end = time.monotonic() + GONE_TIMEOUT_S
    try:
        while True:
            state = next((r.get("state") or "listed" for r in api.call("GET", path)[kind] if r.get("id") == run.id), None)
            if state is None:
                return None
            if time.monotonic() > end:
                return state
            time.sleep(CLEANUP_POLL_S)
    except BaseException as exc:  # a list it cannot read proves nothing
        return f"list not read ({type(exc).__name__})"


def delete(api: Api, mode: str, run: Run) -> bool | None:
    """True deleted, None nothing was sent, False not deleted and the DELETE FAILED line printed.

    Catches BaseException: a Ctrl-C or signal during the cleanup must not skip the DELETE or the line."""
    if run.create is None:
        return None
    path, body, idem = run.create
    for wait in REPLAY_WAITS_S if run.id is None else ():
        try:  # the create's answer was lost: the same key answers the stored create, never makes a second
            time.sleep(wait)
            run.id = created_id(api.call("POST", path, body, idem=idem))
            break
        except BaseException:
            pass
    for _ in range(2) if run.id else ():  # one retry of the whole cleanup
        try:
            remove(api, mode, run)
            return True
        except BaseException:
            pass
    print(f"DELETE FAILED for run {run.n}: {mode} {run.id or '(id unknown)'}, created by POST {path} with "
          f"Idempotency-Key {idem}: delete it by hand", file=sys.stderr, flush=True)
    return False


def interrupt(signum, frame):
    raise KeyboardInterrupt(signal.Signals(signum).name)  # so the run's finally deletes its create


def measure(api: Api, a: argparse.Namespace, size: str, key: str) -> list[Run]:
    runs = []
    for i in range(1, a.runs + 1):
        run, stop = Run(i), False
        try:
            if i > 1:
                time.sleep(a.gap if a.gap is not None else (60 if a.mode == "sandbox" else 5))
            (vm_run if a.mode == "vm" else sandbox_run)(api, run, size)
        except Exception as exc:  # any failure is a failed run; its create is still deleted
            run.error = explain(exc, key)
        except BaseException as exc:  # Ctrl-C, SIGTERM or SIGHUP: delete this run's create, then stop
            run.error, stop = f"interrupted {exc}".strip(), True
        finally:
            run.deleted = delete(api, a.mode, run)
            run.left = left_over(api, a.mode, run)
        runs.append(run)
        print(json.dumps(view(run, a.mode)), flush=True)
        if run.left is not None:
            print(f"STOPPED after run {i}: {a.mode} {run.id or '(id unknown)'} is still there ({run.left}); "
                  "no more creates", file=sys.stderr, flush=True)
        if stop or run.left is not None:
            break
    return runs


def stats(values: list[float]) -> dict:
    s = sorted(values)  # p95 by nearest rank: with n < 20 it is the max
    return {"n": len(s), "median_ms": round(statistics.median(s), 1), "p95_ms": s[math.ceil(0.95 * len(s)) - 1],
            "p95_is_max": len(s) < 20}


def summarize(runs: list[Run], mode: str) -> dict:
    groups: dict[str, list[Run]] = {}
    for r in runs:
        if r.error is None and r.n > 1:
            name = {True: "pooled", False: "cold"}.get(r.pooled, "on demand" if mode == "vm" else "pooled unknown")
            groups.setdefault(name, []).append(r)
    return {name: {s: stats([r.ms[s] for r in rs if s in r.ms]) for s in STEPS[mode] if any(s in r.ms for r in rs)}
            for name, rs in groups.items()}


def view(run: Run, mode: str) -> dict:
    out = {"run": run.n, "usable": run.error is None, "ms": run.ms, "deleted": run.deleted, "left_over": run.left}
    if mode == "sandbox":
        out["pooled"] = run.pooled
    if run.error is not None:
        out["failed_after"] = next((s for s in reversed(STEPS[mode]) if s in run.ms), "before create answered")
        out["error"] = run.error
    return out


def seconds(text: str) -> float:
    value = float(text)
    if not (math.isfinite(value) and value >= 0):
        raise argparse.ArgumentTypeError("must be 0 or more seconds")
    return value


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Click to usable, measured from the client (AB 1033).")
    ap.add_argument("mode", choices=sorted(STEPS))
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--size", help="default: the smallest VM size in the quote, or sealed-1x2")
    ap.add_argument("--gap", type=seconds, help="seconds between runs (sandbox default 60: one pre-made room refills)")
    ap.add_argument("--after-restart", action="store_true", help="run 1 follows a broker restart")
    ap.add_argument("--production", action="store_true", help="only with words from Toby or Fred")
    ap.add_argument("--out", help="also write the report as JSON here")
    a = ap.parse_args(argv)
    base, key = os.environ.get("CATHEDRAL_API_URL", "").strip(), os.environ.get("CATHEDRAL_API_KEY", "").strip()
    host = urllib.parse.urlsplit(base).hostname or ""
    if not base or not key or a.runs < 1:
        print("set CATHEDRAL_API_URL and CATHEDRAL_API_KEY; --runs is 1 or more", file=sys.stderr)
        return 2
    if not (a.production or host in NOT_PRODUCTION):
        print(f"{host} counts as production: pass --production, and only with words from Toby or Fred", file=sys.stderr)
        return 2
    api = Api(base, key)
    try:
        size = a.size or ("sealed-1x2" if a.mode == "sandbox" else min(
            (s for s in api.call("GET", "/v1/vms/quote")["sizes"] if s.get("available") is not False),
            key=lambda s: (s["memory_gib"], s["vcpu"], s["disk_gib"]))["size"])
    except (BenchError, KeyError, ValueError) as exc:
        print(f"no size: {explain(exc, key)}", file=sys.stderr)
        return 1
    report = {"measured": True, "mode": MODE_NAMES[a.mode], "size": size, "host": host, "runs_planned": a.runs,
              "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "poll_s": POLL_S,
              "run_1": "first after broker restart" if a.after_restart else "first run of this session"}
    old = {sig: signal.signal(sig, interrupt) for sig in (signal.SIGTERM, signal.SIGHUP)}
    try:
        print(f"plan: {a.runs} creates of {a.mode} size {size} on {host}, each deleted after its run", flush=True)
        runs = measure(api, a, size, key)
    finally:
        for sig, handler in old.items():
            signal.signal(sig, handler)
    failed = sum(r.error is not None for r in runs)
    report.update(runs=[view(r, a.mode) for r in runs], failed=failed, run_1_view=view(runs[0], a.mode),
                  summary_runs_2_to_n=summarize(runs, a.mode))
    print(f"measured: {report['mode']}, size {size}, host {host}, {report['utc']}, n={len(runs)} of {a.runs}, "
          f"{failed} failed or stopped and left out; run 1 ({report['run_1']}) apart")
    print(f"  run 1: {json.dumps(report['run_1_view'])}")
    for group, steps in report["summary_runs_2_to_n"].items():
        print(f"  {group}: " + "; ".join(f"{s} n={v['n']} median {v['median_ms']} ms p95 {v['p95_ms']} ms"
                                         + (" (max, n<20)" if v["p95_is_max"] else "") for s, v in steps.items()))
    if a.out:
        with open(a.out, "w") as f:
            json.dump(report, f, indent=2)
    return 1 if failed or any(r.deleted is False or r.left is not None for r in runs) else 0


if __name__ == "__main__":
    raise SystemExit(main())
