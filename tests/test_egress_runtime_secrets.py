"""G4 part A: egress secrets kept across an egress restart, in the egress unit's
tmpfs runtime directory (ROOM_SECRETS_PERSIST=0 with ROOM_SECRETS_RUNTIME=1).

Each test names the spec line it holds (SPEC_G4_EGRESS_RECONCILE r7, sections
4 and 8, A1 to A9). The live checks (the custom-guest hold, the start limit,
A6) run on the test hotel with the new image; they gate the build default.
A test value must never appear in an answer or a log line.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import stat
import sys

import pytest

from tests.test_sandbox_egress import Daemon, eg

OWNER = "a" * 64
VALUE = "Bearer runtime-secret-value-1"
VALUE2 = "Bearer runtime-secret-value-2"
SWAP_HEADER = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"


def tmpfs(path: str) -> int:
    return eg.TMPFS_MAGIC


def ext4(path: str) -> int:
    return 0xEF53


@pytest.fixture
def rundir(tmp_path):
    d = tmp_path / "run" / eg.RUNTIME_SECRETS_DIR
    d.mkdir(parents=True, mode=0o700)
    return d


@pytest.fixture
def swaps(tmp_path):
    p = tmp_path / "swaps"
    p.write_text(SWAP_HEADER)
    return str(p)


def runtime(rundir, swaps, fs_type=tmpfs, environ=None) -> eg.SecretStore:
    env = {"RUNTIME_DIRECTORY": str(rundir)} if environ is None else environ
    return eg.open_secret_store(False, True, str(rundir.parent / "state"), env, swaps, fs_type, str(rundir.parent))


def stored(rundir) -> list[dict]:
    return json.loads((rundir / eg.RUNTIME_SECRETS_FILE).read_text())


# ---------------------------------------------------------------- A1: kept across a restart

def test_a1_a_value_put_in_runtime_mode_is_back_after_a_restart(rundir, swaps) -> None:
    store = runtime(rundir, swaps)
    store.put(OWNER, "PIP_TOKEN", VALUE)
    path = rundir / eg.RUNTIME_SECRETS_FILE
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert [(e["owner"], e["name"], e["value"]) for e in stored(rundir)] == [(OWNER, "PIP_TOKEN", VALUE)]
    again = runtime(rundir, swaps)  # the egress process restarted; systemd kept the directory
    assert again.get(OWNER, "PIP_TOKEN") == VALUE
    assert again.names(OWNER)[0][0] == "PIP_TOKEN"


# ---------------------------------------------------------------- A2: start checks, nothing written

@pytest.mark.parametrize("case", ["no_runtime_directory", "not_tmpfs", "swap_on", "persist_on"])
def test_a2_each_start_check_refuses_before_any_file_is_written(rundir, swaps, case) -> None:
    environ = {"RUNTIME_DIRECTORY": str(rundir)}
    fs_type, persist = tmpfs, False
    if case == "no_runtime_directory":
        environ = {}
    elif case == "not_tmpfs":
        fs_type = ext4
    elif case == "swap_on":
        with open(swaps, "a") as f:
            f.write("/dev/vda2\tpartition\t1048572\t0\t-2\n")
    else:
        persist = True
    with pytest.raises(RuntimeError):
        eg.open_secret_store(persist, True, str(rundir.parent / "state"), environ, swaps, fs_type,
                             str(rundir.parent))
    assert os.listdir(rundir) == []
    assert not (rundir.parent / "state").exists()


def test_a2_a_kernel_without_swap_support_counts_as_no_swap(tmp_path) -> None:
    assert eg.swap_devices(str(tmp_path / "absent")) == []


def test_a2_the_runtime_directory_is_systemds_first_one(rundir, swaps) -> None:
    store = runtime(rundir, swaps, environ={"RUNTIME_DIRECTORY": f"{rundir}:/run/other"})
    store.put(OWNER, "PIP_TOKEN", VALUE)
    assert (rundir / eg.RUNTIME_SECRETS_FILE).exists()


# ---------------------------------------------------------------- A3: a failed save changes nothing

def failing_write(path, entries):
    raise OSError(28, "No space left on device")


def test_a3_a_failed_save_leaves_memory_and_file_on_the_old_state(rundir, swaps, monkeypatch) -> None:
    store = runtime(rundir, swaps)
    store.put(OWNER, "PIP_TOKEN", VALUE)
    before = (rundir / eg.RUNTIME_SECRETS_FILE).read_text()
    monkeypatch.setattr(eg.SecretStore, "_write", staticmethod(failing_write))
    with pytest.raises(OSError):
        store.put(OWNER, "PIP_TOKEN", VALUE2)  # rotation
    with pytest.raises(OSError):
        store.put(OWNER, "NEW_TOKEN", VALUE2)
    with pytest.raises(OSError):
        store.delete(OWNER, "PIP_TOKEN")
    assert store.get(OWNER, "PIP_TOKEN") == VALUE
    assert store.get(OWNER, "NEW_TOKEN") is None
    assert (rundir / eg.RUNTIME_SECRETS_FILE).read_text() == before
    monkeypatch.undo()
    assert store.delete(OWNER, "PIP_TOKEN") is True  # the retried delete
    assert store.get(OWNER, "PIP_TOKEN") is None
    assert runtime(rundir, swaps).get(OWNER, "PIP_TOKEN") is None  # a reload never brings it back


def test_a3_the_encrypted_store_also_saves_before_it_publishes(tmp_path, monkeypatch) -> None:
    store = eg.SecretStore(str(tmp_path / "secrets.json"), str(tmp_path / "secrets.key"))
    store.put(OWNER, "PIP_TOKEN", VALUE)
    monkeypatch.setattr(eg.SecretStore, "_write", staticmethod(failing_write))
    with pytest.raises(OSError):
        store.put(OWNER, "PIP_TOKEN", VALUE2)
    with pytest.raises(OSError):
        store.delete(OWNER, "PIP_TOKEN")
    assert store.get(OWNER, "PIP_TOKEN") == VALUE


def test_a3_a_cut_short_write_leaves_no_temp_file(tmp_path) -> None:
    target = tmp_path / "secrets.json"
    target.mkdir()  # os.replace onto a directory fails after the temp file is written
    with pytest.raises(OSError):
        eg.SecretStore._write(str(target), [{"value": VALUE}])
    assert not (tmp_path / "secrets.json.tmp").exists()


# ---------------------------------------------------------------- A4: delete rewrites a stale file

def test_a4_a_name_missing_from_memory_but_in_the_file_is_removed_by_delete(rundir, swaps) -> None:
    store = runtime(rundir, swaps)
    store.put(OWNER, "PIP_TOKEN", VALUE)
    entries = stored(rundir) + [{"owner": OWNER, "name": "OLD_TOKEN", "value": VALUE2, "updated_at": 1.0}]
    (rundir / eg.RUNTIME_SECRETS_FILE).write_text(json.dumps(entries))
    assert store.delete(OWNER, "OLD_TOKEN") is False  # memory never had it: 404 to the broker
    assert [e["name"] for e in stored(rundir)] == ["PIP_TOKEN"]
    assert runtime(rundir, swaps).get(OWNER, "OLD_TOKEN") is None


# ---------------------------------------------------------------- A5: absent, unreadable, leftovers

def test_a5_no_file_is_an_empty_store(rundir, swaps) -> None:
    assert runtime(rundir, swaps).names(OWNER) == []


@pytest.mark.parametrize("content", [
    "not json",
    json.dumps({"owner": OWNER}),
    json.dumps([{"owner": OWNER, "name": "PIP_TOKEN", "updated_at": 1.0}]),
    json.dumps([{"owner": OWNER, "name": "PIP_TOKEN", "value": "line\nbreak", "updated_at": 1.0}]),
    json.dumps([{"owner": OWNER, "name": "PIP_TOKEN", "value": VALUE, "updated_at": True}]),
    json.dumps([{"owner": 7, "name": "PIP_TOKEN", "value": VALUE, "updated_at": 1.0}]),
])
def test_a5_a_file_this_kit_cannot_read_refuses_the_start_without_its_contents(rundir, swaps, content) -> None:
    (rundir / eg.RUNTIME_SECRETS_FILE).write_text(content)
    with pytest.raises(RuntimeError) as caught:
        runtime(rundir, swaps)
    assert "runtime-secret-value" not in str(caught.value) and "line" not in str(caught.value)


def test_a5_a_leftover_temp_file_is_never_read_and_is_removed(rundir, swaps) -> None:
    (rundir / (eg.RUNTIME_SECRETS_FILE + ".tmp")).write_text(
        json.dumps([{"owner": OWNER, "name": "PIP_TOKEN", "value": VALUE, "updated_at": 1.0}]))
    store = runtime(rundir, swaps)
    assert store.get(OWNER, "PIP_TOKEN") is None
    assert os.listdir(rundir) == []


# ---------------------------------------------------------------- A7, A8: other modes write nothing here

@pytest.mark.parametrize("persist", [False, True])
def test_a7_without_runtime_mode_nothing_reaches_the_runtime_directory(rundir, swaps, tmp_path, persist) -> None:
    store = eg.open_secret_store(persist, False, str(tmp_path / "state"), {"RUNTIME_DIRECTORY": str(rundir)},
                                 swaps, tmpfs, str(rundir.parent))
    store.put(OWNER, "PIP_TOKEN", VALUE)
    assert os.listdir(rundir) == []
    if not persist:
        assert not (tmp_path / "state").exists()


def test_a8_a_new_kit_without_runtime_mode_removes_a_leftover_file_and_directory(rundir, swaps, tmp_path) -> None:
    store = runtime(rundir, swaps)
    store.put(OWNER, "PIP_TOKEN", VALUE)
    (rundir / (eg.RUNTIME_SECRETS_FILE + ".tmp")).write_text("partial")
    # The unit no longer has RuntimeDirectory=: the directory is a leftover.
    eg.open_secret_store(False, False, str(tmp_path / "state"), {}, swaps, tmpfs, str(rundir.parent))
    assert not rundir.exists()


def test_a8_with_the_unit_directory_present_only_its_files_go(rundir, swaps, tmp_path) -> None:
    runtime(rundir, swaps).put(OWNER, "PIP_TOKEN", VALUE)
    eg.open_secret_store(False, False, str(tmp_path / "state"), {"RUNTIME_DIRECTORY": str(rundir)}, swaps, tmpfs,
                         str(rundir.parent))
    assert rundir.exists() and os.listdir(rundir) == []


# ---------------------------------------------------------------- the control socket: 500, never a value

def control(path: str, method: str, url: str, body: dict | None = None) -> tuple[int, dict]:
    sock = socket.socket(socket.AF_UNIX)
    sock.connect(path)
    conn = http.client.HTTPConnection("localhost")
    conn.sock = sock
    data = json.dumps(body).encode() if body is not None else None
    conn.request(method, url, body=data, headers={"Content-Type": "application/json",
                                                  "Content-Length": str(len(data or b""))})
    response = conn.getresponse()
    raw = response.read()
    conn.close()
    return response.status, json.loads(raw or b"{}")


@pytest.fixture
def daemon(monkeypatch, rundir, swaps):
    d = Daemon(monkeypatch)
    d.srv.secrets = runtime(rundir, swaps)
    yield d
    d.close()
    d.srv.server_close()


def test_a9_a_failed_save_answers_500_and_no_line_carries_a_value(daemon, monkeypatch, capfd) -> None:
    """No value in any reply or log line, even when the failure's own text carries one (r1 P3)."""
    url = f"/secrets/{OWNER}/PIP_TOKEN"
    assert control(daemon.path, "PUT", url, {"value": VALUE})[0] == 200
    original = eg.SecretStore.__dict__["_write"]

    def failing_with_values(path, entries):
        raise OSError(28, f"No space left on device writing {VALUE} and {VALUE2}")

    monkeypatch.setattr(eg.SecretStore, "_write", staticmethod(failing_with_values))
    replies = []
    status, doc = control(daemon.path, "PUT", url, {"value": VALUE2})
    replies.append(doc)
    assert status == 500 and doc["error"]["code"] == "secret_store_failed"
    status, doc = control(daemon.path, "DELETE", url)
    replies.append(doc)
    assert status == 500 and doc["error"]["code"] == "secret_store_failed"
    assert daemon.srv.secrets.get(OWNER, "PIP_TOKEN") == VALUE
    monkeypatch.setattr(eg.SecretStore, "_write", original)
    status, doc = control(daemon.path, "DELETE", url)
    replies.append(doc)
    assert status == 200
    status, doc = control(daemon.path, "DELETE", url)
    replies.append(doc)
    assert status == 404
    out = capfd.readouterr()
    for text in (json.dumps(replies), out.out, out.err):
        assert VALUE not in text and VALUE2 not in text


@pytest.mark.skipif(not sys.platform.startswith("linux") or not os.path.isdir("/dev/shm"),
                    reason="statfs f_type is read the Linux way; the guest is Linux")
def test_statfs_type_reads_tmpfs_on_linux(tmp_path) -> None:
    with open("/proc/mounts") as f:
        shm_is_tmpfs = any(line.split()[1] == "/dev/shm" and line.split()[2] == "tmpfs" for line in f)
    if shm_is_tmpfs:
        assert eg.statfs_type("/dev/shm") == eg.TMPFS_MAGIC
    with pytest.raises(OSError):
        eg.statfs_type(str(tmp_path / "absent"))
