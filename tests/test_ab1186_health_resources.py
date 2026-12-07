"""AB#1186: the hotel reports real guest RAM and a data disk split in /room/health.

Off unless room.env has ROOM_HEALTH_RESOURCES=1: an off hotel sends the document it
sent before and makes no extra call to the room daemon.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import threading
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
KIT = REPO / "room-kit"
GIB = 2**30
PAGE = 4096
NOW = 1_800_000_000.0


def _load():
    spec = importlib.util.spec_from_file_location("kit_room_health_ab1186", KIT / "room_health.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def health(monkeypatch, tmp_path):
    monkeypatch.setenv("ROOM_DOCKER_SOCK", "/nonexistent.sock")
    mod = _load()
    monkeypatch.setattr(mod, "meminfo", lambda: {"MemTotal": 128 * GIB, "MemAvailable": 60 * GIB, "CmaTotal": 0})
    monkeypatch.setattr(mod, "vmstat", lambda: {"nr_free_pages": (70 * GIB) // PAGE, "nr_free_cma": (49 * GIB) // PAGE})
    monkeypatch.setattr(mod, "_kho_scratch_bytes", lambda: None)
    monkeypatch.setattr(mod.os, "sysconf", lambda name: PAGE)
    mod._live.update(containers=0, containers_at=1.0)
    mod._tmp = tmp_path
    return mod


def _doc(health, monkeypatch, room_env: dict) -> dict:
    files = {
        "room.env": {"ROOM_DATA_DIR": str(health._tmp), **room_env},
        "machine.json": {"cpu": {"model": "m", "threads": 4}, "memory": {"total_bytes": 2**34}, "kernel": "k",
                         "os": {}, "tee": None, "assessed_at": "t"},
        "size.json": {"already_used": {}, "shape": {}, "slots": 1, "limiting": "ram", "slots_by_resource": {}},
    }
    monkeypatch.setattr(health, "_cached", lambda path, parse: files[path.name])
    return health.document()


def _df() -> dict:
    """A room daemon: base image (2 GiB, shared with the snapshot), an idle image, a busy one, a snapshot."""
    return {
        "LayersSize": 10 * GIB,
        "Images": [
            {"Id": "base", "RepoTags": ["python:3.12"], "Size": 2 * GIB, "SharedSize": 2 * GIB, "Created": NOW - 9000},
            {"Id": "idle", "RepoTags": ["old:1"], "Size": 3 * GIB, "SharedSize": 0, "Created": NOW - 9000},
            {"Id": "fresh", "RepoTags": ["new:1"], "Size": 1 * GIB, "SharedSize": 0, "Created": NOW - 9000},
            {"Id": "snap1", "RepoTags": ["cathedral-snap-abc:latest"], "Size": 3 * GIB, "SharedSize": 2 * GIB,
             "Created": NOW - 7200},
            {"Id": "snap2", "RepoTags": ["cathedral-snap-def:latest"], "Size": 2 * GIB + GIB // 2,
             "SharedSize": 2 * GIB, "Created": NOW - 60},
        ],
        "Containers": [{"ImageID": "base"}, {"ImageID": "busy"}],
        "BuildCache": [{"Size": GIB // 2}],
    }


GC_STATE = {
    "base": {"first_seen": NOW - 9000, "last_used": NOW},
    "idle": {"first_seen": NOW - 9000, "last_used": NOW - 16 * 60},
    "fresh": {"first_seen": NOW - 5 * 60},
}


def test_off_by_default_the_document_is_unchanged_and_the_daemon_is_not_asked(health, monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(health, "run", lambda argv, timeout=60: calls.append(argv) or (0, ""))
    monkeypatch.setattr(health, "docker_system_df", lambda timeout=120.0: calls.append("df") or _df())
    for env in ({}, {"ROOM_HEALTH_RESOURCES": ""}, {"ROOM_HEALTH_RESOURCES": "0"}):
        assert "resources" not in _doc(health, monkeypatch, env)
    stop = threading.Event()
    t = threading.Thread(target=health.resources_loop, args=(stop,), daemon=True)
    t.start()
    stop.wait(0.3)
    stop.set()
    t.join(5)
    assert calls == []


def test_memory_headroom_leaves_out_kernel_held_cma(health, monkeypatch) -> None:
    monkeypatch.setattr(health, "run", lambda argv, timeout=60: (0, "c1 c2 c3") if "ps" in argv else (0, str(8 * GIB) + "\n" + str(4 * GIB) + "\n0"))
    health.room_limits_once()
    mem = _doc(health, monkeypatch, {"ROOM_HEALTH_RESOURCES": "1"})["resources"]["memory"]
    assert mem["total_bytes"] == 128 * GIB and mem["available_bytes"] == 60 * GIB
    assert mem["free_bytes"] == 70 * GIB
    assert mem["kernel_held_free_bytes"] == 49 * GIB
    # nr_free - nr_free_cma: the 49 GiB the 2 Dec Frankfurt OOM showed as free is not headroom.
    assert mem["headroom_bytes"] == 21 * GIB
    assert mem["room_limits_bytes"] == 12 * GIB and mem["rooms_counted"] == 3 and mem["rooms_without_limit"] == 1


def test_a_failed_limits_read_is_unknown_not_zero(health, monkeypatch) -> None:
    monkeypatch.setattr(health, "run", lambda argv, timeout=60: (0, "c1 c2") if "ps" in argv else (1, ""))
    health.room_limits_once()
    mem = _doc(health, monkeypatch, {"ROOM_HEALTH_RESOURCES": "1"})["resources"]["memory"]
    assert mem["room_limits_bytes"] is None and mem["rooms_counted"] is None
    # A room that ended between ps and inspect: the answer no longer lines up, so unknown.
    monkeypatch.setattr(health, "run", lambda argv, timeout=60: (0, "c1 c2") if "ps" in argv else (0, str(GIB)))
    health.room_limits_once()
    assert _doc(health, monkeypatch, {"ROOM_HEALTH_RESOURCES": "1"})["resources"]["memory"]["room_limits_bytes"] is None


def test_disk_split_counts_unique_bytes_once_and_names_idle_images_and_snapshots(health) -> None:
    split = health.disk_split(_df(), GC_STATE, NOW)
    # Snapshots: only their own layers (1 GiB + 0.5 GiB); the shared base stays in images.
    assert split["snapshots_bytes"] == GIB + GIB // 2
    assert split["images_bytes"] == 10 * GIB - split["snapshots_bytes"]
    assert split["snapshots_count"] == 2 and split["snapshots_oldest_age_seconds"] == 7200
    assert split["images_count"] == 3
    # Idle over 15 min: "idle" only. "base" is in use, "fresh" was first seen 5 min ago, snapshots never count.
    assert split["images_idle_15m_count"] == 1 and split["images_idle_15m_bytes"] == 3 * GIB
    assert split["docker_other_bytes"] == GIB // 2 and "room_layers_bytes" not in split


def test_idle_count_is_unknown_without_the_cleanup_state(health) -> None:
    split = health.disk_split(_df(), None, NOW)
    assert split["images_idle_15m_count"] is None and split["images_idle_15m_bytes"] is None


def test_positive_control_an_image_in_use_is_never_idle(health) -> None:
    df = _df()
    df["Containers"].append({"ImageID": "idle"})
    assert health.disk_split(df, GC_STATE, NOW)["images_idle_15m_count"] == 0


def test_disk_parts_add_up_to_the_df_size(health, monkeypatch) -> None:
    monkeypatch.setattr(health, "docker_system_df", lambda timeout=120.0: _df())
    monkeypatch.setattr(health, "_gc_state", lambda env: GC_STATE)
    used, free = 40 * GIB, 60 * GIB
    monkeypatch.setattr(health, "df_volume", lambda path: {"size": used + free, "used": used, "free": free})
    health.disk_split_once({})
    disk = _doc(health, monkeypatch, {"ROOM_HEALTH_RESOURCES": "1"})["resources"]["disk"]
    assert disk["measure"] == "df" and disk["used_pct"] == 40.0
    parts = disk["rooms_bytes"] + disk["images_bytes"] + disk["snapshots_bytes"] + disk["other_bytes"] + disk["free_bytes"]
    assert parts == disk["size_bytes"] == used + free
    assert disk["rooms_bytes"] == used - disk["images_bytes"] - disk["snapshots_bytes"] - disk["other_bytes"]
    assert disk["rooms_measure"].startswith("estimate")


def test_no_daemon_answer_leaves_the_split_unknown_but_reports_the_volume(health, monkeypatch) -> None:
    monkeypatch.setattr(health, "docker_system_df", lambda timeout=120.0: None)
    health.disk_split_once({})
    res = _doc(health, monkeypatch, {"ROOM_HEALTH_RESOURCES": "1"})["resources"]
    assert res["disk"]["size_bytes"] > 0 and res["disk"]["free_bytes"] >= 0
    assert res["disk"]["rooms_bytes"] is None and res["disk"]["images_bytes"] is None
    assert res["snapshots"] == {"count": None, "bytes": None, "oldest_age_seconds": None}
    assert "sha256:" not in json.dumps(res) and "cathedral-snap-" not in json.dumps(res)


def test_df_volume_matches_the_image_cleanup_measure(health, tmp_path) -> None:
    gc_spec = importlib.util.spec_from_file_location("kit_gc_ab1186", KIT / "room_image_gc.py")
    gc = importlib.util.module_from_spec(gc_spec)
    gc_spec.loader.exec_module(gc)
    vol = health.df_volume(str(tmp_path))
    assert abs(100 * vol["used"] / vol["size"] - gc.fill_pct(str(tmp_path))) < 0.5


def test_the_switch_reaches_room_env_on_both_installs(tmp_path) -> None:
    keys = (KIT / "install.sh").read_text().split('ROOM_KEYS="', 1)[1].split('"', 1)[0].split()
    assert "ROOM_HEALTH_RESOURCES" in keys
    text = (KIT / "sealed" / "build-guest.sh").read_text()
    body = text[text.index("# AB#1186: appended"):].splitlines()[1]
    root = tmp_path / "opt" / "room-kit"
    root.mkdir(parents=True)
    for value, want in (("", []), ("0", []), ("1", ["ROOM_HEALTH_RESOURCES=1"])):
        (root / "room.env").write_text("")
        subprocess.run(["bash", "-c", body], check=True, env={"PATH": "/usr/bin:/bin", "R": str(tmp_path),
                                                              "SEALED_ROOM_HEALTH_RESOURCES": value})
        assert (root / "room.env").read_text().splitlines() == want


def test_the_disk_read_never_asks_docker_to_walk_room_files(health, monkeypatch) -> None:
    """Q4 (7 Dec): no container or volume sizes, no size=1; an old daemon gives null, not a walk."""
    asked = []
    answers = {"/system/df?type=image&type=build-cache": {"LayersSize": 0, "Images": []},
               "/containers/json?all=1": [{"ImageID": "x", "SizeRw": 5}]}
    monkeypatch.setattr(health, "_docker_get", lambda path, timeout=120.0: asked.append(path) or answers.get(path))
    df = health.docker_system_df()
    assert df["Containers"] == [{"ImageID": "x"}]
    assert all("size=1" not in p and "container" not in p.split("?")[1:] for p in asked)
    assert all("type=container" not in p and "type=volume" not in p for p in asked)
    assert health.DOCKER_API == "/v1.42"
    monkeypatch.setattr(health, "_docker_get", lambda path, timeout=120.0: None)  # 400 from an old daemon
    assert health.docker_system_df() is None
