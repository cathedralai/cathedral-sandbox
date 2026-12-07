"""Volume agent workspace paths: restic runs as guest root, so the target must never be a room's symlink.

A room writes inside its own <owner>/<ws>/data and can leave a symlink there. Before this fix the
front accepted workspace "." (the root of every owner's workspaces) and restored or backed up
through a symlink planted in the room's data. These run against the stubbed restic, like
test_ab789_volume_agent_stubbed.
"""
from __future__ import annotations

import json
import os

import pytest

from cathedral import volume_agent as va
from tests.test_ab789_volume_agent_stubbed import World


@pytest.fixture
def world(monkeypatch, tmp_path):
    return World(monkeypatch, tmp_path)


def _attach(front, world, agent, workspace):
    body = json.dumps({"grant": world.grant(agent), "workspace": workspace}).encode()
    return front.handle("/room/volume-attach", "POST", body, True)


def _commit(front):
    return front.handle("/room/volume-commit", "POST", b'{"volume_id": "vol1"}', True)


def _restore_targets(world):
    return [argv[argv.index("--target") + 1] for argv, _ in world.restic.calls if "restore" in argv]


@pytest.mark.parametrize("name", [".", "./w", "w/.", "owner/./data"])
def test_dot_workspace_is_refused(world, name):
    b = world.host("b")
    root = world.tmp / "workspaces"
    front = va.FrontRoutes(b, str(root))
    assert _attach(front, world, b, name) == (409, {"error": "bad_workspace"})
    assert world.restic.calls == [] and b.mounts == {}


@pytest.mark.parametrize("workspace, link", [
    ("owner/ws/data/x", "owner/ws/data/x"),  # the target itself is the room's symlink
    ("owner/ws/x/y", "owner/ws/x"),  # a symlink part way down
])
def test_restore_never_follows_a_symlink_in_room_data(world, workspace, link):
    world.at_generation_one()
    b = world.host("b")
    root = world.tmp / "workspaces"
    (root / link).parent.mkdir(parents=True)
    other = world.tmp / "other-tenant"
    (other / "y").mkdir(parents=True)
    os.symlink(other, root / link)
    front = va.FrontRoutes(b, str(root))
    assert _attach(front, world, b, workspace) == (409, {"error": "bad_workspace"})
    assert _restore_targets(world) == [] and b.mounts == {}
    assert sorted(p.name for p in other.iterdir()) == ["y"]


def test_backup_never_follows_a_target_swapped_for_a_symlink(world):
    world.at_generation_one()
    b = world.host("b")
    root = world.tmp / "workspaces"
    front = va.FrontRoutes(b, str(root))
    assert _attach(front, world, b, "owner/ws/data/x")[0] == 200
    other = world.tmp / "other-tenant"
    other.mkdir()
    target = root / "owner" / "ws" / "data" / "x"
    target.rename(target.with_name("moved"))
    os.symlink(other, target)
    backups = world.restic.verbs().count("backup")
    assert _commit(front) == (409, {"error": "bad_workspace"})
    assert world.restic.verbs().count("backup") == backups


def test_backup_refuses_a_target_replaced_by_another_directory(world):
    world.at_generation_one()
    b = world.host("b")
    root = world.tmp / "workspaces"
    front = va.FrontRoutes(b, str(root))
    assert _attach(front, world, b, "owner/ws/data/x")[0] == 200
    target = root / "owner" / "ws" / "data" / "x"
    target.rename(target.with_name("moved"))
    target.mkdir()
    backups = world.restic.verbs().count("backup")
    assert _commit(front) == (409, {"error": "bad_workspace"})
    assert world.restic.verbs().count("backup") == backups


@pytest.mark.parametrize("name", ["w", ".hidden", "owner/ws/data", "owner/ws/data/x"])
def test_normal_workspaces_attach_and_commit_as_before(world, tmp_path, name):
    world.at_generation_one()
    b = world.host("b")
    root = world.tmp / "workspaces"
    front = va.FrontRoutes(b, str(root))
    status, doc = _attach(front, world, b, name)
    assert status == 200 and doc["restored"]["generation"] == 1
    assert _restore_targets(world) == [str(root / name)]
    status, doc = _commit(front)
    assert status == 200 and doc["head"]["statement"]["generation"] == 2
    # Same directory modes as the Path.mkdir(parents=True) this replaced.
    reference = tmp_path / "reference" / name
    reference.mkdir(parents=True)
    made, expected = root / name, reference
    while made != root:
        assert made.stat().st_mode == expected.stat().st_mode
        made, expected = made.parent, expected.parent


def test_configured_root_may_itself_be_a_link(world):
    """The root is the unit's own setting (a mount or link the operator chose), not room data."""
    world.at_generation_one()
    b = world.host("b")
    real = world.tmp / "sealed-data" / "workspaces"
    real.mkdir(parents=True)
    linked = world.tmp / "room-data-workspaces"
    os.symlink(real, linked)
    front = va.FrontRoutes(b, str(linked))
    assert _attach(front, world, b, "owner/ws/data")[0] == 200
    assert (real / "owner" / "ws" / "data").is_dir()
    assert _commit(front)[0] == 200


def test_direct_attach_without_a_root_is_unchanged(world):
    """attach() called with a plain target (no front) keeps the old mkdir and runs no path check."""
    world.at_generation_one()
    b = world.host("b")
    target = world.tmp / "plain" / "ws"
    assert b.attach(world.grant(b), str(target))["restored"]["generation"] == 1
    assert target.is_dir() and _restore_targets(world) == [str(target)]
    assert b.commit("vol1")["statement"]["generation"] == 2
