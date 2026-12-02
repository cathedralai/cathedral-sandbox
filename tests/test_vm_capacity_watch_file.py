"""Sweeper spec PR 3: the ledger answer (vm-ctl.sh capacity) carries the memory watch's last status file as
"watch", read as written. A missing or bad file is None and never fails the ledger read."""
import importlib.util
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
KIT = REPO / "room-kit" / "vm"


def load_capacity():
    spec = importlib.util.spec_from_file_location("vm_capacity_under_test", KIT / "vm_capacity.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses look the module up while the class is made
    spec.loader.exec_module(mod)
    return mod


def test_watch_file_missing(tmp_path, monkeypatch):
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(tmp_path))
    mod = load_capacity()
    assert mod.watch_file() is None


def test_watch_file_object(tmp_path, monkeypatch):
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(tmp_path))
    doc = {"schema": "cathedral.snp.capacity-watch/v1", "at": 1.0, "level": "WARN"}
    p = tmp_path / "run" / "cathedral" / "capacity-watch.json"
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps(doc))
    mod = load_capacity()
    assert mod.watch_file() == doc


def test_watch_file_not_json(tmp_path, monkeypatch):
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(tmp_path))
    p = tmp_path / "run" / "cathedral" / "capacity-watch.json"
    p.parent.mkdir(parents=True)
    p.write_text("not json")
    mod = load_capacity()
    assert mod.watch_file() is None


def test_watch_file_not_object(tmp_path, monkeypatch):
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(tmp_path))
    p = tmp_path / "run" / "cathedral" / "capacity-watch.json"
    p.parent.mkdir(parents=True)
    p.write_text("[1, 2]")
    mod = load_capacity()
    assert mod.watch_file() is None
