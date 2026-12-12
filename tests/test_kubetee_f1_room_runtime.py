"""KubeTEE F1: the sealed binding attests room_runtime and runsc_sha256; plain Docker is refused (default OFF)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from tests.test_room_kit_level1_receipts import _fake_report, rr, vr

ROOT = Path(__file__).resolve().parents[1]


def _daemon(tmp_path: Path, *, default="runsc", variant_path=None, write_binary=True) -> tuple[str, str]:
    binary = tmp_path / "runsc"
    if write_binary:
        binary.write_bytes(b"pinned-runsc-bytes")
    runtimes = {"runsc": {"path": str(binary)}, "runsc-tun-d1-root-n1": {"path": variant_path or str(binary)}}
    cfg = tmp_path / "daemon.json"
    cfg.write_text(json.dumps({"default-runtime": default, "runtimes": runtimes}))
    return str(cfg), hashlib.sha256(b"pinned-runsc-bytes").hexdigest()


def _sealed(monkeypatch):
    monkeypatch.setattr(rr, "tsm_provider", lambda: "sev_guest")
    monkeypatch.setattr(rr, "snp_report", lambda data: _fake_report())


def test_default_off_binding_is_unchanged(tmp_path, monkeypatch):
    _sealed(monkeypatch)
    monkeypatch.delenv("ROOM_ATTEST_RUNTIME", raising=False)
    ledger = rr.Ledger("room-a", str(tmp_path))
    assert "room_runtime" not in ledger.binding and "runsc_sha256" not in ledger.binding


def test_on_binds_runtime_and_runsc_hash(tmp_path, monkeypatch):
    _sealed(monkeypatch)
    cfg, digest = _daemon(tmp_path)
    monkeypatch.setenv("ROOM_ATTEST_RUNTIME", "1")
    monkeypatch.setenv("ROOM_DAEMON_JSON", cfg)
    ledger = rr.Ledger("room-a", str(tmp_path / "r"))
    assert ledger.binding["room_runtime"] == "runsc"
    assert ledger.binding["runsc_sha256"] == digest
    assert ledger.binding_sha256 == rr.sha(rr.canonical(ledger.binding))


@pytest.mark.parametrize("kw", [{"default": "runc"}, {"default": "docker"}, {"write_binary": False},
                                {"variant_path": "/usr/bin/other-runsc"}])
def test_plain_docker_or_odd_runtime_is_refused(tmp_path, monkeypatch, kw):
    _sealed(monkeypatch)
    cfg, _ = _daemon(tmp_path, **kw)
    monkeypatch.setenv("ROOM_ATTEST_RUNTIME", "1")
    monkeypatch.setenv("ROOM_DAEMON_JSON", cfg)
    with pytest.raises(rr.RuntimeAttestError):
        rr.Ledger("room-a", str(tmp_path / "r"))


def test_missing_daemon_config_is_refused(tmp_path, monkeypatch):
    _sealed(monkeypatch)
    monkeypatch.setenv("ROOM_ATTEST_RUNTIME", "1")
    monkeypatch.setenv("ROOM_DAEMON_JSON", str(tmp_path / "nope.json"))
    with pytest.raises(rr.RuntimeAttestError):
        rr.Ledger("room-a", str(tmp_path / "r"))


def _att(**binding):
    return {"binding": {"schema": "cathedral_sealed_hotel_binding_v1", **binding}}


def test_verifier_accepts_and_pins_runsc_hash():
    h = "a" * 64
    att = _att(room_runtime="runsc", runsc_sha256=h)
    assert vr.verify_room_runtime(att, require=True, runsc_sha256=h)["runsc_sha256"] == h
    with pytest.raises(BaseException):
        vr.verify_room_runtime(att, runsc_sha256="b" * 64)


def test_verifier_rejects_non_runsc_and_bad_hash():
    for bad in (_att(room_runtime="runc", runsc_sha256="a" * 64), _att(room_runtime="runsc", runsc_sha256="xyz"),
                _att(room_runtime="runsc")):
        with pytest.raises(BaseException):
            vr.verify_room_runtime(bad)


def test_verifier_absent_is_ok_unless_required():
    assert vr.verify_room_runtime(_att()) is None
    with pytest.raises(BaseException):
        vr.verify_room_runtime(_att(), require=True)


def test_install_wires_flag_default_off():
    text = (ROOT / "room-kit" / "install.sh").read_text()
    assert 'if [ "${ROOM_ATTEST_RUNTIME:-0}" = 1 ]' in text
    # room.env gets the key only with the flag on (flag off: room.env byte-identical to today)
    assert 'ROOM_KEYS="$ROOM_KEYS ROOM_ATTEST_RUNTIME"' in text
    assert 'ROOM_KEY_HANDOVER ROOM_ATTEST_RUNTIME"' not in text


# ---- install.sh behaviour (run the installer on the fake host; Spock task 70) ----
# Before this fix the receipts block sat in step 5 (Caddy) and the later "cat >" that makes the
# receipts unit replaced it: flag on, the front never got ROOM_ATTEST_RUNTIME and nothing was attested.

import re  # noqa: E402

from tests.test_key_handover_install import NEEDS_BASH, RECEIPTS, _capture, _golden  # noqa: E402

ATTEST_LINE = "Environment=ROOM_ATTEST_RUNTIME=1 ROOM_DAEMON_JSON=<TMP>/root/etc/pool-room/daemon.json"


def _env_of(unit: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for ln in unit.splitlines():
        if ln.startswith("Environment="):
            for kv in ln[len("Environment="):].split():
                k, _, v = kv.strip('"').partition("=")
                out[k] = v
    return out


@NEEDS_BASH
def test_install_flag_on_receipts_unit_gets_exactly_one_line_in_service(tmp_path):
    got, off = _capture(tmp_path, ROOM_ATTEST_RUNTIME="1"), _golden("install_flag_off.json")
    assert sorted(got) == sorted(off)
    for k in off:
        if k not in (RECEIPTS, "etc/room.env"):
            assert got[k] == off[k], k                                   # every other unit as today
    assert got["etc/room.env"] == off["etc/room.env"] + 'ROOM_ATTEST_RUNTIME="1"\n'
    old, new = off[RECEIPTS].splitlines(), got[RECEIPTS].splitlines()
    assert new.count(ATTEST_LINE) == 1
    i = new.index(ATTEST_LINE)
    assert new[:i] + new[i + 1:] == old                                 # exactly this one added line
    assert new.index("[Service]") < i < new.index("[Install]")          # in [Service] ...
    assert i < next(n for n, ln in enumerate(new) if ln.startswith("ExecStart="))  # ... before ExecStart
    assert sum("ROOM_ATTEST_RUNTIME" in v or "ROOM_DAEMON_JSON" in v for k, v in got.items() if k.startswith("unit/")) == 1


@NEEDS_BASH
def test_install_flag_on_daemon_json_is_the_file_dockerd_reads(tmp_path):
    got = _capture(tmp_path, ROOM_ATTEST_RUNTIME="1")
    env = _env_of(got[RECEIPTS])
    docker = re.search(r"^ExecStart=/usr/bin/dockerd --config-file (\S+)$", got["unit/room-a-docker.service"], re.M)
    assert docker and env["ROOM_DAEMON_JSON"] == docker.group(1)
    # room_runtime_facts() fallback (no ROOM_DAEMON_JSON): beside ROOM_API_KEY_PATH, which the unit always sets
    assert str(Path(env["ROOM_API_KEY_PATH"]).parent / "daemon.json") == docker.group(1)


@NEEDS_BASH
def test_install_flag_off_unit_and_room_env_bytes_as_today(tmp_path):
    got = _capture(tmp_path, ROOM_ATTEST_RUNTIME="0")
    assert got == _golden("install_flag_off.json")


@NEEDS_BASH
def test_install_flag_on_receipts_off_makes_no_receipts_unit(tmp_path):
    on = _capture(tmp_path / "on", ROOM_ATTEST_RUNTIME="1", ROOM_RECEIPTS="0")
    off = _capture(tmp_path / "off", ROOM_RECEIPTS="0")
    assert RECEIPTS not in on and RECEIPTS not in off
    assert {k: v for k, v in on.items() if k.startswith("unit/")} == {k: v for k, v in off.items() if k.startswith("unit/")}
