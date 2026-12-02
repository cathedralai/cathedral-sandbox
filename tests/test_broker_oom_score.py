"""Tests that the broker and its Caddy proxy sit behind the guests in the OOM
killer's ranking. On 2 Dec 2026 the broker was OOM-killed before the guest it
sat next to: guest memory (guest_memfd) is not in any process's RSS, so the
killer ranked by oom_score_adj and picked the broker first."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def service_keys(path: Path) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    section = ""
    for line in path.read_text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("["):
            section = stripped
            continue
        if section == "[Service]":
            key, _, value = stripped.partition("=")
            out.setdefault(key, []).append(value)
    return out


def sections(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text().splitlines()
        if line.strip().startswith("[")
    ]


def test_broker_unit_keeps_the_broker_behind_the_guests():
    keys = service_keys(ROOT / "broker" / "thin-broker.service")
    assert keys["OOMScoreAdjust"] == ["-900"]
    score = int(keys["OOMScoreAdjust"][0])
    assert score > -1000  # -1000 would make the broker unkillable
    assert score < 0  # guests run at 0, the broker must rank behind them


def test_caddy_drop_in_sets_only_the_oom_score():
    path = ROOT / "deploy" / "thin-broker-caddy" / "oom-score.conf"
    assert sections(path) == ["[Service]"]
    assert service_keys(path) == {"OOMScoreAdjust": ["-900"]}


def test_readme_names_the_drop_in_and_the_live_apply():
    text = (ROOT / "broker" / "README.md").read_text()
    assert "deploy/thin-broker-caddy/oom-score.conf" in text
    assert "OOMScoreAdjust=-900" in text
    assert "choom -n -900" in text


def test_drop_in_comment_names_its_install_path():
    text = (ROOT / "deploy" / "thin-broker-caddy" / "oom-score.conf").read_text()
    assert "/etc/systemd/system/thin-broker-caddy.service.d/oom-score.conf" in text
