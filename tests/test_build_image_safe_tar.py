"""Tests for F-15: safe tar extraction and expanded-size bounds in build_image and _build_image."""
from __future__ import annotations

import io
import os
import stat
import tarfile
from pathlib import Path

import pytest

from cathedral import sandbox_guest as sg
from cathedral.sandbox_api import BuildSpec, CreateSandboxRequest, Resources
from cathedral.sandbox_guest import DockerGuestProvider
from cathedral.sandbox_provider import SandboxOpError
from tests.fake_docker_cli import install

RES = Resources(vcpu=1, memory_gib=1, disk_gib=5)


@pytest.fixture
def fake(tmp_path, monkeypatch):
    f = install(tmp_path, monkeypatch)
    f.add_image("alpine:3.20")
    f.set(exec_model=True)
    monkeypatch.setenv("CATHEDRAL_SANDBOX_RECONCILE_SECONDS", "0")
    monkeypatch.setenv("CATHEDRAL_SANDBOX_AUTH_PULLED_FILE", str(tmp_path / "auth-pulled.json"))
    return f


@pytest.fixture
def provider(fake):
    p = DockerGuestProvider()
    try:
        yield p
    finally:
        p.close()


def _make_tar(entries: list[tuple[tarfile.TarInfo, bytes | None]], *, mode: str = "w:gz") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        for info, payload in entries:
            if payload is not None:
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            else:
                tf.addfile(info)
    return buf.getvalue()


def _reg(name: str, data: bytes, mode: int = 0o644) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name)
    info.type = tarfile.REGTYPE
    info.mode = mode
    return info, data


def _dir(name: str, mode: int = 0o755) -> tuple[tarfile.TarInfo, None]:
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE
    info.mode = mode
    return info, None


def _sym(name: str, target: str) -> tuple[tarfile.TarInfo, None]:
    info = tarfile.TarInfo(name)
    info.type = tarfile.SYMTYPE
    info.linkname = target
    return info, None


def _lnk(name: str, target: str) -> tuple[tarfile.TarInfo, None]:
    info = tarfile.TarInfo(name)
    info.type = tarfile.LNKTYPE
    info.linkname = target
    return info, None


def _fifo(name: str) -> tuple[tarfile.TarInfo, None]:
    info = tarfile.TarInfo(name)
    info.type = tarfile.FIFOTYPE
    return info, None


def _force_legacy_extractall(monkeypatch) -> None:
    """Simulate a Python without tarfile's filter="data" (before 3.12 / 3.11.4).

    The extractor must take its own member-by-member path and must never call
    an unfiltered extractall.
    """
    monkeypatch.delattr(tarfile, "data_filter", raising=False)

    def no_extractall(self, *args, **kwargs):
        raise AssertionError("unfiltered extractall must never run")

    monkeypatch.setattr(tarfile.TarFile, "extractall", no_extractall)


@pytest.mark.parametrize("legacy_fallback", [False, True])
def test_extract_build_context_allows_normal_tree_and_in_tree_links(tmp_path: Path, monkeypatch, legacy_fallback: bool):
    if legacy_fallback:
        _force_legacy_extractall(monkeypatch)
    entries = [
        _dir("./"),
        _dir("./app"),
        _dir("./app/bin"),
        _reg("./app/run.sh", b"#!/bin/sh\necho hi\n", mode=0o755),
        _reg("./app/data.txt", b"hello", mode=0o644),
        _sym("./app/latest.txt", "data.txt"),
        _lnk("./app/data_copy.txt", "./app/data.txt"),
    ]
    if not legacy_fallback:
        entries.append(_sym("./app/bin/run", "../run.sh"))
    tar_bytes = _make_tar(entries)
    work = tmp_path / "ctx"
    work.mkdir()
    sg._extract_build_context(tar_bytes, work)  # noqa: SLF001

    run_sh = work / "app" / "run.sh"
    assert run_sh.read_bytes() == b"#!/bin/sh\necho hi\n"
    assert stat.S_IMODE(run_sh.stat().st_mode) == 0o755
    latest = work / "app" / "latest.txt"
    assert latest.is_symlink()
    assert os.readlink(latest) == "data.txt"
    if not legacy_fallback:
        link = work / "app" / "bin" / "run"
        assert link.is_symlink()
        assert os.readlink(link) == "../run.sh"
    assert (work / "app" / "data_copy.txt").read_bytes() == b"hello"


@pytest.mark.parametrize(
    "entries",
    [
        [_sym("a", "."), _sym("Dockerfile", "a/../victim.txt")],
        [_sym("Dockerfile", "a/../victim.txt"), _sym("a", ".")],
        [_sym("a", "."), _sym("Dockerfile", "a/a/a/../../../victim.txt")],
        [_sym("a", "."), _reg("a/through_symlink.txt", b"pwn")],
    ],
)
def test_legacy_fallback_blocks_two_link_symlink_escape(tmp_path: Path, monkeypatch, entries):
    """Regression test for chained symlink escape (a -> '.', Dockerfile -> 'a/../victim.txt')."""
    _force_legacy_extractall(monkeypatch)
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    work = tmp_path / "ctx"
    work.mkdir()
    tar_bytes = _make_tar(entries)
    with pytest.raises(SandboxOpError) as err:
        sg._extract_build_context(tar_bytes, work)  # noqa: SLF001
    assert err.value.http_status == 400
    assert err.value.code == "invalid_build_context"
    assert victim.read_text(encoding="utf-8") == "untouched"


def test_build_image_cannot_overwrite_outside_via_two_link_tar(fake, provider, tmp_path: Path, monkeypatch):
    """End-to-end check on both data_filter and legacy fallback: host victim file is never overwritten."""
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    tar_bytes = _make_tar([_sym("a", "."), _sym("Dockerfile", "a/../victim.txt")])

    # Under data_filter (Python 3.11.4+/3.12), filter='data' rewrites the target inside work.
    work_std = tmp_path / "std"
    work_std.mkdir()
    sg._extract_build_context(tar_bytes, work_std)  # noqa: SLF001
    assert Path(os.path.realpath(work_std / "Dockerfile")).is_relative_to(work_std.resolve())
    (work_std / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    assert victim.read_text(encoding="utf-8") == "untouched"

    # Under legacy fallback, the archive is refused before extraction can write Dockerfile.
    _force_legacy_extractall(monkeypatch)
    monkeypatch.setattr(sg, "_fetch_context_tar", lambda url: tar_bytes)
    req = CreateSandboxRequest(
        build=BuildSpec(
            dockerfile="FROM alpine:3.20\n",
            context_tar_url="https://example.com/two-link.tar.gz",
        ),
        resources=RES,
    )
    with pytest.raises(SandboxOpError) as err:
        provider._build_image(req)  # noqa: SLF001
    assert err.value.http_status == 400
    assert err.value.code == "invalid_build_context"
    assert not fake.calls_of("build")
    assert victim.read_text(encoding="utf-8") == "untouched"


@pytest.mark.parametrize("legacy_fallback", [False, True])
@pytest.mark.parametrize(
    "entries",
    [
        [_reg("../escape.txt", b"pwn")],
        [_reg("a/../../escape.txt", b"pwn")],
        [_sym("escape", "../../etc/passwd")],
        [_sym("sub/escape", "../../etc/passwd")],
        [_sym("abs_escape", "/etc/passwd")],
        [_lnk("hard_escape", "../outside.txt")],
        [_lnk("abs_hard", "/etc/passwd")],
        [_fifo("pipe")],
    ],
)
def test_extract_build_context_rejects_traversal_escaping_links_and_special_nodes(
    tmp_path: Path, monkeypatch, legacy_fallback: bool, entries
):
    if legacy_fallback:
        _force_legacy_extractall(monkeypatch)
    tar_bytes = _make_tar(entries)
    work = tmp_path / "ctx"
    work.mkdir()
    with pytest.raises(SandboxOpError) as err:
        sg._extract_build_context(tar_bytes, work)  # noqa: SLF001
    assert err.value.http_status == 400
    assert err.value.code == "invalid_build_context"
    assert not (tmp_path / "escape.txt").exists()


def test_build_image_from_url_enforces_expanded_cap(fake, provider, monkeypatch):
    """_build_image (context_tar_url path) must enforce BUILD_CONTEXT_EXPANDED_CAP."""
    monkeypatch.setenv("CATHEDRAL_BUILD_CONTEXT_EXPANDED_CAP_BYTES", "100")
    bomb = _make_tar([_reg("big.bin", b"\0" * 200)])
    monkeypatch.setattr(sg, "_fetch_context_tar", lambda url: bomb)

    req = CreateSandboxRequest(
        build=BuildSpec(
            dockerfile="FROM alpine:3.20\nCOPY big.bin /big.bin\n",
            context_tar_url="https://example.com/context.tar.gz",
        ),
        resources=RES,
    )
    with pytest.raises(SandboxOpError) as err:
        provider._build_image(req)  # noqa: SLF001
    assert err.value.http_status == 400
    assert err.value.code == "invalid_build_context"
    assert "expands past 100 bytes" in str(err.value)
    assert not fake.calls_of("build")


@pytest.mark.parametrize("legacy_fallback", [False, True])
def test_build_image_from_url_blocks_tar_slip_even_without_filter_kwarg(fake, provider, monkeypatch, legacy_fallback):
    if legacy_fallback:
        _force_legacy_extractall(monkeypatch)
    evil = _make_tar([_reg("../outside.txt", b"owned")])
    monkeypatch.setattr(sg, "_fetch_context_tar", lambda url: evil)

    req = CreateSandboxRequest(
        build=BuildSpec(
            dockerfile="FROM alpine:3.20\n",
            context_tar_url="https://example.com/evil.tar.gz",
        ),
        resources=RES,
    )
    with pytest.raises(SandboxOpError) as err:
        provider._build_image(req)  # noqa: SLF001
    assert err.value.http_status == 400
    assert err.value.code == "invalid_build_context"
    assert not fake.calls_of("build")


def test_build_image_from_url_handles_corrupt_tar_as_400(fake, provider, monkeypatch):
    monkeypatch.setattr(sg, "_fetch_context_tar", lambda url: b"not-a-tarball")
    req = CreateSandboxRequest(
        build=BuildSpec(
            dockerfile="FROM alpine:3.20\n",
            context_tar_url="https://example.com/corrupt.tar.gz",
        ),
        resources=RES,
    )
    with pytest.raises(SandboxOpError) as err:
        provider._build_image(req)  # noqa: SLF001
    assert err.value.http_status == 400
    assert err.value.code == "invalid_build_context"
    assert not fake.calls_of("build")


@pytest.mark.parametrize("legacy_fallback", [False, True])
def test_absolute_member_names_land_inside_the_root_as_filter_data_does(tmp_path: Path, monkeypatch, legacy_fallback: bool):
    """filter="data" strips a leading slash; main accepted such tars, so must we."""
    if legacy_fallback:
        _force_legacy_extractall(monkeypatch)
    tar_bytes = _make_tar([_reg("/etc/app.conf", b"x=1")])
    work = tmp_path / "ctx"
    work.mkdir()
    sg._extract_build_context(tar_bytes, work)  # noqa: SLF001
    assert (work / "etc" / "app.conf").read_bytes() == b"x=1"


def test_expanded_cap_default_is_one_gib_with_unchanged_wording(monkeypatch):
    monkeypatch.delenv("CATHEDRAL_BUILD_CONTEXT_EXPANDED_CAP_BYTES", raising=False)
    assert sg._build_context_expanded_cap() == 1 << 30  # noqa: SLF001
    assert sg._expanded_cap_detail(1 << 30) == "build context expands past 1 GiB"  # noqa: SLF001
    for bad in ("", "abc", "0", "-5"):
        monkeypatch.setenv("CATHEDRAL_BUILD_CONTEXT_EXPANDED_CAP_BYTES", bad)
        assert sg._build_context_expanded_cap() == 1 << 30  # noqa: SLF001
    monkeypatch.setenv("CATHEDRAL_BUILD_CONTEXT_EXPANDED_CAP_BYTES", str(4 << 30))
    assert sg._build_context_expanded_cap() == 4 << 30  # noqa: SLF001


@pytest.mark.parametrize("legacy_fallback", [False, True])
def test_dockerfile_symlink_in_context_behaves_as_before(tmp_path: Path, monkeypatch, legacy_fallback: bool):
    """An in-tree Dockerfile symlink extracts as a link, exactly as filter="data" did on main."""
    if legacy_fallback:
        _force_legacy_extractall(monkeypatch)
    tar_bytes = _make_tar([_reg("keep.txt", b"original"), _sym("Dockerfile", "keep.txt")])
    work = tmp_path / "ctx"
    work.mkdir()
    sg._extract_build_context(tar_bytes, work)  # noqa: SLF001
    assert (work / "Dockerfile").is_symlink()
    assert os.readlink(work / "Dockerfile") == "keep.txt"
