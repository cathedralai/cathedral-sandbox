"""Security tests for TOCTOU symlink-escape prevention in write_tar and read_tar (F-16)."""

from __future__ import annotations

import io
import os
import tarfile
from pathlib import Path

import pytest

from cathedral.sandbox_api import CreateSandboxRequest, FileGet, ImageSource, Resources, TarGet
from cathedral.sandbox_provider import InMemorySandboxProvider, SandboxOpError


def _make_tar(entries: list[tuple[str, bytes | None, str | None]]) -> bytes:
    """entries: (name, file_bytes_or_None, symlink_target_or_None)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data, link in entries:
            info = tarfile.TarInfo(name=name)
            if link is not None:
                info.type = tarfile.SYMTYPE
                info.linkname = link
                tf.addfile(info)
            elif data is None:
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            else:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _create_box(provider: InMemorySandboxProvider) -> str:
    doc = provider.create(
        CreateSandboxRequest(
            image=ImageSource(image="alpine:3.20"),
            resources=Resources(vcpu=1, memory_gib=2, disk_gib=5),
        ),
        api_key="k1",
        idempotency=None,
        body_digest="d",
    )
    return str(doc["id"])


def test_read_and_write_tar_positive_control_roundtrip() -> None:
    provider = InMemorySandboxProvider()
    try:
        src = _create_box(provider)
        provider.write_file(src, "/work/a/one.txt", b"hello-1", 0o640)
        provider.write_file(src, "/work/b/two.txt", b"hello-2", 0o640)
        blob = provider.read_tar(src, TarGet(path="/work", exclude=("b",)))
        dst = _create_box(provider)
        provider.write_tar(dst, "/work/imported", blob)
        assert provider.read_file(dst, FileGet(path="/work/imported/a/one.txt"))[0] == b"hello-1"
        with pytest.raises(SandboxOpError) as exc:
            provider.read_file(dst, FileGet(path="/work/imported/b/two.txt"))
        assert exc.value.http_status == 404
    finally:
        provider.close()


def test_write_tar_refuses_existing_symlink_target_and_leaf(tmp_path: Path) -> None:
    outside_dir = tmp_path / "host-outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.txt"
    outside_file.write_bytes(b"original")

    provider = InMemorySandboxProvider()
    try:
        sid = _create_box(provider)
        root = provider._sandboxes[sid].root  # noqa: SLF001
        work = root / "work"
        work.mkdir(exist_ok=True)

        # Case 1: target directory itself is a symlink to outside host dir.
        os.symlink(str(outside_dir), work / "linked_dir")
        blob = _make_tar([("pwn.txt", b"owned", None)])
        with pytest.raises(SandboxOpError) as exc1:
            provider.write_tar(sid, "/work/linked_dir", blob)
        assert exc1.value.code == "path_escape"
        assert not (outside_dir / "pwn.txt").exists()

        # Case 2: leaf file inside /work is a symlink to an outside file.
        os.symlink(str(outside_file), work / "secret.txt")
        blob2 = _make_tar([("secret.txt", b"overwritten", None)])
        with pytest.raises(SandboxOpError) as exc2:
            provider.write_tar(sid, "/work", blob2)
        assert exc2.value.code == "path_escape"
        assert outside_file.read_bytes() == b"original"

        # Case 3: tarball creates an in-archive symlink then writes through it.
        blob3 = _make_tar([
            ("real", None, None),
            ("alias", None, "real"),
            ("alias/payload.txt", b"boom", None),
        ])
        with pytest.raises(SandboxOpError) as exc3:
            provider.write_tar(sid, "/work/nested", blob3)
        assert exc3.value.code == "path_escape"
    finally:
        provider.close()


def test_write_tar_refuses_escaping_tar_members() -> None:
    provider = InMemorySandboxProvider()
    try:
        sid = _create_box(provider)
        for bad_blob in (
            _make_tar([("../escape.txt", b"x", None)]),
            _make_tar([("badlink", None, "/etc/passwd")]),
            _make_tar([("badrel", None, "../../etc/passwd")]),
        ):
            with pytest.raises(SandboxOpError) as exc:
                provider.write_tar(sid, "/work", bad_blob)
            assert exc.value.code == "unsafe_tar"
    finally:
        provider.close()


def test_read_tar_refuses_symlink_source_and_escaping_child_symlink(tmp_path: Path) -> None:
    outside = tmp_path / "host-secret.txt"
    outside.write_bytes(b"top-secret")

    provider = InMemorySandboxProvider()
    try:
        sid = _create_box(provider)
        root = provider._sandboxes[sid].root  # noqa: SLF001
        work = root / "work"
        work.mkdir(exist_ok=True)

        # Escaping symlink inside /work must be refused rather than read or leaked.
        os.symlink(str(outside), work / "leak")
        with pytest.raises(SandboxOpError) as exc1:
            provider.read_tar(sid, TarGet(path="/work"))
        assert exc1.value.code == "path_escape"

        # Symlink as source directory must be refused.
        os.unlink(work / "leak")
        real_dir = work / "real"
        real_dir.mkdir()
        os.symlink("real", work / "symdir")
        with pytest.raises(SandboxOpError) as exc2:
            provider.read_tar(sid, TarGet(path="/work/symdir"))
        assert exc2.value.code == "path_escape"
    finally:
        provider.close()
