"""Security tests for TOCTOU symlink-escape prevention in write_tar and read_tar (F-16)."""

from __future__ import annotations

import gzip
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


def _tar_with(build) -> bytes:  # noqa: ANN001 - build(tf) adds members
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        build(tf)
    return buf.getvalue()


def test_write_tar_refuses_existing_symlink_target_dir(tmp_path: Path) -> None:
    outside_dir = tmp_path / "host-outside"
    outside_dir.mkdir()
    provider = InMemorySandboxProvider()
    try:
        sid = _create_box(provider)
        work = provider._sandboxes[sid].root / "work"  # noqa: SLF001
        work.mkdir(exist_ok=True)
        os.symlink(str(outside_dir), work / "linked_dir")
        with pytest.raises(SandboxOpError) as exc:
            provider.write_tar(sid, "/work/linked_dir", _make_tar([("pwn.txt", b"owned", None)]))
        assert exc.value.code == "path_escape"
        assert not (outside_dir / "pwn.txt").exists()
    finally:
        provider.close()


def test_write_tar_replaces_leaf_symlink_and_never_writes_through_it(tmp_path: Path) -> None:
    outside_file = tmp_path / "secret.txt"
    outside_file.write_bytes(b"original")
    provider = InMemorySandboxProvider()
    try:
        sid = _create_box(provider)
        work = provider._sandboxes[sid].root / "work"  # noqa: SLF001
        work.mkdir(exist_ok=True)
        os.symlink(str(outside_file), work / "secret.txt")
        provider.write_tar(sid, "/work", _make_tar([("secret.txt", b"overwritten", None)]))
        assert outside_file.read_bytes() == b"original"
        assert not (work / "secret.txt").is_symlink()
        assert (work / "secret.txt").read_bytes() == b"overwritten"
    finally:
        provider.close()


def test_write_tar_refuses_writing_through_a_symlink_parent(tmp_path: Path) -> None:
    outside_dir = tmp_path / "host-outside"
    outside_dir.mkdir()
    provider = InMemorySandboxProvider()
    try:
        sid = _create_box(provider)
        # A link made earlier in the same tar, inside and outside the room.
        for link in ("real", str(outside_dir)):
            blob = _make_tar([("real", None, None), ("alias", None, link), ("alias/payload.txt", b"boom", None)])
            with pytest.raises(SandboxOpError) as exc:
                provider.write_tar(sid, f"/work/n{len(link)}", blob)
            assert exc.value.code == "path_escape"
        assert not (outside_dir / "payload.txt").exists()
    finally:
        provider.close()


def test_write_tar_refuses_escaping_member_names_and_hard_links() -> None:
    provider = InMemorySandboxProvider()
    try:
        sid = _create_box(provider)

        def hard(target: str):  # noqa: ANN202
            def build(tf: tarfile.TarFile) -> None:
                info = tarfile.TarInfo("h")
                info.type = tarfile.LNKTYPE
                info.linkname = target
                tf.addfile(info)
            return build

        def fifo(tf: tarfile.TarFile) -> None:
            info = tarfile.TarInfo("p")
            info.type = tarfile.FIFOTYPE
            tf.addfile(info)

        for bad_blob in (
            _make_tar([("../escape.txt", b"x", None)]),
            _make_tar([("/abs.txt", b"x", None)]),
            _tar_with(hard("/etc/passwd")),
            _tar_with(hard("../../etc/passwd")),
            _tar_with(fifo),
        ):
            with pytest.raises(SandboxOpError) as exc:
                provider.write_tar(sid, "/work", bad_blob)
            assert exc.value.code == "unsafe_tar"
    finally:
        provider.close()


def _python_venv_and_node_project(work: Path) -> None:
    (work / "proj/.venv/bin").mkdir(parents=True)
    (work / "proj/.venv/lib").mkdir()
    os.symlink("/usr/bin/python3", work / "proj/.venv/bin/python")  # absolute: every venv has one
    os.symlink("python", work / "proj/.venv/bin/python3")
    os.symlink("lib", work / "proj/.venv/lib64")
    (work / "proj/node_modules/.bin").mkdir(parents=True)
    (work / "proj/node_modules/tool").mkdir()
    (work / "proj/node_modules/tool/cli.js").write_bytes(b"#!/usr/bin/env node\n")
    os.chmod(work / "proj/node_modules/tool/cli.js", 0o755)
    os.symlink("../tool/cli.js", work / "proj/node_modules/.bin/tool")
    os.symlink("../../outside-but-dangling", work / "proj/up")  # only text: never followed
    (work / "proj/app.py").write_bytes(b"print(1)\n")
    os.chmod(work / "proj/app.py", 0o640)


def test_venv_and_node_project_round_trip_keeps_symlinks_as_symlinks() -> None:
    """docs/CONFORMANCE.md files.tar: tar in and out keeps modes and symlinks."""
    provider = InMemorySandboxProvider()
    try:
        src = _create_box(provider)
        swork = provider._sandboxes[src].root / "work"  # noqa: SLF001
        swork.mkdir(exist_ok=True)
        _python_venv_and_node_project(swork)
        blob = provider.read_tar(src, TarGet(path="/work"))
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
            links = {m.name: m.linkname for m in tf.getmembers() if m.issym()}
        assert links["proj/.venv/bin/python"] == "/usr/bin/python3"
        assert links["proj/up"] == "../../outside-but-dangling"

        dst = _create_box(provider)
        provider.write_tar(dst, "/work/copy", blob)
        dwork = provider._sandboxes[dst].root / "work/copy"  # noqa: SLF001
        for rel in ("proj/.venv/bin/python", "proj/.venv/bin/python3", "proj/.venv/lib64", "proj/node_modules/.bin/tool", "proj/up"):
            assert (dwork / rel).is_symlink(), rel
            assert os.readlink(dwork / rel) == os.readlink(swork / rel), rel
        assert (dwork / "proj/node_modules/tool/cli.js").stat().st_mode & 0o777 == 0o755
        assert (dwork / "proj/app.py").stat().st_mode & 0o777 == 0o640
        assert (dwork / "proj/app.py").read_bytes() == b"print(1)\n"
    finally:
        provider.close()


def test_write_tar_keeps_hard_links_strips_setuid_and_opens_read_only_dirs() -> None:
    provider = InMemorySandboxProvider()
    try:
        sid = _create_box(provider)

        def build(tf: tarfile.TarFile) -> None:
            d = tarfile.TarInfo("ro")
            d.type = tarfile.DIRTYPE
            d.mode = 0o555
            tf.addfile(d)
            f = tarfile.TarInfo("ro/f")
            f.size, f.mode, f.mtime = 1, 0o4777, 1000
            tf.addfile(f, io.BytesIO(b"x"))
            h = tarfile.TarInfo("ro/h")
            h.type = tarfile.LNKTYPE
            h.linkname = "ro/f"
            tf.addfile(h)

        provider.write_tar(sid, "/work", _tar_with(build))
        work = provider._sandboxes[sid].root / "work"  # noqa: SLF001
        st = (work / "ro/f").stat()
        assert st.st_mode & 0o7777 == 0o755
        assert int(st.st_mtime) == 1000
        assert st.st_nlink == 2 and (work / "ro/h").stat().st_ino == st.st_ino
    finally:
        provider.close()


def test_write_tar_refuses_a_pipe_at_a_file_name_without_hanging() -> None:
    provider = InMemorySandboxProvider()
    try:
        sid = _create_box(provider)
        work = provider._sandboxes[sid].root / "work"  # noqa: SLF001
        work.mkdir(exist_ok=True)
        os.mkfifo(work / "p")
        with pytest.raises(SandboxOpError) as exc:
            provider.write_tar(sid, "/work", _make_tar([("p", b"x", None)]))
        assert exc.value.code == "path_escape"
    finally:
        provider.close()


def test_read_tar_refuses_symlink_source_and_404s_a_file(tmp_path: Path) -> None:
    provider = InMemorySandboxProvider()
    try:
        sid = _create_box(provider)
        work = provider._sandboxes[sid].root / "work"  # noqa: SLF001
        work.mkdir(exist_ok=True)
        (work / "real").mkdir()
        os.symlink("real", work / "symdir")
        with pytest.raises(SandboxOpError) as exc:
            provider.read_tar(sid, TarGet(path="/work/symdir"))
        assert exc.value.code == "path_escape"
        (work / "plain.txt").write_bytes(b"x")
        for missing in ("/work/plain.txt", "/work/nope"):
            with pytest.raises(SandboxOpError) as exc:
                provider.read_tar(sid, TarGet(path=missing))
            assert (exc.value.code, exc.value.http_status) == ("dir_not_found", 404)
    finally:
        provider.close()


def _swap_after_check(provider: InMemorySandboxProvider, monkeypatch: pytest.MonkeyPatch, rel: str, outside: Path) -> None:
    """The room's race: the path passes the check, then becomes a link to a host dir."""
    real_host = provider._host  # noqa: SLF001

    def racing_host(sandbox, path):  # noqa: ANN001, ANN202
        result = real_host(sandbox, path)
        if path.rstrip("/").endswith(rel):
            target = sandbox.root / path.lstrip("/")
            if target.is_dir() and not target.is_symlink():
                target.rename(target.with_name(target.name + ".old"))
            os.symlink(str(outside), target)
        return result

    monkeypatch.setattr(provider, "_host", racing_host)


def test_write_tar_swap_between_check_and_extract_stays_in_room(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Positive control: on main's write_tar this writes pwn.txt into the host dir."""
    outside = tmp_path / "host-dir"
    outside.mkdir()
    provider = InMemorySandboxProvider()
    try:
        sid = _create_box(provider)
        (provider._sandboxes[sid].root / "work").mkdir(exist_ok=True)  # noqa: SLF001
        _swap_after_check(provider, monkeypatch, "/work/dst", outside)
        with pytest.raises(SandboxOpError) as exc:
            provider.write_tar(sid, "/work/dst", _make_tar([("pwn.txt", b"owned", None)]))
        assert exc.value.code == "path_escape"
        assert not (outside / "pwn.txt").exists()
    finally:
        provider.close()


def test_read_tar_swap_between_check_and_archive_reads_no_host_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Positive control: on main's read_tar this returns the host's key file."""
    outside = tmp_path / "host-dir"
    outside.mkdir()
    (outside / "hotel.key").write_bytes(b"host-secret")
    provider = InMemorySandboxProvider()
    try:
        sid = _create_box(provider)
        (provider._sandboxes[sid].root / "work/src").mkdir(parents=True)  # noqa: SLF001
        _swap_after_check(provider, monkeypatch, "/work/src", outside)
        try:
            blob = provider.read_tar(sid, TarGet(path="/work/src"))
        except SandboxOpError as exc:
            assert exc.code == "path_escape"
            return
        assert b"host-secret" not in gzip.decompress(blob)
    finally:
        provider.close()
