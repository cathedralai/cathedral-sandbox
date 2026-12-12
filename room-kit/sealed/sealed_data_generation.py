#!/usr/bin/env python3
"""Rollback check for the sealed data volume (SEC-05 A5/F7, docs/SEALED_DISK_INTEGRITY.md).

Runs INSIDE the sealed guest, from sealed-data.sh, only when the measured room.env
sets ROOM_DATA_ROLLBACK=1 (which needs ROOM_DISK_INTEGRITY=data or all).

The data volume is LUKS2 with hmac-sha256 integrity: a block the host changes fails
its read. But a tag only proves a block was written with this key at this sector,
not that it is the latest write: the host can put back an older copy of a block,
of the LUKS2 header, or of the whole backing file. This tool keeps a generation
number in two places the host can roll back separately:

  volume  <mnt>/.cathedral/generation: inside the encrypted, integrity-checked
          volume. Next to it, <mnt>/.cathedral/generation.key: 32 random bytes
          made at the first boot. Both are under the volume key, so they move
          with the volume across a key handover (a successor build opens the
          same volume with its own key slot and reads the same files).
  header  a LUKS2 token (type cathedral-sealed-data-generation) on the host-held
          header: {"generation": N, "uuid": <LUKS UUID>, "mac": HMAC(key, ...)}.
          The host can edit or replay the token, but cannot make a valid MAC
          for a number it never saw.

At each boot (volume open and mounted, before the room kit starts):
  check   reads both. Accepts header == volume, or header == volume + 1 (a
          power cut after the header write and before the volume write). Anything
          else is a rollback: a stale header over a newer volume, or a stale
          volume (blocks or the whole backing file put back) under a newer header.
          Exit 3 and a reason; sealed-data.sh closes the volume as tampered.
          On success prints {"generation": N+1, "token": <new token JSON>}.
  commit  writes the volume record N+1 (temp file, fsync, rename, fsync dir).

Order in sealed-data.sh: check, token import (header = N+1), commit (volume = N+1).
A crash between the two leaves header == volume + 1, which check accepts.

What this does NOT catch alone: the host putting back the WHOLE backing file
(header and data together, from the same earlier time). Both copies then agree
on an old number. That needs a witness outside the host: the generation is
published in /run/sealed-data.status and room health, so a verifier that saw a
higher number before can refuse; and a floor (--floor) delivered over an
attested channel makes the guest refuse it at boot. The floor channel is a
follow-up (see the PR); without it this check is partial-rollback detection.

Exit codes: 0 ok, 3 rollback or tamper (fail closed), 2 usage or I/O error.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

TOKEN_TYPE = "cathedral-sealed-data-generation"
SCHEMA = "cathedral_data_generation_v1"
MAX_GEN = 2**53  # JSON-safe; a counter that reaches it is a forged one
REC_DIR = ".cathedral"
REC = "generation"
KEY = "generation.key"


class Rollback(Exception):
    """The volume or the header is not the latest: fail closed."""


def _mac(key: bytes, uuid: str, gen: int) -> str:
    msg = f"{SCHEMA}|{uuid}|{gen}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def _gen(v) -> int:
    if type(v) is not int or v < 1 or v >= MAX_GEN:
        raise Rollback("generation is not a positive integer")
    return v


def _fsync_dir(d: Path) -> None:
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    _fsync_dir(path.parent)


def _read_small(path: Path, limit: int = 4096) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise Rollback(f"{path.name} is too large")
    return data


def _rec_dir(mnt: Path, create: bool) -> Path:
    d = mnt / REC_DIR
    if create and not d.exists():
        os.mkdir(d, 0o700)
        _fsync_dir(mnt)
    if d.is_symlink() or (d.exists() and not d.is_dir()):
        raise Rollback(f"{d} is not a directory")
    return d


def load_key(mnt: Path, created: bool) -> bytes:
    d = _rec_dir(mnt, create=created)
    raw = _read_small(d / KEY) if d.exists() else None
    if raw is None:
        if not created:
            raise Rollback("no generation key on a volume that must have one")
        raw = os.urandom(32)
        _write_atomic(d / KEY, raw)
    if len(raw) != 32:
        raise Rollback("the generation key is not 32 bytes")
    return raw


def volume_gen(mnt: Path) -> int | None:
    raw = _read_small(mnt / REC_DIR / REC)
    if raw is None:
        return None
    try:
        doc = json.loads(raw)
    except ValueError as e:
        raise Rollback("the volume generation record is not JSON") from e
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise Rollback("the volume generation record has another schema")
    return _gen(doc.get("generation"))


def header_gen(token_text: str, key: bytes, uuid: str) -> int | None:
    if not token_text.strip():
        return None
    try:
        tok = json.loads(token_text)
    except ValueError as e:
        raise Rollback("the header generation token is not JSON") from e
    if not isinstance(tok, dict) or tok.get("type") != TOKEN_TYPE or tok.get("schema") != SCHEMA:
        raise Rollback("the header generation token has another type")
    if tok.get("uuid") != uuid:
        raise Rollback("the header generation token names another volume")
    gen = _gen(tok.get("generation"))
    mac = tok.get("mac")
    if not isinstance(mac, str) or not hmac.compare_digest(mac, _mac(key, uuid, gen)):
        raise Rollback("the header generation token MAC does not verify")
    return gen


def token_for(key: bytes, uuid: str, gen: int) -> dict:
    return {"type": TOKEN_TYPE, "keyslots": [], "schema": SCHEMA, "uuid": uuid,
            "generation": gen, "mac": _mac(key, uuid, gen)}


def check(mnt: Path, token_text: str, uuid: str, created: bool, floor: int | None) -> dict:
    if not uuid or len(uuid) > 64:
        raise Rollback("no LUKS UUID")
    key = load_key(mnt, created)
    vol = volume_gen(mnt)
    hdr = header_gen(token_text, key, uuid)
    if vol is None and hdr is None:
        if not created:
            raise Rollback("no generation record on a volume that must have one (stripped or rolled back to before its first boot)")
        cur = 0
    elif vol is None:
        # A power cut in the first boot after the token import and before the volume write.
        if hdr != 1:
            raise Rollback(f"the volume has no generation record but the header says {hdr}")
        cur = hdr
    elif hdr is None:
        raise Rollback(f"the header has no generation token but the volume says {vol} (header put back or stripped)")
    elif hdr == vol or hdr == vol + 1:
        cur = hdr
    elif hdr < vol:
        raise Rollback(f"stale header: header generation {hdr} is older than the volume's {vol}")
    else:
        raise Rollback(f"stale volume: volume generation {vol} is older than the header's {hdr}")
    if floor is not None and cur < floor:
        raise Rollback(f"stale volume and header: generation {cur} is below the attested floor {floor}")
    new = cur + 1
    _gen(new)
    return {"generation": new, "token": token_for(key, uuid, new)}


def commit(mnt: Path, gen: int) -> None:
    d = _rec_dir(mnt, create=False)
    _write_atomic(d / REC, json.dumps({"schema": SCHEMA, "generation": _gen(gen)}, sort_keys=True).encode())


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--mnt", required=True, type=Path)
    c.add_argument("--uuid", required=True)
    c.add_argument("--token-file", type=Path, help="the exported generation token; missing or empty: none")
    c.add_argument("--created", action="store_true", help="this boot formatted the volume")
    c.add_argument("--floor", type=int, help="the lowest generation an attested witness allows")
    m = sub.add_parser("commit")
    m.add_argument("--mnt", required=True, type=Path)
    m.add_argument("--generation", required=True, type=int)
    a = p.parse_args(argv)
    try:
        if a.cmd == "check":
            text = ""
            if a.token_file is not None and a.token_file.exists():
                text = a.token_file.read_text()[:8192]
            print(json.dumps(check(a.mnt, text, a.uuid, a.created, a.floor), sort_keys=True))
        else:
            commit(a.mnt, a.generation)
    except Rollback as e:
        print(f"rollback: {e}", file=sys.stderr)
        return 3
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
