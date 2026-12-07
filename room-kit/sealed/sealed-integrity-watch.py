#!/usr/bin/env python3
"""Tamper alarm for the sealed guest's disks (AB#1176, docs/SEALED_DISK_INTEGRITY.md).

With ROOM_DISK_INTEGRITY=data or all, the data volume (and, with all, the scratch)
is LUKS2 with hmac-sha256 integrity. A block the host changed fails its read
with an I/O error, and dm-crypt logs "INTEGRITY AEAD ERROR, sector N" to the
kernel log. This reads the kernel log (/dev/kmsg, from the start of the ring),
and for every such line:

- prints "[sealed-integrity] ALERT ..." (journal and serial console), and
- rewrites /run/sealed-integrity.status (JSON, 0644), which room_health.py
  shows as disk_integrity, so the broker and the operator see it without the
  serial log.

dm-crypt rate-limits these lines, so the counts are a lower bound. Runs as
root (sealed-integrity-watch.service, only in a build with the setting on).
Usage: sealed-integrity-watch.py [--once]  (--once: read what is in the ring and exit)
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path

KMSG = os.environ.get("SEALED_INTEGRITY_KMSG", "/dev/kmsg")
STATUS = Path(os.environ.get("SEALED_INTEGRITY_STATUS", "/run/sealed-integrity.status"))
SYS_BLOCK = Path(os.environ.get("SEALED_INTEGRITY_SYS_BLOCK", "/sys/block"))
ROOM_ENV = Path(os.environ.get("SEALED_INTEGRITY_ROOM_ENV", "/opt/room-kit/room.env"))
# dm-crypt (AEAD tag mismatch) and dm-integrity (its own hash, in case a later build uses one).
PATTERNS = (
    re.compile(r"device-mapper: crypt: (?P<dm>dm-\d+): INTEGRITY AEAD ERROR, sector (?P<sector>\d+)"),
    re.compile(r"device-mapper: integrity: (?P<dm>dm-\d+): Checksum failed at sector 0x(?P<hex>[0-9a-f]+)"),
)


def mode() -> str:
    try:
        for line in ROOM_ENV.read_text().splitlines():
            if line.startswith("ROOM_DISK_INTEGRITY="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return "off"


def dm_name(dm: str) -> str:
    """The volume a dm-N belongs to. dm-crypt names the device under it in its AEAD
    error (the dm-integrity layer, <volume>_dif), so that suffix is dropped."""
    try:
        name = (SYS_BLOCK / dm / "dm" / "name").read_text().strip() or dm
    except OSError:
        return dm
    return name[:-len("_dif")] if name.endswith("_dif") else name


def parse(line: str) -> tuple[str, int] | None:
    """(dm-N, sector) for a tamper line of the kernel log, else None."""
    msg = line.split(";", 1)[1] if ";" in line else line  # /dev/kmsg: "prio,seq,usec,flags;message"
    for pat in PATTERNS:
        m = pat.search(msg)
        if m:
            g = m.groupdict()
            return g["dm"], int(g["sector"]) if "sector" in g else int(g["hex"], 16)
    return None


class Watch:
    def __init__(self) -> None:
        self.doc = {"mode": mode(), "alerts": 0, "devices": {}, "since": _now(), "note":
                    "a block on this disk failed its integrity check: the host changed disk bytes; "
                    "its reads return I/O errors (counts are a lower bound: the kernel rate-limits)"}
        self.write()

    def write(self) -> None:
        tmp = STATUS.with_name(STATUS.name + ".tmp")
        tmp.write_text(json.dumps(self.doc, sort_keys=True) + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, STATUS)

    def feed(self, line: str) -> bool:
        hit = parse(line)
        if hit is None:
            return False
        dm, sector = hit
        name = dm_name(dm)
        dev = self.doc["devices"].setdefault(name, {"errors": 0, "first_sector": sector})
        dev["errors"] += 1
        dev["last_sector"] = sector
        dev["last_at"] = _now()
        self.doc["alerts"] += 1
        self.write()
        print(f"[sealed-integrity] ALERT tampered: {name} ({dm}) sector {sector} failed its integrity check; "
              f"the host changed disk bytes; the read returned an I/O error ({dev['errors']} on {name} so far)", flush=True)
        return True


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def main(argv: list[str]) -> int:
    once = "--once" in argv[1:]
    w = Watch()
    print(f"[sealed-integrity] watching the kernel log for integrity errors (mode {w.doc['mode']})", flush=True)
    fd = os.open(KMSG, os.O_RDONLY | (os.O_NONBLOCK if once else 0))
    buf = b""
    try:
        while True:
            try:
                rec = os.read(fd, 8192)  # /dev/kmsg: one record per read
            except BlockingIOError:
                return 0  # --once: the ring is read
            except BrokenPipeError:
                continue  # EPIPE: records were overwritten before we read them; go on
            if not rec:
                if once:
                    return 0
                time.sleep(1)  # a plain file in the tests: follow it
                continue
            buf += rec
            *lines, buf = buf.split(b"\n")  # a record ends with a newline; keep a partial one
            for line in lines:
                w.feed(line.decode("utf-8", "replace"))
    finally:
        os.close(fd)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
