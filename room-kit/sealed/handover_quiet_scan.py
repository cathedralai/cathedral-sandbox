"""Key handover 2C-2b task 5c: the process scan for `sealed-data-quiesce.sh check`, in one python3 process.

    python3 -I handover_quiet_scan.py <proc dir> <self pid> <mount point> [<mount point> ...]

Read only. Standard library only. For every process it looks at cwd, root, the open files (fd) and the mapped
files (maps), and says if one of them is on a mount point or below it ("under" = equal to the mount, or the
mount plus "/" and more; /srv/sealed-data-old is not under /srv/sealed-data).

Same rules as the bash scan of task 5a:
  - a process that is gone, or a zombie, is fine;
  - any other read error is "unreadable" (not quiet);
  - self and its children are skipped; its PARENTS count (the caller may be a child of the process that holds a file).

Output, one line each, on stdout: "pid <n> holds <cwd|root|fd|map>" or "pid <n> unreadable".
Never a path, a file name or a command line. Exit: 0 clean, 20 not clean, 2 bad use or the proc dir cannot be listed.
"""
from __future__ import annotations

import os
import sys

CLEAN, NOT_CLEAN, BAD_USE = 0, 20, 2


def _state(proc: str, pid: str) -> str | None:
    """The one letter state from <proc>/<pid>/stat, or None when it cannot be read."""
    try:
        with open(f"{proc}/{pid}/stat", "rb") as f:
            s = f.read(4096).decode("latin-1")
    except OSError:
        return None
    s = s.splitlines()[0] if s else ""
    if ") " in s:
        s = s.rpartition(") ")[2]
    parts = s.split()
    return parts[0] if parts else ""


def _ppid(proc: str, pid: str) -> int | None:
    try:
        with open(f"{proc}/{pid}/stat", "rb") as f:
            s = f.read(4096).decode("latin-1")
    except OSError:
        return None
    s = s.splitlines()[0] if s else ""
    s = s.rpartition(") ")[2] if ") " in s else s
    parts = s.split()
    if len(parts) < 2 or not parts[1].isdigit():
        return 0
    return int(parts[1])


def is_own(proc: str, pid: int, self_pid: int) -> bool:
    """True if pid is self or one of its children (walk the parent chain up, at most 64 steps)."""
    p, n = pid, 0
    while p > 1 and n < 64:
        if p == self_pid:
            return True
        pp = _ppid(proc, str(p))
        if pp is None:
            return False
        p = pp
        n += 1
    return False


def under(path: str, mounts: list[str]) -> bool:
    for m in mounts:
        if path == m or path.startswith(m + "/"):
            return True
    return False


def gone(proc: str, pid: str) -> bool:
    """The process is gone, or a zombie (a zombie has no cwd or root to read)."""
    if not os.path.exists(f"{proc}/{pid}"):
        return True
    st = _state(proc, pid)
    return st is None or st == "Z"


def scan_pid(proc: str, pid: str, mounts: list[str]) -> tuple[str, list[str]]:
    """Returns ("clean", []) , ("holds", kinds) or ("unreadable", [])."""
    held: list[str] = []
    base = f"{proc}/{pid}"
    for kind in ("cwd", "root"):
        try:
            t = os.readlink(f"{base}/{kind}")
        except OSError:
            return ("clean", []) if gone(proc, pid) else ("unreadable", [])
        if under(t, mounts):
            held.append(kind)
    fddir = f"{base}/fd"
    if os.path.isdir(fddir):
        try:
            names = os.listdir(fddir)
        except OSError:
            if gone(proc, pid):
                names = []
            else:
                return ("unreadable", [])
        for name in names:
            f = f"{fddir}/{name}"
            try:
                t = os.readlink(f)
            except OSError:
                # an fd closed during the read is fine; an entry that exists but is no link cannot be read
                if os.path.islink(f):
                    if not gone(proc, pid):
                        return ("unreadable", [])
                elif os.path.exists(f):
                    return ("unreadable", [])
                continue
            if under(t, mounts):
                held.append("fd")
                break
    else:
        return ("clean", []) if gone(proc, pid) else ("unreadable", [])
    maps = f"{base}/maps"
    if os.path.exists(maps):
        try:
            with open(maps, "rb") as fh:
                for raw in fh:
                    # fields: address perms offset dev inode path. The 6th field on is the path (it may hold spaces).
                    parts = raw.decode("utf-8", "surrogateescape").split(None, 5)
                    if len(parts) < 6:
                        continue
                    if under(parts[5].rstrip(" \t\r\n"), mounts):
                        held.append("map")
                        break
        except OSError:
            if not gone(proc, pid):
                return ("unreadable", [])
    elif not gone(proc, pid):
        return ("unreadable", [])
    return ("holds", held) if held else ("clean", [])


def main(argv: list[str]) -> int:
    if len(argv) < 4 or not argv[2].isdigit():
        print("usage: handover_quiet_scan.py <proc dir> <self pid> <mount point>...", file=sys.stderr)
        return BAD_USE
    proc, self_pid, mounts = argv[1], int(argv[2]), argv[3:]
    if not os.path.isdir(proc) or any(not m.startswith("/") for m in mounts):
        print("usage: handover_quiet_scan.py <proc dir> <self pid> <mount point>...", file=sys.stderr)
        return BAD_USE
    try:
        entries = os.listdir(proc)
    except OSError:
        print("cannot list the proc dir", file=sys.stderr)
        return BAD_USE
    bad = False
    for pid in sorted((e for e in entries if e.isdigit()), key=int):
        if int(pid) == self_pid or is_own(proc, int(pid), self_pid):
            continue
        try:
            verdict, kinds = scan_pid(proc, pid, mounts)
        except OSError:
            verdict, kinds = "unreadable", []
        if verdict == "holds":
            for k in kinds:
                print(f"pid {pid} holds {k}")
            bad = True
        elif verdict == "unreadable":
            print(f"pid {pid} unreadable")
            bad = True
    return NOT_CLEAN if bad else CLEAN


if __name__ == "__main__":
    sys.exit(main(sys.argv))
