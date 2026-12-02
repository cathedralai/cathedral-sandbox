#!/usr/bin/python3
"""Fill a .deb cache directory for one packages.lock without the snapshot archive's pool.

  prefill_apt_cache.py LOCK DIR --snapshot-url URL --suite NAME --arch ARCH

For every lock entry whose .deb is not in DIR, download it from the first source that gives
bytes with the lock's sha256: the Ubuntu pool on public mirrors (the pool path comes from the
snapshot's Packages index, which is small), then Launchpad's file store (which needs only the
file name). A file is written to DIR only after its sha256 equals the lock's, so a mirror
cannot supply other bytes; build-bundle.sh prunes DIR against the same lock again before use,
and the build must still end on exactly that lock, whose sha256 column is the signed index's.
Best effort: an entry no source has is reported and left to apt (the snapshot). Stdlib only.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import lzma
import os
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

MIRRORS = [
    "http://archive.ubuntu.com/ubuntu/",
    "http://security.ubuntu.com/ubuntu/",
    "https://mirrors.edge.kernel.org/ubuntu/",
    "https://mirror.math.princeton.edu/pub/ubuntu/",
]
LAUNCHPAD = "https://launchpad.net/ubuntu/+archive/primary/+files/"
TIMEOUT = 20
TRIES_PER_SOURCE = 2
MAX_DEB = 400 * 1024 * 1024


def get(url: str, timeout: int = TIMEOUT, limit: int = MAX_DEB) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "vm-bundle-prefill"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise ValueError("too large")
    return data


def get_retry(url: str, minutes: float = 0.0) -> bytes:
    """GET with backoff (2 s, doubling to 60 s) until `minutes` have passed."""
    deadline = time.monotonic() + minutes * 60
    delay = 2
    while True:
        try:
            return get(url, limit=64 * 1024 * 1024)
        except (urllib.error.URLError, OSError, ValueError) as err:
            if time.monotonic() + delay > deadline:
                raise
            print(f"prefill: {url}: {err}; again in {delay} s", file=sys.stderr)
            time.sleep(delay)
            delay = min(delay * 2, 60)


def archive_name(name: str, version: str, arch: str) -> str:
    """The file name apt gives a cached archive (':' of an epoch is %3a)."""
    return f"{name}_{version.replace(':', '%3a')}_{arch}.deb"


def pool_name(name: str, version: str, arch: str) -> str:
    """The file name in the pool and on Launchpad (no epoch)."""
    return f"{name}_{version.split(':', 1)[-1]}_{arch}.deb"


def parse_packages(text: str):
    for block in text.split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if line and line[0] not in " \t":
                k, _, v = line.partition(":")
                fields[k] = v.strip()
        if "Package" in fields and "Filename" in fields:
            yield fields


def pool_paths(snapshot_url: str, suite: str, arch: str, wanted: set, minutes: float) -> dict:
    """{(name, version, arch): pool path} for the wanted entries, from the snapshot's indexes."""
    found: dict = {}
    for pocket in (suite, f"{suite}-updates", f"{suite}-security"):
        for comp in ("main", "universe"):
            base = f"{snapshot_url.rstrip('/')}/dists/{pocket}/{comp}/binary-{arch}/Packages"
            try:
                try:
                    text = lzma.decompress(get_retry(base + ".xz", minutes)).decode()
                except urllib.error.HTTPError as err:
                    if err.code != 404:
                        raise
                    text = gzip.decompress(get_retry(base + ".gz", minutes)).decode()
            except (urllib.error.URLError, OSError, ValueError, lzma.LZMAError, EOFError) as err:
                print(f"prefill: no index {pocket}/{comp}: {err}", file=sys.stderr)
                continue
            for f in parse_packages(text):
                key = (f["Package"], f["Version"], f["Architecture"])
                if key in wanted:
                    found.setdefault(key, f["Filename"])
    return found


def fetch_one(entry, dest: Path, pool_path: str | None) -> str:
    name, version, arch, sha = entry
    urls = []
    if pool_path:
        urls += [m + pool_path for m in MIRRORS]
    urls.append(LAUNCHPAD + quote(pool_name(name, version, arch)))
    for url in urls:
        for _ in range(TRIES_PER_SOURCE):
            try:
                data = get(url)
            except (urllib.error.URLError, OSError, ValueError):
                continue
            if hashlib.sha256(data).hexdigest() != sha:
                break  # these bytes are not the lock's; another source, not the same one again
            tmp = dest.with_name(dest.name + ".part")
            tmp.write_bytes(data)
            os.replace(tmp, dest)
            return url.split("/")[2]
    return ""


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("lock", type=Path)
    ap.add_argument("cache", type=Path)
    ap.add_argument("--snapshot-url", required=True)
    ap.add_argument("--suite", required=True)
    ap.add_argument("--arch", required=True)
    ap.add_argument("--index-minutes", type=float, default=5.0)
    args = ap.parse_args(argv)
    entries = [tuple(line.split(" ")) for line in args.lock.read_text().splitlines() if line]
    args.cache.mkdir(parents=True, exist_ok=True)
    todo = []
    for name, version, arch, sha in entries:
        dest = args.cache / archive_name(name, version, arch)
        have = dest.is_file() and hashlib.sha256(dest.read_bytes()).hexdigest() == sha
        if not have:
            todo.append(((name, version, arch, sha), dest))
    print(f"prefill: {len(entries) - len(todo)} of {len(entries)} .debs already cached, {len(todo)} to fetch", file=sys.stderr)
    if not todo:
        return 0
    paths = pool_paths(args.snapshot_url, args.suite, args.arch, {e[:3] for e, _ in todo}, args.index_minutes)
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda t: fetch_one(t[0], t[1], paths.get(t[0][:3])), todo))
    by_host: dict = {}
    missing = []
    for (entry, _), host in zip(todo, results):
        if host:
            by_host[host] = by_host.get(host, 0) + 1
        else:
            missing.append(entry[:3])
    print(f"prefill: fetched {sum(by_host.values())} .debs: {by_host}", file=sys.stderr)
    for m in missing:
        print(f"prefill: no source had {' '.join(m)}; apt will take it from the snapshot", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
