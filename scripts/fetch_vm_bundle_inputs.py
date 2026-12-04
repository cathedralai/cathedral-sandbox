#!/usr/bin/env python3
"""Download the pinned inputs of the VM bundle build and check each sha256.

Writes one directory per group under --out (host/, ovmf/, go/, python/, guest/), with the files of
scripts/vm_bundle_build_inputs.json by their "group". A file whose bytes do not match its pin
is deleted and the run fails. Nothing is executed.

A VM copy of scripts/fetch_reference_build_inputs.py (#808); the two fold together later.
"""
import argparse
import hashlib
import http.client
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
SCHEMA = "cathedral.vm.bundle-build-inputs/v1"
GROUPS = ("host", "ovmf", "go", "python", "guest")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~%-]{0,200}")
HEX64 = re.compile(r"[0-9a-f]{64}")
LIMIT = 512 << 20
# Download attempts per file and the first wait; waits double (5, 10, 20, 40, 80 s).
ATTEMPTS = 6
BACKOFF_SECONDS = 5
AGENT = "cathedral-vm-bundle-build"
# Not OSError as a whole: a target that already exists must still fail at once.
TRANSIENT = (urllib.error.URLError, http.client.HTTPException, ssl.SSLError, TimeoutError, ConnectionError)


def plan():
    """Return {group: {name: (url, sha256)}} for every pinned input."""
    lock = json.loads((SCRIPTS / "vm_bundle_build_inputs.json").read_text())
    if lock.get("schema") != SCHEMA:
        raise ValueError("unknown VM bundle build input schema")
    result = {group: {} for group in GROUPS}
    for name, entry in lock["files"].items():
        if entry.get("group") not in GROUPS:
            raise ValueError(f"bad group for {name}")
        if not NAME.fullmatch(name) or not HEX64.fullmatch(entry.get("sha256", "")) \
                or not entry.get("url", "").startswith("https://"):
            raise ValueError(f"bad pin for {name}")
        result[entry["group"]][name] = (entry["url"], entry["sha256"])
    return result


POOL_MIRRORS = (
    "http://archive.ubuntu.com/ubuntu/",
    "http://mirrors.edge.kernel.org/ubuntu/",
    "http://mirror.math.princeton.edu/pub/ubuntu/",
)


def sources(url):
    """A snapshot pool URL, then the same pool path on public mirrors and Launchpad's file store.
    Whichever answers, fetch() accepts only bytes with the pinned sha256."""
    marker = "/pool/"
    if not url.startswith("https://snapshot.ubuntu.com/ubuntu/") or marker not in url:
        return url
    path = "pool/" + url.split(marker, 1)[1]
    return [url, *(m + path for m in POOL_MIRRORS),
            "https://launchpad.net/ubuntu/+archive/primary/+files/" + path.rsplit("/", 1)[1]]


def fetch(url, sha256, target):
    """Download one pinned file. url is one URL or a list tried in turn; the sha256 pin decides."""
    urls = (url,) if isinstance(url, str) else tuple(url)
    for attempt in range(ATTEMPTS):
        last = attempt == ATTEMPTS - 1
        request = urllib.request.Request(urls[attempt % len(urls)], headers={"User-Agent": AGENT})
        digest = hashlib.sha256()
        size = 0
        try:
            with urllib.request.urlopen(request, timeout=120) as response, target.open("xb") as out:
                while chunk := response.read(1 << 20):
                    size += len(chunk)
                    if size > LIMIT:
                        break
                    digest.update(chunk)
                    out.write(chunk)
        except TRANSIENT as error:
            # A busy or reset server is not a reason to fail the build: the pin below decides
            # what is accepted. A 4xx other than 408 or 429 will not change on a retry of one URL.
            target.unlink(missing_ok=True)
            code = getattr(error, "code", None)
            final = isinstance(code, int) and code < 500 and code not in (408, 429) and len(urls) == 1
            if last or final:
                raise
            why = str(error)
        else:
            if size <= LIMIT and digest.hexdigest() == sha256:
                return size
            if size > LIMIT:
                target.unlink()
                raise ValueError(f"{target.name}: larger than the {LIMIT} byte limit")
            # A busy server can answer 200 with an error page, so wrong bytes get the same retries.
            target.unlink()
            why = f"sha256 differs from its pin ({size} bytes received)"
            if last:
                raise ValueError(f"{target.name}: {why}")
        print(f"{target.name}: {why}; retry {attempt + 1} of {ATTEMPTS - 1}", file=sys.stderr)
        time.sleep(BACKOFF_SECONDS * 2 ** attempt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="new directory")
    parser.add_argument("--group", action="append", choices=GROUPS, required=True)
    parser.add_argument("--check", action="store_true", help="only resolve every pin; download nothing")
    args = parser.parse_args()
    pins = plan()
    groups = sorted(set(args.group))
    if args.check:
        print(json.dumps({group: sorted(pins[group]) for group in groups}, sort_keys=True))
        return 0
    if args.out is None:
        parser.error("--out is required")
    args.out.mkdir()
    fetched = {}
    for group in groups:
        directory = args.out / group
        directory.mkdir()
        for name, (url, sha256) in sorted(pins[group].items()):
            fetched[f"{group}/{name}"] = {"sha256": sha256, "bytes": fetch(sources(url), sha256, directory / name)}
    print(json.dumps(fetched, sort_keys=True, indent=1))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ValueError as error:
        sys.exit(f"fetch_vm_bundle_inputs: {error}")
