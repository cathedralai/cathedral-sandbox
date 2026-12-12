#!/usr/bin/env python3
"""Make a tree baked at a build path read as if it was made at its guest path.

build-guest.sh (SEALED_REPRO_BUILD=1) has uv install the Python runtime into
<rootfs>/opt/pool-room/python on the build host. uv writes that build path into the
runtime (the minor-version link cpython-3.12-... and _sysconfigdata*.py), so two builds
in two directories differ, and the guest image would name the build host's path.

    repro_relocate.py TREE BUILD_PREFIX GUEST_PREFIX

- an absolute link to BUILD_PREFIX/... becomes a relative link to the same file;
- a text file that holds BUILD_PREFIX gets GUEST_PREFIX in its place;
- any other absolute link out of TREE, or a binary file that holds BUILD_PREFIX, stops
  the build (exit 1): the image would depend on the build host.
"""
from __future__ import annotations

import os
import sys


def relocate(tree: str, build_prefix: str, guest_prefix: str) -> list[str]:
    """Rewrite TREE in place; return the problems that stop the build."""
    build_prefix = build_prefix.rstrip("/")
    old, new = build_prefix.encode(), guest_prefix.rstrip("/").encode()
    problems: list[str] = []
    for top, dirs, files in os.walk(tree):
        dirs.sort()
        for name in sorted(dirs + files):
            path = os.path.join(top, name)
            if os.path.islink(path):
                target = os.readlink(path)
                if not target.startswith("/"):
                    continue
                if target == build_prefix or target.startswith(build_prefix + "/"):
                    os.unlink(path)
                    os.symlink(os.path.relpath(target, os.path.dirname(path)), path)
                else:
                    problems.append(f"absolute link out of the image: {path} -> {target}")
            elif name in files and os.path.isfile(path):
                with open(path, "rb") as f:
                    data = f.read()
                if old not in data:
                    continue
                if b"\0" in data:
                    problems.append(f"build path inside a binary file: {path}")
                    continue
                with open(path, "wb") as f:
                    f.write(data.replace(old, new))
    return problems


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__.strip().splitlines()[0], file=sys.stderr)
        print("usage: repro_relocate.py TREE BUILD_PREFIX GUEST_PREFIX", file=sys.stderr)
        return 2
    tree, build_prefix, guest_prefix = argv[1:]
    if not os.path.isabs(build_prefix) or not os.path.isabs(guest_prefix):
        print("repro_relocate.py: both prefixes must be absolute paths", file=sys.stderr)
        return 2
    problems = relocate(tree, build_prefix, guest_prefix)
    for p in problems:
        print(f"[sealed-build] {p}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
