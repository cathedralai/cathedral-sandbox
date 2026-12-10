#!/usr/bin/env python3
"""Daily renewal for the signed sealed hotel list via a cathedral-site PR.

Reuses ops/sealed-hotels-renew.sh --no-upload (which signs with
scripts/cathedral_sealed_hotels_publish.py and verifies with
room-kit/verify_sealed_hotels.py), then publishes the exact signed bytes the
way releases ship today in cathedralai/cathedral-site:

  - public/approved-measurements.signed.json        (updated)
  - public/approved-measurements/<digest>.json      (added)
  - public/approved-measurements.json               (verified unchanged)

as a fresh branch and non-draft pull request that a reviewer or auto-merge rule
can auto-pass when only the release number, validity timestamps, and signature
changed (no hotel, chip_id, measurement, or key_id change).

Subcommands:
  renew         Verify inventory matches last release, sign via
                ops/sealed-hotels-renew.sh --no-upload, push a branch to
                cathedral-site, and open a non-draft PR.
  check-served  Fetch the live served signed list and alarm to the Core
                Telegram chat if less than 6 hours remain (or if expired,
                unreadable, or invalid).
  verify-pr     Check whether a cathedral-site diff/commit is strictly a
                renewal-only change (safe for auto-pass/auto-merge).

Standard library only (cryptographic signing and verification delegate to
ops/sealed-hotels-renew.sh and room-kit/verify_sealed_hotels.py under $PYTHON).
Secrets are read from mode-600 files only, never passed in argv, and scrubbed
from all output and alerts.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import html
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

REPO_ROOT = Path(__file__).resolve().parents[1]

SCHEMA = "cathedral_sealed_hotels_v1"
PINS_SCHEMA = "cathedral_sealed_hotels_pins_v1"
UNSIGNED_SCHEMA = "cathedral_approved_measurements_v1"
MAX_ENVELOPE_BYTES = 64 * 1024
MAX_POLICY_AGE = timedelta(hours=24)

SIGNED_REL_PATH = "public/approved-measurements.signed.json"
ARCHIVE_REL_DIR = "public/approved-measurements"
UNSIGNED_REL_PATH = "public/approved-measurements.json"

DEFAULT_STATE = "/var/lib/cathedral-sealed-hotels/publisher-state.json"
DEFAULT_OUT_DIR = "/var/lib/cathedral-sealed-hotels/releases"
DEFAULT_ALARM_STATE = "/var/lib/cathedral-sealed-hotels/expiry-alarm-state.json"
DEFAULT_SERVED_URL = "https://cathedral.computer/approved-measurements.signed.json"
DEFAULT_TELEGRAM_API_BASE = "https://api.telegram.org"
DEFAULT_GH_REPO = "cathedralai/cathedral-site"
DEFAULT_SITE_REMOTE = "origin"
DEFAULT_SITE_BASE_BRANCH = "main"
DEFAULT_BRANCH_PREFIX = "data/hotel-list-"
DEFAULT_ALARM_THRESHOLD_HOURS = 6.0
DEFAULT_ALARM_REPEAT_SECONDS = 3600
DEFAULT_OPEN_PR_FRESH_HOURS = 18.0
DEFAULT_GIT_AUTHOR_NAME = "Cathedral Sealed Hotels Renewal"
DEFAULT_GIT_AUTHOR_EMAIL = "ops@cathedral.computer"

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_TIME_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_CHIP_ID_RE = re.compile(r"^[0-9a-f]{128}$")
_MEASUREMENT_RE = re.compile(r"^[0-9a-f]{96}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SAFE_TEXT_RE = re.compile(r"[^A-Za-z0-9_ .:,/()\-]")
_PR_URL_NUM_RE = re.compile(r"/pull/(\d+)$")


class RefusalError(RuntimeError):
    """Explicit pre-sign, verification, publish, or configuration refusal."""


def _log(message: str) -> None:
    print(f"sealed-hotels-daily-renew: {message}", file=sys.stderr)


def _scrub(text: str, secrets: tuple[str, ...]) -> str:
    cleaned = str(text)
    for secret in secrets:
        if secret:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def _safe_detail(text: str, secrets: tuple[str, ...] = (), limit: int = 160) -> str:
    scrubbed = _scrub(text, secrets)
    return _SAFE_TEXT_RE.sub("", scrubbed).strip()[:limit]


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise RefusalError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def _refuse_float(_value: str) -> Any:
    raise RefusalError("floating-point JSON is not canonical")


def _refuse_constant(_value: str) -> Any:
    raise RefusalError("non-finite JSON is not canonical")


def strict_json(data: bytes, *, limit: int = MAX_ENVELOPE_BYTES, what: str = "JSON") -> dict[str, Any]:
    if len(data) > limit:
        raise RefusalError(f"{what} exceeds {limit} bytes")
    try:
        parsed = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_float=_refuse_float,
            parse_constant=_refuse_constant,
        )
    except RefusalError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise RefusalError(f"{what} is not valid UTF-8 JSON") from exc
    if not isinstance(parsed, dict):
        raise RefusalError(f"{what} must be a JSON object")
    return parsed


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def parse_utc(value: Any, name: str) -> datetime:
    if not isinstance(value, str) or _TIME_RE.fullmatch(value) is None:
        raise RefusalError(f"{name} must be canonical UTC time YYYY-MM-DDTHH:MM:SSZ")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise RefusalError(f"{name} is not a valid UTC timestamp") from exc


def canonicalize_hotels(raw_hotels: Any, what: str) -> dict[str, dict[str, Any]]:
    """Validate and normalize a hotels map the same way build_unsigned() does."""
    if not isinstance(raw_hotels, dict) or not raw_hotels:
        raise RefusalError(f"{what} must have a non-empty hotels object")
    normalized: dict[str, dict[str, Any]] = {}
    for hotel_id, entry in sorted(raw_hotels.items()):
        if not isinstance(hotel_id, str) or _ID_RE.fullmatch(hotel_id) is None:
            raise RefusalError(f"{what}: malformed hotel ID {hotel_id!r}")
        if not isinstance(entry, dict) or frozenset(entry) != {"chip_id", "measurements"}:
            raise RefusalError(f"{what}: hotel {hotel_id!r} must have exactly chip_id and measurements")
        chip_id = entry["chip_id"]
        if not isinstance(chip_id, str) or _CHIP_ID_RE.fullmatch(chip_id) is None or chip_id == "0" * 128:
            raise RefusalError(f"{what}: hotel {hotel_id!r} has invalid chip_id")
        measurements = entry["measurements"]
        if not isinstance(measurements, list) or not measurements:
            raise RefusalError(f"{what}: hotel {hotel_id!r} measurements must be a non-empty list")
        for measurement in measurements:
            if not isinstance(measurement, str) or _MEASUREMENT_RE.fullmatch(measurement) is None:
                raise RefusalError(f"{what}: hotel {hotel_id!r} has invalid measurement")
        if len(set(measurements)) != len(measurements):
            raise RefusalError(f"{what}: hotel {hotel_id!r} lists a measurement twice")
        normalized[hotel_id] = {
            "chip_id": chip_id,
            "measurements": sorted(measurements),
        }
    return normalized


def describe_hotels_diff(
    expected: dict[str, dict[str, Any]], actual: dict[str, dict[str, Any]]
) -> str:
    """Return a concise human-readable diff between two canonical hotels maps."""
    reasons: list[str] = []
    expected_ids = set(expected)
    actual_ids = set(actual)
    added_hotels = sorted(actual_ids - expected_ids)
    removed_hotels = sorted(expected_ids - actual_ids)
    if added_hotels:
        reasons.append("added hotels: " + ", ".join(added_hotels))
    if removed_hotels:
        reasons.append("removed hotels: " + ", ".join(removed_hotels))
    for hotel_id in sorted(expected_ids & actual_ids):
        e_entry = expected[hotel_id]
        a_entry = actual[hotel_id]
        if e_entry["chip_id"] != a_entry["chip_id"]:
            reasons.append(f"{hotel_id}: chip_id changed")
        e_meas = set(e_entry["measurements"])
        a_meas = set(a_entry["measurements"])
        added_m = sorted(m[:8] for m in (a_meas - e_meas))
        removed_m = sorted(m[:8] for m in (e_meas - a_meas))
        if added_m or removed_m:
            parts: list[str] = []
            if added_m:
                parts.append("+" + ",".join(added_m))
            if removed_m:
                parts.append("-" + ",".join(removed_m))
            reasons.append(f"{hotel_id}: measurements {' '.join(parts)}")
    return "; ".join(reasons) or "hotels differ"


def check_unsigned_matches_signed(
    unsigned_bytes: bytes, signed_hotels: dict[str, dict[str, Any]]
) -> None:
    """Mirror cathedral-site/tests/ab382-signed-measurements.test.mjs."""
    try:
        unsigned = json.loads(unsigned_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RefusalError(f"{UNSIGNED_REL_PATH} is not valid JSON") from exc
    if not isinstance(unsigned, dict) or unsigned.get("schema") != UNSIGNED_SCHEMA:
        raise RefusalError(f"{UNSIGNED_REL_PATH} has wrong schema")
    rows = unsigned.get("measurements")
    if not isinstance(rows, list):
        raise RefusalError(f"{UNSIGNED_REL_PATH} measurements must be a list")
    for row in rows:
        if not isinstance(row, dict):
            raise RefusalError(f"{UNSIGNED_REL_PATH} contains a non-object measurement entry")
        hotel = row.get("hotel")
        measurement = row.get("measurement")
        if hotel not in signed_hotels:
            continue
        if measurement not in signed_hotels[hotel]["measurements"]:
            raise RefusalError(
                f"{UNSIGNED_REL_PATH} lists {hotel} {str(measurement)[:8]} missing from signed hotels"
            )


def read_secret_file(path_str: str, label: str) -> str:
    """Read a root/owner-only secret file (mode 600, regular non-symlink, non-empty)."""
    path = Path(path_str)
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise RefusalError(f"{label} file is missing or unreadable") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise RefusalError(f"{label} file must be a regular file, not a symlink")
    if info.st_mode & 0o077:
        mode = stat.S_IMODE(info.st_mode)
        raise RefusalError(f"{label} file must not be readable by group or others (mode {mode:o})")
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RefusalError(f"{label} file could not be read") from exc
    if not value:
        raise RefusalError(f"{label} file is empty")
    return value


def _python_bin(environ: dict[str, str]) -> str:
    return environ.get("PYTHON") or sys.executable or "python3"


def _repo_root(environ: dict[str, str]) -> Path:
    custom = environ.get("CATHEDRAL_SANDBOX_DIR", "").strip()
    return Path(custom).resolve() if custom else REPO_ROOT


def _verifier_path(environ: dict[str, str]) -> Path:
    return _repo_root(environ) / "room-kit" / "verify_sealed_hotels.py"


def _renew_script_path(environ: dict[str, str]) -> Path:
    override = environ.get("SEALED_HOTELS_RENEW_SCRIPT", "").strip()
    if override:
        return Path(override)
    return _repo_root(environ) / "ops" / "sealed-hotels-renew.sh"


def run_standalone_verifier(
    envelope_bytes: bytes,
    *,
    environ: dict[str, str],
    pins_path: str | None = None,
    expect_digest: str | None = None,
    previous_release: int | None = None,
    previous_digest: str | None = None,
    now_utc: datetime | None = None,
) -> tuple[bool, dict[str, Any] | None, str]:
    """Run room-kit/verify_sealed_hotels.py --json against exact bytes."""
    verifier = _verifier_path(environ)
    if not verifier.is_file():
        raise RefusalError(f"verifier missing at {verifier}")
    cmd = [_python_bin(environ), "-I", str(verifier), "-", "--json"]
    if pins_path:
        cmd.extend(["--pins", pins_path])
    if expect_digest:
        cmd.extend(["--expect-digest", expect_digest])
    if previous_release is not None and previous_digest is not None:
        cmd.extend(["--previous-release", str(previous_release), "--previous-digest", previous_digest])
    if now_utc is not None:
        cmd.extend(["--now", now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")])
    proc = subprocess.run(
        cmd,
        input=envelope_bytes,
        capture_output=True,
        check=False,
        timeout=30,
    )
    stdout = proc.stdout.decode("utf-8", errors="replace").strip()
    stderr = proc.stderr.decode("utf-8", errors="replace").strip()
    if proc.returncode != 0:
        first_line = (stdout.splitlines() or stderr.splitlines() or ["verification failed"])[0]
        return False, None, first_line
    try:
        parsed = json.loads(stdout)
    except ValueError:
        return False, None, "verifier produced non-JSON output"
    if not isinstance(parsed, dict) or parsed.get("verdict") != "PASS":
        return False, None, "verifier did not return PASS"
    return True, parsed, f"PASS release {parsed.get('release')}"


def _read_publisher_state(state_path: Path) -> tuple[int, str]:
    if not state_path.is_file() or state_path.is_symlink():
        raise RefusalError(f"no publisher state at {state_path}")
    state = strict_json(state_path.read_bytes(), what="publisher state")
    last_release = state.get("last_release")
    last_digest = state.get("last_digest")
    if isinstance(last_release, bool) or not isinstance(last_release, int) or last_release < 1:
        raise RefusalError("publisher state last_release is invalid")
    if not isinstance(last_digest, str) or _DIGEST_RE.fullmatch(last_digest) is None:
        raise RefusalError("publisher state last_digest is invalid")
    return last_release, last_digest


def _load_local_last_release(
    out_dir: Path, last_release: int, last_digest: str, site_signed_bytes: bytes | None
) -> bytes:
    """Locate the exact bytes of last_release and verify its sha256 matches last_digest."""
    want_hex = last_digest.removeprefix("sha256:")
    candidates = [
        out_dir / f"release-{last_release}.json",
        out_dir / f"{want_hex}.json",
    ]
    for path in candidates:
        if path.is_file() and not path.is_symlink():
            data = path.read_bytes()
            actual = "sha256:" + hashlib.sha256(data).hexdigest()
            if actual != last_digest:
                raise RefusalError(
                    f"local release file {path.name} digest {actual} does not match state {last_digest}"
                )
            return data
    if site_signed_bytes is not None:
        site_digest = "sha256:" + hashlib.sha256(site_signed_bytes).hexdigest()
        if site_digest == last_digest:
            return site_signed_bytes
    raise RefusalError(
        f"cannot locate last release {last_release} ({last_digest}) under {out_dir} to verify unchanged inventory"
    )


def _load_inventory_hotels(inventory_path: Path) -> dict[str, dict[str, Any]]:
    if not inventory_path.is_file() or inventory_path.is_symlink():
        raise RefusalError(f"inventory file missing at {inventory_path}")
    raw = strict_json(inventory_path.read_bytes(), what="inventory")
    if frozenset(raw) != {"hotels"}:
        raise RefusalError('inventory must be exactly {"hotels": {...}}')
    return canonicalize_hotels(raw["hotels"], "inventory")


def _run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
    timeout: int = 120,
    secrets: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except OSError as exc:
        raise RefusalError(_scrub(f"command {cmd[0]} failed to start: {exc}", secrets)) from exc
    except subprocess.TimeoutExpired as exc:
        raise RefusalError(_scrub(f"command {cmd[0]} timed out after {timeout}s", secrets)) from exc


def _git_env(
    environ: dict[str, str],
    *,
    gh_token: str | None,
    use_gh_credential: bool,
    gh_bin: str,
) -> dict[str, str]:
    env = dict(environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    author_name = environ.get("SEALED_HOTELS_GIT_AUTHOR_NAME", "").strip() or DEFAULT_GIT_AUTHOR_NAME
    author_email = environ.get("SEALED_HOTELS_GIT_AUTHOR_EMAIL", "").strip() or DEFAULT_GIT_AUTHOR_EMAIL
    env["GIT_AUTHOR_NAME"] = author_name
    env["GIT_AUTHOR_EMAIL"] = author_email
    env["GIT_COMMITTER_NAME"] = author_name
    env["GIT_COMMITTER_EMAIL"] = author_email
    if gh_token:
        env["GH_TOKEN"] = gh_token
        if use_gh_credential:
            # Passes token via GH_TOKEN env var, never in argv.
            env["GIT_CONFIG_COUNT"] = "1"
            env["GIT_CONFIG_KEY_0"] = "credential.helper"
            env["GIT_CONFIG_VALUE_0"] = f"!{gh_bin} auth git-credential"
    return env


def _git_show_bytes(git_bin: str, repo: Path, spec: str, env: dict[str, str], secrets: tuple[str, ...]) -> bytes:
    proc = subprocess.run(
        [git_bin, "-C", str(repo), "show", spec],
        capture_output=True,
        check=False,
        env=env,
        timeout=30,
    )
    if proc.returncode != 0:
        err = _scrub(proc.stderr.decode("utf-8", errors="replace").strip(), secrets)
        raise RefusalError(f"git show {spec} failed: {err}")
    return proc.stdout


def verify_renewal_artifacts(
    *,
    base_signed_bytes: bytes,
    new_signed_bytes: bytes,
    archive_bytes: bytes,
    archive_rel_path: str,
    unsigned_bytes: bytes,
    changed_paths: list[str],
    environ: dict[str, str],
    pins_path: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Verify a candidate PR diff is strictly a time-only renewal (no measurement change)."""
    new_digest_hex = hashlib.sha256(new_signed_bytes).hexdigest()
    new_digest = f"sha256:{new_digest_hex}"
    expected_archive_path = f"{ARCHIVE_REL_DIR}/{new_digest_hex}.json"

    normalized_changed = sorted({p.replace("\\", "/") for p in changed_paths})
    expected_changed = sorted([SIGNED_REL_PATH, expected_archive_path])
    if normalized_changed != expected_changed:
        raise RefusalError(
            f"changed paths {normalized_changed} must be exactly {expected_changed} "
            f"({UNSIGNED_REL_PATH} and all other files must be unchanged)"
        )
    if archive_rel_path.replace("\\", "/") != expected_archive_path:
        raise RefusalError(
            f"archive path {archive_rel_path} does not match expected {expected_archive_path}"
        )
    if archive_bytes != new_signed_bytes:
        raise RefusalError("archive file bytes do not match public/approved-measurements.signed.json")

    base_doc = strict_json(base_signed_bytes, what="base signed list")
    if base_doc.get("schema") != SCHEMA:
        raise RefusalError("base signed list has unsupported schema")
    base_release = base_doc.get("release")
    if isinstance(base_release, bool) or not isinstance(base_release, int) or base_release < 1:
        raise RefusalError("base signed list has invalid release")
    base_digest = "sha256:" + hashlib.sha256(base_signed_bytes).hexdigest()
    base_key_id = base_doc.get("key_id")
    base_valid_until = parse_utc(base_doc.get("valid_until"), "base valid_until")
    base_hotels = canonicalize_hotels(base_doc.get("hotels"), "base signed list")

    ok, verified, detail = run_standalone_verifier(
        new_signed_bytes,
        environ=environ,
        pins_path=pins_path,
        expect_digest=new_digest,
        previous_release=base_release,
        previous_digest=base_digest,
        now_utc=now_utc,
    )
    if not ok or verified is None:
        raise RefusalError(f"new signed list failed verification: {detail}")

    new_release = int(verified["release"])
    if new_release <= base_release:
        raise RefusalError(f"new release {new_release} must be greater than base release {base_release}")
    if verified["key_id"] != base_key_id:
        raise RefusalError(
            f"key_id changed ({base_key_id!r} -> {verified['key_id']!r}); key rotation requires manual review"
        )
    new_valid_until = parse_utc(verified["valid_until"], "new valid_until")
    if new_valid_until <= base_valid_until:
        raise RefusalError(
            f"new valid_until {verified['valid_until']} does not extend base valid_until {base_doc['valid_until']}"
        )

    new_hotels = canonicalize_hotels(verified["hotels"], "new signed list")
    if canonical_json(new_hotels) != canonical_json(base_hotels):
        diff = describe_hotels_diff(base_hotels, new_hotels)
        raise RefusalError(f"hotels changed ({diff}); not a renewal-only PR")

    check_unsigned_matches_signed(unsigned_bytes, new_hotels)

    measurement_count = sum(len(entry["measurements"]) for entry in new_hotels.values())
    return {
        "renewal_only": True,
        "previous_release": base_release,
        "release": new_release,
        "digest": new_digest,
        "key_id": verified["key_id"],
        "generated_at": verified["generated_at"],
        "valid_from": verified["valid_from"],
        "valid_until": verified["valid_until"],
        "hotels_count": len(new_hotels),
        "measurements_count": measurement_count,
        "changed_files": expected_changed,
    }


def verify_renewal_git(
    repo: Path,
    base_ref: str,
    head_ref: str,
    *,
    environ: dict[str, str],
    pins_path: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Verify a git commit range (base_ref..head_ref) in cathedral-site is strictly renewal-only."""
    git_bin = environ.get("SEALED_HOTELS_GIT_BIN", "").strip() or "git"
    diff_proc = _run_cmd(
        [git_bin, "-C", str(repo), "diff", "--name-only", f"{base_ref}..{head_ref}"]
    )
    if diff_proc.returncode != 0:
        raise RefusalError(f"git diff {base_ref}..{head_ref} failed: {diff_proc.stderr.strip()}")
    changed_paths = [line.strip() for line in diff_proc.stdout.splitlines() if line.strip()]
    base_signed = _git_show_bytes(git_bin, repo, f"{base_ref}:{SIGNED_REL_PATH}", environ, ())
    new_signed = _git_show_bytes(git_bin, repo, f"{head_ref}:{SIGNED_REL_PATH}", environ, ())
    unsigned_bytes = _git_show_bytes(git_bin, repo, f"{head_ref}:{UNSIGNED_REL_PATH}", environ, ())
    new_digest_hex = hashlib.sha256(new_signed).hexdigest()
    archive_rel_path = f"{ARCHIVE_REL_DIR}/{new_digest_hex}.json"
    archive_bytes = _git_show_bytes(git_bin, repo, f"{head_ref}:{archive_rel_path}", environ, ())
    return verify_renewal_artifacts(
        base_signed_bytes=base_signed,
        new_signed_bytes=new_signed,
        archive_bytes=archive_bytes,
        archive_rel_path=archive_rel_path,
        unsigned_bytes=unsigned_bytes,
        changed_paths=changed_paths,
        environ=environ,
        pins_path=pins_path,
        now_utc=now_utc,
    )


def _format_pr_body(
    *,
    previous_release: int,
    previous_valid_until: str,
    release: int,
    digest: str,
    key_id: str,
    generated_at: str,
    valid_from: str,
    valid_until: str,
    byte_length: int,
    hotels_count: int,
    measurements_count: int,
    verifier_line: str,
) -> str:
    digest_hex = digest.removeprefix("sha256:")
    return (
        f"Time-only renewal, no measurement or hotel changes. Signed release {release}, "
        f"digest `{digest}`, valid `{valid_from}` to `{valid_until}`, signed message "
        f"{byte_length} bytes. Previous release {previous_release} expired or expires "
        f"`{previous_valid_until}`.\n\n"
        f"The `hotels` object is byte-equal to release {previous_release} "
        f"({hotels_count} hotels, {measurements_count} measurements; no adds, no drops, "
        f"no chip ID changes). `public/approved-measurements.json` is unchanged.\n\n"
        f"Signed with `{key_id}` using `ops/sealed-hotels-renew.sh --no-upload` and "
        f"checked by `room-kit/verify_sealed_hotels.py` (`{verifier_line}`). "
        f"Nothing was uploaded to Workers KV.\n\n"
        f"Files changed:\n"
        f"- `{SIGNED_REL_PATH}` (updated)\n"
        f"- `{ARCHIVE_REL_DIR}/{digest_hex}.json` (added, byte-equal to signed envelope)\n"
        f"- `{UNSIGNED_REL_PATH}` (unchanged)\n\n"
        f"Not merged by the signer.\n"
    )


# ------------------------------------------------------------ Served list alarm


def real_http(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: int = 20,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(MAX_ENVELOPE_BYTES + 1)
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read(MAX_ENVELOPE_BYTES + 1)


def _pin_not_after(pins_path: str | None, key_id: str) -> datetime | None:
    if not pins_path:
        return None
    try:
        doc = strict_json(Path(pins_path).read_bytes(), what="pins")
    except (OSError, RefusalError):
        return None
    keys = doc.get("keys")
    if not isinstance(keys, dict):
        return None
    entry = keys.get(key_id)
    if not isinstance(entry, dict):
        return None
    try:
        return parse_utc(entry.get("not_after"), "pin not_after")
    except RefusalError:
        return None


def _format_duration(seconds: float) -> str:
    total_minutes = max(0, int(abs(seconds) // 60))
    hours, minutes = divmod(total_minutes, 60)
    if hours and minutes:
        return f"{hours}h {minutes}m"
    if hours:
        return f"{hours}h"
    return f"{minutes}m"


def _load_tz(name: str, fallback_hours: int, fallback_abbr: str) -> Any:
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError:
        return timezone(timedelta(hours=fallback_hours), fallback_abbr)


def format_team_time(dt: datetime) -> str:
    """Format a UTC datetime for Core chat: US Eastern, Tanzania (EAT), and UTC."""
    utc_dt = dt.astimezone(UTC)
    et_dt = utc_dt.astimezone(_load_tz("America/New_York", -5, "EST"))
    eat_dt = utc_dt.astimezone(_load_tz("Africa/Dar_es_Salaam", 3, "EAT"))
    return (
        f"{et_dt.strftime('%b %d %H:%M %Z')} / "
        f"{eat_dt.strftime('%b %d %H:%M %Z')} "
        f"({utc_dt.strftime('%H:%M UTC')})"
    )


def _gh_env(environ: dict[str, str], gh_token: str | None) -> dict[str, str]:
    env = dict(environ)
    if gh_token:
        env["GH_TOKEN"] = gh_token
    return env


def _parse_pr_number_from_url(url: str) -> int | None:
    match = _PR_URL_NUM_RE.search(url.strip())
    return int(match.group(1)) if match else None


def _branch_release_num(head_ref: str, branch_prefix: str) -> int:
    suffix = head_ref.removeprefix(branch_prefix)
    return int(suffix) if suffix.isdigit() else 0


def _list_open_renewal_prs(
    *,
    gh_bin: str,
    gh_repo: str,
    site_base: str,
    branch_prefix: str,
    env: dict[str, str],
    secrets: tuple[str, ...],
) -> list[dict[str, Any]]:
    proc = _run_cmd(
        [
            gh_bin,
            "pr",
            "list",
            "--repo",
            gh_repo,
            "--state",
            "open",
            "--base",
            site_base,
            "--json",
            "number,url,headRefName,createdAt",
            "--limit",
            "100",
        ],
        env=env,
        secrets=secrets,
    )
    if proc.returncode != 0:
        err = _scrub(proc.stderr.strip() or proc.stdout.strip(), secrets)
        raise RefusalError(f"gh pr list failed: {err}")
    try:
        items = json.loads(proc.stdout or "[]")
    except ValueError as exc:
        raise RefusalError("gh pr list returned invalid JSON") from exc
    if not isinstance(items, list):
        raise RefusalError("gh pr list did not return a JSON list")

    prs: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        head_ref = item.get("headRefName")
        number = item.get("number")
        url = item.get("url")
        if (
            isinstance(head_ref, str)
            and head_ref.startswith(branch_prefix)
            and isinstance(number, int)
            and not isinstance(number, bool)
            and isinstance(url, str)
            and url
        ):
            prs.append(
                {
                    "number": number,
                    "url": url,
                    "headRefName": head_ref,
                    "createdAt": str(item.get("createdAt") or ""),
                    "release_hint": _branch_release_num(head_ref, branch_prefix),
                }
            )
    prs.sort(key=lambda pr: (pr["release_hint"], pr["number"]))
    return prs


def _best_effort_open_renewal_pr(environ: dict[str, str]) -> dict[str, Any] | None:
    """Best-effort lookup of the newest open renewal PR for check-served alerts."""
    gh_bin = environ.get("SEALED_HOTELS_GH_BIN", "").strip() or "gh"
    gh_repo = environ.get("SEALED_HOTELS_GH_REPO", "").strip() or DEFAULT_GH_REPO
    site_base = environ.get("SEALED_HOTELS_SITE_BASE_BRANCH", "").strip() or DEFAULT_SITE_BASE_BRANCH
    branch_prefix = environ.get("SEALED_HOTELS_BRANCH_PREFIX", "").strip() or DEFAULT_BRANCH_PREFIX
    gh_token_file = environ.get("SEALED_HOTELS_GITHUB_TOKEN_FILE", "").strip()
    if not gh_token_file or shutil.which(gh_bin) is None:
        return None
    try:
        gh_token = read_secret_file(gh_token_file, "GitHub token")
        prs = _list_open_renewal_prs(
            gh_bin=gh_bin,
            gh_repo=gh_repo,
            site_base=site_base,
            branch_prefix=branch_prefix,
            env=_gh_env(environ, gh_token),
            secrets=(gh_token,),
        )
    except RefusalError:
        return None
    if not prs:
        return {}
    newest = prs[-1]
    return {
        "number": newest["number"],
        "url": newest["url"],
        "branch": newest["headRefName"],
        "release": newest["release_hint"] or None,
    }


def _close_superseded_prs(
    *,
    gh_bin: str,
    gh_repo: str,
    stale_prs: list[dict[str, Any]],
    keep_number: int | None,
    replacement_url: str,
    replacement_number: int | None,
    replacement_release: int | None,
    replacement_valid_until: str | None,
    env: dict[str, str],
    secrets: tuple[str, ...],
) -> list[int]:
    closed: list[int] = []
    ref = f"#{replacement_number} ({replacement_url})" if replacement_number else replacement_url
    details: list[str] = []
    if replacement_release is not None:
        details.append(f"release {replacement_release}")
    if replacement_valid_until:
        details.append(f"valid until {replacement_valid_until}")
    suffix = f" ({', '.join(details)})" if details else ""
    comment = f"Superseded by {ref}{suffix}."
    for pr in stale_prs:
        num = pr["number"]
        if keep_number is not None and num == keep_number:
            continue
        proc = _run_cmd(
            [
                gh_bin,
                "pr",
                "close",
                str(num),
                "--repo",
                gh_repo,
                "--comment",
                comment,
            ],
            env=env,
            secrets=secrets,
        )
        if proc.returncode == 0:
            closed.append(num)
            _log(f"closed superseded renewal PR #{num} ({pr['headRefName']})")
        else:
            err = _scrub(proc.stderr.strip() or proc.stdout.strip(), secrets)
            _log(f"warning: failed to close superseded renewal PR #{num}: {err}")
    return closed


def _parse_iso_utc(raw: str) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def _inspect_open_pr(
    pr: dict[str, Any],
    *,
    git_bin: str,
    site_repo: Path,
    site_remote: str,
    inventory_hotels: dict[str, dict[str, Any]],
    environ: dict[str, str],
    pins_path: str | None,
    git_env: dict[str, str],
    secrets: tuple[str, ...],
    now: datetime,
    fresh_threshold_seconds: float,
) -> dict[str, Any]:
    """Inspect an open data/hotel-list-* PR's signed envelope for inventory match and freshness."""
    head_ref = pr["headRefName"]
    fetch = _run_cmd(
        [git_bin, "-C", str(site_repo), "fetch", "--no-tags", site_remote, f"refs/heads/{head_ref}"],
        env=git_env,
        secrets=secrets,
    )
    if fetch.returncode == 0:
        try:
            pr_bytes = _git_show_bytes(git_bin, site_repo, f"FETCH_HEAD:{SIGNED_REL_PATH}", git_env, secrets)
            pr_doc = strict_json(pr_bytes, what=f"PR #{pr['number']} signed list")
            pr_hotels = canonicalize_hotels(pr_doc.get("hotels"), f"PR #{pr['number']} signed list")
            if canonical_json(pr_hotels) != canonical_json(inventory_hotels):
                diff = describe_hotels_diff(inventory_hotels, pr_hotels)
                return {"inventory_mismatch": True, "diff": diff, "fresh": False}
            valid_until_dt = parse_utc(pr_doc.get("valid_until"), "PR valid_until")
            generated_at_dt = parse_utc(pr_doc.get("generated_at"), "PR generated_at")
            effective_expiry = min(valid_until_dt, generated_at_dt + MAX_POLICY_AGE)
            key_id = pr_doc.get("key_id")
            if isinstance(key_id, str) and key_id:
                pin_lookup = pins_path
                if not pin_lookup:
                    default_pins = _repo_root(environ) / "docs" / "keys" / "sealed-hotels-pins.json"
                    if default_pins.is_file():
                        pin_lookup = str(default_pins)
                pin_end = _pin_not_after(pin_lookup, key_id)
                if pin_end is not None:
                    effective_expiry = min(effective_expiry, pin_end)
            remaining = (effective_expiry - now).total_seconds()
            pr_release = pr_doc.get("release")
            release_int = (
                pr_release
                if isinstance(pr_release, int) and not isinstance(pr_release, bool)
                else pr["release_hint"] or None
            )
            return {
                "inventory_mismatch": False,
                "key_id": key_id,
                "fresh": remaining >= fresh_threshold_seconds,
                "remaining_seconds": int(remaining),
                "release": release_int,
                "valid_until": str(pr_doc.get("valid_until") or ""),
            }
        except RefusalError as exc:
            # Never treat an unreadable PR as a renewal we may skip on or close later:
            # it could be a manual or key-rotation signed_list PR on the same branch prefix.
            raise RefusalError(
                f"open PR #{pr['number']} ({head_ref}) has a signed list this job cannot read ({exc}); "
                "merge or close it via the manual signed_list flow before resuming daily renewal"
            ) from None
    raise RefusalError(
        f"could not fetch open PR #{pr['number']} ({head_ref}) to inspect it: "
        f"{_scrub(fetch.stderr.strip(), secrets)}; refusing rather than skip on or close an unread PR"
    )


def _cleanup_orphan_worktrees_and_branches(
    *,
    git_bin: str,
    site_repo: Path,
    branch_prefix: str,
    git_env: dict[str, str],
    secrets: tuple[str, ...],
) -> None:
    """Clean up leftover worktrees/local branches if a previous run was killed (e.g. SIGKILL)."""
    _run_cmd([git_bin, "-C", str(site_repo), "worktree", "prune"], env=git_env, secrets=secrets)
    wt_list = _run_cmd(
        [git_bin, "-C", str(site_repo), "worktree", "list", "--porcelain"],
        env=git_env,
        secrets=secrets,
    )
    if wt_list.returncode == 0:
        for line in wt_list.stdout.splitlines():
            if not line.startswith("worktree "):
                continue
            wt_dir = Path(line.removeprefix("worktree ").strip())
            if wt_dir.resolve() == site_repo.resolve():
                continue
            if "sealed-hotels-site-wt-" in str(wt_dir):
                _run_cmd(
                    [git_bin, "-C", str(site_repo), "worktree", "remove", "--force", str(wt_dir)],
                    env=git_env,
                    secrets=secrets,
                )
                if wt_dir.parent.name.startswith("sealed-hotels-site-wt-"):
                    shutil.rmtree(wt_dir.parent, ignore_errors=True)
        _run_cmd([git_bin, "-C", str(site_repo), "worktree", "prune"], env=git_env, secrets=secrets)

    head_proc = _run_cmd(
        [git_bin, "-C", str(site_repo), "symbolic-ref", "--short", "HEAD"],
        env=git_env,
        secrets=secrets,
    )
    current_head = head_proc.stdout.strip() if head_proc.returncode == 0 else ""

    refs_proc = _run_cmd(
        [
            git_bin,
            "-C",
            str(site_repo),
            "for-each-ref",
            "--format=%(refname:short)",
            f"refs/heads/{branch_prefix}*",
        ],
        env=git_env,
        secrets=secrets,
    )
    if refs_proc.returncode == 0:
        for local_branch in [b.strip() for b in refs_proc.stdout.splitlines() if b.strip()]:
            if local_branch == current_head:
                continue
            del_proc = _run_cmd(
                [git_bin, "-C", str(site_repo), "branch", "-D", local_branch],
                env=git_env,
                secrets=secrets,
            )
            if del_proc.returncode == 0:
                _log(f"cleaned up orphan local branch {local_branch}")


def evaluate_served_list(
    http: Any,
    *,
    served_url: str,
    threshold_hours: float,
    environ: dict[str, str],
    pins_path: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Fetch and evaluate the live served signed hotel list against client checkListTimes rules."""
    now = (now_utc or datetime.now(UTC)).replace(microsecond=0)
    try:
        status, _, body = http("GET", served_url, {"User-Agent": "cathedral-sealed-hotels-alarm/1"}, None, 20)
    except OSError:
        return {
            "state": "alarm",
            "reason": "unreachable",
            "detail": "The website did not answer when checking the signed hotel list.",
            "checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "checked_at_display": format_team_time(now),
        }
    if status != 200:
        return {
            "state": "alarm",
            "reason": "http_error",
            "detail": f"The website returned HTTP {status} when checking the signed hotel list.",
            "checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "checked_at_display": format_team_time(now),
        }

    release_num: int | None = None
    valid_until_dt: datetime | None = None
    generated_at_dt: datetime | None = None
    key_id: str | None = None
    try:
        doc = strict_json(body, what="served signed list")
        if isinstance(doc.get("release"), int) and not isinstance(doc.get("release"), bool):
            release_num = doc["release"]
        if isinstance(doc.get("key_id"), str):
            key_id = doc["key_id"]
        if "valid_until" in doc:
            valid_until_dt = parse_utc(doc["valid_until"], "valid_until")
        if "generated_at" in doc:
            generated_at_dt = parse_utc(doc["generated_at"], "generated_at")
    except RefusalError:
        doc = None

    ok, verified, verify_detail = run_standalone_verifier(
        body, environ=environ, pins_path=pins_path, now_utc=now
    )

    effective_expiry: datetime | None = None
    if valid_until_dt is not None and generated_at_dt is not None:
        effective_expiry = min(valid_until_dt, generated_at_dt + MAX_POLICY_AGE)
    elif valid_until_dt is not None:
        effective_expiry = valid_until_dt
    if effective_expiry is not None and key_id:
        pin_lookup = pins_path
        if not pin_lookup:
            default_pins = _repo_root(environ) / "docs" / "keys" / "sealed-hotels-pins.json"
            if default_pins.is_file():
                pin_lookup = str(default_pins)
        pin_end = _pin_not_after(pin_lookup, key_id)
        if pin_end is not None:
            effective_expiry = min(effective_expiry, pin_end)

    remaining_seconds: float | None = (
        (effective_expiry - now).total_seconds() if effective_expiry is not None else None
    )

    if not ok or verified is None:
        if remaining_seconds is not None and remaining_seconds <= 0:
            ago = _format_duration(remaining_seconds)
            label = f"Release {release_num}" if release_num is not None else "The served signed hotel list"
            return {
                "state": "alarm",
                "reason": "expired",
                "release": release_num,
                "remaining_seconds": int(remaining_seconds),
                "valid_until": valid_until_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if valid_until_dt else None,
                "effective_expiry": effective_expiry.strftime("%Y-%m-%dT%H:%M:%SZ") if effective_expiry else None,
                "effective_expiry_display": format_team_time(effective_expiry) if effective_expiry else None,
                "detail": (
                    f"{label} expired {ago} ago"
                    + (f" ({format_team_time(effective_expiry)})" if effective_expiry else "")
                    + ". Sealed terminal and client tools will refuse sends until a fresh signed list ships."
                ),
                "checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "checked_at_display": format_team_time(now),
            }
        return {
            "state": "alarm",
            "reason": "verification_failed",
            "release": release_num,
            "detail": f"The served signed hotel list failed verification ({_safe_detail(verify_detail)}).",
            "checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "checked_at_display": format_team_time(now),
        }

    assert effective_expiry is not None and remaining_seconds is not None
    threshold_seconds = threshold_hours * 3600.0
    valid_until_str = verified["valid_until"]
    effective_str = effective_expiry.strftime("%Y-%m-%dT%H:%M:%SZ")
    if remaining_seconds < threshold_seconds:
        left = _format_duration(remaining_seconds)
        return {
            "state": "alarm",
            "reason": "expiring_soon",
            "release": verified["release"],
            "digest": verified["digest"],
            "valid_until": valid_until_str,
            "effective_expiry": effective_str,
            "effective_expiry_display": format_team_time(effective_expiry),
            "remaining_seconds": int(remaining_seconds),
            "threshold_hours": threshold_hours,
            "detail": (
                f"Release {verified['release']} has {left} left before clients refuse sends "
                f"(expires {format_team_time(effective_expiry)})."
            ),
            "checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "checked_at_display": format_team_time(now),
        }

    return {
        "state": "ok",
        "reason": "fresh",
        "release": verified["release"],
        "digest": verified["digest"],
        "valid_until": valid_until_str,
        "effective_expiry": effective_str,
        "effective_expiry_display": format_team_time(effective_expiry),
        "remaining_seconds": int(remaining_seconds),
        "threshold_hours": threshold_hours,
        "detail": (
            f"Release {verified['release']} is valid with {_format_duration(remaining_seconds)} left "
            f"(expires {format_team_time(effective_expiry)})."
        ),
        "checked_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "checked_at_display": format_team_time(now),
    }


@contextlib.contextmanager
def _alarm_state_lock(path: Path) -> Iterator[None]:
    """Serialize read-modify-write access to the shared alarm state file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(f"{path.name}.lock")
    fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _load_alarm_state(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_alarm_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, (json.dumps(state, sort_keys=True, indent=2) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _record_open_pr_in_state(alarm_state_path: Path, open_pr: dict[str, Any] | None) -> None:
    with _alarm_state_lock(alarm_state_path):
        state = _load_alarm_state(alarm_state_path)
        if open_pr:
            state["open_pr"] = open_pr
        else:
            state.pop("open_pr", None)
        _save_alarm_state(alarm_state_path, state)


def _format_open_pr_ref(open_pr: dict[str, Any] | None) -> str | None:
    if not isinstance(open_pr, dict):
        return None
    url = str(open_pr.get("url") or "").strip()
    num = open_pr.get("number")
    if url and isinstance(num, int) and not isinstance(num, bool):
        return f'<a href="{html.escape(url, quote=True)}">PR #{num}</a>'
    if url:
        return f'<a href="{html.escape(url, quote=True)}">{html.escape(url)}</a>'
    if isinstance(num, int) and not isinstance(num, bool):
        return f"PR #{num}"
    return None


def build_core_alert_message(
    check: dict[str, Any],
    previous_state: dict[str, Any],
    *,
    now_epoch: float,
    repeat_seconds: int,
    open_pr: dict[str, Any] | None = None,
) -> tuple[str | None, float]:
    """Return (HTML alert text or None, next last_alert_at).

    Alerts immediately on entry into alarm, repeats at most once per
    repeat_seconds while still in alarm, and sends one recovery notice on
    returning to ok.
    """
    prev = previous_state.get("state", "ok")
    last_alert_at = float(previous_state.get("last_alert_at", 0) or 0)
    cur = check["state"]
    detail = html.escape(str(check.get("detail", "")))
    checked_display = check.get("checked_at_display")
    if not checked_display and check.get("checked_at"):
        parsed_checked = _parse_iso_utc(str(check["checked_at"]))
        checked_display = format_team_time(parsed_checked) if parsed_checked else str(check["checked_at"])
    checked = html.escape(str(checked_display or ""))
    pr_ref = _format_open_pr_ref(open_pr)

    if cur == "alarm":
        should_send = prev != "alarm" or (now_epoch - last_alert_at >= repeat_seconds)
        if not should_send:
            return None, last_alert_at
        if check.get("reason") == "expired":
            title = "Signed hotel list has expired"
            if pr_ref:
                action = f"Merge and ship open renewal {pr_ref} right away."
            else:
                action = (
                    "No open renewal pull request was found. Run the renewal job or manual "
                    "signed_list flow right away."
                )
        elif check.get("reason") == "expiring_soon":
            title = "Signed hotel list expires soon"
            if pr_ref:
                action = f"Please review and merge open renewal {pr_ref} before it lapses."
            else:
                action = (
                    "No open renewal pull request was found. Check the renewal job or open a "
                    "renewal pull request before it lapses."
                )
        else:
            title = "Signed hotel list check failed"
            action = "Check the website response and the renewal job before clients refuse sends."
        message = (
            f"<b>{title}</b>\n\n"
            f"<b>Status</b>\n"
            f"- {detail}\n"
            f"- Checked at {checked}.\n\n"
            f"<b>Action needed</b>\n"
            f"- {action}"
        )
        return message, now_epoch

    if prev == "alarm":
        message = (
            f"<b>Signed hotel list back to normal</b>\n\n"
            f"<b>Status</b>\n"
            f"- {detail}\n"
            f"- Checked at {checked}."
        )
        return message, 0.0

    return None, 0.0


def send_telegram_alert(
    http: Any,
    *,
    api_base: str,
    token: str,
    chat_id: str,
    message_html: str,
) -> None:
    url = f"{api_base.rstrip('/')}/bot{token}/sendMessage"
    payload = json.dumps(
        {
            "chat_id": chat_id,
            "text": message_html,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
    ).encode("utf-8")
    try:
        status, _, _ = http("POST", url, {"Content-Type": "application/json"}, payload, 20)
    except OSError as exc:
        raise RefusalError("Core chat alert could not reach Telegram") from exc
    if status != 200:
        raise RefusalError(f"Core chat alert answered HTTP {status}")


def run_check_served(
    environ: dict[str, str],
    *,
    http: Any = real_http,
    now_utc: datetime | None = None,
    no_telegram: bool = False,
) -> tuple[int, dict[str, Any]]:
    now = (now_utc or datetime.now(UTC)).replace(microsecond=0)
    served_url = environ.get("SEALED_HOTELS_SERVED_URL", "").strip() or DEFAULT_SERVED_URL
    threshold_str = environ.get("SEALED_HOTELS_ALARM_THRESHOLD_HOURS", "").strip()
    try:
        threshold_hours = float(threshold_str) if threshold_str else DEFAULT_ALARM_THRESHOLD_HOURS
    except ValueError as exc:
        raise RefusalError("SEALED_HOTELS_ALARM_THRESHOLD_HOURS is not a number") from exc
    if threshold_hours <= 0:
        raise RefusalError("SEALED_HOTELS_ALARM_THRESHOLD_HOURS must be positive")
    repeat_str = environ.get("SEALED_HOTELS_ALARM_REPEAT_SECONDS", "").strip()
    try:
        repeat_seconds = int(repeat_str) if repeat_str else DEFAULT_ALARM_REPEAT_SECONDS
    except ValueError as exc:
        raise RefusalError("SEALED_HOTELS_ALARM_REPEAT_SECONDS is not an integer") from exc

    verify_pins = environ.get("SEALED_HOTELS_VERIFY_PINS", "").strip() or None
    alarm_state_path = Path(
        environ.get("SEALED_HOTELS_ALARM_STATE", "").strip() or DEFAULT_ALARM_STATE
    )
    api_base = environ.get("SEALED_HOTELS_TELEGRAM_API_BASE", "").strip() or DEFAULT_TELEGRAM_API_BASE

    check = evaluate_served_list(
        http,
        served_url=served_url,
        threshold_hours=threshold_hours,
        environ=environ,
        pins_path=verify_pins,
        now_utc=now,
    )
    live_open_pr = _best_effort_open_renewal_pr(environ) if check["state"] == "alarm" else None

    alert_sent = False
    effective_open_pr: dict[str, Any] | None = None
    with _alarm_state_lock(alarm_state_path):
        prev_state = _load_alarm_state(alarm_state_path)
        if live_open_pr is not None:
            effective_open_pr = live_open_pr or None
        else:
            saved_pr = prev_state.get("open_pr")
            if isinstance(saved_pr, dict) and saved_pr.get("url"):
                served_rel = check.get("release")
                pr_rel = saved_pr.get("release")
                if not (
                    isinstance(served_rel, int)
                    and isinstance(pr_rel, int)
                    and pr_rel <= served_rel
                ):
                    effective_open_pr = saved_pr

        now_epoch = now.timestamp()
        alert_text, next_alert_at = build_core_alert_message(
            check,
            prev_state,
            now_epoch=now_epoch,
            repeat_seconds=repeat_seconds,
            open_pr=effective_open_pr,
        )

        if alert_text and not no_telegram:
            token_file = environ.get("SEALED_HOTELS_TELEGRAM_TOKEN_FILE", "").strip()
            chat_id = environ.get("SEALED_HOTELS_TELEGRAM_CHAT_ID", "").strip()
            if not token_file or not chat_id:
                raise RefusalError(
                    "Core chat alarm triggered but SEALED_HOTELS_TELEGRAM_TOKEN_FILE or "
                    "SEALED_HOTELS_TELEGRAM_CHAT_ID is not set"
                )
            token = read_secret_file(token_file, "Telegram bot token")
            try:
                send_telegram_alert(
                    http,
                    api_base=api_base,
                    token=token,
                    chat_id=chat_id,
                    message_html=alert_text,
                )
            except RefusalError:
                # Keep previous state untouched so the next run retries delivery.
                raise
            alert_sent = True

        next_state: dict[str, Any] = {
            "state": check["state"],
            "reason": check.get("reason"),
            "release": check.get("release"),
            "last_alert_at": next_alert_at,
            "checked_at": check["checked_at"],
        }
        preserved_open_pr = (
            live_open_pr if live_open_pr is not None else prev_state.get("open_pr")
        )
        if isinstance(preserved_open_pr, dict) and preserved_open_pr.get("url"):
            served_rel = check.get("release")
            pr_rel = preserved_open_pr.get("release")
            if not (
                isinstance(served_rel, int)
                and isinstance(pr_rel, int)
                and pr_rel <= served_rel
            ):
                next_state["open_pr"] = preserved_open_pr
        _save_alarm_state(alarm_state_path, next_state)

    output = {
        **check,
        "open_pr": effective_open_pr,
        "alert_needed": bool(alert_text),
        "alert_sent": alert_sent,
    }
    return (0 if check["state"] == "ok" else 2), output


# --------------------------------------------------------------- Daily renewal


def run_renew(
    environ: dict[str, str],
    *,
    http: Any = real_http,
    now_utc: datetime | None = None,
    dry_run_pr: bool = False,
    skip_alarm: bool = False,
) -> dict[str, Any]:
    """Re-sign unchanged inventory via sealed-hotels-renew.sh --no-upload and open a site PR."""
    state_path = Path(environ.get("SEALED_HOTELS_STATE", "").strip() or DEFAULT_STATE)
    out_dir = Path(environ.get("SEALED_HOTELS_OUT_DIR", "").strip() or DEFAULT_OUT_DIR)
    inventory_str = environ.get("SEALED_HOTELS_INVENTORY", "").strip()
    signer_config_str = environ.get("SEALED_HOTELS_SIGNER_CONFIG", "").strip()
    site_repo_str = environ.get("SEALED_HOTELS_SITE_REPO", "").strip()
    site_remote = environ.get("SEALED_HOTELS_SITE_REMOTE", "").strip() or DEFAULT_SITE_REMOTE
    site_base = environ.get("SEALED_HOTELS_SITE_BASE_BRANCH", "").strip() or DEFAULT_SITE_BASE_BRANCH
    gh_repo = environ.get("SEALED_HOTELS_GH_REPO", "").strip() or DEFAULT_GH_REPO
    gh_bin = environ.get("SEALED_HOTELS_GH_BIN", "").strip() or "gh"
    git_bin = environ.get("SEALED_HOTELS_GIT_BIN", "").strip() or "git"
    branch_prefix = environ.get("SEALED_HOTELS_BRANCH_PREFIX", "").strip() or DEFAULT_BRANCH_PREFIX
    verify_pins = environ.get("SEALED_HOTELS_VERIFY_PINS", "").strip() or None
    renew_script = _renew_script_path(environ)

    if not signer_config_str:
        raise RefusalError("SEALED_HOTELS_SIGNER_CONFIG is not set")
    if not inventory_str:
        raise RefusalError("SEALED_HOTELS_INVENTORY is not set")
    if not site_repo_str:
        raise RefusalError("SEALED_HOTELS_SITE_REPO is not set")
    if not renew_script.is_file():
        raise RefusalError(f"renewal script missing at {renew_script}")
    site_repo = Path(site_repo_str)
    if not (site_repo / ".git").exists():
        raise RefusalError(f"SEALED_HOTELS_SITE_REPO is not a git repository: {site_repo}")
    if shutil.which(git_bin) is None:
        raise RefusalError(f"git binary not found: {git_bin}")
    if not dry_run_pr and shutil.which(gh_bin) is None:
        raise RefusalError(f"gh binary not found: {gh_bin}")

    gh_token: str | None = None
    gh_token_file = environ.get("SEALED_HOTELS_GITHUB_TOKEN_FILE", "").strip()
    if gh_token_file:
        gh_token = read_secret_file(gh_token_file, "GitHub token")
    secrets = (gh_token,) if gh_token else ()
    use_gh_credential = environ.get("SEALED_HOTELS_GIT_USE_GH_CREDENTIAL", "").strip() == "1"

    fresh_str = environ.get("SEALED_HOTELS_OPEN_PR_FRESH_HOURS", "").strip()
    try:
        open_pr_fresh_hours = float(fresh_str) if fresh_str else DEFAULT_OPEN_PR_FRESH_HOURS
    except ValueError as exc:
        raise RefusalError("SEALED_HOTELS_OPEN_PR_FRESH_HOURS is not a number") from exc
    if open_pr_fresh_hours < 0 or open_pr_fresh_hours > 24:
        raise RefusalError("SEALED_HOTELS_OPEN_PR_FRESH_HOURS must be between 0 and 24")

    alarm_state_path = Path(
        environ.get("SEALED_HOTELS_ALARM_STATE", "").strip() or DEFAULT_ALARM_STATE
    )

    # Exclusive non-blocking lock across the full pre-sign -> sign -> PR flow.
    lock_path = Path(environ.get("SEALED_HOTELS_DAILY_LOCK", "").strip() or f"{state_path}.daily-renew.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RefusalError(f"another daily renewal holds {lock_path}") from exc

        def _handle_sigterm(_signum: int, _frame: Any) -> None:
            raise RefusalError("interrupted by SIGTERM")

        prev_sigterm = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, _handle_sigterm)

        alarm_result: dict[str, Any] | None = None
        alarm_error: str | None = None
        try:
            return _run_renew_locked(
                environ=environ,
                state_path=state_path,
                out_dir=out_dir,
                alarm_state_path=alarm_state_path,
                inventory_path=Path(inventory_str),
                site_repo=site_repo,
                site_remote=site_remote,
                site_base=site_base,
                gh_repo=gh_repo,
                gh_bin=gh_bin,
                git_bin=git_bin,
                branch_prefix=branch_prefix,
                verify_pins=verify_pins,
                renew_script=renew_script,
                gh_token=gh_token,
                use_gh_credential=use_gh_credential,
                open_pr_fresh_hours=open_pr_fresh_hours,
                secrets=secrets,
                now_utc=now_utc,
                dry_run_pr=dry_run_pr,
            )
        finally:
            signal.signal(signal.SIGTERM, prev_sigterm)
            # Always check the live served list when configured, even if signing/PR failed,
            # so Core chat still gets alerted if < 6 h remain.
            if not skip_alarm and environ.get("SEALED_HOTELS_SERVED_URL", "").strip():
                try:
                    _, alarm_result = run_check_served(
                        environ,
                        http=http,
                        now_utc=now_utc,
                        no_telegram=not (
                            environ.get("SEALED_HOTELS_TELEGRAM_TOKEN_FILE", "").strip()
                            and environ.get("SEALED_HOTELS_TELEGRAM_CHAT_ID", "").strip()
                        ),
                    )
                    _log(f"served list check: {alarm_result['state']} ({alarm_result['detail']})")
                except Exception as exc:  # noqa: BLE001 - never mask the primary renewal error
                    alarm_error = _scrub(str(exc), secrets)
                    _log(f"served list check failed: {alarm_error}")
    finally:
        os.close(lock_fd)


def _run_renew_locked(
    *,
    environ: dict[str, str],
    state_path: Path,
    out_dir: Path,
    alarm_state_path: Path,
    inventory_path: Path,
    site_repo: Path,
    site_remote: str,
    site_base: str,
    gh_repo: str,
    gh_bin: str,
    git_bin: str,
    branch_prefix: str,
    verify_pins: str | None,
    renew_script: Path,
    gh_token: str | None,
    use_gh_credential: bool,
    open_pr_fresh_hours: float,
    secrets: tuple[str, ...],
    now_utc: datetime | None,
    dry_run_pr: bool,
) -> dict[str, Any]:
    now = (now_utc or datetime.now(UTC)).replace(microsecond=0)
    # 1. Read state and inventory BEFORE signing.
    last_release, last_digest = _read_publisher_state(state_path)
    expected_release = last_release + 1
    branch_name = f"{branch_prefix}{expected_release}"
    inventory_hotels = _load_inventory_hotels(inventory_path)

    # 2. Clean up any orphan worktrees/local branches left by a prior SIGKILL,
    # then fetch cathedral-site base branch and inspect published files BEFORE signing.
    git_env = _git_env(environ, gh_token=gh_token, use_gh_credential=use_gh_credential, gh_bin=gh_bin)
    _cleanup_orphan_worktrees_and_branches(
        git_bin=git_bin,
        site_repo=site_repo,
        branch_prefix=branch_prefix,
        git_env=git_env,
        secrets=secrets,
    )
    fetch_proc = _run_cmd(
        [git_bin, "-C", str(site_repo), "fetch", "--prune", site_remote, site_base],
        env=git_env,
        secrets=secrets,
    )
    if fetch_proc.returncode != 0:
        raise RefusalError(
            f"git fetch {site_remote} {site_base} failed: {_scrub(fetch_proc.stderr.strip(), secrets)}"
        )

    base_ref = f"{site_remote}/{site_base}"
    site_signed_bytes = _git_show_bytes(git_bin, site_repo, f"{base_ref}:{SIGNED_REL_PATH}", git_env, secrets)
    site_unsigned_bytes = _git_show_bytes(git_bin, site_repo, f"{base_ref}:{UNSIGNED_REL_PATH}", git_env, secrets)
    site_doc = strict_json(site_signed_bytes, what=f"{base_ref}:{SIGNED_REL_PATH}")
    if site_doc.get("schema") != SCHEMA:
        raise RefusalError(f"{base_ref}:{SIGNED_REL_PATH} has unsupported schema")
    site_release = site_doc.get("release")
    if isinstance(site_release, bool) or not isinstance(site_release, int) or site_release < 1:
        raise RefusalError(f"{base_ref}:{SIGNED_REL_PATH} has invalid release")
    if site_release > last_release:
        raise RefusalError(
            f"site {base_ref} holds release {site_release}, ahead of local publisher state {last_release}; "
            "sync local publisher state and inventory with the latest manual signed_list release "
            "before resuming daily renewal"
        )
    site_hotels = canonicalize_hotels(site_doc.get("hotels"), f"{base_ref}:{SIGNED_REL_PATH}")

    # 3. Verify local last release AND site base release both match the current inventory.
    local_last_bytes = _load_local_last_release(out_dir, last_release, last_digest, site_signed_bytes)
    local_last_doc = strict_json(local_last_bytes, what=f"local release {last_release}")
    local_last_hotels = canonicalize_hotels(local_last_doc.get("hotels"), f"local release {last_release}")

    if canonical_json(inventory_hotels) != canonical_json(local_last_hotels):
        diff = describe_hotels_diff(local_last_hotels, inventory_hotels)
        raise RefusalError(
            f"inventory differs from last release {last_release} ({diff}); "
            "daily renewal only re-signs unchanged inventory. If this change is intentional, "
            "run the manual signed_list flow (scripts/cathedral_sealed_hotels_publish.py) "
            "and update cathedral-site before resuming daily renewal"
        )
    if canonical_json(inventory_hotels) != canonical_json(site_hotels):
        diff = describe_hotels_diff(site_hotels, inventory_hotels)
        raise RefusalError(
            f"inventory differs from site {base_ref} release {site_release} ({diff}); "
            "daily renewal only re-signs unchanged inventory. If this change is intentional, "
            "run the manual signed_list flow (scripts/cathedral_sealed_hotels_publish.py) "
            "and update cathedral-site before resuming daily renewal"
        )
    check_unsigned_matches_signed(site_unsigned_bytes, inventory_hotels)

    # 4. Check existing open renewal PRs BEFORE signing so repeated runs stay idempotent
    # and never pile up conflicting data/hotel-list-* PRs.
    pr_env = _gh_env(environ, gh_token)
    open_renewal_prs: list[dict[str, Any]] = []
    inspected: list[tuple[dict[str, Any], dict[str, Any]]] = []
    if not dry_run_pr:
        open_renewal_prs = _list_open_renewal_prs(
            gh_bin=gh_bin,
            gh_repo=gh_repo,
            site_base=site_base,
            branch_prefix=branch_prefix,
            env=pr_env,
            secrets=secrets,
        )
        fresh_threshold_seconds = open_pr_fresh_hours * 3600.0
        for pr in open_renewal_prs:
            info = _inspect_open_pr(
                pr,
                git_bin=git_bin,
                site_repo=site_repo,
                site_remote=site_remote,
                inventory_hotels=inventory_hotels,
                environ=environ,
                pins_path=verify_pins,
                git_env=git_env,
                secrets=secrets,
                now=now,
                fresh_threshold_seconds=fresh_threshold_seconds,
            )
            if info.get("inventory_mismatch"):
                raise RefusalError(
                    f"open PR #{pr['number']} ({pr['headRefName']}) changes hotels/measurements "
                    f"({info.get('diff')}); merge or close it via the manual signed_list flow "
                    "before resuming daily renewal"
                )
            if info.get("key_id") != site_doc.get("key_id"):
                raise RefusalError(
                    f"open PR #{pr['number']} ({pr['headRefName']}) is signed with key_id "
                    f"{info.get('key_id')!r}, not the site's {site_doc.get('key_id')!r}; key rotation "
                    "goes through the manual signed_list flow, so this job will not skip on or close it"
                )
            inspected.append((pr, info))

        if inspected:
            newest_pr, newest_info = inspected[-1]
            if newest_info["fresh"]:
                closed_older = _close_superseded_prs(
                    gh_bin=gh_bin,
                    gh_repo=gh_repo,
                    stale_prs=[p for p, _ in inspected[:-1]],
                    keep_number=newest_pr["number"],
                    replacement_url=newest_pr["url"],
                    replacement_number=newest_pr["number"],
                    replacement_release=newest_info.get("release"),
                    replacement_valid_until=newest_info.get("valid_until"),
                    env=pr_env,
                    secrets=secrets,
                )
                _record_open_pr_in_state(
                    alarm_state_path,
                    {
                        "number": newest_pr["number"],
                        "url": newest_pr["url"],
                        "branch": newest_pr["headRefName"],
                        "release": newest_info.get("release"),
                    },
                )
                _log(
                    f"fresh renewal PR #{newest_pr['number']} ({newest_pr['url']}) is already open; "
                    "skipping signing"
                )
                return {
                    "skipped": True,
                    "reason": "fresh_pr_open",
                    "release": newest_info.get("release"),
                    "previous_release": site_release,
                    "branch": newest_pr["headRefName"],
                    "pushed": False,
                    "pr_number": newest_pr["number"],
                    "pr_url": newest_pr["url"],
                    "closed_superseded": closed_older,
                }

    # 5. Refuse before signing if the target branch already exists on the remote.
    remote_ref = _run_cmd(
        [git_bin, "-C", str(site_repo), "ls-remote", "--heads", site_remote, branch_name],
        env=git_env,
        secrets=secrets,
    )
    if remote_ref.returncode != 0:
        raise RefusalError(
            f"git ls-remote failed: {_scrub(remote_ref.stderr.strip(), secrets)}"
        )
    if remote_ref.stdout.strip():
        raise RefusalError(f"remote branch {branch_name} already exists on {site_remote}")

    # 6. Sign and verify unchanged inventory via ops/sealed-hotels-renew.sh --no-upload.
    renew_env = {
        k: v
        for k, v in environ.items()
        if not k.startswith("CLOUDFLARE_")
        and k not in ("SEALED_HOTELS_KV_NAMESPACE_ID", "GH_TOKEN", "GITHUB_TOKEN")
    }
    renew_env["CATHEDRAL_SANDBOX_DIR"] = str(_repo_root(environ))
    renew_env["PYTHON"] = _python_bin(environ)
    renew_proc = _run_cmd(
        ["bash", str(renew_script), "--no-upload"],
        env=renew_env,
        timeout=120,
        secrets=secrets,
    )
    if renew_proc.returncode != 0:
        err = _scrub(renew_proc.stderr.strip() or renew_proc.stdout.strip(), secrets)
        raise RefusalError(f"sealed-hotels-renew.sh --no-upload failed: {err}")
    try:
        renew_summary = json.loads(renew_proc.stdout.strip())
    except ValueError as exc:
        raise RefusalError("sealed-hotels-renew.sh --no-upload returned invalid JSON") from exc

    release = renew_summary.get("release")
    digest = renew_summary.get("digest")
    if release != expected_release:
        raise RefusalError(f"renew script signed release {release}, expected {expected_release}")
    if not isinstance(digest, str) or _DIGEST_RE.fullmatch(digest) is None:
        raise RefusalError(f"renew script returned invalid digest {digest!r}")
    if renew_summary.get("uploaded") is not False:
        raise RefusalError("renew script did not honour --no-upload")

    digest_hex = digest.removeprefix("sha256:")
    release_file = out_dir / f"release-{release}.json"
    if not release_file.is_file():
        raise RefusalError(f"signed release file missing at {release_file}")
    signed_bytes = release_file.read_bytes()
    actual_digest = "sha256:" + hashlib.sha256(signed_bytes).hexdigest()
    if actual_digest != digest:
        raise RefusalError(f"signed file digest {actual_digest} does not match reported {digest}")

    # Belt-and-suspenders post-sign check before touching git.
    new_doc = strict_json(signed_bytes, what=f"release {release}")
    new_hotels = canonicalize_hotels(new_doc.get("hotels"), f"release {release}")
    if canonical_json(new_hotels) != canonical_json(site_hotels):
        raise RefusalError("post-sign check failed: signed hotels differ from site base")
    if new_doc.get("key_id") != site_doc.get("key_id"):
        raise RefusalError("post-sign check failed: key_id differs from site base")

    verifier_line = ""
    for line in renew_proc.stderr.splitlines():
        if "PASS release " in line:
            verifier_line = line.split("sealed-hotels-renew: ", 1)[-1].strip()
            break
    if not verifier_line:
        verifier_line = f"PASS release {release} digest {digest}"

    # 6. Prepare an isolated worktree of cathedral-site, write only the two signed files,
    # verify renewal-only invariants, commit, push, and open a non-draft PR.
    with tempfile.TemporaryDirectory(prefix="sealed-hotels-site-wt-") as tmp_dir:
        wt_path = Path(tmp_dir) / "site"
        wt_add = _run_cmd(
            [git_bin, "-C", str(site_repo), "worktree", "add", "-b", branch_name, str(wt_path), base_ref],
            env=git_env,
            secrets=secrets,
        )
        if wt_add.returncode != 0:
            raise RefusalError(
                f"git worktree add failed: {_scrub(wt_add.stderr.strip(), secrets)}"
            )
        try:
            signed_target = wt_path / SIGNED_REL_PATH
            archive_target = wt_path / ARCHIVE_REL_DIR / f"{digest_hex}.json"
            unsigned_target = wt_path / UNSIGNED_REL_PATH
            if not signed_target.is_file() or not unsigned_target.is_file():
                raise RefusalError(
                    f"cathedral-site missing {SIGNED_REL_PATH} or {UNSIGNED_REL_PATH}"
                )
            if archive_target.exists():
                raise RefusalError(f"archive file already exists: {archive_target.name}")

            archive_target.parent.mkdir(parents=True, exist_ok=True)
            signed_target.write_bytes(signed_bytes)
            archive_target.write_bytes(signed_bytes)

            # Confirm git sees ONLY the two signed files (approved-measurements.json untouched).
            status_proc = _run_cmd(
                [git_bin, "-C", str(wt_path), "status", "--porcelain"],
                env=git_env,
                secrets=secrets,
            )
            if status_proc.returncode != 0:
                raise RefusalError("git status failed in site worktree")
            dirty_paths = sorted(
                line[3:].strip() for line in status_proc.stdout.splitlines() if len(line) > 3
            )
            expected_paths = sorted([SIGNED_REL_PATH, f"{ARCHIVE_REL_DIR}/{digest_hex}.json"])
            if dirty_paths != expected_paths:
                raise RefusalError(
                    f"unexpected worktree changes {dirty_paths}; expected exactly {expected_paths}"
                )

            stage_proc = _run_cmd(
                [git_bin, "-C", str(wt_path), "add", "--", *expected_paths],
                env=git_env,
                secrets=secrets,
            )
            if stage_proc.returncode != 0:
                raise RefusalError(f"git add failed: {_scrub(stage_proc.stderr.strip(), secrets)}")

            hotels_count = len(new_hotels)
            measurements_count = sum(len(entry["measurements"]) for entry in new_hotels.values())
            commit_title = f"Renew signed sealed hotel list to release {release}"
            commit_msg = (
                f"{commit_title}\n\n"
                f"Time-only renewal: hotels object is byte-equal to release {site_release}\n"
                f"({hotels_count} hotels, {measurements_count} measurements). "
                f"{UNSIGNED_REL_PATH} unchanged.\n"
                f"Valid {new_doc['valid_from']} to {new_doc['valid_until']}.\n"
                f"Digest: {digest}\n"
            )
            commit_proc = _run_cmd(
                [git_bin, "-C", str(wt_path), "commit", "-m", commit_msg],
                env=git_env,
                secrets=secrets,
            )
            if commit_proc.returncode != 0:
                raise RefusalError(
                    f"git commit failed: {_scrub(commit_proc.stderr.strip(), secrets)}"
                )

            # Run the exact renewal-only PR check on the committed diff before pushing.
            verify_renewal_git(
                wt_path,
                base_ref,
                "HEAD",
                environ=environ,
                pins_path=verify_pins,
                now_utc=now_utc,
            )

            pr_body = _format_pr_body(
                previous_release=site_release,
                previous_valid_until=str(site_doc["valid_until"]),
                release=release,
                digest=digest,
                key_id=str(new_doc["key_id"]),
                generated_at=str(new_doc["generated_at"]),
                valid_from=str(new_doc["valid_from"]),
                valid_until=str(new_doc["valid_until"]),
                byte_length=len(signed_bytes),
                hotels_count=hotels_count,
                measurements_count=measurements_count,
                verifier_line=verifier_line,
            )

            if dry_run_pr:
                return {
                    "skipped": False,
                    "release": release,
                    "previous_release": site_release,
                    "digest": digest,
                    "branch": branch_name,
                    "valid_from": new_doc["valid_from"],
                    "valid_until": new_doc["valid_until"],
                    "pushed": False,
                    "pr_number": None,
                    "pr_url": None,
                    "closed_superseded": [],
                }

            push_proc = _run_cmd(
                [
                    git_bin,
                    "-C",
                    str(wt_path),
                    "push",
                    site_remote,
                    f"refs/heads/{branch_name}:refs/heads/{branch_name}",
                ],
                env=git_env,
                secrets=secrets,
            )
            if push_proc.returncode != 0:
                raise RefusalError(
                    f"git push {site_remote} {branch_name} failed: "
                    f"{_scrub(push_proc.stderr.strip(), secrets)}"
                )

            pr_cmd = [
                gh_bin,
                "pr",
                "create",
                "--repo",
                gh_repo,
                "--base",
                site_base,
                "--head",
                branch_name,
                "--title",
                commit_title,
                "--body-file",
                "-",
            ]
            labels = [
                lbl.strip()
                for lbl in environ.get("SEALED_HOTELS_PR_LABELS", "").split(",")
                if lbl.strip()
            ]
            for label in labels:
                pr_cmd.extend(["--label", label])

            pr_proc = _run_cmd(
                pr_cmd,
                cwd=wt_path,
                env=pr_env,
                stdin_text=pr_body,
                secrets=secrets,
            )
            if pr_proc.returncode != 0:
                raise RefusalError(
                    f"gh pr create failed (branch {branch_name} was pushed): "
                    f"{_scrub(pr_proc.stderr.strip() or pr_proc.stdout.strip(), secrets)}"
                )
            pr_url = pr_proc.stdout.strip().splitlines()[-1].strip() if pr_proc.stdout.strip() else ""
            pr_number = _parse_pr_number_from_url(pr_url)
            _record_open_pr_in_state(
                alarm_state_path,
                {
                    "number": pr_number,
                    "url": pr_url,
                    "branch": branch_name,
                    "release": release,
                },
            )
            closed_superseded = _close_superseded_prs(
                gh_bin=gh_bin,
                gh_repo=gh_repo,
                # Only PRs this run inspected (same key, same hotels) with an older release.
                stale_prs=[
                    p for p, i in inspected
                    if isinstance(i.get("release"), int) and i["release"] < release
                ],
                keep_number=pr_number,
                replacement_url=pr_url,
                replacement_number=pr_number,
                replacement_release=release,
                replacement_valid_until=str(new_doc["valid_until"]),
                env=pr_env,
                secrets=secrets,
            )
            _log(f"opened renewal PR for release {release}: {pr_url}")
            return {
                "skipped": False,
                "release": release,
                "previous_release": site_release,
                "digest": digest,
                "branch": branch_name,
                "valid_from": new_doc["valid_from"],
                "valid_until": new_doc["valid_until"],
                "pushed": True,
                "pr_number": pr_number,
                "pr_url": pr_url,
                "closed_superseded": closed_superseded,
            }
        finally:
            _run_cmd(
                [git_bin, "-C", str(site_repo), "worktree", "remove", "--force", str(wt_path)],
                env=git_env,
                secrets=secrets,
            )
            # Clean up the temporary local branch (remote holds the PR branch if pushed).
            _run_cmd(
                [git_bin, "-C", str(site_repo), "branch", "-D", branch_name],
                env=git_env,
                secrets=secrets,
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p_renew = sub.add_parser("renew", help="re-sign unchanged inventory and open a cathedral-site PR")
    p_renew.add_argument(
        "--dry-run-pr",
        action="store_true",
        help="sign and build the renewal commit locally, but do not push or call gh pr create",
    )
    p_renew.add_argument(
        "--skip-alarm",
        action="store_true",
        help="do not run the post-run served-list expiry check",
    )
    p_renew.add_argument("--now", help=argparse.SUPPRESS)

    p_check = sub.add_parser("check-served", help="check served signed list and alarm Core chat if < 6h left")
    p_check.add_argument("--no-telegram", action="store_true", help="evaluate without sending Telegram alerts")
    p_check.add_argument("--now", help=argparse.SUPPRESS)

    p_verify = sub.add_parser("verify-pr", help="verify a cathedral-site diff is strictly renewal-only")
    p_verify.add_argument("--repo", required=True, type=Path, help="path to cathedral-site git checkout")
    p_verify.add_argument("--base", default="origin/main", help="base git ref (default origin/main)")
    p_verify.add_argument("--head", default="HEAD", help="head git ref (default HEAD)")
    p_verify.add_argument("--pins", help="optional pin file override")
    p_verify.add_argument("--now", help=argparse.SUPPRESS)

    args = parser.parse_args(argv)
    environ = dict(os.environ)

    try:
        now_utc = parse_utc(args.now, "--now") if getattr(args, "now", None) else None
        if args.command == "renew":
            summary = run_renew(
                environ,
                now_utc=now_utc,
                dry_run_pr=args.dry_run_pr,
                skip_alarm=args.skip_alarm,
            )
            print(json.dumps(summary, sort_keys=True))
            return 0
        if args.command == "check-served":
            code, summary = run_check_served(
                environ,
                now_utc=now_utc,
                no_telegram=args.no_telegram,
            )
            print(json.dumps(summary, sort_keys=True))
            return code
        if args.command == "verify-pr":
            summary = verify_renewal_git(
                args.repo,
                args.base,
                args.head,
                environ=environ,
                pins_path=args.pins,
                now_utc=now_utc,
            )
            print(json.dumps(summary, sort_keys=True))
            return 0
    except RefusalError as exc:
        _log(f"refusing: {exc}")
        return 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
