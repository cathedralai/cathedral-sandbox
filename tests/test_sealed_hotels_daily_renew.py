"""Tests for ops/sealed-hotels-daily-renew.py and its systemd units.

Uses the real ops/sealed-hotels-renew.sh --no-upload, real publisher, real
standalone verifier, a local bare git remote + clone simulating
cathedralai/cathedral-site, a fake `gh` CLI executable, and local HTTP servers
for the served signed list and Telegram Bot API.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
DAILY_SCRIPT = ROOT / "ops" / "sealed-hotels-daily-renew.py"
RENEW_SERVICE = ROOT / "ops" / "sealed-hotels-daily-renew.service"
RENEW_TIMER = ROOT / "ops" / "sealed-hotels-daily-renew.timer"
ALARM_SERVICE = ROOT / "ops" / "sealed-hotels-expiry-alarm.service"
ALARM_TIMER = ROOT / "ops" / "sealed-hotels-expiry-alarm.timer"
ENV_EXAMPLE = ROOT / "ops" / "sealed-hotels-daily-renew.env.example"
PUBLISHER = ROOT / "scripts" / "cathedral_sealed_hotels_publish.py"

GH_TOKEN_CANARY = "site-pr-test-token-canary-9a8b7c6d"
TG_TOKEN_CANARY = "tg-alert-test-token-canary-4e5f"
CORE_CHAT_ID = "-100999888777"

HOTELS = {
    "renew-hotel-a": {
        "chip_id": "ab" * 64,
        "measurements": ["11" * 48, "22" * 48],
    },
    "renew-hotel-b": {
        "chip_id": "cd" * 64,
        "measurements": ["33" * 48],
    },
}


class FakeHTTP:
    """Local HTTP server acting as both cathedral.computer and api.telegram.org."""

    def __init__(self) -> None:
        self.served_status = 200
        self.served_body: bytes = b"{}"
        self.tg_status = 200
        self.tg_messages: list[dict[str, object]] = []
        self.tg_paths: list[str] = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def _handler(self):
        srv = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:
                pass

            def _reply(self, status: int, body: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if self.path == "/approved-measurements.signed.json":
                    self._reply(srv.served_status, srv.served_body)
                else:
                    self._reply(404, b"not found")

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                srv.tg_paths.append(self.path)
                if self.path == f"/bot{TG_TOKEN_CANARY}/sendMessage":
                    if srv.tg_status == 200:
                        srv.tg_messages.append(json.loads(raw.decode("utf-8")))
                    self._reply(srv.tg_status, b'{"ok":true}')
                else:
                    self._reply(401, b'{"ok":false}')

        return Handler

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _private(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    path.chmod(0o600)
    return path


def _pins(path: Path, keys: dict[str, Ed25519PrivateKey], *, not_after_days: int = 30) -> Path:
    now = datetime.now(UTC)
    entries = {}
    for key_id, key in keys.items():
        pub = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        entries[key_id] = {
            "algorithm": "ed25519",
            "public_key_hex": pub.hex(),
            "not_before": (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "not_after": (now + timedelta(days=not_after_days)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
    path.write_text(
        json.dumps({"schema": "cathedral_sealed_hotels_pins_v1", "keys": entries}),
        encoding="utf-8",
    )
    return path


def _make_unsigned_json(hotels: dict[str, dict[str, object]]) -> bytes:
    rows = []
    for hotel_id, entry in sorted(hotels.items()):
        for meas in entry["measurements"]:  # type: ignore[index]
            rows.append({"hotel": hotel_id, "measurement": meas})
    return (
        json.dumps(
            {
                "schema": "cathedral_approved_measurements_v1",
                "measurements": rows,
            },
            indent=2,
        )
        + "\n"
    ).encode("utf-8")


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test User",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test User",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    assert proc.returncode == 0, f"git {' '.join(args)} failed: {proc.stderr}"
    return proc


def _write_fake_gh(path: Path, record_file: Path, *, fail: bool = False) -> Path:
    script = (
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"record = {str(record_file)!r}\n"
        "entry = {\n"
        "    'argv': sys.argv[1:],\n"
        "    'stdin': sys.stdin.read(),\n"
        "    'gh_token_present': bool(os.environ.get('GH_TOKEN')),\n"
        "    'gh_token_matches': os.environ.get('GH_TOKEN') == "
        f"{GH_TOKEN_CANARY!r},\n"
        "}\n"
        "existing = []\n"
        "if os.path.exists(record):\n"
        "    existing = json.load(open(record, 'r', encoding='utf-8'))\n"
        "existing.append(entry)\n"
        "json.dump(existing, open(record, 'w', encoding='utf-8'))\n"
        + ("print('simulated gh failure', file=sys.stderr)\nsys.exit(1)\n" if fail else
           "print('https://github.com/cathedralai/cathedral-site/pull/9999')\n")
    )
    path.write_text(script, encoding="utf-8")
    path.chmod(0o755)
    return path


def _sign_release(
    *,
    config: Path,
    pins: Path,
    inventory: Path,
    state: Path,
    out: Path,
    init_state: bool = False,
    release: int | None = None,
    lifetime_hours: int = 24,
) -> dict[str, object]:
    cmd = [
        sys.executable,
        str(PUBLISHER),
        "--signer-config",
        str(config),
        "--pins",
        str(pins),
        "--inventory",
        str(inventory),
        "--state",
        str(state),
        "--out-dir",
        str(out),
        "--lifetime-hours",
        str(lifetime_hours),
    ]
    if init_state:
        cmd.append("--init-state")
    if release is not None:
        cmd.extend(["--release", str(release)])
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


@pytest.fixture
def world(tmp_path: Path):
    key1 = Ed25519PrivateKey.generate()
    key2 = Ed25519PrivateKey.generate()
    keydir = tmp_path / "keys"
    keydir.mkdir(mode=0o700)

    def write_signer_config(name: str, key: Ed25519PrivateKey, key_id: str) -> Path:
        pem = _private(
            keydir / f"{name}.pem",
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(b"pw"),
            ),
        )
        pw = _private(keydir / f"{name}.pass", b"pw")
        return _private(
            keydir / f"{name}.json",
            json.dumps(
                {
                    "sealed_hotels": {
                        "backend": "local_file",
                        "key_id": key_id,
                        "path": str(pem),
                        "passphrase_path": str(pw),
                    }
                }
            ).encode(),
        )

    config1 = write_signer_config("signer1", key1, "renew-test-1")
    config2 = write_signer_config("signer2", key2, "renew-test-2")
    pins = _pins(tmp_path / "pins.json", {"renew-test-1": key1, "renew-test-2": key2})

    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({"hotels": HOTELS}), encoding="utf-8")
    state = tmp_path / "state" / "publisher-state.json"
    out = tmp_path / "releases"
    out.mkdir()
    alarm_state = tmp_path / "state" / "expiry-alarm-state.json"

    rel1 = _sign_release(
        config=config1,
        pins=pins,
        inventory=inventory,
        state=state,
        out=out,
        init_state=True,
        release=1,
        lifetime_hours=12,
    )
    rel1_bytes = (out / "release-1.json").read_bytes()
    rel1_hex = hashlib.sha256(rel1_bytes).hexdigest()

    # Build bare remote + local clone of cathedral-site at release 1.
    bare = tmp_path / "cathedral-site.git"
    bare.mkdir()
    _git(bare, "init", "--bare", "-b", "main")

    seed = tmp_path / "seed"
    seed.mkdir()
    _git(seed, "init", "-b", "main")
    (seed / "public" / "approved-measurements").mkdir(parents=True)
    unsigned_bytes = _make_unsigned_json(HOTELS)
    (seed / "public" / "approved-measurements.json").write_bytes(unsigned_bytes)
    (seed / "public" / "approved-measurements.signed.json").write_bytes(rel1_bytes)
    (seed / "public" / "approved-measurements" / f"{rel1_hex}.json").write_bytes(rel1_bytes)
    _git(seed, "add", ".")
    _git(seed, "commit", "-m", "Initial release 1")
    _git(seed, "remote", "add", "origin", str(bare))
    _git(seed, "push", "origin", "main")

    site_clone = tmp_path / "cathedral-site"
    clone_proc = subprocess.run(
        ["git", "clone", str(bare), str(site_clone)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert clone_proc.returncode == 0, clone_proc.stderr

    gh_record = tmp_path / "gh-calls.json"
    fake_gh = _write_fake_gh(tmp_path / "fake-gh", gh_record)
    gh_token_file = _private(keydir / "gh-token", (GH_TOKEN_CANARY + "\n").encode())
    tg_token_file = _private(keydir / "tg-token", (TG_TOKEN_CANARY + "\n").encode())

    http = FakeHTTP()
    http.served_body = rel1_bytes

    env = {
        "PATH": os.environ["PATH"],
        "PYTHON": sys.executable,
        "CATHEDRAL_SANDBOX_DIR": str(ROOT),
        "SEALED_HOTELS_SIGNER_CONFIG": str(config1),
        "SEALED_HOTELS_INVENTORY": str(inventory),
        "SEALED_HOTELS_PINS": str(pins),
        "SEALED_HOTELS_VERIFY_PINS": str(pins),
        "SEALED_HOTELS_STATE": str(state),
        "SEALED_HOTELS_OUT_DIR": str(out),
        "SEALED_HOTELS_LIFETIME_HOURS": "24",
        "SEALED_HOTELS_SITE_REPO": str(site_clone),
        "SEALED_HOTELS_GH_BIN": str(fake_gh),
        "SEALED_HOTELS_GITHUB_TOKEN_FILE": str(gh_token_file),
        "SEALED_HOTELS_SERVED_URL": f"{http.base}/approved-measurements.signed.json",
        "SEALED_HOTELS_ALARM_THRESHOLD_HOURS": "6",
        "SEALED_HOTELS_ALARM_REPEAT_SECONDS": "3600",
        "SEALED_HOTELS_ALARM_STATE": str(alarm_state),
        "SEALED_HOTELS_TELEGRAM_API_BASE": http.base,
        "SEALED_HOTELS_TELEGRAM_TOKEN_FILE": str(tg_token_file),
        "SEALED_HOTELS_TELEGRAM_CHAT_ID": CORE_CHAT_ID,
    }
    yield {
        "env": env,
        "tmp": tmp_path,
        "bare": bare,
        "site": site_clone,
        "seed": seed,
        "inventory": inventory,
        "state": state,
        "out": out,
        "alarm_state": alarm_state,
        "pins": pins,
        "config1": config1,
        "config2": config2,
        "gh_record": gh_record,
        "gh_token_file": gh_token_file,
        "tg_token_file": tg_token_file,
        "http": http,
        "rel1": rel1,
        "rel1_bytes": rel1_bytes,
        "unsigned_bytes": unsigned_bytes,
    }
    http.close()


def _run(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(DAILY_SCRIPT), *args],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        cwd="/",
    )


def _no_secrets(proc: subprocess.CompletedProcess[str]) -> None:
    for secret in (GH_TOKEN_CANARY, TG_TOKEN_CANARY):
        assert secret not in proc.stdout
        assert secret not in proc.stderr


def _last_release(state: Path) -> int:
    return int(json.loads(state.read_text(encoding="utf-8"))["last_release"])


# --------------------------------------------------------------- renew tests


def test_daily_renew_signs_pushes_branch_and_opens_non_draft_pr(world) -> None:
    proc = _run(world["env"], "renew")
    assert proc.returncode == 0, proc.stderr
    _no_secrets(proc)

    summary = json.loads(proc.stdout)
    assert summary["release"] == 2
    assert summary["previous_release"] == 1
    assert summary["branch"] == "data/hotel-list-2"
    assert summary["pushed"] is True
    assert summary["pr_url"] == "https://github.com/cathedralai/cathedral-site/pull/9999"
    assert _last_release(world["state"]) == 2

    signed_bytes = (world["out"] / "release-2.json").read_bytes()
    digest_hex = hashlib.sha256(signed_bytes).hexdigest()
    assert summary["digest"] == f"sha256:{digest_hex}"

    # Verify pushed branch in bare remote has ONLY the two signed files and untouched unsigned file.
    diff_files = _git(
        world["bare"], "diff", "--name-only", "refs/heads/main..refs/heads/data/hotel-list-2"
    ).stdout.splitlines()
    assert sorted(diff_files) == sorted(
        [
            "public/approved-measurements.signed.json",
            f"public/approved-measurements/{digest_hex}.json",
        ]
    )
    pushed_signed = subprocess.run(
        ["git", "-C", str(world["bare"]), "show", "refs/heads/data/hotel-list-2:public/approved-measurements.signed.json"],
        check=True,
        capture_output=True,
    ).stdout
    pushed_archive = subprocess.run(
        ["git", "-C", str(world["bare"]), "show", f"refs/heads/data/hotel-list-2:public/approved-measurements/{digest_hex}.json"],
        check=True,
        capture_output=True,
    ).stdout
    pushed_unsigned = subprocess.run(
        ["git", "-C", str(world["bare"]), "show", "refs/heads/data/hotel-list-2:public/approved-measurements.json"],
        check=True,
        capture_output=True,
    ).stdout
    assert pushed_signed == signed_bytes
    assert pushed_archive == signed_bytes
    assert pushed_unsigned == world["unsigned_bytes"]
    assert not pushed_signed.endswith(b"\n")

    # Fake gh was called for a non-draft PR, with token in env only (not argv or body).
    calls = json.loads(world["gh_record"].read_text(encoding="utf-8"))
    assert len(calls) == 1
    call = calls[0]
    assert "--draft" not in call["argv"]
    assert call["argv"][:4] == ["pr", "create", "--repo", "cathedralai/cathedral-site"]
    assert "--head" in call["argv"] and "data/hotel-list-2" in call["argv"]
    assert "--base" in call["argv"] and "main" in call["argv"]
    assert call["gh_token_present"] is True and call["gh_token_matches"] is True
    assert GH_TOKEN_CANARY not in " ".join(call["argv"])
    assert GH_TOKEN_CANARY not in call["stdin"]
    assert "Time-only renewal" in call["stdin"]
    assert "public/approved-measurements.json` is unchanged" in call["stdin"]

    # Local clone stayed clean on main with no leftover temp branches.
    assert _git(world["site"], "status", "--porcelain").stdout == ""
    branches = _git(world["site"], "branch", "--list").stdout
    assert "data/hotel-list-2" not in branches

    # verify-pr passes on the pushed branch!
    verify = _run(
        world["env"],
        "verify-pr",
        "--repo",
        str(world["bare"]),
        "--base",
        "refs/heads/main",
        "--head",
        "refs/heads/data/hotel-list-2",
        "--pins",
        str(world["pins"]),
    )
    assert verify.returncode == 0, verify.stderr
    verdict = json.loads(verify.stdout)
    assert verdict["renewal_only"] is True
    assert verdict["release"] == 2
    assert verdict["previous_release"] == 1
    assert verdict["hotels_count"] == 2
    assert verdict["measurements_count"] == 3


def test_inventory_measurement_order_only_difference_is_allowed(world) -> None:
    reordered = {
        "hotels": {
            "renew-hotel-b": HOTELS["renew-hotel-b"],
            "renew-hotel-a": {
                "chip_id": HOTELS["renew-hotel-a"]["chip_id"],
                "measurements": list(reversed(HOTELS["renew-hotel-a"]["measurements"])),
            },
        }
    }
    world["inventory"].write_text(json.dumps(reordered), encoding="utf-8")
    proc = _run(world["env"], "renew", "--dry-run-pr")
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["release"] == 2


@pytest.mark.parametrize(
    "mutation",
    ["add_hotel", "remove_hotel", "change_chip_id", "add_measurement", "remove_measurement"],
)
def test_inventory_diff_refuses_before_signing(world, mutation: str) -> None:
    mutated = json.loads(json.dumps({"hotels": HOTELS}))
    if mutation == "add_hotel":
        mutated["hotels"]["renew-hotel-c"] = {"chip_id": "ef" * 64, "measurements": ["44" * 48]}
    elif mutation == "remove_hotel":
        del mutated["hotels"]["renew-hotel-b"]
    elif mutation == "change_chip_id":
        mutated["hotels"]["renew-hotel-a"]["chip_id"] = "ff" * 64
    elif mutation == "add_measurement":
        mutated["hotels"]["renew-hotel-a"]["measurements"].append("55" * 48)
    elif mutation == "remove_measurement":
        mutated["hotels"]["renew-hotel-a"]["measurements"].pop()

    world["inventory"].write_text(json.dumps(mutated), encoding="utf-8")
    proc = _run(world["env"], "renew")
    assert proc.returncode != 0
    assert "inventory differs from last release" in proc.stderr
    _no_secrets(proc)
    # Zero release numbers burned, no branch pushed, no PR opened.
    assert _last_release(world["state"]) == 1
    assert not (world["out"] / "release-2.json").exists()
    assert not world["gh_record"].exists()
    assert _git(world["bare"], "branch", "--list", "data/hotel-list-2").stdout == ""


def test_site_ahead_of_local_state_refuses_before_signing(world) -> None:
    # Advance site main to release 5 while local state stays at 1.
    other_state = world["tmp"] / "other-state.json"
    other_out = world["tmp"] / "other-out"
    other_out.mkdir()
    _sign_release(
        config=world["config1"],
        pins=world["pins"],
        inventory=world["inventory"],
        state=other_state,
        out=other_out,
        init_state=True,
        release=5,
    )
    rel5 = (other_out / "release-5.json").read_bytes()
    rel5_hex = hashlib.sha256(rel5).hexdigest()
    (world["seed"] / "public" / "approved-measurements.signed.json").write_bytes(rel5)
    (world["seed"] / "public" / "approved-measurements" / f"{rel5_hex}.json").write_bytes(rel5)
    _git(world["seed"], "add", ".")
    _git(world["seed"], "commit", "-m", "Release 5")
    _git(world["seed"], "push", "origin", "main")

    proc = _run(world["env"], "renew")
    assert proc.returncode != 0
    assert "ahead of local publisher state" in proc.stderr
    assert _last_release(world["state"]) == 1


def test_existing_remote_branch_refuses_before_signing(world) -> None:
    _git(world["seed"], "checkout", "-b", "data/hotel-list-2")
    _git(world["seed"], "push", "origin", "data/hotel-list-2")

    proc = _run(world["env"], "renew")
    assert proc.returncode != 0
    assert "remote branch data/hotel-list-2 already exists" in proc.stderr
    assert _last_release(world["state"]) == 1
    assert not (world["out"] / "release-2.json").exists()


@pytest.mark.parametrize("problem", ["missing", "readable", "empty"])
def test_bad_github_token_file_refuses_before_signing(world, problem: str) -> None:
    env = dict(world["env"])
    if problem == "missing":
        env["SEALED_HOTELS_GITHUB_TOKEN_FILE"] = str(world["tmp"] / "missing-token")
    elif problem == "readable":
        world["gh_token_file"].chmod(0o644)
    elif problem == "empty":
        world["gh_token_file"].write_bytes(b"")

    proc = _run(env, "renew")
    assert proc.returncode != 0
    assert "refusing" in proc.stderr
    _no_secrets(proc)
    assert _last_release(world["state"]) == 1
    assert not (world["out"] / "release-2.json").exists()


def test_overlapping_daily_renew_lock_refuses_before_signing(world) -> None:
    lock = Path(str(world["state"]) + ".daily-renew.lock")
    with open(lock, "a", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        proc = _run(world["env"], "renew")
    assert proc.returncode != 0
    assert "another daily renewal holds" in proc.stderr
    assert _last_release(world["state"]) == 1


def test_renew_failure_still_triggers_core_alarm_if_served_list_low(world) -> None:
    # Make inventory differ so renew refuses, while served list has only 2 hours left.
    mutated = json.loads(json.dumps({"hotels": HOTELS}))
    mutated["hotels"]["renew-hotel-a"]["measurements"].append("99" * 48)
    world["inventory"].write_text(json.dumps(mutated), encoding="utf-8")

    # rel1 was signed with lifetime_hours=12; check at +10h -> 2h left (< 6h).
    rel1_doc = json.loads(world["rel1_bytes"])
    gen_at = datetime.strptime(rel1_doc["generated_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    check_now = (gen_at + timedelta(hours=10)).strftime("%Y-%m-%dT%H:%M:%SZ")

    proc = _run(world["env"], "renew", "--now", check_now)
    assert proc.returncode != 0
    assert "inventory differs" in proc.stderr
    _no_secrets(proc)
    # Core chat STILL got alerted because served list had < 6 h remaining!
    assert len(world["http"].tg_messages) == 1
    msg = world["http"].tg_messages[0]
    assert msg["chat_id"] == CORE_CHAT_ID
    assert "expires soon" in str(msg["text"]).lower()


# ----------------------------------------------------------- verify-pr tests


def _commit_site_branch(seed: Path, branch: str, files: dict[str, bytes]) -> None:
    _git(seed, "checkout", "main")
    _git(seed, "checkout", "-b", branch)
    for rel, content in files.items():
        target = seed / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    _git(seed, "add", ".")
    _git(seed, "commit", "-m", f"Test branch {branch}")


def test_verify_pr_rejects_non_renewal_changes(world) -> None:
    # Sign a valid release 2 (unchanged hotels) first.
    _sign_release(
        config=world["config1"],
        pins=world["pins"],
        inventory=world["inventory"],
        state=world["state"],
        out=world["out"],
        lifetime_hours=24,
    )
    rel2 = (world["out"] / "release-2.json").read_bytes()
    rel2_hex = hashlib.sha256(rel2).hexdigest()

    # 1. Touching public/approved-measurements.json must fail.
    _commit_site_branch(
        world["seed"],
        "bad-unsigned-touched",
        {
            "public/approved-measurements.signed.json": rel2,
            f"public/approved-measurements/{rel2_hex}.json": rel2,
            "public/approved-measurements.json": world["unsigned_bytes"] + b" ",
        },
    )
    res = _run(
        world["env"],
        "verify-pr",
        "--repo",
        str(world["seed"]),
        "--base",
        "main",
        "--head",
        "bad-unsigned-touched",
        "--pins",
        str(world["pins"]),
    )
    assert res.returncode != 0 and "must be unchanged" in res.stderr

    # 2. Touching any extra file must fail.
    _commit_site_branch(
        world["seed"],
        "bad-extra-file",
        {
            "public/approved-measurements.signed.json": rel2,
            f"public/approved-measurements/{rel2_hex}.json": rel2,
            "README.md": b"sneaky\n",
        },
    )
    res = _run(
        world["env"],
        "verify-pr",
        "--repo",
        str(world["seed"]),
        "--base",
        "main",
        "--head",
        "bad-extra-file",
        "--pins",
        str(world["pins"]),
    )
    assert res.returncode != 0 and "changed paths" in res.stderr

    # 3. Archive bytes mismatch must fail.
    _commit_site_branch(
        world["seed"],
        "bad-archive-bytes",
        {
            "public/approved-measurements.signed.json": rel2,
            f"public/approved-measurements/{rel2_hex}.json": rel2 + b"\n",
        },
    )
    res = _run(
        world["env"],
        "verify-pr",
        "--repo",
        str(world["seed"]),
        "--base",
        "main",
        "--head",
        "bad-archive-bytes",
        "--pins",
        str(world["pins"]),
    )
    assert res.returncode != 0 and "archive file bytes do not match" in res.stderr

    # 4. Validly signed measurement change must fail verify-pr!
    mutated_inv = world["tmp"] / "mutated-inv.json"
    mutated = json.loads(json.dumps({"hotels": HOTELS}))
    mutated["hotels"]["renew-hotel-a"]["measurements"].append("aa" * 48)
    mutated_inv.write_text(json.dumps(mutated), encoding="utf-8")
    _sign_release(
        config=world["config1"],
        pins=world["pins"],
        inventory=mutated_inv,
        state=world["state"],
        out=world["out"],
        lifetime_hours=24,
    )
    rel3 = (world["out"] / "release-3.json").read_bytes()
    rel3_hex = hashlib.sha256(rel3).hexdigest()
    _commit_site_branch(
        world["seed"],
        "bad-measurement-change",
        {
            "public/approved-measurements.signed.json": rel3,
            f"public/approved-measurements/{rel3_hex}.json": rel3,
        },
    )
    res = _run(
        world["env"],
        "verify-pr",
        "--repo",
        str(world["seed"]),
        "--base",
        "main",
        "--head",
        "bad-measurement-change",
        "--pins",
        str(world["pins"]),
    )
    assert res.returncode != 0 and "hotels changed" in res.stderr

    # 5. Validly signed key rotation (renew-test-1 -> renew-test-2) must fail verify-pr!
    _sign_release(
        config=world["config2"],
        pins=world["pins"],
        inventory=world["inventory"],
        state=world["state"],
        out=world["out"],
        lifetime_hours=24,
    )
    rel4 = (world["out"] / "release-4.json").read_bytes()
    rel4_hex = hashlib.sha256(rel4).hexdigest()
    _commit_site_branch(
        world["seed"],
        "bad-key-rotation",
        {
            "public/approved-measurements.signed.json": rel4,
            f"public/approved-measurements/{rel4_hex}.json": rel4,
        },
    )
    res = _run(
        world["env"],
        "verify-pr",
        "--repo",
        str(world["seed"]),
        "--base",
        "main",
        "--head",
        "bad-key-rotation",
        "--pins",
        str(world["pins"]),
    )
    assert res.returncode != 0 and "key_id changed" in res.stderr


# -------------------------------------------------------- check-served alarm


def test_served_alarm_lifecycle_under_6h_dedup_repeat_and_recovery(world) -> None:
    rel1_doc = json.loads(world["rel1_bytes"])
    gen_at = datetime.strptime(rel1_doc["generated_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    # rel1 has lifetime 12 h.

    # 1. At +3h: 9h left (>= 6h) -> ok, no alert.
    t1 = (gen_at + timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r1 = _run(world["env"], "check-served", "--now", t1)
    assert r1.returncode == 0, r1.stderr
    _no_secrets(r1)
    d1 = json.loads(r1.stdout)
    assert d1["state"] == "ok" and d1["alert_sent"] is False
    assert world["http"].tg_messages == []

    # 2. At +7h: 5h left (< 6h) -> alarm sent immediately!
    t2 = (gen_at + timedelta(hours=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r2 = _run(world["env"], "check-served", "--now", t2)
    assert r2.returncode == 2, r2.stderr
    _no_secrets(r2)
    d2 = json.loads(r2.stdout)
    assert d2["state"] == "alarm" and d2["reason"] == "expiring_soon" and d2["alert_sent"] is True
    assert len(world["http"].tg_messages) == 1
    assert "Release 1 has 5h left" in str(world["http"].tg_messages[0]["text"])
    assert TG_TOKEN_CANARY not in str(world["http"].tg_messages[0]["text"])

    # 3. At +7h 20m: still < 6h, inside 1h repeat window -> NO duplicate alert!
    t3 = (gen_at + timedelta(hours=7, minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r3 = _run(world["env"], "check-served", "--now", t3)
    assert r3.returncode == 2
    assert json.loads(r3.stdout)["alert_sent"] is False
    assert len(world["http"].tg_messages) == 1

    # 4. At +8h 5m: >= 1h since last alert -> hourly repeat alert sent!
    t4 = (gen_at + timedelta(hours=8, minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r4 = _run(world["env"], "check-served", "--now", t4)
    assert r4.returncode == 2
    assert json.loads(r4.stdout)["alert_sent"] is True
    assert len(world["http"].tg_messages) == 2

    # 5. Serve a fresh 24h release -> recovery notice sent once!
    _sign_release(
        config=world["config1"],
        pins=world["pins"],
        inventory=world["inventory"],
        state=world["state"],
        out=world["out"],
        lifetime_hours=24,
    )
    world["http"].served_body = (world["out"] / "release-2.json").read_bytes()
    t5 = (gen_at + timedelta(hours=8, minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r5 = _run(world["env"], "check-served", "--now", t5)
    assert r5.returncode == 0, r5.stderr
    d5 = json.loads(r5.stdout)
    assert d5["state"] == "ok" and d5["alert_sent"] is True
    assert len(world["http"].tg_messages) == 3
    assert "back to normal" in str(world["http"].tg_messages[2]["text"]).lower()

    # 6. Next healthy check sends nothing.
    t6 = (gen_at + timedelta(hours=8, minutes=40)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r6 = _run(world["env"], "check-served", "--now", t6)
    assert r6.returncode == 0
    assert json.loads(r6.stdout)["alert_sent"] is False
    assert len(world["http"].tg_messages) == 3


def test_served_alarm_handles_expired_max_age_http_error_and_tg_retry(world) -> None:
    rel1_doc = json.loads(world["rel1_bytes"])
    gen_at = datetime.strptime(rel1_doc["generated_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)

    # 1. Expired list (> 12h after gen_at).
    t_exp = (gen_at + timedelta(hours=13)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r_exp = _run(world["env"], "check-served", "--now", t_exp)
    assert r_exp.returncode == 2
    d_exp = json.loads(r_exp.stdout)
    assert d_exp["state"] == "alarm" and d_exp["reason"] == "expired"
    assert "expired" in str(world["http"].tg_messages[-1]["text"]).lower()

    # 2. List with valid_until=48h, checked at +20h -> generated_at + 24h has only 4h left (< 6h)!
    _sign_release(
        config=world["config1"],
        pins=world["pins"],
        inventory=world["inventory"],
        state=world["state"],
        out=world["out"],
        lifetime_hours=48,
    )
    rel2_bytes = (world["out"] / "release-2.json").read_bytes()
    rel2_doc = json.loads(rel2_bytes)
    gen2 = datetime.strptime(rel2_doc["generated_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    world["http"].served_body = rel2_bytes
    world["alarm_state"].unlink(missing_ok=True)
    t_age = (gen2 + timedelta(hours=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r_age = _run(world["env"], "check-served", "--now", t_age)
    assert r_age.returncode == 2
    d_age = json.loads(r_age.stdout)
    assert d_age["state"] == "alarm" and d_age["reason"] == "expiring_soon"
    assert d_age["remaining_seconds"] == 4 * 3600

    # 3. HTTP 500 with failing Telegram -> returns 1 and keeps old state so retry works once TG recovers.
    world["alarm_state"].unlink(missing_ok=True)
    world["http"].served_status = 500
    world["http"].tg_status = 500
    before_msgs = len(world["http"].tg_messages)
    r_fail = _run(world["env"], "check-served", "--now", t_age)
    assert r_fail.returncode == 1
    assert "HTTP 500" in r_fail.stderr
    _no_secrets(r_fail)
    assert not world["alarm_state"].exists()

    # Telegram recovers -> alert is delivered immediately on retry!
    world["http"].tg_status = 200
    r_retry = _run(world["env"], "check-served", "--now", t_age)
    assert r_retry.returncode == 2
    assert len(world["http"].tg_messages) == before_msgs + 1

    # 4. Tampered signature on served list -> verification_failed alarm!
    world["alarm_state"].unlink(missing_ok=True)
    tampered = json.loads(world["rel1_bytes"])
    tampered["release"] = 99
    world["http"].served_status = 200
    world["http"].served_body = json.dumps(
        tampered, sort_keys=True, separators=(",", ":")
    ).encode("ascii")
    t_ok = (gen_at + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r_bad = _run(world["env"], "check-served", "--now", t_ok)
    assert r_bad.returncode == 2
    d_bad = json.loads(r_bad.stdout)
    assert d_bad["state"] == "alarm" and d_bad["reason"] == "verification_failed"
    assert d_bad["alert_sent"] is True


def test_unsigned_list_mismatch_refuses_before_signing(world) -> None:
    bad_unsigned = json.loads(world["unsigned_bytes"])
    bad_unsigned["measurements"].append({"hotel": "renew-hotel-a", "measurement": "ee" * 48})
    (world["seed"] / "public" / "approved-measurements.json").write_text(
        json.dumps(bad_unsigned, indent=2) + "\n", encoding="utf-8"
    )
    _git(world["seed"], "add", "public/approved-measurements.json")
    _git(world["seed"], "commit", "-m", "Add mismatched unsigned row")
    _git(world["seed"], "push", "origin", "main")

    proc = _run(world["env"], "renew")
    assert proc.returncode != 0
    assert "missing from signed hotels" in proc.stderr
    assert _last_release(world["state"]) == 1
    assert not (world["out"] / "release-2.json").exists()


def test_gh_pr_create_failure_scrubs_token_and_cleans_local_repo(world) -> None:
    failing_gh = _write_fake_gh(world["tmp"] / "fake-gh-fail", world["gh_record"], fail=True)
    env = dict(world["env"], SEALED_HOTELS_GH_BIN=str(failing_gh))
    proc = _run(env, "renew")
    assert proc.returncode != 0
    assert "gh pr create failed" in proc.stderr
    assert "data/hotel-list-2" in proc.stderr
    _no_secrets(proc)
    assert _git(world["site"], "status", "--porcelain").stdout == ""
    assert "data/hotel-list-2" not in _git(world["site"], "branch", "--list").stdout


# -------------------------------------------------------- systemd unit tests


def _directives(path: Path) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith(("#", "[")) and "=" in line:
            key, _, value = line.partition("=")
            result.setdefault(key, []).append(value)
    return result


def test_systemd_units_and_env_example() -> None:
    renew_timer = _directives(RENEW_TIMER)
    assert renew_timer["OnCalendar"] == ["*-*-* 00/12:00:00 UTC"]
    assert renew_timer["Persistent"] == ["true"]
    assert renew_timer["Unit"] == ["sealed-hotels-daily-renew.service"]

    renew_service = _directives(RENEW_SERVICE)
    assert renew_service["Type"] == ["oneshot"]
    assert renew_service["EnvironmentFile"] == ["/etc/cathedral/sealed-hotels-daily-renew.env"]
    assert renew_service["ExecStart"] == [
        "/usr/bin/python3 -I ${CATHEDRAL_SANDBOX_DIR}/ops/sealed-hotels-daily-renew.py renew"
    ]
    assert renew_service["ProtectSystem"] == ["strict"]
    assert renew_service["ReadWritePaths"] == ["/var/lib/cathedral-sealed-hotels"]
    assert renew_service["NoNewPrivileges"] == ["true"]
    assert renew_service["PrivateTmp"] == ["true"]
    assert renew_service["UMask"] == ["0077"]

    alarm_timer = _directives(ALARM_TIMER)
    assert alarm_timer["OnUnitActiveSec"] == ["30min"]
    assert alarm_timer["Unit"] == ["sealed-hotels-expiry-alarm.service"]

    alarm_service = _directives(ALARM_SERVICE)
    assert alarm_service["Type"] == ["oneshot"]
    assert alarm_service["EnvironmentFile"] == ["/etc/cathedral/sealed-hotels-daily-renew.env"]
    assert alarm_service["ExecStart"] == [
        "/usr/bin/python3 -I ${CATHEDRAL_SANDBOX_DIR}/ops/sealed-hotels-daily-renew.py check-served"
    ]
    assert alarm_service["ProtectSystem"] == ["strict"]
    assert alarm_service["ReadWritePaths"] == ["/var/lib/cathedral-sealed-hotels"]

    env_text = ENV_EXAMPLE.read_text(encoding="utf-8")
    assert "SEALED_HOTELS_ALARM_THRESHOLD_HOURS=6" in env_text
    assert "SEALED_HOTELS_GITHUB_TOKEN_FILE=" in env_text
    assert "SEALED_HOTELS_TELEGRAM_TOKEN_FILE=" in env_text
    # Mode check on script itself: should have python shebang.
    assert DAILY_SCRIPT.read_text(encoding="utf-8").startswith("#!/usr/bin/env python3\n")
