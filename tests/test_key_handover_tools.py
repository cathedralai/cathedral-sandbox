"""Signer and checker tools. Every key here is a throwaway made in the test."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

KIT = Path(__file__).resolve().parents[1] / "room-kit"
SIGN, VERIFY = KIT / "sign_handover_approval.py", KIT / "verify_handover_approval.py"
M, NEW, CHIP, HOTEL = "ab" * 48, "99" * 48, "cd" * 64, "fra-1"
RID = "5a" * 32


def run(script, *args):
    return subprocess.run(
        [sys.executable, str(script), *map(str, args)], check=False, capture_output=True, timeout=60
    )


@pytest.fixture
def env(tmp_path):
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    (tmp_path / "seed").write_bytes(seed)
    (tmp_path / "pub").write_bytes(
        key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    return tmp_path


def sign_args(d, *extra, after="2026-12-11T10:00:00Z"):
    return [
        "--hotel", HOTEL, "--from-measurement", M, "--from-report-id", RID, "--to-measurement", NEW, "--chip", CHIP,
        "--release", 5, "--not-before", "2026-12-10T10:00:00Z", "--not-after", after,
        "--public-key", d / "pub", "--out-doc", d / "doc", "--out-sig", d / "sig", *extra,
    ]  # fmt: skip


def verify(d, hotel=HOTEL, rid=RID):
    return run(VERIFY, d / "doc", d / "sig", d / "pub", "--hotel", hotel, "--own-measurement", M,
               "--own-report-id", rid, "--successor-measurement", NEW, "--chip", CHIP, "--now", "2026-12-10T12:00:00Z",
               "--watermark", 5)  # fmt: skip


def test_sign_then_verify_ok(env):
    r = run(SIGN, *sign_args(env, "--test-key-file", env / "seed", "--i-know-this-is-a-test-key"))
    assert r.returncode == 0, r.stderr
    assert b"TEST KEY" in r.stderr and len(r.stdout.strip()) == 64
    assert (env / "sig").stat().st_size == 64
    v = verify(env)
    assert v.returncode == 0 and v.stdout.strip() == b"ok"


def test_test_key_needs_flag(env):
    r = run(SIGN, *sign_args(env, "--test-key-file", env / "seed"))
    assert r.returncode != 0 and not (env / "doc").exists()


def test_wrong_signature_from_command_writes_nothing(env):
    bad = f"{sys.executable} -c \"import sys; sys.stdout.buffer.write(b'x'*64)\""
    r = run(SIGN, *sign_args(env, "--sign-command", bad))
    assert r.returncode != 0
    assert not (env / "doc").exists() and not (env / "sig").exists()


def test_good_sign_command_works(env):
    prog = (
        "import sys; from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K; "
        f"sys.stdout.buffer.write(K.from_private_bytes(open(r'{env / 'seed'}','rb').read()).sign(sys.stdin.buffer.read()))"
    )
    r = run(SIGN, *sign_args(env, "--sign-command", f'{sys.executable} -c "{prog}"'))
    assert r.returncode == 0, r.stderr
    assert verify(env).returncode == 0


def test_49h_window_refused(env):
    r = run(SIGN, *sign_args(env, "--test-key-file", env / "seed", "--i-know-this-is-a-test-key",
                             after="2026-12-12T11:00:00Z"))  # fmt: skip
    assert r.returncode != 0
    assert not (env / "doc").exists() and not (env / "sig").exists()


def test_checker_wrong_hotel(env):
    run(SIGN, *sign_args(env, "--test-key-file", env / "seed", "--i-know-this-is-a-test-key"))
    v = verify(env, hotel="other-1")
    assert v.returncode != 0 and v.stdout.strip() == b"hotel_mismatch"


def test_checker_other_launch_is_boot_mismatch(env):
    run(SIGN, *sign_args(env, "--test-key-file", env / "seed", "--i-know-this-is-a-test-key"))
    v = verify(env, rid="6b" * 32)
    assert v.returncode != 0 and v.stdout.strip() == b"boot_mismatch"


def test_signer_refuses_a_bad_report_id(env):
    args = sign_args(env, "--test-key-file", env / "seed", "--i-know-this-is-a-test-key")
    args[args.index(RID)] = "00" * 32
    r = run(SIGN, *args)
    assert r.returncode != 0 and not (env / "doc").exists()
