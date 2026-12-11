"""Key handover piece 10, part b2: `carry` and `h-boot-test` of room-kit/sealed/sealed-handover-host.sh.

Both ends are REAL fronts (room_receipts.Server) over local HTTP:
  H = the successor routes (KeyHandoverSuccessor, PrepareStore, receive, blob seal), as in test_key_handover_successor_routes
  O = the old guest's challenge route (ChallengeStore) and HandoverRoute (the real field parser, real busy lock);
      only decide() and the wrap hook are fakes (the hook builds a REAL wrap for H's key, so H's receive opens it)
A field name that drifts in either route breaks these tests. The host is the fake host of
test_key_handover_host_script.py; its `curl` is a wrapper: attestation GETs as there, every other call goes to the
real curl against the local fronts, and every call's argv is recorded (no body may ever be in it).
"""
from __future__ import annotations

import base64
import os
import shutil
import stat
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "room-kit"))
sys.path.insert(0, str(ROOT))

import handover_precheck as hpre  # noqa: E402
import handover_route as hr  # noqa: E402
import handover_wrap as hw  # noqa: E402
import test_key_handover_host_script as th  # noqa: E402
import test_key_handover_route as tr  # noqa: E402
import test_key_handover_successor_routes as tsr  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey  # noqa: E402

REAL_CURL = shutil.which("curl")
pytestmark = pytest.mark.skipif(th.BASH is None or REAL_CURL is None, reason="needs bash and curl")
BEAR = "k" * 32

CURL = """#!/bin/bash
echo "$*" >> "$FAKE_CURLCALLS"
for a in "$@"; do case "$a" in http://*) url=$a;; esac; done
case "$url" in */room/attestation) exec "$FAKE_CURL_ATT" "$@";; esac
url2=${url/10.215.0.6:18090/127.0.0.1:$FAKE_H_PORT}
args=(); for a in "$@"; do [ "$a" = "$url" ] && a=$url2; args+=("$a"); done
[ -z "${FAKE_BEARER:-}" ] || args+=(-H "Authorization: Bearer $FAKE_BEARER")
case "$url" in */handover/prepare) [ -z "${FAKE_PREPARE_DELAY:-}" ] || sleep "$FAKE_PREPARE_DELAY";; esac
exec "$REAL_CURL" "${args[@]}"
"""
MV_FAIL = '#!/bin/bash\ncase "$*" in *handover-blob.part*) [ -z "${FAKE_MV_FAIL:-}" ] || exit 1;; esac\nexec /bin/mv "$@"\n'


class World:
    def __init__(self, monkeypatch, tmp_path):
        self.h = th.Host(tmp_path)
        h = self.h
        shutil.copy(h.bin / "curl", tmp_path / "curl-att")
        (h.bin / "curl").write_text(CURL)
        (h.bin / "mv").write_text(MV_FAIL)
        for n in ("curl", "mv"):
            (h.bin / n).chmod(0o755)
        self.calls = tmp_path / "curl-calls"
        # H: the real successor front
        _, self.hsrv, self.hup = tsr._serve(monkeypatch, tsr.ON)
        # O: the real challenge route and HandoverRoute; decide and the wrap hook are fakes
        self.o_hook_calls: list = []
        self.o_hook = self.good_hook
        self.o_decide_code = "ok"
        self.o_settings = {"approval_pubkey": b"p" * 32, "own_measurement": "aa" * 48, "hotel": "fra-1", "chip_id": "bb" * 64,
                           "own_report_id": "cc" * 32, "ark_sha256": "dd" * 32, "min_tcb": {"bootloader": 1}}

        def factory(rr, srv):
            def decide(*a, **k):   # positional order of handover_decide.decide: nonce is a[11], the store a[12]
                self.decide_args = a
                st = a[12].consume(a[11])
                if st != "ok":
                    return st, {}
                if self.o_decide_code != "ok":
                    return self.o_decide_code, {}
                return "ok", {"successor_pubkey": a[10], "nonce": a[11], "release": 1, "hotel": tsr.HOTEL}
            return hr.HandoverRoute(srv.key_handover, lambda: self.o_settings, hook=lambda d, k, n: self.o_hook(d, k, n),
                                    log=lambda line: None, decide=decide)
        _, self.osrv, self.oup = tr._front(monkeypatch, tsr.ON, factory)
        self.o_url = f"http://127.0.0.1:{self.osrv.server_address[1]}"

    def good_hook(self, details, key, nonce):
        self.o_hook_calls.append(1)
        wrap = hw.build_wrap(bytearray(tsr.OLD_KEY), {"hotel": tsr.HOTEL}, key, nonce)
        return 200, {"schema": "cathedral.key-handover/v1", "hotel": tsr.HOTEL, "release": 1, "wrap": wrap}

    def carry(self, **env):
        h = self.h
        e = dict(HANDOVER_O_URL=self.o_url, FAKE_CURLCALLS=self.calls, FAKE_CURL_ATT=h.root.parent / "curl-att",
                 FAKE_H_PORT=self.hsrv.server_address[1], REAL_CURL=REAL_CURL, FAKE_BEARER=BEAR,
                 HANDOVER_LAUNCH_GUEST=h.fake_launch, HANDOVER_HOST_NET=h.fake_net)
        e.update(env)
        return h.run("carry", str(h.old_env), str(h.new_env), str(h.new_img), str(h.approval), str(h.sig), **e)

    def stop(self):
        for s in (self.hsrv, self.osrv):
            s.shutdown()
        for u in (self.hup, self.oup):
            u.shutdown()

    # ---- what every end must look like
    def blob(self):
        return self.h.sdir / "handover-blob"

    def assert_clean(self):
        h = self.h
        assert not (h.sdir / "handover-h").exists(), "H folder left"
        assert list(h.tmpdir.iterdir()) == [], "temp folder left"
        assert [p.name for p in h.sdir.iterdir() if p.name.startswith("handover-blob")] in ([], ["handover-blob"])
        nets = (h.logs / "net.log").read_text().split("\n") if (h.logs / "net.log").exists() else []
        assert nets.count("up handover-h") == nets.count("down handover-h")   # link brought up = brought down
        pid = Path(str(h.logs / "launch.log") + ".pid")
        if pid.exists():
            p = int(pid.read_text())
            time.sleep(0.2)
            assert not Path(f"/proc/{p}").exists() or "Z" in Path(f"/proc/{p}/stat").read_text().split(")")[1][:3], "H still runs"

    def argv_text(self):
        return self.calls.read_text() if self.calls.exists() else ""


@pytest.fixture
def w(monkeypatch, tmp_path):
    world = World(monkeypatch, tmp_path)
    yield world
    world.stop()


def lines(r):
    return [x for x in r.stderr.split("\n") if x]


# ---------------------------------------------------------------- the good path
def test_good_path_blob_0600_h_stopped_no_body_in_argv(w):
    r = w.carry()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "carry: done" in r.stdout
    st = w.blob().stat()
    assert stat.S_IMODE(st.st_mode) == 0o600 and st.st_uid == os.getuid()
    text = w.blob().read_text()
    assert tsr.kt.blob_open(tsr.ROOT_NEW, tsr.HOTEL, base64.b64decode(text.strip())) == tsr.OLD_KEY   # H's own seal
    w.assert_clean()
    assert w.o_hook_calls == [1]
    # nothing of a body in argv, the log or the printed lines
    argv = w.argv_text()
    assert argv.count("--data-binary @") == 4                    # challenge, prepare, handover, receive
    approval_b64 = base64.b64encode(w.h.approval.read_bytes()).decode()
    sig_b64 = base64.b64encode(w.h.sig.read_bytes()).decode()
    nonce_hex = w.decide_args[11].hex()
    for secret in (approval_b64, sig_b64, nonce_hex, text.strip(), w.decide_args[10].hex()):
        assert secret not in argv and secret not in r.stdout + r.stderr
    # the four POSTs went to the right routes, in order
    order = [next(t for t in c.split() if t.startswith("http://")).split(":18090")[-1].split(str(w.osrv.server_address[1]))[-1]
             for c in argv.splitlines() if "-X POST" in c]
    assert order == ["/handover/challenge", "/handover/prepare", "/handover", "/handover/receive"], order


# ---------------------------------------------------------------- exit 1: nothing changed on O
def exit1(w, r, fragment):
    assert r.returncode == 1, r.stdout + r.stderr
    assert fragment in r.stderr and "nothing changed on the old guest" in r.stderr, r.stderr
    assert not w.blob().exists()
    w.assert_clean()


def test_exit1_challenge_refused(w):
    r = w.carry(FAKE_BEARER="wrong")        # the real front answers its one 401
    exit1(w, r, "challenge (HTTP 401, unauthorized)")
    assert w.o_hook_calls == []


def test_exit1_challenge_no_answer(w):
    r = w.carry(HANDOVER_O_URL="http://127.0.0.1:1")
    exit1(w, r, "challenge (HTTP 000, curl ")


def test_exit1_prepare_busy_409(w):
    got = tsr._call(w.hsrv, "/handover/prepare", {"nonce": tsr.NONCE.hex()})   # a pending key holds H's one slot
    assert got[0] == 200
    r = w.carry()
    exit1(w, r, "prepare failed (HTTP 409, handover_busy)")
    assert w.o_hook_calls == []


def test_exit1_o_refuses_handover_4xx(w):
    w.o_decide_code = "approval_invalid"      # the route answers 403 {"error": ...}
    r = w.carry()
    exit1(w, r, "refused /handover (HTTP 403, approval_invalid)")
    assert "opens its door for writes again" in r.stderr
    assert w.o_hook_calls == []


def test_exit1_o_not_ready_stopped_nothing(w):
    w.o_hook = lambda d, k, n: hpre.NOT_READY
    r = w.carry()
    exit1(w, r, "could not start the handover (HTTP 503, handover_not_ready)")


def test_exit1_the_nonce_is_too_old_and_o_is_not_called(w):
    r = w.carry(HANDOVER_NONCE_LIFE=2, HANDOVER_NONCE_MARGIN=1, FAKE_PREPARE_DELAY=1.5)
    exit1(w, r, "prepare took too long")
    assert "/handover was not called" in r.stderr
    assert w.o_hook_calls == [] and not hasattr(w, "decide_args")      # O saw only the challenge
    assert not any(c.endswith("/handover") for c in w.argv_text().splitlines())    # no call to O's /handover at all


# ---------------------------------------------------------------- exit 3: O may be or is quiesced
def exit3(w, r, fragment):
    assert r.returncode == 3, r.stdout + r.stderr
    assert fragment in r.stderr, r.stderr
    assert "room-sealed-hotel.service" in r.stderr and "key-handover-old-guest.md section 5" in r.stderr
    assert "did not restart it" in r.stderr
    w.assert_clean()


@pytest.mark.parametrize("stage", ["rollback", "broken", "close"])
def test_exit3_o_answers_5xx_with_a_stage(w, stage):
    w.o_hook = lambda d, k, n: hpre.QUIESCE_FAILED(stage)
    r = w.carry()
    exit3(w, r, f"HTTP 503, handover_quiesce_failed:{stage}")
    assert not w.blob().exists()


def test_exit3_o_answers_500(w):
    w.o_hook = lambda d, k, n: (500, {"error": "handover_failed"})
    exit3(w, w.carry(), "HTTP 500, handover_failed")


def test_exit3_no_answer_within_the_time_limit(w):
    def slow(d, k, n):
        time.sleep(3)
        return w.good_hook(d, k, n)
    w.o_hook = slow
    exit3(w, w.carry(HANDOVER_O_TIMEOUT=1), "no answer to /handover within 1s (curl 28)")


def test_exit3_receive_fails_after_o_200(w):
    other = X25519PrivateKey.generate().public_key().public_bytes_raw()

    def wrong_key(d, k, n):
        return 200, {"schema": "x", "hotel": tsr.HOTEL, "release": 1,
                     "wrap": hw.build_wrap(bytearray(tsr.OLD_KEY), {"hotel": tsr.HOTEL}, other, n)}
    w.o_hook = wrong_key
    r = w.carry()
    exit3(w, r, "receive failed after the old guest's 200 (HTTP 422, wrap_unopenable)")
    assert not w.blob().exists()


def test_exit3_o_200_without_a_wrap(w):
    w.o_hook = lambda d, k, n: (200, {"schema": "x"})
    exit3(w, w.carry(), "answered 200 but its answer has no usable wrap")


def test_exit3_blob_write_fails_and_no_half_file_is_left(w):
    r = w.carry(FAKE_MV_FAIL=1)
    exit3(w, r, "the blob could not be written")
    assert not w.blob().exists()


# ---------------------------------------------------------------- h-boot-test
def test_h_boot_test_needs_no_approval_and_never_calls_the_old_guest(w):
    h = w.h
    for f in (h.old_env, h.new_env):      # a test hotel with no pinned approval key yet
        f.write_text("".join(x + "\n" for x in f.read_text().split("\n") if "APPROVAL_PUBKEY" not in x and x))
    h.approval.unlink()
    h.sig.unlink()
    (h.sdir / "run" / "booted-image").unlink()     # not needed either
    r = h.run("h-boot-test", str(h.old_env), str(h.new_env), str(h.new_img),
              HANDOVER_LAUNCH_GUEST=h.fake_launch, HANDOVER_HOST_NET=h.fake_net, FAKE_CURLCALLS=w.calls,
              FAKE_CURL_ATT=h.root.parent / "curl-att", FAKE_H_PORT=w.hsrv.server_address[1], REAL_CURL=REAL_CURL)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "H front answered /handover/prepare: HTTP 401" in r.stdout      # no bearer, no approval: the one 401
    assert f"H measurement: {th.NEW_M}" in r.stdout
    argv = w.argv_text()
    assert argv.count("-X POST") == 1 and "10.215.0.2" not in argv and str(w.osrv.server_address[1]) not in argv
    assert w.o_hook_calls == [] and not hasattr(w, "decide_args")
    w.assert_clean()
