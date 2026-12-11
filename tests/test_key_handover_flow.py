"""Key handover 2C-2b tasks 10 + 11: the hook drives the REAL sealed-data-quiesce.sh (through handover_hook.run_quiesce),
the REAL derive_key / build_wrap / wipe, and fake binaries on PATH. Fake: the agent, the key tool, systemctl (stateful),
umount, mountpoint, dmsetup, cryptsetup, sealed-data.sh, room-data.sh, the process list. The fake-binary helpers come
from test_key_handover_quiesce_close.py by import.
"""
from __future__ import annotations

import base64
import hashlib
import json
import stat
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "room-kit"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import handover_hook as hh
import handover_wrap as hw
import test_key_handover_quiesce_close as qc

from cathedral import snapshot_seal as ss

SCRIPT = qc.SCRIPT
STOP, SEALED, DATA, WS, LEAK = qc.STOP, qc.SEALED, qc.DATA, qc.WS, qc.LEAK
BOOT = ["room-a-docker.service", "room-a-egress.service", "room-a.service", "room-a-reaper.timer", "room-a-image-gc.timer"]
ONESHOT = ("room-a-image-gc.service", "room-a-reaper.service")
KEY = bytes(range(1, 33))
NONCE = bytes(range(100, 132))
DETAILS = {"hotel": "fra-1", "release": "rel-1"}

# stateful: show says active until the unit was stopped; stop/start change that; FAKE_FAIL_STOP names units that fail to stop
FAKE_SYSTEMCTL = """#!/bin/sh
echo "systemctl $*" >> "$FAKE_LOG"
case "$1" in
  show) if [ -e "$FAKE_UNITS/$5.down" ]; then echo inactive; else echo active; fi; exit 0;;
  stop) case " $FAKE_FAIL_STOP " in *" $2 "*) exit 1;; esac; touch "$FAKE_UNITS/$2.down"; exit 0;;
  start) rm -f "$FAKE_UNITS/$2.down"; exit 0;;
esac
exit 0
"""
# prints the 32 known bytes (octal escapes, no zero byte); exits 1 when FAKE_KEY_FAIL=1
FAKE_KEYTOOL = "#!/bin/sh\necho \"keytool $*\" >> \"$FAKE_LOG\"\n[ \"$FAKE_KEY_FAIL\" = 1 ] && exit 1\nprintf '" + "".join(
    f"\\{b:03o}" for b in KEY) + "'\n"


class FakeAgent:
    def __init__(self, containers, clock=None):
        self.calls, self.freeze_ret, self.clock, self.jump = [], True, clock, 0
        self.containers = containers

    def freeze(self, timeout_s=None):
        self.calls.append("freeze")
        if self.clock is not None:
            self.clock.t += self.jump
        return self.freeze_ret

    def thaw(self):
        self.calls.append("thaw")

    def has_rooms(self, containers):
        self.calls.append("has_rooms")
        return bool(containers())


class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


class Flow:
    def __init__(self, tmp: Path, monkeypatch, capfd):
        self.capfd = capfd
        self.env = qc.Env(tmp)
        e = self.env
        for name, text in (("systemctl", FAKE_SYSTEMCTL), ("keytool", FAKE_KEYTOOL)):
            f = e.bin / name
            f.write_text(text)
            f.chmod(f.stat().st_mode | stat.S_IXUSR)
        self.units = tmp / "units"
        self.units.mkdir()
        priv = X25519PrivateKey.generate()
        self.priv = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        self.pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        base = {
            "PATH": f"{e.bin}:" + __import__("os").environ["PATH"], "FAKE_LOG": str(e.log), "FAKE_MOUNTS": str(e.mounts),
            "FAKE_FAIL": "", "FAKE_OPEN": "0", "FAKE_DIF_EXISTS": "0", "FAKE_UNITS": str(self.units), "FAKE_FAIL_STOP": "",
            "FAKE_KEY_FAIL": "0", "ROOM_ID": "room-a", "ROOM_DATA_DIR": DATA, "QUIESCE_STATE_FILE": str(e.state),
            "QUIESCE_ROOM_ENV": str(e.room_env), "QUIESCE_PROC_DIR": str(e.proc), "QUIESCE_SELF_PID": str(qc.SELF),
            "QUIESCE_SEALED_DATA_SH": str(e.bin / "sealed-data-fake.sh"),
            "QUIESCE_ROOM_DATA_SH": str(e.bin / "room-data-fake.sh"), "SEALED_DATA_STATUS": str(e.status),
            "SEALED_DATA_ROOM_ENV": str(e.sealed_env),
        }
        self.mp = monkeypatch
        for k, v in base.items():
            monkeypatch.setenv(k, v)
        monkeypatch.delenv("SEALED_DATA_MNT", raising=False)
        self.ids = []
        self.clock = Clock()
        self.agent = FakeAgent(lambda: list(self.ids), self.clock)
        self.logs = []

    def set(self, **kw):
        for k, v in kw.items():
            self.mp.setenv(k, v)

    def hook(self, *, mounted=True, active=True):
        return hh.make_hook(
            agent=self.agent, containers=lambda: list(self.ids), data_mounted=lambda: mounted, api_active=lambda: active,
            quiesce=lambda sub, args, t: hh.run_quiesce(str(SCRIPT), sub, args, t),
            derive_key=lambda timeout_s=20: hw.derive_key(str(self.env.bin / "keytool"), timeout_s),
            build_wrap=hw.build_wrap, wipe=hw.wipe, log=self.logs.append, clock=self.clock,
        )

    def go(self, **kw):
        self.capfd.readouterr()
        ans = self.hook(**kw)(DETAILS, self.pub, NONCE)
        out = self.capfd.readouterr()
        self.ans, self.out, self.err = ans, out.out, out.err
        return ans

    def calls(self):
        return self.env.calls()

    def real(self, prefix):
        """call log lines starting with prefix, without the read-only 'systemctl show' lines"""
        return [c for c in self.calls() if c.startswith(prefix) and not c.startswith("systemctl show ")]

    def stops(self):
        return [c.split()[-1] for c in self.calls() if c.startswith("systemctl stop ")]

    def starts(self):
        return [c.split()[-1] for c in self.calls() if c.startswith("systemctl start ")]

    def thaws(self):
        return self.agent.calls.count("thaw")

    def touched(self):
        """anything done to units or mounts or the volume (key tool and reads do not count)"""
        return [c for c in self.calls() if not c.startswith(("systemctl show ", "mountpoint ", "keytool "))]

    def status_bytes(self):
        return self.env.status.read_text()


# one scrub record per case, filled by the tests, checked by the last test
SCRUB = {}


@pytest.fixture
def f(tmp_path, monkeypatch, capfd):
    return Flow(tmp_path, monkeypatch, capfd)


def record(name, f):
    SCRUB[name] = {"flow": f, "ans": f.ans, "err": f.err, "out": f.out, "logs": list(f.logs), "calls": f.calls()}


def stage(code, st):
    return (503, {"error": code, "stage": st})


# ---------------------------------------------------------------- 1 success

def test_1_success(f):
    ans = f.go()
    assert ans[0] == 200, (ans, f.err)
    assert json.loads(f.status_bytes())["state"] == "handed_over"
    assert f.stops() == STOP                                     # script's order, all seven were active
    t = f.touched()
    ix = [t.index(x) for x in (f"umount {WS}", f"umount {SEALED}", "cryptsetup close sealed-data")]
    assert ix == sorted(ix) and t[-1] == "cryptsetup close sealed-data"
    assert f.starts() == []
    assert not [c for c in t if c.startswith(("sealed-data.sh", "room-data.sh"))]
    assert f.agent.calls == ["has_rooms", "freeze", "has_rooms"] and f.thaws() == 0
    assert f.env.mounted() == []
    assert f.logs == ["handover_ok"]
    doc = ans[1]
    assert set(doc) == {"schema", "hotel", "release", "wrap"} and doc["hotel"] == "fra-1" and doc["release"] == "rel-1"
    got = ss.open_dek_x25519(
        doc["wrap"], f.priv, source_hotel="fra-1", target_hotel="fra-1", snapshot_id="snap_" + NONCE.hex(),
        target_binding_sha256=hashlib.sha256(f.pub).hexdigest(), purpose="cathedral-key-handover-v1")
    assert got == KEY
    record("1", f)


# ---------------------------------------------------------------- 2 row a

def test_2_row_a_key_tool_fails(f):
    f.set(FAKE_KEY_FAIL="1")
    assert f.go() == (503, {"error": "handover_wrap_failed"})
    assert f.touched() == [] and f.stops() == [] and "freeze" not in f.agent.calls and f.thaws() == 0
    assert f.status_bytes() == qc.OPEN_BYTES and f.logs == ["handover_wrap_failed"]
    record("2", f)


# ---------------------------------------------------------------- 3 row b

def test_3_row_b_freeze_false(f):
    f.agent.freeze_ret = False
    assert f.go() == stage("handover_quiesce_failed", "freeze")
    assert f.touched() == [] and f.status_bytes() == qc.OPEN_BYTES
    assert f.agent.calls == ["has_rooms", "freeze"]
    assert f.thaws() == 0                                        # observed: freeze_checked does not thaw on False
    assert f.logs == ["handover_quiesce_failed:freeze"]
    record("3", f)


# ---------------------------------------------------------------- 4 row c

def test_4_row_c_a_stop_fails(f):
    f.set(FAKE_FAIL_STOP="room-a.service")
    assert f.go() == stage("handover_quiesce_failed", "stop")
    assert f.stops() == STOP[:5]                                 # stops ran up to the failing one
    recorded = ["room-a-image-gc.timer", "room-a-reaper.timer", "room-a.service"]
    assert f.starts() == [u for u in BOOT if u in recorded]      # boot order, the failed unit too
    assert not [c for c in f.calls() if c.startswith(("umount", "cryptsetup"))]
    assert f.thaws() == 1 and not f.env.state.exists() and f.status_bytes() == qc.OPEN_BYTES
    assert f.logs == ["handover_quiesce_failed:stop"]
    record("4", f)


# ---------------------------------------------------------------- 5 row d

def test_5_row_d_a_process_holds_a_file(f):
    f.env.add_proc(100, 1, cwd=WS + "/x")
    assert f.go() == stage("handover_quiesce_failed", "check")
    assert "pid 100 holds cwd" in f.err
    assert f.stops() == STOP
    assert not [c for c in f.calls() if c.startswith(("umount", "cryptsetup"))] and f.env.mounted() == [SEALED, WS]
    assert f.starts() == [u for u in BOOT if u not in ONESHOT]
    assert f.thaws() == 1 and f.status_bytes() == qc.OPEN_BYTES
    record("5", f)


# ---------------------------------------------------------------- 6 row d2

def test_6_row_d2_data_umount_fails(f):
    f.set(FAKE_FAIL="umount_data")
    assert f.go() == stage("handover_quiesce_failed", "check")
    t = f.touched()
    assert [c for c in t if c.startswith("umount")] == [f"umount {WS}", f"umount {SEALED}"]
    assert [c for c in t if c.startswith(("sealed-data.sh", "room-data.sh"))] == [f"room-data.sh up {f.env.room_env}"]
    assert sorted(f.env.mounted()) == sorted([SEALED, WS])      # bind is back
    assert f.starts() == [u for u in BOOT if u not in ONESHOT] and f.thaws() == 1
    assert f.status_bytes() == qc.OPEN_BYTES
    record("6", f)


# ---------------------------------------------------------------- 7 row e

def test_7_row_e_close_fails_put_back_ok(f):
    f.set(FAKE_FAIL="close")
    assert f.go() == stage("handover_quiesce_failed", "close")
    t = f.touched()
    pb = [c for c in t if c.startswith(("sealed-data.sh", "room-data.sh"))]
    assert pb == ["sealed-data.sh", f"room-data.sh up {f.env.room_env}"]
    assert t.index("cryptsetup close sealed-data") < t.index("sealed-data.sh")
    assert sorted(f.env.mounted()) == sorted([SEALED, WS])
    assert f.starts() == [u for u in BOOT if u not in ONESHOT] and f.thaws() == 1
    assert json.loads(f.status_bytes())["state"] != "handed_over" and f.status_bytes() == qc.OPEN_BYTES
    record("7", f)


# ---------------------------------------------------------------- 8 row f

def test_8_row_f_close_fails_and_put_back_fails(f):
    f.set(FAKE_FAIL="close put_sealed")
    assert f.go() == stage("handover_quiesce_failed", "broken")
    assert json.loads(f.status_bytes())["state"] == "broken"
    assert f.starts() == [] and f.thaws() == 1
    assert f.env.state.exists()                                  # no rollback: the state file stays
    assert f.logs == ["handover_quiesce_failed:broken"]
    record("8", f)


# ---------------------------------------------------------------- 9 rooms

def test_9_rooms_running(f):
    f.ids = ["room-xyz"]
    assert f.go() == (409, {"error": "handover_rooms_running"})
    assert f.calls() == [] and f.agent.calls == ["has_rooms"] and f.status_bytes() == qc.OPEN_BYTES
    assert f.logs == ["handover_rooms_running"]
    record("9", f)


# ---------------------------------------------------------------- 10 not ready

def test_10_not_ready(f):
    assert f.go(mounted=False) == (503, {"error": "handover_not_ready"})
    assert f.calls() == [] and f.agent.calls == [] and f.status_bytes() == qc.OPEN_BYTES
    assert f.logs == ["handover_not_ready"]
    record("10", f)


# ---------------------------------------------------------------- 11 budget

def test_11_budget(f):
    f.agent.jump = 130
    assert f.go() == stage("handover_quiesce_failed", "budget")
    assert f.stops() == [] and f.touched() == [] and f.thaws() == 1 and f.status_bytes() == qc.OPEN_BYTES
    assert f.logs == ["handover_quiesce_failed:budget"]
    record("11", f)


# ---------------------------------------------------------------- 12 log scrub over 1 to 11

def _forbidden(f):
    wrap = SCRUB["1"]["ans"][1]["wrap"]
    pub = f.pub
    b64 = lambda b: base64.b64encode(b).decode()
    b64u = lambda b: base64.urlsafe_b64encode(b).decode()
    return {
        "key raw": KEY.decode("latin-1"), "key hex": KEY.hex(), "key b64": b64(KEY), "key b64u": b64u(KEY),
        "key b64 nopad": b64(KEY).rstrip("="),
        "nonce hex": NONCE.hex(), "nonce b64": b64(NONCE),
        "successor hex": pub.hex(), "successor b64": b64(pub), "successor b64u": b64u(pub),
        "wrap ciphertext": wrap["ciphertext"], "wrap nonce": wrap["nonce"], "wrap ephemeral": wrap["ephemeral_public_b64"],
        "child output marker": LEAK, "Traceback": "Traceback",
    }


def test_12_log_scrub():
    assert set(SCRUB) == {str(i) for i in range(1, 12)}, "run the whole file: the scrub reads cases 1 to 11"
    f1 = SCRUB["1"]["flow"]
    bad = _forbidden(f1)
    mount_paths = [SEALED, DATA]
    hits = []
    for name, rec in SCRUB.items():
        non200 = rec["ans"][0] != 200
        places = {"hook log": "\n".join(rec["logs"]), "script stdout": rec["out"], "script stderr": rec["err"],
                  "fake binary log": "\n".join(rec["calls"])}
        if non200:
            places["answer"] = json.dumps(rec["ans"][1])
        else:
            doc = dict(rec["ans"][1])
            wrap = doc.pop("wrap")
            assert set(wrap) == {"schema", "source_hotel", "target_hotel", "target_binding_sha256", "ephemeral_public_b64",
                                 "nonce", "ciphertext"}
            assert set(doc) == {"schema", "hotel", "release"}
            places["answer (outside wrap)"] = json.dumps(doc)
            places["answer (wrap values)"] = json.dumps({k: v for k, v in wrap.items() if k not in
                                                         ("ephemeral_public_b64", "nonce", "ciphertext")})
        for where, text in places.items():
            for what, needle in bad.items():
                if where == "answer (wrap values)" or where == "answer (outside wrap)":
                    if what.startswith("wrap"):
                        continue
                if needle in text:
                    hits.append((name, where, what))
            # the fake binaries' own call log has to name the mounts it works on; every other place must not
            if where != "fake binary log":
                for p in mount_paths:
                    if p in text:
                        hits.append((name, where, "mount path"))
    assert hits == []
