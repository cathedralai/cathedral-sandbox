#!/usr/bin/env python3
"""hippius-signer: btauth/1 signatures for the broker's Hippius management calls (AB#1145).

The broker runs as thinbroker with NoNewPrivileges and must never read the
gamma_pay hotkey. This service holds it (systemd LoadCredential) and signs
over a unix socket, one JSON request line per connection:

  {"op":"sign","method":"POST","target":"/api/objectstore/sub-tokens/","body_sha256":"<64 hex>"}
  {"op":"status"}

It signs only the object store routes the broker uses (PAID_ROUTES: paid,
$0.001 each, under a daily cap) and the balance read for its own hotkey
(free). Never an extrinsic, never a Gamma spend, never a delete. A paid
answer carries cap_state ("ok", "warn" at 80%, "reached"), so the broker
raises the alert in its own log. Spec: docs/VM_HIPPIUS_STORAGE_SPEC.md 3.1, 3.2.

Standard library only; bittensor_wallet is imported inside the key loader.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import logging
import os
import re
import selectors
import socket
import stat
import sys
import threading
import time
from typing import Any, Callable, Mapping, NamedTuple, Optional

LOG = logging.getLogger("hippius_signer")

# The Hippius receiver hotkey (router suppliers.py:32, STEP0 47-52). Pinned in
# code so that nothing in the environment or a request can point a signature
# at another receiver.
RECEIVER = "5G1Qj93Fy22grpiGKq6BEvqqmS2HVRs3jaEdMhq9absQzs6g"
SCHEME = "sr25519"
VERSION = "btauth/1"

MAX_LINE = 4096  # bytes, including the newline
READ_TIMEOUT_S = 5.0
MAX_WORKERS = 32
MAX_KEY_FILE_BYTES = 64 * 1024

CAP_ENV = "HIPPIUS_SIGNER_MAX_PAID_CALLS_PER_DAY"
SS58_ENV = "HIPPIUS_SIGNER_HOTKEY_SS58"
DEFAULT_CAP = 500
CAP_MIN, CAP_MAX = 1, 100000
COUNTER_FILE = "paid-calls.json"
CREDENTIAL_NAME = "hotkey"

METHODS = frozenset({"GET", "POST"})
SIGN_KEYS = frozenset({"op", "method", "target", "body_sha256"})
STATUS_KEYS = frozenset({"op"})
BODY_SHA256_RE = re.compile(r"[0-9a-f]{64}")
CAP_ALERT_EVERY_S = 3600.0  # a refusal at or over the cap alerts at most this often

# The exact Hippius routes the broker calls (broker/hippius.go: createSubToken,
# listSubTokens, revokeSubToken, createBucket, mintMasterToken,
# revokeMasterToken). Nothing else under /api/objectstore/ is signed: not a
# bucket delete, not a token auth, not a page of a list.
_UUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
PAID_ROUTES = (
    ("POST", re.compile(r"/api/objectstore/sub-tokens/")),
    ("GET", re.compile(r"/api/objectstore/sub-tokens/\?status=active")),
    ("POST", re.compile(rf"/api/objectstore/sub-tokens/{_UUID}/revoke/")),
    ("POST", re.compile(r"/api/objectstore/buckets/")),
    ("POST", re.compile(r"/api/objectstore/master-tokens/")),
    ("POST", re.compile(rf"/api/objectstore/master-tokens/{_UUID}/revoke/")),
)
LOGGABLE_PATH_RE = re.compile(r"[A-Za-z0-9._~/-]{1,200}")
DAY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
BALANCE_PATH = "/api/billing/gamma/balance"


class StartupError(Exception):
    """The service must not start. The message never carries key material."""


class RequestError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# ---------------------------------------------------------------------------
# Key


class HotkeyHolder:
    """Holds the keypair. repr and str show only the ss58 prefix."""

    __slots__ = ("_keypair", "ss58")

    def __init__(self, keypair: Any) -> None:
        self._keypair = keypair
        self.ss58 = keypair.ss58_address

    def sign(self, data: bytes) -> bytes:
        return bytes(self._keypair.sign(data))

    def __repr__(self) -> str:
        return f"HotkeyHolder({self.ss58[:6]}...)"

    __str__ = __repr__

    def __reduce__(self) -> Any:
        # A pickled or copied holder would carry the key somewhere we do not control.
        raise TypeError("HotkeyHolder cannot be pickled or copied")

    def __reduce_ex__(self, protocol: Any) -> Any:
        return self.__reduce__()


def _default_keypair_factory() -> Any:
    try:
        from bittensor_wallet import Keypair
    except ImportError:
        raise StartupError("bittensor_wallet is not installed in this interpreter") from None
    return Keypair


def _keypair_from_text(text: str, factory: Any) -> Any:
    if text.startswith("{"):
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError
        seed, phrase = data.get("secretSeed"), data.get("secretPhrase")
        if isinstance(seed, str) and seed:
            return factory.create_from_seed(seed)
        if isinstance(phrase, str) and phrase:
            return factory.create_from_mnemonic(" ".join(phrase.split()))
        raise ValueError
    if any(ch.isspace() for ch in text):
        return factory.create_from_mnemonic(" ".join(text.split()))
    return factory.create_from_uri(text)


def load_holder(environ: Mapping[str, str], keypair_factory: Optional[Any] = None) -> HotkeyHolder:
    """Load the hotkey from $CREDENTIALS_DIRECTORY/hotkey and check its ss58."""
    cred_dir = environ.get("CREDENTIALS_DIRECTORY", "")
    if not cred_dir:
        raise StartupError(
            "CREDENTIALS_DIRECTORY is not set: start through systemd with "
            "LoadCredential=hotkey:/etc/hippius-signer/hotkey"
        )
    expected = environ.get(SS58_ENV, "").strip()
    if not expected:
        raise StartupError(f"{SS58_ENV} is not set (from /etc/hippius-signer/signer.env)")
    path = os.path.join(cred_dir, CREDENTIAL_NAME)
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_KEY_FILE_BYTES + 1)
    except FileNotFoundError:
        raise StartupError(f"credential {CREDENTIAL_NAME!r} is missing") from None
    except OSError as exc:
        raise StartupError(f"credential {CREDENTIAL_NAME!r} cannot be read (errno {exc.errno})") from None
    if len(raw) > MAX_KEY_FILE_BYTES:
        raise StartupError(f"credential {CREDENTIAL_NAME!r} is too large")
    if not raw.strip():
        raise StartupError(f"credential {CREDENTIAL_NAME!r} is empty")
    factory = keypair_factory if keypair_factory is not None else _default_keypair_factory()
    keypair = None
    try:
        keypair = _keypair_from_text(raw.decode("utf-8").strip(), factory)
        if not isinstance(keypair.ss58_address, str):
            keypair = None
    except Exception:
        # The parser's own message can echo the key text (bittensor_wallet does).
        # Drop that exception entirely and raise a fresh one outside this block,
        # so no traceback or __context__ carries it.
        keypair = None
    if keypair is None:
        raise StartupError(f"credential {CREDENTIAL_NAME!r} is not a usable hotkey") from None
    if keypair.ss58_address != expected:
        raise StartupError(
            f"credential {CREDENTIAL_NAME!r} derives {keypair.ss58_address}, "
            f"but {SS58_ENV} is {expected}"
        )
    return HotkeyHolder(keypair)


# ---------------------------------------------------------------------------
# btauth/1


def payload(method: str, target: str, body_sha256: str, nonce_ns: int, sender: str, receiver: str) -> bytes:
    """The signed bytes, as router gamma/btauth.py payload() (lines 54-65), from the body hash."""
    parts = [VERSION, SCHEME, method.upper(), target, body_sha256, str(nonce_ns), sender, receiver]
    return "\n".join(parts).encode("utf-8")


def classify_target(method: str, target: str, own_ss58: str) -> str:
    """'paid', 'free', or raise RequestError('target_refused')."""
    if target == f"{BALANCE_PATH}?hotkey={own_ss58}":
        # Only the read is free. Another method on this path is not a balance read.
        if method == "GET":
            return "free"
        raise RequestError("target_refused")
    if any(method == m and route.fullmatch(target) for m, route in PAID_ROUTES):
        return "paid"
    raise RequestError("target_refused")


# ---------------------------------------------------------------------------
# Daily cap


def utc_day(epoch_s: float) -> str:
    return datetime.datetime.fromtimestamp(epoch_s, tz=datetime.timezone.utc).date().isoformat()


class CounterUnavailable(Exception):
    pass


class CounterState(NamedTuple):
    day: str
    count: int


class PaidCounter:
    """Paid calls per UTC day, in $STATE_DIRECTORY/paid-calls.json.

    The new count is on disk (fsynced and renamed) before anything is signed,
    so a crash can only over-count. A corrupt file is never overwritten.
    """

    def __init__(self, state_dir: str, cap: int, clock: Callable[[], float] = time.time,
                 monotonic: Callable[[], float] = time.monotonic) -> None:
        self.state_dir = state_dir
        self.path = os.path.join(state_dir, COUNTER_FILE)
        self.cap = cap
        self.clock = clock
        self.monotonic = monotonic
        self._lock = threading.Lock()
        self._alerted_unavailable = False
        self._cap_alert_at: Optional[float] = None

    def _alert_cap(self, message: str, *args: Any) -> None:
        """The cap alert, at most once per CAP_ALERT_EVERY_S. Caller holds _lock."""
        now = self.monotonic()
        if self._cap_alert_at is not None and now - self._cap_alert_at < CAP_ALERT_EVERY_S:
            return
        self._cap_alert_at = now
        LOG.warning("[OPS-ALERT] hippius-signer: " + message, *args)

    def cap_state(self, count: int) -> str:
        """'reached' when no paid call is left today, 'warn' from 80%, else 'ok'."""
        if count >= self.cap:
            return "reached"
        return "warn" if count * 5 >= self.cap * 4 else "ok"

    def _alert_unavailable(self, why: str) -> None:
        if not self._alerted_unavailable:
            self._alerted_unavailable = True
            LOG.error("[OPS-ALERT] hippius-signer: paid-call counter %s (%s); paid calls refused until fixed", why, self.path)

    def _read(self) -> Optional[CounterState]:
        try:
            with open(self.path, "rb") as handle:
                raw = handle.read(4096)
        except FileNotFoundError:
            return None
        except OSError as exc:
            self._alert_unavailable(f"unreadable (errno {exc.errno})")
            raise CounterUnavailable from None
        try:
            data = json.loads(raw)
            ok = (
                isinstance(data, dict)
                and set(data) == {"day", "count"}
                and isinstance(data["day"], str)
                and DAY_RE.fullmatch(data["day"]) is not None
                and type(data["count"]) is int
                and data["count"] >= 0
            )
            if ok:
                datetime.date.fromisoformat(data["day"])
        except (ValueError, RecursionError):
            ok = False
        if not ok:
            self._alert_unavailable("is corrupt, left as is")
            raise CounterUnavailable
        return CounterState(data["day"], data["count"])

    def _current(self) -> CounterState:
        today = utc_day(self.clock())
        stored = self._read()
        if stored is None or stored.day < today:
            return CounterState(today, 0)
        # A stored day ahead of the clock (the clock stepped back) keeps its
        # count: resetting would let the cap be spent twice.
        return stored

    def _write(self, state: CounterState) -> None:
        body = json.dumps({"day": state.day, "count": state.count}, separators=(",", ":")).encode() + b"\n"
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, body)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        dir_fd = os.open(self.state_dir, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def snapshot(self) -> CounterState:
        with self._lock:
            state = self._current()
            self._alerted_unavailable = False
            return state

    def charge(self) -> CounterState:
        """Count one paid call, durably, and answer the new state. Raises
        RequestError when it must not be signed."""
        with self._lock:
            try:
                state = self._current()
            except CounterUnavailable:
                raise RequestError("counter_unavailable") from None
            self._alerted_unavailable = False
            if state.count >= self.cap:
                # Every refusal can alert (rate-limited), so a restart on a day
                # already at the cap, or a lowered cap, is still heard.
                self._alert_cap("paid call refused on %s: the daily cap is reached (%d of %d paid calls used); refused until 00:00 UTC",
                                state.day, state.count, self.cap)
                raise RequestError("cap_reached")
            new = CounterState(state.day, state.count + 1)
            try:
                self._write(new)
            except OSError as exc:
                self._alert_unavailable(f"write failed (errno {exc.errno})")
                raise RequestError("counter_unavailable") from None
            if state.count * 5 < self.cap * 4 <= new.count * 5:
                LOG.warning("[OPS-ALERT] hippius-signer: paid calls on %s at 80%% of the daily cap (%d/%d)", new.day, new.count, self.cap)
            if new.count == self.cap:
                self._cap_alert_at = None  # reaching the cap always alerts
                self._alert_cap("paid calls on %s reached the daily cap (%d/%d); further paid calls refused until 00:00 UTC",
                                new.day, new.count, self.cap)
            return new


def parse_cap(environ: Mapping[str, str]) -> int:
    raw = environ.get(CAP_ENV)
    if raw is None or raw.strip() == "":
        return DEFAULT_CAP
    text = raw.strip()
    if not re.fullmatch(r"[0-9]+", text) or not CAP_MIN <= int(text) <= CAP_MAX:
        raise StartupError(f"{CAP_ENV} must be an integer from {CAP_MIN} to {CAP_MAX}")
    return int(text)


# ---------------------------------------------------------------------------
# Requests


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise RequestError("bad_request")
        out[key] = value
    return out


def _reject_constant(_name: str) -> Any:
    raise RequestError("bad_request")


def parse_request(line: bytes) -> dict[str, Any]:
    try:
        req = json.loads(line.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise RequestError("bad_request") from None
    if not isinstance(req, dict):
        raise RequestError("bad_request")
    op = req.get("op")
    if op == "status" and set(req) == STATUS_KEYS:
        return req
    if op == "sign" and set(req) == SIGN_KEYS:
        if not all(isinstance(req[k], str) for k in SIGN_KEYS):
            raise RequestError("bad_request")
        if req["method"] not in METHODS:
            raise RequestError("bad_request")
        if not BODY_SHA256_RE.fullmatch(req["body_sha256"]):
            raise RequestError("bad_request")
        return req
    raise RequestError("bad_request")


def _loggable_path(target: Any) -> str:
    if not isinstance(target, str):
        return "-"
    path = target.split("?", 1)[0]
    return path if LOGGABLE_PATH_RE.fullmatch(path) else "<unprintable>"


class Signer:
    def __init__(self, holder: HotkeyHolder, counter: PaidCounter, nonce_clock: Callable[[], int] = time.time_ns) -> None:
        self.holder = holder
        self.counter = counter
        self.nonce_clock = nonce_clock
        self._nonce_lock = threading.Lock()
        self._last_nonce = 0

    def next_nonce(self) -> int:
        with self._nonce_lock:
            self._last_nonce = max(self._last_nonce + 1, self.nonce_clock())
            return self._last_nonce

    def _sign(self, req: dict[str, Any]) -> dict[str, Any]:
        method, target = req["method"], req["target"]
        charged = None
        if classify_target(method, target, self.holder.ss58) == "paid":
            charged = self.counter.charge()
        nonce = self.next_nonce()
        sig = self.holder.sign(payload(method, target, req["body_sha256"], nonce, self.holder.ss58, RECEIVER))
        answer: dict[str, Any] = {
            "ok": True,
            "headers": {
                "X-Bittensor-Version": "1",
                "X-Bittensor-Hotkey": self.holder.ss58,
                "X-Bittensor-Receiver": RECEIVER,
                "X-Bittensor-Nonce": str(nonce),
                "X-Bittensor-Signature": "0x" + sig.hex(),
            },
        }
        if charged is not None:
            # The broker logs an OPS-ALERT on warn and reached in its own log,
            # where alerts are read; this service's journal is not.
            answer["cap_state"] = self.counter.cap_state(charged.count)
            answer["paid_calls_today"], answer["cap"] = charged.count, self.counter.cap
        return answer

    def _status(self) -> dict[str, Any]:
        try:
            state = self.counter.snapshot()
        except CounterUnavailable:
            raise RequestError("counter_unavailable") from None
        return {
            "ok": True,
            "hotkey": self.holder.ss58,
            "receiver": RECEIVER,
            "day": state.day,
            "paid_calls_today": state.count,
            "cap": self.counter.cap,
        }

    def handle_line(self, line: Optional[bytes]) -> dict[str, Any]:
        """Answer one request line (without its newline); None means the line was malformed."""
        req: dict[str, Any] = {}
        try:
            if line is None:
                raise RequestError("bad_request")
            req = parse_request(line)
            answer = self._sign(req) if req["op"] == "sign" else self._status()
            code = "ok"
        except RequestError as exc:
            code = exc.code
            answer = {"ok": False, "error": code}
        except Exception as exc:
            # Type only: a message from the signing library is not ours to log.
            LOG.error("internal error: %s", type(exc).__name__)
            code = "internal"
            answer = {"ok": False, "error": code}
        op = req.get("op") if req.get("op") in ("sign", "status") else "-"
        if op == "sign":
            LOG.info("op=sign method=%s target=%s result=%s", req.get("method"), _loggable_path(req.get("target")), code)
        else:
            LOG.info("op=%s result=%s", op, code)
        return answer


# ---------------------------------------------------------------------------
# Server


def read_request_line(conn: socket.socket, timeout_s: float = READ_TIMEOUT_S) -> Optional[bytes]:
    """One line of at most MAX_LINE bytes (newline included) and nothing after it, else None."""
    deadline = time.monotonic() + timeout_s
    buf = bytearray()
    while True:
        newline = buf.find(b"\n")
        if newline != -1:
            if newline >= MAX_LINE or newline + 1 != len(buf):
                return None
            return bytes(buf[:newline])
        if len(buf) >= MAX_LINE:
            return None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        conn.settimeout(remaining)
        try:
            chunk = conn.recv(MAX_LINE + 1 - len(buf))
        except (socket.timeout, OSError):
            return None
        if not chunk:
            return None
        buf += chunk


class Server:
    def __init__(self, signer: Signer, listener: socket.socket, read_timeout_s: float = READ_TIMEOUT_S) -> None:
        self.signer = signer
        self.listener = listener
        self.read_timeout_s = read_timeout_s
        self._slots = threading.BoundedSemaphore(MAX_WORKERS)
        self._stopping = threading.Event()

    def handle(self, conn: socket.socket) -> None:
        try:
            with conn:
                line = read_request_line(conn, self.read_timeout_s)
                answer = self.signer.handle_line(line)
                conn.settimeout(self.read_timeout_s)
                try:
                    conn.sendall(json.dumps(answer, separators=(",", ":")).encode() + b"\n")
                except OSError:
                    pass
        finally:
            self._slots.release()

    def serve_forever(self, poll_s: float = 0.5) -> None:
        # selector with a timeout, not a bare accept: closing a listener does not
        # wake a blocked accept on every platform, and shutdown() must return.
        with selectors.DefaultSelector() as sel:
            sel.register(self.listener, selectors.EVENT_READ)
            while not self._stopping.is_set():
                if not sel.select(poll_s):
                    continue
                self._slots.acquire()
                try:
                    conn, _ = self.listener.accept()
                except OSError as exc:
                    # A client that went away before accept, or a full fd table:
                    # keep serving rather than drop every later request.
                    self._slots.release()
                    LOG.warning("accept failed (errno %s)", exc.errno)
                    time.sleep(0.1)
                    continue
                try:
                    threading.Thread(target=self.handle, args=(conn,), daemon=True).start()
                except RuntimeError:
                    self._slots.release()
                    conn.close()

    def shutdown(self) -> None:
        """Stop accepting within one poll interval. The caller closes the listener."""
        self._stopping.set()


def systemd_listener(environ: Mapping[str, str], fd: int = 3) -> Optional[socket.socket]:
    """The socket systemd passed on fd 3 (LISTEN_FDS / LISTEN_PID), or None."""
    if environ.get("LISTEN_PID") != str(os.getpid()):
        return None
    if environ.get("LISTEN_FDS") != "1":
        raise StartupError("expected exactly one socket from hippius-signer.socket")
    sock = socket.socket(fileno=fd)
    if sock.family != socket.AF_UNIX or sock.type != socket.SOCK_STREAM:
        raise StartupError("the activated socket is not a unix stream socket")
    sock.setblocking(True)
    for name in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        os.environ.pop(name, None)
    return sock


def bind_listener(path: str) -> socket.socket:
    """For tests and manual runs only; production uses socket activation."""
    try:
        if stat.S_ISSOCK(os.lstat(path).st_mode):
            os.unlink(path)
    except FileNotFoundError:
        pass
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.bind(path)
    os.chmod(path, 0o660)
    sock.listen(64)
    return sock


def build_signer(environ: Mapping[str, str], state_dir: Optional[str] = None, keypair_factory: Optional[Any] = None) -> Signer:
    cap = parse_cap(environ)
    state_dir = state_dir or environ.get("STATE_DIRECTORY", "")
    if not state_dir:
        raise StartupError("STATE_DIRECTORY is not set (StateDirectory=hippius-signer)")
    if not os.path.isdir(state_dir):
        raise StartupError(f"state directory {state_dir} does not exist")
    holder = load_holder(environ, keypair_factory)
    counter = PaidCounter(state_dir, cap)
    try:
        counter.snapshot()
    except CounterUnavailable:
        pass  # already alerted; free calls are still served
    return Signer(holder, counter)


def main(argv: Optional[list[str]] = None, environ: Optional[Mapping[str, str]] = None, keypair_factory: Optional[Any] = None) -> int:
    parser = argparse.ArgumentParser(description="Sign btauth/1 headers for Hippius management calls.")
    parser.add_argument("--socket", help="bind this unix socket path instead of using socket activation (tests)")
    parser.add_argument("--state-dir", help="counter directory instead of $STATE_DIRECTORY (tests)")
    args = parser.parse_args(argv)
    env = os.environ if environ is None else environ
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)
    try:
        signer = build_signer(env, args.state_dir, keypair_factory)
        listener = bind_listener(args.socket) if args.socket else systemd_listener(env)
        if listener is None:
            raise StartupError("no socket: start through hippius-signer.socket, or pass --socket PATH")
    except StartupError as exc:
        print(f"hippius-signer: not starting: {exc}", file=sys.stderr)
        return 1
    LOG.info("serving hotkey %s, receiver %s, cap %d paid calls per UTC day", signer.holder.ss58, RECEIVER, signer.counter.cap)
    Server(signer, listener).serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
