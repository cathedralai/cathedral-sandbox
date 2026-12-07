"""Tests for RK-14: thread-safe Proxy.recheck abort, bounded DNS UDP/TCP concurrency, and timeouts."""
from __future__ import annotations

import asyncio
import struct
import threading
import time

from tests.test_room_kit_egress import FakeDocker, Runner, eg


def test_proxy_recheck_aborts_on_event_loop_thread_not_caller_thread(tmp_path, monkeypatch) -> None:
    """Calling Proxy.recheck() from ControlServer's thread must dispatch transport.abort()
    onto the asyncio event loop thread via call_soon_threadsafe."""
    monkeypatch.setattr(eg, "flush_conntrack", lambda ip: None)
    rules = eg.Rules("t", ["10.214.0.0/22"], 15353, 15080, 15443, run=Runner())
    table = eg.Table(rules, FakeDocker(), str(tmp_path / "state.json"))
    proxy = eg.Proxy(table)

    loop_thread_id: list[int] = []
    abort_thread_ids: list[int] = []
    aborted = threading.Event()
    ready = threading.Event()
    loop_holder: list[asyncio.AbstractEventLoop] = []

    class _Transport:
        def abort(self):
            abort_thread_ids.append(threading.get_ident())
            if len(abort_thread_ids) >= 2:
                aborted.set()

    class _Writer:
        def __init__(self, loop):
            self.transport = _Transport()
            self._loop = loop

    def run_loop():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop_thread_id.append(threading.get_ident())
        loop_holder.append(loop)
        ready.set()
        try:
            loop.run_forever()
        finally:
            loop.close()

    t = threading.Thread(target=run_loop, daemon=True)
    t.start()
    assert ready.wait(timeout=5)
    loop = loop_holder[0]
    try:
        proxy._loop = loop  # noqa: SLF001
        w1, w2 = _Writer(loop), _Writer(loop)
        proxy.active["10.214.0.24"] = {("pypi.org", 443, w1, w2)}
        room = eg.Room(
            container_id="a" * 64,
            sandbox_id="sbx-1",
            ip="10.214.0.24",
            port="veth1",
            mac="02:42:0a:d6:00:18",
            policy=eg.Policy("deny_all"),
            applied_at=time.time(),
        )
        caller_tid = threading.get_ident()
        assert caller_tid != loop_thread_id[0]
        proxy.recheck(room)
        assert aborted.wait(timeout=5), "transport.abort was never dispatched to the event loop thread"
        assert abort_thread_ids == [loop_thread_id[0], loop_thread_id[0]]
    finally:
        loop.call_soon_threadsafe(loop.stop)
        t.join(timeout=5)


def test_dns_udp_caps_per_room_and_global_and_frees_stuck_slots() -> None:
    """UDP DNS flood is bounded globally & per-room, and a stuck query frees its slot on timeout."""
    async def run():
        release_event = asyncio.Event()
        calls: list[tuple[str, bytes]] = []
        hang_first = True

        class StubResolver:
            async def answer(self, ip: str, query: bytes) -> bytes:
                calls.append((ip, query))
                if query == b"hang":
                    await asyncio.Event().wait()  # hangs forever until wait_for cancels
                await release_event.wait()
                return b"reply-" + query

        class FakeTransport:
            def __init__(self):
                self.sent: list[tuple[bytes, tuple]] = []

            def is_closing(self) -> bool:
                return False

            def sendto(self, data: bytes, addr) -> None:
                self.sent.append((data, addr))

        gate = eg.DNSGate(global_max=3, per_room_max=2)
        proto = eg.DNSUDP(StubResolver(), gate=gate, query_timeout=0.05)
        transport = FakeTransport()
        proto.connection_made(transport)

        # Room A sends 4 queries while per_room_max=2 -> only 2 admitted, 2 dropped.
        for i in range(4):
            proto.datagram_received(f"a{i}".encode(), ("10.214.0.10", 50000 + i))
        # Room B sends 2 queries while global_max=3 -> only 1 admitted (2+1=3), 1 dropped.
        proto.datagram_received(b"b0", ("10.214.0.11", 51000))
        proto.datagram_received(b"b1", ("10.214.0.11", 51001))

        assert gate.total == 3
        assert gate.by_ip == {"10.214.0.10": 2, "10.214.0.11": 1}
        assert proto.dropped == 3

        release_event.set()
        await asyncio.gather(*list(proto._tasks))  # noqa: SLF001
        assert gate.total == 0
        assert gate.by_ip == {}
        assert len(transport.sent) == 3

        # Stuck query must time out and return its slot (Round-6 lesson #6).
        proto.datagram_received(b"hang", ("10.214.0.10", 52000))
        assert gate.total == 1
        await asyncio.gather(*list(proto._tasks))  # noqa: SLF001
        assert gate.total == 0
        assert gate.by_ip == {}
        assert hang_first

        # After recovery, a normal query from the same room succeeds.
        proto.datagram_received(b"ok", ("10.214.0.10", 52001))
        await asyncio.gather(*list(proto._tasks))  # noqa: SLF001
        assert any(d == b"reply-ok" for d, _ in transport.sent)

    asyncio.run(run())


def test_dns_tcp_body_timeout_and_connection_gate_release() -> None:
    """dns_tcp enforces a body read timeout and bounds concurrent connections with slot release."""
    async def run():
        class StubResolver:
            async def answer(self, ip: str, query: bytes) -> bytes:
                return b"ok"

        class SlowBodyReader:
            def __init__(self):
                self.step = 0

            async def readexactly(self, n: int) -> bytes:
                self.step += 1
                if self.step == 1:
                    return struct.pack("!H", 32)  # claims 32-byte DNS query
                await asyncio.Event().wait()  # stalls forever on body
                return b""

        class FakeWriter:
            def __init__(self, ip: str):
                self.ip = ip
                self.closed = False
                self.writes: list[bytes] = []

            def get_extra_info(self, key, default=None):
                return (self.ip, 55555) if key == "peername" else default

            def write(self, data: bytes) -> None:
                self.writes.append(data)

            async def drain(self) -> None:
                pass

            def close(self) -> None:
                self.closed = True

        gate = eg.DNSGate(global_max=1, per_room_max=1)
        w1 = FakeWriter("10.214.0.20")
        t0 = time.monotonic()
        # Start slow connection on slot 1
        task1 = asyncio.create_task(
            eg.dns_tcp(StubResolver(), SlowBodyReader(), w1, gate=gate, head_timeout=1.0, body_timeout=0.05)
        )
        await asyncio.sleep(0.01)
        assert gate.total == 1

        # Second concurrent connection is rejected immediately and closed
        w2 = FakeWriter("10.214.0.20")
        await eg.dns_tcp(StubResolver(), SlowBodyReader(), w2, gate=gate, head_timeout=1.0, body_timeout=0.05)
        assert w2.closed is True
        assert gate.total == 1

        # First connection times out on body read and releases its slot
        await task1
        elapsed = time.monotonic() - t0
        assert w1.closed is True
        assert elapsed < 1.0
        assert gate.total == 0
        assert gate.by_ip == {}

    asyncio.run(run())


def test_pipe_keeps_asymmetric_stream_alive_and_closes_fully_idle_tunnel() -> None:
    """Asymmetric streaming (server writes, client silent) stays alive past idle_timeout;
    a completely idle tunnel closes after idle_timeout."""
    async def run():
        # 1. Asymmetric stream: server sends chunks every 0.03s for 0.15s while client sends nothing.
        # With idle_timeout=0.08, shared activity keeps BOTH halves open without premature half-close.
        c2s_r = asyncio.StreamReader()
        s2c_r = asyncio.StreamReader()
        received: list[bytes] = []
        c2s_eof = False

        class FakeDst:
            def __init__(self, record=False):
                self.record = record
                self.closed = False
                self.eof = False

            def write(self, data: bytes) -> None:
                if self.record:
                    received.append(bytes(data))

            async def drain(self) -> None:
                pass

            def close(self) -> None:
                self.closed = True

            def write_eof(self) -> None:
                nonlocal c2s_eof
                self.eof = True
                if not self.record:
                    c2s_eof = True

        up_w = FakeDst(record=False)
        client_w = FakeDst(record=True)
        activity = [time.monotonic()]

        async def server_feeder():
            for i in range(4):
                await asyncio.sleep(0.03)
                assert not c2s_eof, "client-to-server pipe half-closed while server was actively streaming"
                s2c_r.feed_data(f"chunk-{i}".encode())
            s2c_r.feed_eof()
            c2s_r.feed_eof()

        await asyncio.gather(
            eg.pipe(c2s_r, up_w, idle_timeout=0.08, activity=activity),
            eg.pipe(s2c_r, client_w, idle_timeout=0.08, activity=activity),
            server_feeder(),
        )
        assert b"".join(received) == b"chunk-0chunk-1chunk-2chunk-3"

        # 2. Completely idle tunnel closes promptly after idle_timeout.
        idle_r1 = asyncio.StreamReader()
        idle_r2 = asyncio.StreamReader()
        w1 = FakeDst()
        w2 = FakeDst()
        act2 = [time.monotonic()]
        t0 = time.monotonic()
        await asyncio.gather(
            eg.pipe(idle_r1, w1, idle_timeout=0.06, activity=act2),
            eg.pipe(idle_r2, w2, idle_timeout=0.06, activity=act2),
        )
        assert time.monotonic() - t0 < 1.0
        assert w1.closed and w2.closed

    asyncio.run(run())


def test_idle_timeout_is_off_by_default() -> None:
    """An idle SSH, websocket or database connection out of a room stays open unless the hotel opts in."""
    assert eg.PROXY_IDLE_TIMEOUT == 0
    assert eg.egress_limits({})["PROXY_IDLE_TIMEOUT"] == 0
    assert eg.egress_limits({"ROOM_EGRESS_IDLE_TIMEOUT_SECONDS": ""})["PROXY_IDLE_TIMEOUT"] == 0
    assert eg.egress_limits({"ROOM_EGRESS_IDLE_TIMEOUT_SECONDS": "3600"})["PROXY_IDLE_TIMEOUT"] == 3600
    assert eg.egress_limits({"ROOM_EGRESS_IDLE_TIMEOUT_SECONDS": "0"})["PROXY_IDLE_TIMEOUT"] == 0
    for bad in ("nope", "-5", "nan", "inf"):
        assert eg.egress_limits({"ROOM_EGRESS_IDLE_TIMEOUT_SECONDS": bad})["PROXY_IDLE_TIMEOUT"] == 0
    p = eg.Proxy(eg.Table(eg.Rules("room-test", ["10.214.0.0/22"], 15353, 15080, 15443, run=Runner()), FakeDocker(), None))
    assert p.idle_timeout == 0

    async def main():
        # With the default (off), a silent tunnel is still open after a wait.
        r1, r2 = asyncio.StreamReader(), asyncio.StreamReader()

        class W:
            closed = False

            def write(self, data):
                pass

            async def drain(self):
                pass

            def close(self):
                self.closed = True

            def write_eof(self):
                pass

        w1, w2 = W(), W()
        task = asyncio.ensure_future(asyncio.gather(eg.pipe(r1, w1), eg.pipe(r2, w2)))
        await asyncio.sleep(0.15)
        assert not task.done() and not w1.closed and not w2.closed
        r1.feed_eof()
        r2.feed_eof()
        await asyncio.wait_for(task, 1)

    asyncio.run(main())


def test_dns_bounds_defaults_are_generous_and_configurable() -> None:
    lim = eg.egress_limits({})
    assert lim["DNS_UDP_PER_ROOM_MAX"] >= 512 and lim["DNS_UDP_GLOBAL_MAX"] >= 8192
    assert lim["DNS_TCP_PER_ROOM_MAX"] >= 128 and lim["DNS_TCP_GLOBAL_MAX"] >= 2048
    # Outer query bound above Resolver.forward's own per-upstream wait.
    assert lim["DNS_QUERY_TIMEOUT"] >= 30 and lim["DNS_TCP_READ_TIMEOUT"] >= 30
    env = {
        "ROOM_EGRESS_DNS_UDP_MAX": "100", "ROOM_EGRESS_DNS_UDP_PER_ROOM": "10",
        "ROOM_EGRESS_DNS_TCP_MAX": "50", "ROOM_EGRESS_DNS_TCP_PER_ROOM": "5",
        "ROOM_EGRESS_DNS_TCP_READ_TIMEOUT_SECONDS": "2.5", "ROOM_EGRESS_DNS_QUERY_TIMEOUT_SECONDS": "7",
    }
    lim = eg.egress_limits(env)
    assert (lim["DNS_UDP_GLOBAL_MAX"], lim["DNS_UDP_PER_ROOM_MAX"]) == (100, 10)
    assert (lim["DNS_TCP_GLOBAL_MAX"], lim["DNS_TCP_PER_ROOM_MAX"]) == (50, 5)
    assert (lim["DNS_TCP_READ_TIMEOUT"], lim["DNS_QUERY_TIMEOUT"]) == (2.5, 7.0)
    # Bad or zero values keep the default; a cap never becomes 0 (which would shed every query).
    lim = eg.egress_limits({"ROOM_EGRESS_DNS_UDP_PER_ROOM": "0", "ROOM_EGRESS_DNS_TCP_MAX": "x",
                            "ROOM_EGRESS_DNS_QUERY_TIMEOUT_SECONDS": "0"})
    assert lim["DNS_UDP_PER_ROOM_MAX"] == eg.DNS_UDP_PER_ROOM_MAX
    assert lim["DNS_TCP_GLOBAL_MAX"] == eg.DNS_TCP_GLOBAL_MAX
    assert lim["DNS_QUERY_TIMEOUT"] == eg.DNS_QUERY_TIMEOUT


def test_install_writes_the_egress_settings_into_room_env() -> None:
    import pathlib
    text = (pathlib.Path(__file__).resolve().parents[1] / "room-kit" / "install.sh").read_text()
    keys_line = next(line for line in text.splitlines() if line.startswith("ROOM_KEYS="))
    for key in ("ROOM_EGRESS_IDLE_TIMEOUT_SECONDS", "ROOM_EGRESS_DNS_UDP_MAX", "ROOM_EGRESS_DNS_UDP_PER_ROOM",
                "ROOM_EGRESS_DNS_TCP_MAX", "ROOM_EGRESS_DNS_TCP_PER_ROOM",
                "ROOM_EGRESS_DNS_TCP_READ_TIMEOUT_SECONDS", "ROOM_EGRESS_DNS_QUERY_TIMEOUT_SECONDS"):
        assert key in keys_line.split('"')[1].split()
