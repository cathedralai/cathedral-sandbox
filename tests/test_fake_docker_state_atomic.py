"""The fake docker state file is written atomically (flaky pool-start test).

FakeDocker used write_text, which truncates first. A thread that read the file in
that gap got "" and json.loads raised JSONDecodeError. Every write is now a temp
file plus os.replace, under the same flock as the fake docker script.
"""

from __future__ import annotations

import threading
import time

from tests.fake_docker_cli import install


def test_a_reader_never_sees_a_half_written_state_file(tmp_path, monkeypatch):
    fake = install(tmp_path, monkeypatch)
    errors: list[BaseException] = []
    stop = time.monotonic() + 1.0

    def writer():
        i = 0
        try:
            while time.monotonic() < stop:
                i += 1
                fake.set(spin=i)
        except BaseException as exc:  # noqa: BLE001 - the test reports it
            errors.append(exc)

    def reader():
        try:
            while time.monotonic() < stop:
                fake.calls  # noqa: B018 - the read is the test
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=writer), threading.Thread(target=reader)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


def test_two_writers_do_not_lose_each_others_change(tmp_path, monkeypatch):
    fake = install(tmp_path, monkeypatch)
    n = 100

    def add(prefix):
        for i in range(n):
            fake.mark(f"{prefix}{i}")

    threads = [threading.Thread(target=add, args=(p,)) for p in ("a", "b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len([c for c in fake.calls if c and c[0][:1] in ("a", "b")]) == 2 * n
