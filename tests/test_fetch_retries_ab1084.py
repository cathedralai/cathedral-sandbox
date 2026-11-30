"""AB 1084: the pinned-input downloads retry a busy or reset archive; the sha256 pin still decides."""
import hashlib
import sys
import urllib.error
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import fetch_reference_build_inputs  # noqa: E402
import fetch_vm_bundle_inputs  # noqa: E402

BODY = b"pinned bytes " * 1000
PIN = hashlib.sha256(BODY).hexdigest()
URL = "https://archive.invalid/pool/x.deb"


class Answer:
    """One download: the chunks it yields, then an optional error in the middle of the body."""

    def __init__(self, chunks, then=None):
        self.chunks, self.then = list(chunks), then

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, _n):
        if self.chunks:
            return self.chunks.pop(0)
        if self.then:
            raise self.then
        return b""


def busy(code=503):
    return urllib.error.HTTPError(URL, code, "busy", {}, None)


@pytest.fixture(params=[fetch_vm_bundle_inputs, fetch_reference_build_inputs], ids=["vm-bundle", "reference"])
def mod(request, monkeypatch):
    module = request.param
    module.waits = []
    monkeypatch.setattr(module.time, "sleep", module.waits.append)
    return module


def serve(mod, monkeypatch, steps):
    calls = []

    def urlopen(_request, timeout):
        calls.append(timeout)
        step = steps[len(calls) - 1]
        if isinstance(step, BaseException):
            raise step
        return step

    monkeypatch.setattr(mod.urllib.request, "urlopen", urlopen)
    return calls


def test_a_busy_archive_is_retried_and_the_pin_still_holds(mod, monkeypatch, tmp_path):
    calls = serve(mod, monkeypatch, [busy(503), busy(502), Answer([BODY])])
    assert mod.fetch(URL, PIN, tmp_path / "x.deb") == len(BODY)
    assert (tmp_path / "x.deb").read_bytes() == BODY
    assert len(calls) == 3 and mod.waits == [5, 10]


def test_a_reset_in_the_middle_of_the_body_starts_the_file_again(mod, monkeypatch, tmp_path):
    half = BODY[: len(BODY) // 2]
    serve(mod, monkeypatch, [Answer([half], then=ConnectionResetError("reset")), Answer([BODY])])
    assert mod.fetch(URL, PIN, tmp_path / "x.deb") == len(BODY)
    assert (tmp_path / "x.deb").read_bytes() == BODY


def test_a_missing_file_fails_at_once(mod, monkeypatch, tmp_path):
    calls = serve(mod, monkeypatch, [busy(404), Answer([BODY])])
    with pytest.raises(urllib.error.HTTPError):
        mod.fetch(URL, PIN, tmp_path / "x.deb")
    assert len(calls) == 1 and mod.waits == [] and not (tmp_path / "x.deb").exists()


def test_it_gives_up_after_the_last_attempt_and_leaves_no_file(mod, monkeypatch, tmp_path):
    calls = serve(mod, monkeypatch, [busy()] * mod.ATTEMPTS)
    with pytest.raises(urllib.error.HTTPError):
        mod.fetch(URL, PIN, tmp_path / "x.deb")
    assert len(calls) == mod.ATTEMPTS and mod.waits == [5, 10, 20, 40, 80]
    assert not (tmp_path / "x.deb").exists()


def test_wrong_bytes_are_retried_then_refused(mod, monkeypatch, tmp_path):
    """A busy server can answer 200 with an error page: the pin refuses it and the file is asked for again."""
    calls = serve(mod, monkeypatch, [Answer([b"<html>busy</html>"]), Answer([BODY])])
    assert mod.fetch(URL, PIN, tmp_path / "x.deb") == len(BODY)
    assert len(calls) == 2 and (tmp_path / "x.deb").read_bytes() == BODY
    calls = serve(mod, monkeypatch, [Answer([b"other bytes"]) for _ in range(mod.ATTEMPTS)])
    with pytest.raises(ValueError, match=r"sha256 differs from its pin \(11 bytes received\)"):
        mod.fetch(URL, PIN, tmp_path / "y.deb")
    assert len(calls) == mod.ATTEMPTS and not (tmp_path / "y.deb").exists()


def test_a_second_source_is_tried_in_turn(mod, monkeypatch, tmp_path):
    asked = []

    def urlopen(request, timeout):
        asked.append(request.full_url)
        if "first" in request.full_url:
            raise busy(404 if len(asked) == 1 else 503)
        return Answer([BODY])

    monkeypatch.setattr(mod.urllib.request, "urlopen", urlopen)
    assert mod.fetch(["https://first.invalid/x.deb", "http://second.invalid/x.deb"], PIN, tmp_path / "x.deb") == len(BODY)
    assert asked == ["https://first.invalid/x.deb", "http://second.invalid/x.deb"]  # a 404 on one source moves on
    assert mod.waits == [5]  # the second source is asked on the next attempt, after one wait


def test_a_file_over_the_size_limit_fails_at_once_by_name(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "LIMIT", 8)
    calls = serve(mod, monkeypatch, [Answer([b"123456789"]), Answer([BODY])])
    with pytest.raises(ValueError, match="larger than the 8 byte limit"):
        mod.fetch(URL, PIN, tmp_path / "x.deb")
    assert len(calls) == 1 and mod.waits == [] and not (tmp_path / "x.deb").exists()


def test_a_request_timeout_answer_is_retried(mod, monkeypatch, tmp_path):
    calls = serve(mod, monkeypatch, [busy(408), Answer([BODY])])
    assert mod.fetch(URL, PIN, tmp_path / "x.deb") == len(BODY) and len(calls) == 2


def test_the_kernel_source_pin_names_a_second_source():
    extra = fetch_reference_build_inputs.mirrors()
    name = next(n for n in fetch_reference_build_inputs.plan()["kernel"] if n.startswith("linux-source"))
    assert extra[name] and all(name in url for url in extra[name])


def test_an_existing_target_fails_at_once_and_is_kept(mod, monkeypatch, tmp_path):
    (tmp_path / "x.deb").write_bytes(b"mine")
    calls = serve(mod, monkeypatch, [Answer([BODY])] * 2)
    with pytest.raises(FileExistsError):
        mod.fetch(URL, PIN, tmp_path / "x.deb")
    assert len(calls) == 1 and (tmp_path / "x.deb").read_bytes() == b"mine"
