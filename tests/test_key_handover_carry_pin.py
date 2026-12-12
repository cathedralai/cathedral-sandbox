"""Key handover piece 10, part b3: how the carrier talks to each guest (guest_endpoint of room-kit/sealed/sealed-handover-host.sh).

Config hotel (SEALED_MINER not 1): plain http, port 18090. Miner hotel: https on SEALED_MINER_TLS_PORT (default 18443), pinned
to binding.tls_spki_sha256 of the guest's own plain /room/attestation (curl: -k --pinnedpubkey sha256//<base64>).
The https test puts a local TLS server (throwaway key made here) in front of the REAL fronts of test_key_handover_carry.World.
Body sizes come from the real fixture of that world: the reports and the cert chain of test_data_handover (td._report).
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import http.client
import json
import shutil
import ssl
import subprocess
import threading
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import test_key_handover_carry as tc
import test_key_handover_host_script as th
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

w = tc.w   # the fixture of the carry tests


@pytest.fixture
def hw(tmp_path):
    """Only the fake host (for `check`): no fronts."""
    return types.SimpleNamespace(h=th.Host(tmp_path))
pytestmark = pytest.mark.skipif(th.BASH is None or tc.REAL_CURL is None, reason="needs bash and curl")

PIN_FLAG_CURL = '#!/bin/bash\n[ "$1" != --help ] || { echo "     --pinnedpubkey <hashes>  pin"; exit 0; }\nexec "$FAKE_CURL_REAL_FAKE" "$@"\n'
NO_PIN_CURL = '#!/bin/bash\n[ "$1" != --help ] || { echo "     --max-time <s>"; exit 0; }\nexec "$FAKE_CURL_REAL_FAKE" "$@"\n'
# the https world's curl: attestation GETs as in the host fake, every other call to the real curl (no body in argv, as in the carry tests)
HTTPS_CURL = """#!/bin/bash
echo "$*" >> "$FAKE_CURLCALLS"
[ "$1" != --help ] || { echo "     --pinnedpubkey <hashes>  pin"; exit 0; }
for a in "$@"; do case "$a" in http*://*) url=$a;; esac; done
case "$url" in */room/attestation) exec "$FAKE_CURL_ATT" "$@";; esac
exec "$REAL_CURL" "$@"
"""


def make_key(tmp_path):
    """A throwaway EC key and self-signed cert; returns (cert file, key file, spki sha256 hex)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pin-test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(hours=1)).not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    cf, kf = tmp_path / "tls.crt", tmp_path / "tls.key"
    cf.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kf.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return cf, kf, hashlib.sha256(spki).hexdigest()


class TlsFront:
    """TLS in front of a plain local front; adds the bearer; optionally pads certs.ark of H's prepare answer."""

    def __init__(self, cert, key, target_port, bearer=tc.BEAR, pad=0):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                c = http.client.HTTPConnection("127.0.0.1", target_port, timeout=60)
                c.request("POST", self.path, body, {"Content-Type": "application/json", "Authorization": f"Bearer {bearer}"})
                r = c.getresponse()
                data = r.read()
                if outer.pad and self.path.endswith("/handover/prepare") and r.status == 200:
                    d = json.loads(data)
                    d["certs"]["ark"] = d["certs"].get("ark", "") + "A" * outer.pad
                    data = json.dumps(d).encode()
                self.send_response(r.status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.pad = pad
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


def as_miner(w, pin_hex, port=None):
    """Both envs name a miner hotel; both attestations carry the pin in binding.tls_spki_sha256."""
    h = w.h
    for env in (h.old_env, h.new_env):
        env.write_text(env.read_text() + "SEALED_MINER=1\n" + (f"SEALED_MINER_TLS_PORT={port}\n" if port else ""))
    for att in (h.attest, h.attest_h):
        d = json.loads(att.read_text())
        d["binding"] = {"tls_spki_sha256": pin_hex} if pin_hex else {}
        att.write_text(json.dumps(d))


def wrap_curl(h, text):
    orig = h.root.parent / "curl-att"   # the host fake (the carry world has saved it there already)
    if not orig.exists():
        shutil.copy(h.bin / "curl", orig)
    (h.bin / "curl").write_text(text)
    (h.bin / "curl").chmod(0o755)


def one_line_check(h, **env):
    return h.check(FAKE_CURL_REAL_FAKE=h.root.parent / "curl-att", **env)


# ---------------------------------------------------------------- endpoint choice
def test_endpoint_choice_config_env_is_plain_18090(hw):
    r = hw.h.check()
    assert r.returncode == 0, r.stderr
    assert "old guest reached by: plain 18090" in " ".join(r.stdout.split())


@pytest.mark.parametrize("port,want", [(None, "https 18443, pinned"), ("19443", "https 19443, pinned")])
def test_endpoint_choice_miner_env_is_https_pinned(hw, port, want):
    as_miner(hw, "ab" * 32, port)
    wrap_curl(hw.h, PIN_FLAG_CURL)
    r = one_line_check(hw.h)
    assert r.returncode == 0, r.stderr
    text = " ".join(r.stdout.split())
    assert f"old guest reached by: {want} (pin abababab...)" in text
    assert "ab" * 9 not in text   # never more than the first 8 characters of the pin


def test_the_hex_pin_becomes_the_base64_of_its_32_bytes_known_vector(tmp_path):
    att = tmp_path / "att.json"
    att.write_text(json.dumps({"binding": {"tls_spki_sha256": bytes(range(32)).hex()}}))
    fn = subprocess.run(["sed", "-n", "/^spki_pin_b64()/,/^}/p", str(th.SCRIPT)], capture_output=True, text=True).stdout
    r = subprocess.run([th.BASH, "-c", f'{fn}\nspki_pin_b64 "$1"', "x", str(att)], capture_output=True, text=True)
    assert r.stdout.strip() == "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" == base64.b64encode(bytes(range(32))).decode()


@pytest.mark.parametrize("pin", [None, "AB" * 32, "ab" * 31, 5])
def test_check_refuses_a_miner_hotel_whose_attestation_has_no_usable_pin(hw, pin):
    as_miner(hw, None)
    if pin is not None:
        for att in (hw.h.attest, hw.h.attest_h):
            att.write_text(json.dumps({**json.loads(att.read_text()), "binding": {"tls_spki_sha256": pin}}))
    wrap_curl(hw.h, PIN_FLAG_CURL)
    hw.h.refused("has no usable binding.tls_spki_sha256 (64 lower-case hex)", FAKE_CURL_REAL_FAKE=hw.h.root.parent / "curl-att")


def test_check_refuses_a_miner_hotel_when_this_curl_cannot_pin(hw):
    as_miner(hw, "ab" * 32)
    wrap_curl(hw.h, NO_PIN_CURL)
    hw.h.refused("this curl has no --pinnedpubkey support", FAKE_CURL_REAL_FAKE=hw.h.root.parent / "curl-att")


# ---------------------------------------------------------------- the carry over https
def https_world(w, tmp_path, pin_override=None, pad=0):
    cert, key, spki = make_key(tmp_path)
    pin_hex = pin_override or spki
    as_miner(w, pin_hex)
    wrap_curl(w.h, HTTPS_CURL)
    fo = TlsFront(cert, key, w.osrv.server_address[1])
    fh = TlsFront(cert, key, w.hsrv.server_address[1], pad=pad)
    return fo, fh, spki


def carry_https(w, fo, fh, **env):
    return w.carry(HANDOVER_O_URL=fo.url, HANDOVER_H_URL=fh.url, FAKE_BEARER="", FAKE_CURL_REAL_FAKE=w.h.root.parent / "curl-att", **env)


def test_carry_good_path_once_through_https_with_the_pin_taken_from_the_guests_key(w, tmp_path):
    fo, fh, spki = https_world(w, tmp_path)
    try:
        r = carry_https(w, fo, fh)
    finally:
        fo.stop(); fh.stop()
    assert r.returncode == 0, r.stdout + r.stderr
    assert w.blob().exists()
    w.assert_clean()
    pin = base64.b64encode(bytes.fromhex(spki)).decode()
    calls = w.argv_text()
    assert f"--pinnedpubkey sha256//{pin}" in calls and " -k " in calls
    assert calls.count("--pinnedpubkey") == 4   # challenge, prepare, handover, receive
    assert "carry: handover body " in r.stdout


def test_a_wrong_pin_is_no_answer_exit_1_at_the_challenge(w, tmp_path):
    fo, fh, _ = https_world(w, tmp_path, pin_override="cd" * 32)
    try:
        r = carry_https(w, fo, fh)
    finally:
        fo.stop(); fh.stop()
    assert r.returncode == 1, r.stdout + r.stderr
    assert "did not answer the challenge (HTTP 000, curl 90)" in r.stderr and "nothing changed on the old guest" in r.stderr
    assert not w.o_hook_calls and not w.blob().exists()
    w.assert_clean()


# ---------------------------------------------------------------- body size
def test_the_body_size_line_is_a_number_and_a_real_size_is_far_under_60000(w):
    r = w.carry()
    assert r.returncode == 0, r.stdout + r.stderr
    line = [x for x in r.stdout.split("\n") if x.startswith("carry: handover body ")]
    assert len(line) == 1
    n = line[0].split()[3]
    assert n.isdigit() and line[0].endswith(" bytes")
    assert 4000 < int(n) < 60000   # two 1184-byte reports, the VCEK/ASK/ARK chain and the binding, all as base64 JSON


def test_a_body_over_60000_bytes_stops_before_the_call_exit_1(w, tmp_path):
    fo, fh, _ = https_world(w, tmp_path, pad=60000)
    try:
        r = carry_https(w, fo, fh)
    finally:
        fo.stop(); fh.stop()
    assert r.returncode == 1, r.stdout + r.stderr
    assert "over the 60000 limit; /handover was not called" in r.stderr and "nothing changed on the old guest" in r.stderr
    assert not w.o_hook_calls
    assert not any(x.endswith("/handover") for x in w.argv_text().split("\n"))   # no call to O's /handover
    w.assert_clean()
