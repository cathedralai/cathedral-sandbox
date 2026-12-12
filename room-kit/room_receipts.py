#!/usr/bin/env python3
"""Room kit: signed receipts for a hotel.

Two modes. The mode is chosen at start from the TSM provider.

Level 1, every host (TSM provider is not sev_guest). An Ed25519 receipt key
in memory and a binding that says level "hotel". No read of
/sys/kernel/config/tsm/report, no SNP measurement, and health does not say
sealed. Schema cathedral_hotel_binding_v1 / cathedral_hotel_receipt_v1.

Sealed (TSM provider sev_guest). The same chain, plus an SNP report whose
REPORT_DATA is sha256(canonical(binding)) followed by 32 zero bytes. Schema
cathedral_sealed_hotel_binding_v1 / cathedral_sealed_hotel_receipt_v1, and
health sealed is true. That path is the sealed guest, not level 1.

Then it listens on ROOM_RECEIPTS_LISTEN and passes every request to the room
API (127.0.0.1:ROOM_API_PORT) and /room/health to the health endpoint. For each
create, exec, background process start and delete it signs one receipt. The
receipts make one chain per boot: each statement carries the sha256 of the
statement before it; the first one carries the binding's sha256.

Routes it adds:
  GET /room/attestation            binding, binding_sha256, report (base64)
  POST /room/attest                a fresh SNP report over caller REPORT_DATA (sealed only);
                                   with "sandbox_id", also that room's signed create receipt
  POST /room/release-proof         sealed-secrets guests only: a receipt over a release
                                   challenge and the current live room incarnation
  GET /room/receipts?after=&limit= the chain of this boot, in order
  GET /v1/sandboxes/<id>/receipts  the receipts of one room
  GET /room/escape-plant-key       sealed Escape hotels only: the guest X25519 public
                                   key, signed by the attested receipt key
  POST /room/escape-nonce          sealed Escape hotels only: plant the window nonce at
                                   /run/escape-room/<window_id>/nonce, one file per window
                                   (never echoed; the signed receipt and the answer carry that
                                   path, not the value). AB#683: with "sandbox_id" and
                                   "escape_fresh", admitted once, only for the room, live
                                   incarnation and create receipt of that fresh create
  POST /v1/sandboxes + X-Escape-Fresh + X-Escape-Expected-Launch
                                   sealed Escape hotels only (AB#683): the API's assignment
                                   (schema, attempt_id, report_id, request_sha256) and its
                                   expected launch (the same three plus binding_sha256). The
                                   expected report_id and binding must be this guest's own;
                                   then attempt and launch are reserved on disk before the
                                   create runs, for good (a front or key restart keeps them),
                                   and the assignment is signed into the receipt as
                                   "escape_fresh". Neither header is sent on to the room API
  GET /room/hotel-key-install-key  miner hotels only: the guest X25519 install key, signed
                                   by the attested receipt key
  POST /room/hotel-key             miner hotels only: install the per-hotel API key, sealed
                                   to the install key and signed by a pinned control plane key
  POST /v1/sandboxes/<id>/sealed-secrets
                                   ROOM_SEALED_SECRETS=1 on a sealed guest only: one customer
                                   secret, sealed to the binding's sealed_secrets key,
                                   written read-only at /run/secrets/<name> in that room
                                   (never echoed; the receipt signs the envelope sha256;
                                   an exact retry answers unchanged with that receipt)
  GET /v1/sandboxes/<id>/sealed-secrets
                                   names, versions and envelope sha256 of that room's secrets
  POST /v1/sandboxes/<id>/sealed-env
                                   ROOM_SEALED_SECRETS=1 on a sealed guest only (AB#414): the
                                   room's whole env overlay, sealed to the same sealed_secrets
                                   key, merged under each later exec and process start's own env
                                   (never echoed; the receipt signs the names and the envelope
                                   sha256; an exact retry answers unchanged with that receipt)
  GET /v1/sandboxes/<id>/sealed-env
                                   names, version and envelope sha256 of that room's overlay
  POST /v1/sandboxes/<id>/sealed-exec
                                   ROOM_SEALED_EXEC=1 on a sealed guest only: one customer exec,
                                   sealed to the binding's sealed_exec key; the answer is sealed to
                                   a key the client made for it (the receipt signs sha256 of the
                                   plaintext command, as for any exec, and of both envelopes)
Response header on a signed operation:
  X-Room-Receipt: base64url(canonical(receipt))

Miner hotel (ROOM_MINER=1, sealed only). The host is not trusted with the
hotel key, so the front makes, at start and in memory, a TLS key (P-256, self-
issued certificate) and an X25519 install key, and names both in the binding
(tls_spki_sha256, hotel_key_install_x25519_b64), so the boot's REPORT_DATA
commits to them. It serves every route above over HTTPS on
ROOM_RECEIPTS_TLS_LISTEN with that key. Plain HTTP on ROOM_RECEIPTS_LISTEN
serves GET /room/attestation only. The hotel key is never read from a file:
the control plane installs it with POST /room/hotel-key, and the front
accepts a bearer only when it equals the installed key. The API behind the
front knows only a guest-internal key (ROOM_API_KEY_PATH, made at boot inside
the guest), which the front puts on each request it passes on.

Sealed secrets (ROOM_SEALED_SECRETS=1, sealed only; AB#417). The front makes,
at start and in memory, an X25519 key and names it in the binding
(sealed_secrets.x25519_public_b64), so the boot's REPORT_DATA commits to it. A
customer who has checked the attestation seals a secret to that key with the
envelope the plant and the hotel key use (X25519, HKDF-SHA256, AES-256-GCM),
under its own HKDF info and an AAD that names this binding, the room, the
room's create receipt (its incarnation), the secret name and its version.
Only this guest can open it, and only into that incarnation of the room. The
front writes the value into the room's directory under
ROOM_SEALED_SECRETS_DIR (tmpfs, guest memory), which the room API bind-mounts
read-only at /run/secrets. A version at or below the last one accepted for
that room incarnation and name is refused, so an older envelope cannot roll a
secret back. A room's entries go with the room. Flag off: the binding is byte
for byte what it was, and the routes answer 403.

Sealed commands (ROOM_SEALED_EXEC=1, sealed only; AB#417). The same pattern
for exec, with its own per-boot X25519 key (sealed_exec.x25519_public_b64 in
the binding). The envelope holds cmd, env, stdin, cwd and user; its AAD names
the binding, the room, its incarnation, issued_at, the timeout and the key the
answer is sealed to. The front opens it, runs it through the room API inside
the guest (which keeps it out of the exec history and logs), and seals the
room API's whole answer (status, exit code, output) to the client's key. An
envelope runs once: its ephemeral key is kept while issued_at is in the
window, and one outside the window is refused. The receipt is an exec receipt
that signs sha256 of the plaintext command, as for any exec, and the sha256 of
both envelopes, which is how the client knows the answer is the guest's.

Guest ingress key (ROOM_GUEST_INGRESS=1, sealed only; AB#422). The front
makes, at start and in memory, a P-256 TLS key for customer Preview URLs and
names its SPKI sha256 in the binding (guest_ingress.tls_spki_sha256), so the
boot's REPORT_DATA commits to it. It is not the miner hotel's control-plane
TLS key (tls_spki_sha256). With ROOM_INGRESS_ZONE set the binding also names
the zone, and room_ingress.py serves HTTPS on ROOM_INGRESS_TLS_LISTEN with that
key: a Let's Encrypt certificate for <hotel>.<zone> and *.<hotel>.<zone>
(DNS-01 through the broker, signed with the receipt key; room_acme.py), and a
signed POST /v1/sandboxes/<id>/expose answers https://<room>-<port>.<hotel>.<zone>/
with a receipt that names the port, the URL and the ingress key. Flag off: the
binding is byte for byte what it was and expose goes to the API (501).

Dedicated sealed machine (one owner). The host launches the guest with the
owner's Ed25519 public key and the manifest digest in fw_cfg, and with
HOST_DATA = sha256("cathedral-dedicated-v1\\0" || manifest sha256 || owner key).
At start this front recomputes that value and compares it with HOST_DATA in
its own SNP report. A key that the report does not name stops the front: it
does not serve. A match turns on the owner gate: every room create (and image
build) must carry X-Cathedral-Owner-Timestamp and X-Cathedral-Owner-Signature,
an Ed25519 signature by the owner key over
  "cathedral-owner-<action>-v1\\n" || timestamp || "\\n" || owner_request_sha256
where owner_request_sha256 is owner_request_sha256(body) below. No key in
fw_cfg: a shared machine, no gate. The binding says which ("tenancy").
A dedicated build measured with CATHEDRAL_OWNER_GATE=open (AB#962) and no key
in fw_cfg serves with no gate; its binding says tenancy "dedicated" and
"owner_gate": "open".

Premade VM slot signer (ROOM_VM_SIGNER=1, sealed shared non-miner hotels only;
AB 1033). Two bearer routes:
  POST /room/vm-slot-key  {"slot_id"}: a new Ed25519 slot key, made in memory,
                          and a cathedral.vm.slot-key/v1 statement signed by the
                          receipt key. The same slot id gets the same bytes.
  POST /room/vm-assign    {"slot_id", "identity_b64", "assignment_id",
                          "authorized_keys_b64"}: the slot key signs its one
                          assignment (cathedral.vm.assignment/v1), then the slot
                          drops it; the answer is {proof_b64, proof_sha256}, a
                          cathedral.vm.slot-proof/v1 that verifies offline. The
                          same four inputs get the same bytes; others get 409.
Slots live in this process only: after a restart every slot is 404. The front
checks its own launch first, with the verifier's rule, and refuses to sign on
a debug or migration policy, a debug build, a miner or a dedicated hotel.
Abuse: the bearer is the host's fw_cfg key, so the operator holds it: it is
an abuse gate only. The operator can burn a slot or fill the table, but cannot
get a signed assignment for its own key onto a VM the broker hands out.
Flag off: the binding is byte for byte what it was, and both routes answer 403.

Canonical JSON: sort_keys, separators (",", ":"), ensure_ascii=False, UTF-8.
Verify offline with verify_receipts.py.
"""
from __future__ import annotations

import base64
import datetime
import errno
import hashlib
import hmac
import http.client
import io
import importlib.util
import json
import os
import re
import secrets
import selectors
import shutil
import socket
import socketserver
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid
from array import array
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse, urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from cryptography.x509.oid import NameOID

BINDING_SCHEMA = "cathedral_sealed_hotel_binding_v1"
RECEIPT_SCHEMA = "cathedral_sealed_hotel_receipt_v1"
HOTEL_BINDING_SCHEMA = "cathedral_hotel_binding_v1"
HOTEL_RECEIPT_SCHEMA = "cathedral_hotel_receipt_v1"
TSM = "/sys/kernel/config/tsm/report"
PLANT_ACTION = "escape_nonce_plant"
PLANT_ALGORITHM = "x25519-hkdf-sha256-aes256gcm-v1"
PLANT_KEY_PURPOSE = "escape-plant-key"
PLANT_HKDF_INFO = b"cathedral.escape-nonce-plant.v1"
DEFAULT_ESCAPE_NONCE_DIR = "/run/escape-room"
# Kept for 25 h: longer than a window plus the AB#677 grace. Age, not count, so a create flood cannot evict live windows.
DEFAULT_ESCAPE_NONCE_KEEP_SECONDS = 25 * 3600
WINDOW_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
# A window id becomes a directory name: no ".", "..", or hidden names.
WINDOW_DIR_RE = re.compile(r"^[A-Za-z0-9_:-][A-Za-z0-9._:-]{0,127}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{16,512}$")
# AB#683 fresh guest evidence: polariscomputer docs/AB683_FRESH_EVIDENCE.md. The API's assignment rides on a
# create in this header and is signed into the create receipt; the plant must name the same assignment, room
# incarnation and create receipt, or it is refused before the nonce is written.
ESCAPE_FRESH_SCHEMA = "cathedral.escape.fresh_evidence/v1"
ESCAPE_FRESH_HEADER = "X-Escape-Fresh"
ESCAPE_FRESH_KEYS = frozenset({"schema", "attempt_id", "report_id", "request_sha256"})
ESCAPE_FRESH_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
ESCAPE_FRESH_HEADER_MAX = 1024
# Attempts and launches this boot consumed. Never evicted: once full, fresh creates are refused until restart.
ESCAPE_FRESH_MAX = 4096
# The expected launch: the API's committed assignment as the guest must find it before the create runs. report_id
# and binding_sha256 must be this guest's own (its SNP REPORT_ID and current binding), so an assignment made for
# another launch, or for this launch under an earlier receipt key, is refused unsent.
ESCAPE_EXPECTED_SCHEMA = "cathedral.escape.expected_launch/v1"
ESCAPE_EXPECTED_HEADER = "X-Escape-Expected-Launch"
ESCAPE_EXPECTED_KEYS = frozenset({"schema", "attempt_id", "report_id", "request_sha256", "binding_sha256"})
# Durable single-use reservations (AB#683), under the receipt store: one file per attempt and per launch, never
# removed by the front. A later front process or receipt key on the same store finds them and refuses.
ESCAPE_FRESH_RESERVATION_DIR = "escape-fresh"
# Miner hotel key install (the control plane side is polariscomputer
# cathedral_hotel_reconciler.RoomKitKeyInstaller; keep the two in step).
INSTALL_ALGORITHM = PLANT_ALGORITHM  # the plant construction, with its own HKDF info and AAD
INSTALL_PURPOSE = "hotel-key-install"
INSTALL_SCHEMA = "cathedral_hotel_key_install_v1"
INSTALL_HKDF_INFO = b"cathedral.hotel-key-install.v1"
INSTALL_ACTION = "hotel_key_install"
INSTALL_FIELDS = frozenset({"schema", "binding_sha256", "hotel_id", "key_sha256", "issued_at", "envelope",
                            "signature_b64"})
INSTALL_MAX_BYTES = 16 * 1024
# The control plane posts a request at once; the window only bounds a request
# that was made and never delivered. Replays inside it fail the order check.
INSTALL_MAX_AGE_SECONDS = 900
INSTALL_FUTURE_SKEW_SECONDS = 300
INSTALL_MAX_SIGNERS = 4
HOTEL_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{32,256}$")  # the broker's hotel key rule, bounded
BROKER_HOTEL_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
KEY_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# AB#392: receipt-key liveness proof for a future separate release service.
# This route never authenticates the service's HMAC or releases a secret.
RELEASE_CHALLENGE_SCHEMA = "cathedral_vault_release_challenge_v1"
RELEASE_PROOF_PURPOSE = "cathedral.vault-release.v1"
RELEASE_PROOF_MAX_BYTES = 4096
RELEASE_PROOF_MAX_AGE = 60
# Cross-host allowance only. The RS still authenticates and expires its MAC
# against its own clock before decrypting; the guest has no MAC key.
RELEASE_PROOF_CLOCK_SKEW = 5
# Bolt #7: a request body is bounded before it is read. On a miner hotel a caller without the key may send at
# most UNAUTHORIZED_BODY_MAX_BYTES (the only body taken there without a bearer is POST /room/hotel-key, at most
# INSTALL_MAX_BYTES). A caller with the key may send ROOM_RECEIPTS_MAX_BODY_BYTES, by default the room API's own
# cap (sandbox_server.MAX_BODY_BYTES), so no request the API would take is refused here; 0 takes any length.
UNAUTHORIZED_BODY_MAX_BYTES = 64 << 10
BODY_MAX_BYTES_DEFAULT = 256 << 20
# Bolt #7: ROOM_RECEIPTS_READ_SECONDS bounds each wait for a caller's bytes (request line, headers, body, and an
# idle keep-alive connection) so a slow client cannot hold a request thread. Default: READ_SECONDS_PUBLIC on the
# ports a miner hotel opens to the network (the HTTPS front and the plain attestation port), none on a level 1
# front (its port is guest-internal), as before. 0 turns it off. Above the broker's 90 s idle keep-alive, so the
# broker closes an idle connection first. A WebSocket sets its own idle bound once upgraded.
READ_SECONDS_PUBLIC = 300
# Bolt #7: ROOM_RECEIPTS_HEADER_SECONDS bounds the whole request line and headers, from their first byte, so a
# caller that drips one byte at a time (each inside the read bound) still cannot hold a thread. Same defaults:
# HEADER_SECONDS_PUBLIC on a miner hotel's public ports, none on a level 1 front; 0 turns it off. It starts at the
# first byte, so an idle keep-alive connection waits under the read bound only.
HEADER_SECONDS_PUBLIC = 60
RELEASE_PROOF_LOOKUP_SECONDS = 3
RELEASE_CHALLENGE_FIELDS = frozenset({
    "schema", "nonce_b64", "issued_at", "secret_id", "sandbox_id",
    "binding_sha256", "room_create_receipt_sha256", "hmac_b64",
})
# Dedicated sealed machines (one owner). fw_cfg files are host-given and not
# measured; HOST_DATA (chip-signed, fixed at launch) is what makes them count.
OWNER_FW_CFG = "/sys/firmware/qemu_fw_cfg/by_name/opt/cathedral"
DEDICATED_HOST_DATA_DOMAIN = b"cathedral-dedicated-v1\0"
# AB#963: a dedicated machine launched for one bootstrap create. HOST_DATA v2 =
# sha256(domain || manifest sha256 || owner key || bootstrap sha256), and the
# front starts no room whose launch projection digest differs.
DEDICATED_V2_HOST_DATA_DOMAIN = b"cathedral-dedicated-v2\0"
LAUNCH_MISMATCH = "owner_signature_launch_mismatch"  # owner_signature_ prefix: the broker never rests the hotel for it
# What the launch projection leaves out of a create: values that change per
# create by design (the API's sandbox id labels, the broker's batch label) and
# lifetime, which the host controls anyway. Every other field and label counts,
# so a field added later is bound until removed here on purpose.
LAUNCH_UNBOUND_FIELDS = ("ttl_seconds", "idle_timeout_seconds")
LAUNCH_UNBOUND_LABELS = ("polaris_sandbox_id", "cathedral_sandbox_id", "broker_batch")
OWNER_SIGNATURE_HEADER = "X-Cathedral-Owner-Signature"
OWNER_TIMESTAMP_HEADER = "X-Cathedral-Owner-Timestamp"
OWNER_MAX_SKEW_SECONDS = 300
# The one field the broker adds per request that the owner cannot know in
# advance (a random id per create request). Everything else is signed.
OWNER_UNSIGNED_LABELS = ("broker_batch",)
OWNER_TIMESTAMP_RE = re.compile(r"^[0-9]{1,12}$")
GUEST_HEADER = "X-Cathedral-Guest"
# Customer-sealed secrets (AB#417 Mode B). The client side is ctcli (cathedral-pool
# cli/sealed_secrets.py) and, later, the browser; keep all three in step.
# v2: the header names the room's incarnation (its create receipt sha256), so a
# room's state can be dropped when the room goes. v1 never shipped.
SECRETS_SCHEMA = "cathedral_sealed_secret_v2"
# One envelope construction in the guest: the plant one, with its own HKDF info and AAD.
# WebCrypto has every step (X25519, HKDF, AES-GCM), so the browser seals the same way.
SECRETS_ALGORITHM = PLANT_ALGORITHM
SECRETS_HKDF_INFO = b"cathedral.sealed-secret.v2"
SECRETS_AAD_LABEL = b"cathedral.sealed-secret.v2\n"
SECRETS_ACTION = "sealed_secret_write"
SECRETS_HEADER = ("schema", "algorithm", "binding_sha256", "sandbox_id", "room_create_receipt_sha256", "name",
                  "version")
SECRETS_ENVELOPE = ("ephemeral_public_b64", "nonce_b64", "ciphertext_b64")
SECRETS_FIELDS = frozenset(SECRETS_HEADER + SECRETS_ENVELOPE)
SECRETS_IN_ROOM = "/run/secrets"
DEFAULT_SECRETS_DIR = "/run/room-secrets"
SECRET_VALUE_MAX_BYTES = 64 * 1024
SECRETS_MAX_BYTES = 128 * 1024  # one request: base64 of the largest envelope plus the header
SECRETS_MAX_PER_ROOM = 64
# (room incarnation, name) entries of live rooms: 1,000 slots x 64 names. Entries of a
# room that is gone or made again are dropped (SealedSecrets.sweep), never replayable.
SECRETS_MAX_TRACKED = 65536
SECRETS_SWEEP_SECONDS = 1.0  # a full table sweeps at most once a second
SECRET_VERSION_MAX = 2**53 - 1  # an integer a browser can hold exactly
SECRET_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")  # a file name: no slash, no leading dot
SECRETS_ROOM_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
SECRETS_ROUTE = re.compile(r"^/v1/sandboxes/(?P<id>[^/]+)/sealed-secrets$")
EXPOSE_ROUTE = re.compile(r"^/v1/sandboxes/(?P<id>[^/]+)/expose$")  # answered by the front with guest ingress (AB#422)
# AB#389: the Cathedral API names the sandbox a create is for in this label
# (the id its customer holds, a UUID) and refuses it from customers. The create
# receipt signs it, so the customer can tie that id to this room without the
# API's word. Any other value is not signed: the receipt then names no sandbox.
SANDBOX_LINK_LABEL = "cathedral_sandbox_id"
SANDBOX_LINK_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

# Customer-sealed commands (AB#417, docs/SEALED_COMMANDS.md). The client side is ctcli
# (cathedral-pool cli/sealed_exec.py); keep the two in step. The same envelope as sealed
# secrets, with its own key, HKDF info and AAD, in both directions: the request is sealed
# to this boot's sealed_exec key, the answer to a key the client made for this one exec.
EXEC_SCHEMA = "cathedral_sealed_exec_v1"
EXEC_ALGORITHM = PLANT_ALGORITHM
EXEC_HKDF_INFO = b"cathedral.sealed-exec.v1"
EXEC_AAD_LABEL = b"cathedral.sealed-exec.v1\n"
EXEC_RESPONSE_SCHEMA = "cathedral_sealed_exec_response_v1"
EXEC_RESPONSE_HKDF_INFO = b"cathedral.sealed-exec-response.v1"
EXEC_RESPONSE_AAD_LABEL = b"cathedral.sealed-exec-response.v1\n"
EXEC_HEADER = ("schema", "algorithm", "binding_sha256", "sandbox_id", "room_create_receipt_sha256", "issued_at",
               "timeout_seconds", "response_public_b64")
EXEC_FIELDS = frozenset(EXEC_HEADER + SECRETS_ENVELOPE)
EXEC_STRING_FIELDS = ("response_public_b64",) + SECRETS_ENVELOPE  # hashed or decoded before any other check
# What the envelope opens to: the exec request the room API takes, less the timeout (in the header).
EXEC_REQUEST_KEYS = frozenset({"cmd", "env", "stdin", "cwd", "user", "required_secrets"})
EXEC_PLAINTEXT_MAX_BYTES = 6 * 1024 * 1024  # 1 MiB of stdin and the env, with JSON escapes
EXEC_MAX_BYTES = 9 * 1024 * 1024  # one request: base64 of the largest envelope plus the header
# A sealed exec's answer exists only in the front's one reply (it is kept out of the room API's
# log), so the front must be able to wait for it: at most 1,800 s, and the front waits that plus
# EXEC_ANSWER_MARGIN_SECONDS (the room API adds 15 s for docker exec past the command's limit).
EXEC_TIMEOUT_MAX = 1800
EXEC_ANSWER_MARGIN_SECONDS = 120
# The room API's own limit on a plain exec (cathedral/sandbox_api.py EXEC_MAX_TIMEOUT_SECONDS). The front
# waits for a plain exec's answer up to the command's timeout, so it must not stop waiting before the
# API does: a flat 1800 s wait answered 502 for any command running past 30 minutes (AB#696).
EXEC_API_MAX_SECONDS = 14400


def plain_exec_wait(body: bytes | None) -> float:
    """How long the front waits for the room API's answer to a plain exec: its timeout plus the margin."""
    try:
        timeout = json.loads(body or b"").get("timeout_seconds")
    except (ValueError, RecursionError, AttributeError):
        timeout = None
    if type(timeout) is not int or not 1 <= timeout <= EXEC_API_MAX_SECONDS:
        # The API refuses a timeout it cannot use at once, and one it takes has no other bound than its maximum.
        timeout = EXEC_API_MAX_SECONDS
    return timeout + EXEC_ANSWER_MARGIN_SECONDS
# Replay: each accepted envelope's ephemeral key is kept until its issued_at leaves the window,
# and an envelope outside the window is refused, so a kept key is never needed after that.
EXEC_MAX_AGE_SECONDS = 120
EXEC_FUTURE_SKEW_SECONDS = 30
EXEC_MAX_PER_ROOM = 4096  # accepted in one window by one room incarnation (about 27 a second)
EXEC_MAX_TRACKED = 131072  # across rooms
EXEC_ROUTE = re.compile(r"^/v1/sandboxes/(?P<id>[^/]+)/sealed-exec$")
# The room API's route for an exec this front opened: it runs as /exec does and keeps the
# command and its output out of the exec history and the container log, which GET .../logs
# serves to the relay. An API without the route answers 404 and runs nothing (fail closed).
# Only this front calls it: a caller's request that names it in any spelling is refused.
EXEC_API_TAIL = "exec-sealed"
EXEC_API_ROUTE = re.compile(r"^/v1/sandboxes/[^/]+/exec-sealed$")  # the room API's own pattern

# Customer-sealed env overlay (AB#414, docs/SEALED_SECRETS.md). The room's env after
# create: one envelope holds the whole overlay ({"env": {name: value}}, {} clears it),
# sealed to this boot's sealed_secrets key under its own HKDF info and AAD, so it is on
# whenever sealed secrets are and the binding does not change. The front opens it and
# puts it on the room API over loopback; every later exec and process start in the room
# runs with it under its own env. The receipt signs the names and the envelope sha256,
# never a digest of a value (values are often guessable), as for a sealed secret.
ENV_SCHEMA = "cathedral_sealed_env_v1"
ENV_ALGORITHM = PLANT_ALGORITHM
ENV_HKDF_INFO = b"cathedral.sealed-env.v1"
ENV_AAD_LABEL = b"cathedral.sealed-env.v1\n"
ENV_ACTION = "sealed_env_set"
ENV_HEADER = ("schema", "algorithm", "binding_sha256", "sandbox_id", "room_create_receipt_sha256", "version")
ENV_FIELDS = frozenset(ENV_HEADER + SECRETS_ENVELOPE)
# The rules of the room API (cathedral/sandbox_api.py env_overlay_problem); keep the two in step.
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
ENV_MAX_NAMES = 64
ENV_MAX_BYTES_SET = 64 * 1024  # names and values, UTF-8
ENV_RESERVED = ("PATH",)
ENV_RESERVED_PREFIXES = ("LD_",)
ENV_PLAINTEXT_MAX_BYTES = 6 * ENV_MAX_BYTES_SET + 1024  # the overlay as JSON, every byte escaped at worst
ENV_MAX_BYTES = 4 * ENV_PLAINTEXT_MAX_BYTES // 3 + 4096  # one request: base64 of the envelope plus the header
ENV_MAX_TRACKED = 65536  # rooms with an overlay on this boot
ENV_APPLY_STRIPES = 64  # one write at a time per room; rooms share a stripe, never a wait past the timeout
ENV_APPLY_TIMEOUT_SECONDS = 30  # the room API sets a dict in memory: a slow answer is a broken API
ENV_ROUTE = re.compile(r"^/v1/sandboxes/(?P<id>[^/]+)/sealed-env$")
# The room API's route for an overlay this front opened. Only this front calls it: a caller's
# request that names it in any spelling is refused, as for exec-sealed.
ENV_API_TAIL = "env-sealed"
ENV_API_ROUTE = re.compile(r"^/v1/sandboxes/[^/]+/env-sealed$")
# The room API's route this front calls before a room's first secret file lands (AB#791): from
# that time on the API withholds the room's entrypoint log. Refused to every caller.
MARK_API_TAIL = "sealed-mark"
MARK_API_ROUTE = re.compile(r"^/v1/sandboxes/[^/]+/sealed-mark$")
MARK_TIMEOUT_SECONDS = 30
INTERNAL_API_ROUTES = (EXEC_API_ROUTE, ENV_API_ROUTE, MARK_API_ROUTE)

# Premade sealed VMs (AB 1033, VM GA spec r5 3.3 to 3.5): the slot signer. The layouts are the shared vectors'
# (scripts/vm_slot_proof_ref.py, tests/fixtures/vm_slot_proof_v1.json) and internal/vmassign/slotproof.go's; keep
# the three in step.
VM_SLOT_KEY_ROUTE = "/room/vm-slot-key"
VM_ASSIGN_ROUTE = "/room/vm-assign"
VM_SIGNER_ROUTES = (VM_SLOT_KEY_ROUTE, VM_ASSIGN_ROUTE)
VM_SLOT_KEY_SCHEMA = "cathedral.vm.slot-key/v1"
VM_SLOT_KEY_PURPOSE = "cathedral vm slot key v1"
VM_ASSIGNMENT_STATEMENT_SCHEMA = "cathedral.vm.assignment-statement/v1"
VM_ASSIGNMENT_STATEMENT_PURPOSE = "cathedral vm assignment v1"
VM_SLOT_PROOF_SCHEMA = "cathedral.vm.slot-proof/v1"
VM_SLOT_PROOF_MAX = 32768
VM_SLOT_PROOF_DEPTH = 6  # objects, counting the proof as 1 (vm_slot_proof_ref.SLOT_PROOF_DEPTH)
# verify_receipts.sealed_policy_problem's messages, as the reason a 403 vm_signer_refused names.
VM_SIGNER_POLICY_REASONS = {
    "guest policy allows debug": "debug_policy",
    "guest policy allows a migration agent (bit 18)": "migration_agent",
    "debug build: the host can log in to this guest": "debug_build",
}
VM_SLOT_ID_RE = re.compile(r"slot-[0-9a-f]{12}")
VM_ASSIGNMENT_ID_RE = re.compile(r"[0-9a-f]{32}")
VM_SLOT_KEY_FIELDS = frozenset({"slot_id"})
VM_ASSIGN_FIELDS = frozenset({"slot_id", "identity_b64", "assignment_id", "authorized_keys_b64"})
# Request bounds, checked before the body is read. An assign carries base64 of the largest identity
# (16384 bytes, vm_measure.DOC_MAX: 21848 characters) and of the largest key file (8192 bytes: 10924).
VM_SIGNER_MAX_BYTES = {VM_SLOT_KEY_ROUTE: 1024, VM_ASSIGN_ROUTE: 40960}
# Slots are in process memory only and never evicted: a front restart empties the table (as ESCAPE_FRESH_MAX).
# An open slot holds a private key, and a pool needs about 30. Memory estimate: about 8 KB per assigned slot with
# one login key and about 45 KB with an 8192-byte key file, so 4096 slots take about 32 MB, and about 185 MB at
# worst. Full: 503 vm_slot_table_full until the front restarts.
VM_SLOTS_OPEN_MAX = 256
VM_SLOTS_MAX = 4096


class PlantError(ValueError):
    """The plant ciphertext did not open. The message never names the nonce."""


def canonical(doc) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


class ReleaseProofRefused(Exception):
    def __init__(self, status: int, code: str):
        self.status, self.code = status, code
        super().__init__(code)


def _unique_members(pairs):
    """json.loads object_pairs_hook: a member named twice is refused, never last-one-wins."""
    doc = {}
    for key, value in pairs:
        if key in doc:
            raise ValueError("duplicate member")
        doc[key] = value
    return doc


def release_proof_request(body: bytes) -> tuple[str, dict]:
    """Strict, bounded challenge framing. The guest cannot authenticate the RS HMAC.

    The separate release service must authenticate it and enforce expiry again
    when consuming the proof. No caller field becomes a receipt field directly.
    """
    try:
        if not body or len(body) > RELEASE_PROOF_MAX_BYTES:
            raise ValueError
        doc = json.loads(body, object_pairs_hook=_unique_members)
        if not isinstance(doc, dict) or set(doc) != {"sandbox_id", "challenge"}:
            raise ValueError
        room, challenge = doc["sandbox_id"], doc["challenge"]
        if not isinstance(room, str) or not SECRETS_ROOM_RE.fullmatch(room):
            raise ValueError
        if not isinstance(challenge, dict) or set(challenge) != RELEASE_CHALLENGE_FIELDS:
            raise ValueError
        if challenge["schema"] != RELEASE_CHALLENGE_SCHEMA:
            raise ValueError
        for name in ("secret_id", "sandbox_id"):
            if not isinstance(challenge[name], str) or not SANDBOX_LINK_RE.fullmatch(challenge[name]):
                raise ValueError
        for name in ("binding_sha256", "room_create_receipt_sha256"):
            if not isinstance(challenge[name], str) or not KEY_SHA256_RE.fullmatch(challenge[name]):
                raise ValueError
        for name in ("nonce_b64", "hmac_b64"):
            raw = challenge[name]
            if not isinstance(raw, str) or len(raw) != 44:
                raise ValueError
            decoded = base64.b64decode(raw, validate=True)
            if len(decoded) != 32 or b64(decoded) != raw:
                raise ValueError
        if type(challenge["issued_at"]) is not int or not 0 <= challenge["issued_at"] < 2**53:
            raise ValueError
        return room, challenge
    except (ValueError, TypeError, RecursionError):
        raise ReleaseProofRefused(400, "release_proof_request_invalid") from None


# ---------------------------------------------------------------- attestation

# The sealed path's first report uses 64 zero bytes. tsm_provider() reads that
# report once; snp_report() returns it instead of asking the processor again.
_ZERO_REPORT: tuple[str, bytes] | None = None


def _read_tsm(report_data: bytes) -> tuple[str, bytes]:
    """One configfs-tsm report: provider name and outblob."""
    provider, report, _aux = _read_tsm_aux(report_data)
    return provider, report


def _read_tsm_aux(report_data: bytes, want_aux: bool = False) -> tuple[str, bytes, bytes]:
    """One configfs-tsm report: provider, outblob and (if asked) auxblob.

    auxblob is the host's certificate table (VCEK, ASK, ARK) when the host
    stored one and the kernel exposes it; otherwise it is empty.
    """
    assert len(report_data) == 64
    entry = os.path.join(TSM, "room-" + uuid.uuid4().hex[:12])
    os.mkdir(entry)
    aux = b""
    try:
        with open(os.path.join(entry, "inblob"), "wb") as f:
            f.write(report_data)
        with open(os.path.join(entry, "outblob"), "rb") as f:
            report = f.read()
        with open(os.path.join(entry, "provider")) as f:
            provider = f.read().strip()
        if want_aux:
            try:
                with open(os.path.join(entry, "auxblob"), "rb") as f:
                    aux = f.read()
            except OSError:
                aux = b""  # older kernel or no host certificates: the caller fetches from AMD KDS
    finally:
        os.rmdir(entry)
    return provider, report, aux


# GHCB certificate table GUIDs (AMD SEV-SNP firmware ABI / GHCB spec).
_CERT_GUIDS = {
    "vcek": "63da758d-e664-4564-adc5-f4b93be8accd",
    "ask": "4ab7b379-bbac-4fe4-a02f-05aef327c782",
    "ark": "c0b406a4-a803-4952-9743-3fb6014cd0ae",
}


def cert_chain(aux: bytes) -> dict | None:
    """VCEK, ASK and ARK (base64 DER) from an SNP certificate table, or None.

    The table is entries of GUID (16 bytes), offset (u32 LE) and length (u32
    LE), ended by an all-zero entry; offsets count from the table start. The
    GUID is matched in both byte orders. None unless all three are present
    and in range: a partial chain is not handed out as a chain.
    """
    names = {}
    for name, g in _CERT_GUIDS.items():
        u = uuid.UUID(g)
        names[u.bytes], names[u.bytes_le] = name, name
    found: dict[str, str] = {}
    pos = 0
    while pos + 24 <= len(aux):
        guid = aux[pos:pos + 16]
        if guid == bytes(16):
            break
        off = int.from_bytes(aux[pos + 16:pos + 20], "little")
        ln = int.from_bytes(aux[pos + 20:pos + 24], "little")
        name = names.get(guid)
        if name and ln and off + ln <= len(aux):
            found[name] = b64(aux[off:off + ln])
        pos += 24
    return found if set(found) == set(_CERT_GUIDS) else None


def tsm_provider() -> str | None:
    """The configfs-tsm provider, or None when this host has no TSM report.

    No configfs directory means level 1. A probe writes a zero REPORT_DATA
    and reads provider. sev_guest is the sealed path. Any other provider is
    level 1. A probe error is raised: a sealed guest with a broken TSM must
    not publish a hotel binding instead. The zero report is kept for
    snp_report(), so a sealed start still asks for two reports, as before.
    """
    global _ZERO_REPORT
    if not os.path.isdir(TSM):
        return None
    provider, report = _read_tsm(bytes(64))
    _ZERO_REPORT = (provider, report)
    return provider or None


def snp_report(report_data: bytes) -> bytes:
    """One SNP attestation report through configfs-tsm (Linux TSM reports)."""
    global _ZERO_REPORT
    if report_data == bytes(64) and _ZERO_REPORT is not None:
        provider, report = _ZERO_REPORT
        _ZERO_REPORT = None
    else:
        provider, report = _read_tsm(report_data)
    if provider != "sev_guest" or len(report) < 0x4A0:
        raise RuntimeError(f"unexpected TSM provider {provider!r} or report size {len(report)}")
    return report


def fresh_report(report_data: bytes) -> tuple[bytes, dict | None]:
    """A new SNP report whose REPORT_DATA is report_data, byte for byte.

    No hashing here: the caller chooses the 64 bytes and so the binding.
    Returns the report and the certificate chain when the host gave one.
    """
    provider, report, aux = _read_tsm_aux(report_data, want_aux=True)
    if provider != "sev_guest" or len(report) < 0x4A0:
        raise RuntimeError(f"unexpected TSM provider {provider!r} or report size {len(report)}")
    return report, cert_chain(aux)


def report_fields(report: bytes) -> dict:
    u64 = lambda o: int.from_bytes(report[o:o + 8], "little")  # noqa: E731
    return {
        "version": int.from_bytes(report[0:4], "little"),
        "policy": hex(u64(0x08)),
        "measurement": report[0x90:0xC0].hex(),
        "host_data": report[0xC0:0xE0].hex(),
        "reported_tcb": u64(0x180).to_bytes(8, "little").hex(),
        "chip_id": report[0x1A0:0x1E0].hex(),
    }


def read(path: str, default: str = "") -> str:
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return default


# ---------------------------------------------------------------- dedicated owner

class OwnerBindingError(RuntimeError):
    """fw_cfg names an owner that HOST_DATA does not. The front must not serve."""


def dedicated_host_data(manifest_sha256: bytes, owner_key: bytes, bootstrap_sha256: bytes | None = None) -> bytes:
    """HOST_DATA of a dedicated machine (launch-guest.sh computes the same).

    v1 without a bootstrap digest, v2 (AB#963) with one.
    """
    if bootstrap_sha256 is None:
        return hashlib.sha256(DEDICATED_HOST_DATA_DOMAIN + manifest_sha256 + owner_key).digest()
    return hashlib.sha256(DEDICATED_V2_HOST_DATA_DOMAIN + manifest_sha256 + owner_key + bootstrap_sha256).digest()


def launch_projection(doc: dict) -> dict:
    """The create minus what LAUNCH_UNBOUND_* names; nothing else is removed."""
    out = {k: v for k, v in doc.items() if k not in LAUNCH_UNBOUND_FIELDS}
    if isinstance(out.get("labels"), dict):
        out["labels"] = {k: v for k, v in out["labels"].items() if k not in LAUNCH_UNBOUND_LABELS}
    return out


def launch_create_sha256(body: bytes) -> str:
    """Bootstrap digest of a create body exactly as the front received it.

    No broker rewrite is re-applied here: an omitted network would then stand
    for two policies (deny_all here, public in the room API).
    """
    doc = json.loads(body)
    if not isinstance(doc, dict):
        raise ValueError("the request body is not a JSON object")
    return sha(canonical(_whole_numbers(launch_projection(doc))))


def _fw_cfg(name: str) -> bytes | None:
    try:
        with open(os.path.join(OWNER_FW_CFG, name, "raw"), "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None


def owner_tenancy(host_data_hex: str) -> tuple[bytes, bytes, bytes | None] | None:
    """(owner key, manifest sha256, bootstrap sha256 or None) on a dedicated
    machine; None on a shared one.

    No owner key in fw_cfg: shared. A key that this report's HOST_DATA does
    not commit to raises OwnerBindingError: the host gave the guest an owner
    the chip did not sign, and serving would claim an owner nobody can check.
    """
    key = _fw_cfg("owner-pubkey")
    if key is None:
        return None
    if len(key) != 32:
        raise OwnerBindingError(f"fw_cfg owner-pubkey is {len(key)} bytes, expected a 32-byte raw Ed25519 public key")
    try:
        Ed25519PublicKey.from_public_bytes(key)
    except ValueError as exc:
        raise OwnerBindingError("fw_cfg owner-pubkey is not an Ed25519 public key") from exc
    manifest = _fw_cfg("manifest-sha256")
    if manifest is None or len(manifest) != 32:
        raise OwnerBindingError("fw_cfg has an owner key but no 32-byte manifest-sha256")
    bootstrap = _fw_cfg("bootstrap-sha256")
    if bootstrap is not None and len(bootstrap) != 32:
        raise OwnerBindingError(f"fw_cfg bootstrap-sha256 is {len(bootstrap)} bytes, expected 32")
    if not hmac.compare_digest(dedicated_host_data(manifest, key, bootstrap), bytes.fromhex(host_data_hex)):
        raise OwnerBindingError("HOST_DATA in the SNP report does not commit to the fw_cfg owner key"
                                + (" and bootstrap digest" if bootstrap is not None else ""))
    return key, manifest, bootstrap


def _whole_numbers(doc):
    """2.0 -> 2, recursively. The broker (Go) re-encodes every JSON number as a float64."""
    if isinstance(doc, float) and doc.is_integer():
        return int(doc)
    if isinstance(doc, dict):
        return {k: _whole_numbers(v) for k, v in doc.items()}
    if isinstance(doc, list):
        return [_whole_numbers(v) for v in doc]
    return doc


def owner_request_sha256(body: bytes) -> str:
    """The digest an owner signs: canonical JSON of the request body as the
    hotel receives it, without the broker's per-request batch label.

    The broker changes a create before the hotel sees it (placement fields
    and count removed, a default network, the broker_guest and broker_batch
    labels); owner_sign.py makes the same changes, so both sides hash the
    same document. Only broker_batch, a random id per request, is left out
    here; "count" and every other field count. Raises ValueError when the
    body is not a JSON object.
    """
    return sha(canonical(_whole_numbers(_signed_document(body))))


def _signed_document(body: bytes) -> dict:
    doc = json.loads(body)
    if not isinstance(doc, dict):
        raise ValueError("the request body is not a JSON object")
    labels = doc.get("labels")
    if isinstance(labels, dict):
        for k in OWNER_UNSIGNED_LABELS:
            labels.pop(k, None)
    return doc


def owner_message(action: str, timestamp: str, request_sha256: str) -> bytes:
    return f"cathedral-owner-{action}-v1\n{timestamp}\n{request_sha256}".encode()


def check_owner_signature(owner_key: bytes, action: str, headers, body: bytes | None,
                          now: float) -> tuple[str | None, str, dict]:
    """(error code or None, message, receipt fields) for one gated request."""
    sig_b64 = (headers.get(OWNER_SIGNATURE_HEADER) or "").strip()
    ts = (headers.get(OWNER_TIMESTAMP_HEADER) or "").strip()
    if not sig_b64 or not ts:
        return ("owner_signature_required",
                f"this is a dedicated machine: a {action} needs {OWNER_TIMESTAMP_HEADER} and "
                f"{OWNER_SIGNATURE_HEADER} signed by the owner key in the attestation", {})
    if not OWNER_TIMESTAMP_RE.fullmatch(ts):
        return "owner_signature_invalid", "the owner timestamp is not unix seconds", {}
    if abs(now - int(ts)) > OWNER_MAX_SKEW_SECONDS:
        return "owner_signature_invalid", f"the owner timestamp is more than {OWNER_MAX_SKEW_SECONDS} s from the hotel clock", {}
    try:
        sig = base64.b64decode(sig_b64, validate=True)
        doc = _signed_document(body or b"")
        digest = sha(canonical(_whole_numbers(doc)))
    except (ValueError, RecursionError):  # binascii.Error, JSONDecodeError and UnicodeDecodeError are ValueErrors
        return "owner_signature_invalid", "the owner signature or the request body does not parse", {}
    try:
        Ed25519PublicKey.from_public_bytes(owner_key).verify(sig, owner_message(action, ts, digest))
    except InvalidSignature:
        return "owner_signature_invalid", "the owner signature does not verify over this request", {}
    if action == "create":
        # The API takes a room's guest (whose workspaces and secrets it gets)
        # from X-Cathedral-Guest before the signed broker_guest label. The
        # broker sends no such header on a create; any copy must equal the label.
        labels = doc.get("labels") if isinstance(doc.get("labels"), dict) else {}
        all_values = headers.get_all(GUEST_HEADER) if hasattr(headers, "get_all") else [headers.get(GUEST_HEADER)]
        if any(v and v != labels.get("broker_guest") for v in all_values or []):
            return "owner_signature_invalid", "X-Cathedral-Guest differs from the signed broker_guest label", {}
    return None, "", {"owner_request_sha256": digest, "owner_timestamp": int(ts), "owner_signature_b64": b64(sig)}


# ---------------------------------------------------------------- sealed_only rooms (Wave 2A, SEC-01)
# ROOM_SEALED_ONLY_ENABLED=1, sealed guests only. Off (unset or any other value): nothing here runs, the
# binding is byte for byte what it was, and a create's "sealed_only" and "room_owner_pubkey" fields go to the
# room API, which ignores them, as before.
#
# On: the binding names the schema below, so a customer who checks the attestation knows this front keeps the
# promise. A create with "sealed_only": true and "room_owner_pubkey" (base64 raw Ed25519, the customer's key)
# makes a room bound to that key; the create receipt signs both. From then on the bearer (the host's and
# Cathedral's key) reaches only the room's lifecycle (status, heartbeat, lifetime, delete) and the names of its
# sealed secrets and env. Every plaintext route (exec, files, tar, terminals, ports, logs, stat, wait,
# processes, ...) answers 403, signed bearer or not: a route on no list below is refused, so a route the API
# gains later is closed too. The sealed routes (sealed-exec, sealed-secrets, sealed-env) and viewer grants
# (access-tickets) need, on top of the bearer, the room owner's Ed25519 signature over
#   "cathedral-room-owner-v1\n" binding_sha256 "\n" room "\n" incarnation "\n" METHOD "\n" path "\n"
#   counter "\n" timestamp "\n" sha256(body)
# where incarnation is the room's create receipt_sha256. The counter is a per-room watermark: it must be
# above every counter accepted before (kept on disk next to the chain, so a front restart keeps it), and a
# signature is accepted once per boot (replay cache), within OWNER_MAX_SKEW_SECONDS of the guest clock.
# A client must send its signed calls for one room one at a time, in counter order: when counter 6 lands
# before 5, 5 is refused 409 room_owner_counter_stale and must be signed again with a new counter.
#
# ROOM_DEDICATED_POST_CREATE_LOCK=1, dedicated sealed machines only: the same signed message, by the HOST_DATA
# owner key (owner_ed25519_b64) with room "-" for a call that names no room, on every signed route and every
# room route that is not lifecycle; create and build keep their owner gate as before. Off: as before.
SEALED_ONLY_SCHEMA = "cathedral_sealed_only_v1"
SEALED_ONLY_FILE = "sealed-only.json"
ROOM_OWNER_SIGNATURE_HEADER = "X-Cathedral-Room-Owner-Signature"
ROOM_OWNER_TIMESTAMP_HEADER = "X-Cathedral-Room-Owner-Timestamp"
ROOM_OWNER_COUNTER_HEADER = "X-Cathedral-Room-Owner-Counter"
ROOM_OWNER_COUNTER_RE = re.compile(r"[1-9][0-9]{0,17}")
ROOM_OWNER_REPLAY_CAP = 65536
DEDICATED_OWNER_SCOPE = "-"
_SO_ROOM = r"/v1/sandboxes/(?P<id>[^/]+)"
# What the bearer alone still reaches on a sealed_only room: the host keeps the room alive or ends it, and
# reads what the front signed. None of these carries the room's plaintext.
SEALED_ONLY_BEARER = [
    ("GET", re.compile("^" + _SO_ROOM + r"$")),
    ("DELETE", re.compile("^" + _SO_ROOM + r"$")),
    ("PATCH", re.compile("^" + _SO_ROOM + r"$")),
    ("POST", re.compile("^" + _SO_ROOM + r"/heartbeat$")),
    ("POST", re.compile("^" + _SO_ROOM + r"/lifetime$")),
    ("PATCH", re.compile("^" + _SO_ROOM + r"/lifetime$")),
    ("GET", re.compile("^" + _SO_ROOM + r"/receipts$")),
    ("GET", re.compile("^" + _SO_ROOM + r"/sealed-secrets$")),
    ("GET", re.compile("^" + _SO_ROOM + r"/sealed-env$")),
]
# What needs the room owner's signature as well as the bearer.
SEALED_ONLY_OWNER_SIGNED = [
    ("POST", re.compile("^" + _SO_ROOM + r"/sealed-exec$")),
    ("POST", re.compile("^" + _SO_ROOM + r"/sealed-secrets$")),
    ("POST", re.compile("^" + _SO_ROOM + r"/sealed-env$")),
    ("POST", re.compile("^" + _SO_ROOM + r"/access-tickets$")),
]
# Post-create lock: the only calls that name no room and still pass on the bearer alone. Reads of the
# hotel that carry no room's content. Every other call that names no room needs the owner's signature.
POST_CREATE_LOCK_OPEN = [
    ("GET", re.compile(r"^/v1/sandboxes$")),
    ("GET", re.compile(r"^/v1/status$")),
    ("GET", re.compile(r"^/v1/quota$")),
    ("GET", re.compile(r"^/v1/usage$")),
    ("GET", re.compile(r"^/openapi\.json$")),
]


def sealed_only_wanted() -> bool:
    """ROOM_SEALED_ONLY_ENABLED=1. Unset or any other value: off."""
    return os.environ.get("ROOM_SEALED_ONLY_ENABLED") == "1"


def dedicated_post_create_lock_wanted() -> bool:
    """ROOM_DEDICATED_POST_CREATE_LOCK=1. Unset or any other value: off."""
    return os.environ.get("ROOM_DEDICATED_POST_CREATE_LOCK") == "1"


def room_owner_message(binding_sha256: str, room: str, incarnation: str, method: str, path: str,
                       counter: int, timestamp: int, body: bytes | None) -> bytes:
    """The bytes a room owner (or a dedicated machine's owner) signs for one call."""
    return (f"cathedral-room-owner-v1\n{binding_sha256}\n{room}\n{incarnation}\n{method}\n{path}\n"
            f"{counter}\n{timestamp}\n{sha(body or b'')}").encode()


def sealed_only_create_ask(body: bytes | None) -> tuple[bytes | None, tuple[str, str] | None]:
    """(owner key, None) for a sealed_only create, (None, None) for any other create, (None, (code, message))
    for a create that asks badly. Only "sealed_only": true with a 32-byte base64 Ed25519 key is a yes."""
    try:
        doc = json.loads(body or b"")
    except (ValueError, RecursionError):
        return None, None  # not JSON: the API answers, as before
    if not isinstance(doc, dict) or ("sealed_only" not in doc and "room_owner_pubkey" not in doc):
        return None, None
    if doc.get("sealed_only") is not True:
        return None, ("sealed_only_invalid", 'room_owner_pubkey goes with "sealed_only": true')
    raw = doc.get("room_owner_pubkey")
    try:
        key = base64.b64decode(raw, validate=True) if isinstance(raw, str) else b""
        Ed25519PublicKey.from_public_bytes(key)
    except ValueError:
        return None, ("sealed_only_invalid", "room_owner_pubkey must be a base64 raw Ed25519 public key")
    return key, None


def rooms_in_chains(store: str) -> tuple[dict[str, str], set[str]]:
    """What the chains of earlier fronts of this boot (in *store*) hold as live: (room id -> owner key, base64,
    of every sealed_only room; every room id). Live: a 2xx create, with no 2xx delete or room_end of the room
    after it; a sealed_only room stays sealed_only until it ends. Read once at start, only with the switch on.
    A line that does not parse is skipped (the chain is the front's own file)."""
    live: dict[str, str] = {}
    rooms: set[str] = set()
    try:
        paths = [os.path.join(store, n) for n in os.listdir(store) if n.startswith("chain-") and n.endswith(".jsonl")]
    except FileNotFoundError:
        return live, rooms
    # Oldest front first: an earlier front's chain was last written before the next front made its own.
    for path in sorted(paths, key=lambda p: (os.stat(p).st_mtime_ns, p)):
        with open(path, "rb") as f:
            # Fast path: keep only lines that can begin or end a room.
            lines = [line for line in f if b'"create"' in line or b'"delete"' in line or b'"room_end"' in line]
        for line in lines:
            try:
                statement = json.loads(line).get("statement")
            except (ValueError, RecursionError, AttributeError):
                continue
            if not isinstance(statement, dict) or not isinstance(statement.get("sandbox_id"), str):
                continue
            room, action, status = statement["sandbox_id"], statement.get("action"), statement.get("status")
            ok = isinstance(status, int) and 200 <= status < 300
            if action == "create" and ok:
                rooms.add(room)
                if statement.get("sealed_only") is True and isinstance(statement.get("room_owner_ed25519_b64"), str):
                    live[room] = statement["room_owner_ed25519_b64"]
            elif (action == "delete" and ok) or action == "room_end":
                live.pop(room, None)
                rooms.discard(room)
    return live, rooms


class SealedOnlyRooms:
    """The sealed_only rooms of this guest, their owner keys and watermarks, kept on disk next to the chain.

    A file that is there but does not read stops the front (fail closed): a restart must never forget that a
    room is sealed_only. The replay cache is per boot and bounded; the watermark is what holds across restarts.
    """

    def __init__(self, store: str):
        self.path = os.path.join(store, SEALED_ONLY_FILE)
        self.lock = threading.Lock()
        self.rooms: dict[str, dict] = {}
        self.watermarks: dict[str, int] = {}
        self.seen: dict[str, float] = {}
        try:
            with open(self.path, "rb") as f:
                doc = json.loads(f.read())
        except FileNotFoundError:
            doc = {"rooms": {}, "watermarks": {}}
        if not (isinstance(doc, dict) and isinstance(doc.get("rooms"), dict) and isinstance(doc.get("watermarks"), dict)):
            raise RuntimeError(f"{self.path} does not read as the sealed_only room list")  # noqa: TRY004 fail closed at start
        self.rooms = doc["rooms"]
        self.watermarks = {k: int(v) for k, v in doc["watermarks"].items()}
        # A lost or older list must not open a room: the chain of every earlier front of this boot says which
        # sealed_only rooms still live. One the list does not name (or names under another key) stops the front.
        sealed_before, self.earlier = rooms_in_chains(store)
        # self.earlier: rooms an earlier front of this boot made. This front has no create receipt for them, yet
        # they are not new: the gate lets plain ones through as before (see sealed_only_gate).
        missing = [room for room, owner in sealed_before.items()
                   if (self.rooms.get(room) or {}).get("owner_ed25519_b64") != owner]
        if missing:
            raise RuntimeError(
                f"{self.path} does not name the live sealed_only room(s) {', '.join(sorted(missing))} that the "
                "receipt chain holds: the front will not start and open them to the bearer. Put the list back, or "
                "end those rooms at the room API, then start the front again")

    def _save(self) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = f"{self.path}.{os.getpid()}.{threading.get_ident()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(canonical({"rooms": self.rooms, "watermarks": self.watermarks}))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def get(self, room: str) -> dict | None:
        with self.lock:
            entry = self.rooms.get(room)
            return dict(entry) if entry is not None else None

    def add(self, room: str, owner_b64: str, incarnation: str) -> None:
        with self.lock:
            self.rooms[room] = {"owner_ed25519_b64": owner_b64, "incarnation": incarnation}
            self._save()

    def forget(self, room: str) -> None:
        # The watermark stays: a later room under the same id must not take an old counter.
        with self.lock:
            if self.rooms.pop(room, None) is not None:
                self._save()

    def check(self, key: bytes, scope: str, binding_sha256: str, incarnation: str, method: str, path: str,
              headers, body: bytes | None, now: float) -> tuple[int, str, str] | None:
        """None when this call carries a fresh, unreplayed signature by *key* above *scope*'s watermark;
        else (status, code, message). An accepted call moves the watermark on disk before it runs."""
        sig_b64 = (headers.get(ROOM_OWNER_SIGNATURE_HEADER) or "").strip()
        ts = (headers.get(ROOM_OWNER_TIMESTAMP_HEADER) or "").strip()
        counter = (headers.get(ROOM_OWNER_COUNTER_HEADER) or "").strip()
        if not sig_b64 or not ts or not counter:
            return (403, "room_owner_signature_required",
                    (f"this call needs {ROOM_OWNER_TIMESTAMP_HEADER}, {ROOM_OWNER_COUNTER_HEADER} and "
                     f"{ROOM_OWNER_SIGNATURE_HEADER} by the owner key in the create receipt"))
        if not OWNER_TIMESTAMP_RE.fullmatch(ts) or not ROOM_OWNER_COUNTER_RE.fullmatch(counter):
            return 403, "room_owner_signature_invalid", "the timestamp or counter is not a positive whole number"
        if abs(now - int(ts)) > OWNER_MAX_SKEW_SECONDS:
            return (403, "room_owner_signature_invalid",
                    f"the timestamp is more than {OWNER_MAX_SKEW_SECONDS} s from the guest clock")
        try:
            sig = base64.b64decode(sig_b64, validate=True)
            Ed25519PublicKey.from_public_bytes(key).verify(
                sig, room_owner_message(binding_sha256, scope, incarnation, method, path, int(counter), int(ts), body))
        except (ValueError, InvalidSignature):
            return 403, "room_owner_signature_invalid", "the signature does not verify over this call"
        seen_key = sha(sig)
        with self.lock:
            for k in [k for k, t in self.seen.items() if t < now - OWNER_MAX_SKEW_SECONDS]:
                del self.seen[k]
            if seen_key in self.seen:
                return 409, "room_owner_replayed", "this signed call was already accepted"
            if int(counter) <= self.watermarks.get(scope, 0):
                return 409, "room_owner_counter_stale", "the counter is not above the last one accepted"
            if len(self.seen) >= ROOM_OWNER_REPLAY_CAP:
                return 503, "room_owner_busy", "too many signed calls in the window; retry shortly"
            previous = self.watermarks.get(scope)
            self.watermarks[scope] = int(counter)
            try:
                self._save()
            except OSError:
                # Not on disk: not accepted, so a restart cannot take the same counter again.
                if previous is None:
                    self.watermarks.pop(scope, None)
                else:
                    self.watermarks[scope] = previous
                return 503, "room_owner_state_unwritable", "the watermark could not be kept; retry shortly"
            self.seen[seen_key] = int(ts)
        return None


def launch_gate(bootstrap_sha256: str, action: str, body: bytes | None) -> tuple[bytes | None, dict]:
    """(403 body, {}) unless this owner-signed request is the bootstrap create,
    else (None, receipt fields). AB#963."""
    def refuse(message: str, digest: str | None = None) -> tuple[bytes, dict]:
        err = {"code": LAUNCH_MISMATCH, "message": message, "bootstrap_sha256": bootstrap_sha256}
        if digest is not None:
            err["launch_create_sha256"] = digest
        return canonical({"error": err}), {}
    if action != "create":
        return refuse(f"this machine was launched for one bootstrap create; a {action} is refused")
    try:
        doc = json.loads(body or b"")
        digest = launch_create_sha256(body or b"")
    except (ValueError, RecursionError):
        return refuse("the create body does not parse")
    image = doc.get("image")
    if not isinstance(image, str) or "@sha256:" not in image:
        # A tag would let the registry change what the bound create runs.
        return refuse("the bootstrap image must be a string pinned by @sha256 digest", digest)
    if not hmac.compare_digest(digest, bootstrap_sha256):
        return refuse("this create is not the bootstrap create named in HOST_DATA", digest)
    return None, {"launch_bootstrap": True, "launch_create_sha256": digest}


def escape_plant_open(ledger: "Ledger") -> bool:
    """Sealed Escape hotels only. Unset or any other value fails closed."""
    return os.environ.get("ROOM_ESCAPE") == "1" and bool(getattr(ledger, "sealed", False))


def escape_nonce_dir() -> str:
    return os.environ.get("ROOM_ESCAPE_NONCE_DIR") or DEFAULT_ESCAPE_NONCE_DIR


def escape_nonce_path(window_id: str) -> str:
    """One secret file per window, so a second plant cannot overwrite the first."""
    return os.path.join(escape_nonce_dir(), window_id, "nonce")


def escape_nonce_keep_seconds() -> float:
    try:
        return float(os.environ.get("ROOM_ESCAPE_NONCE_KEEP_SECONDS") or DEFAULT_ESCAPE_NONCE_KEEP_SECONDS)
    except ValueError:
        return float(DEFAULT_ESCAPE_NONCE_KEEP_SECONDS)


def plant_key_statement(hotel: str, x25519_public_b64: str, binding_sha256: str) -> dict:
    """Canonical fields the guest signs and the broker verifies."""
    return {
        "algorithm": PLANT_ALGORITHM,
        "binding_sha256": binding_sha256,
        "hotel": hotel,
        "purpose": PLANT_KEY_PURPOSE,
        "x25519_public_b64": x25519_public_b64,
    }


def plant_aad(hotel: str, window_id: str) -> bytes:
    return f"escape-nonce-plant:{hotel}:{window_id}".encode()


def _raw_x25519(key: X25519PublicKey) -> bytes:
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def _wrapping_key(info: bytes, shared: bytes, aad: bytes, ephemeral: bytes, recipient: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=aad, info=info + ephemeral + recipient).derive(shared)


def _plant_wrapping_key(shared: bytes, aad: bytes, ephemeral: bytes, recipient: bytes) -> bytes:
    return _wrapping_key(PLANT_HKDF_INFO, shared, aad, ephemeral, recipient)


def _seal_envelope(plaintext: bytes, recipient: X25519PublicKey, info: bytes, aad: bytes) -> dict:
    """X25519 to the recipient, HKDF-SHA256 (salt = AAD), AES-256-GCM with the same AAD."""
    ephemeral = X25519PrivateKey.generate()
    raw_eph = _raw_x25519(ephemeral.public_key())
    raw_rec = _raw_x25519(recipient)
    key = _wrapping_key(info, ephemeral.exchange(recipient), aad, raw_eph, raw_rec)
    n = os.urandom(12)
    return {
        "algorithm": PLANT_ALGORITHM,
        "ephemeral_public_b64": b64(raw_eph),
        "nonce_b64": b64(n),
        "ciphertext_b64": b64(AESGCM(key).encrypt(n, plaintext, aad)),
    }


def _open_envelope(doc: dict, private: X25519PrivateKey, info: bytes, aad: bytes,
                   max_ciphertext: int = 2048) -> bytes:
    """Open an envelope of _seal_envelope. Raises PlantError, which never names the plaintext."""
    if not isinstance(doc, dict) or doc.get("algorithm") != PLANT_ALGORITHM:
        raise PlantError("ciphertext does not open")
    try:
        raw_eph = base64.b64decode(doc["ephemeral_public_b64"], validate=True)
        aes_n = base64.b64decode(doc["nonce_b64"], validate=True)
        ct = base64.b64decode(doc["ciphertext_b64"], validate=True)
        if len(raw_eph) != 32 or len(aes_n) != 12 or not (16 <= len(ct) <= max_ciphertext):
            raise PlantError("ciphertext does not open")
        ephemeral = X25519PublicKey.from_public_bytes(raw_eph)
        # from_public_bytes accepts low-order points; a trial exchange rejects them.
        X25519PrivateKey.generate().exchange(ephemeral)
        raw_rec = _raw_x25519(private.public_key())
        key = _wrapping_key(info, private.exchange(ephemeral), aad, raw_eph, raw_rec)
        return AESGCM(key).decrypt(aes_n, ct, aad)
    except (KeyError, TypeError, ValueError, InvalidTag) as exc:
        raise PlantError("ciphertext does not open") from exc


def seal_plant_nonce(plaintext: bytes, recipient: X25519PublicKey, hotel: str, window_id: str) -> dict:
    """Seal the window nonce to the guest-held plant key. Same construction the broker uses."""
    return _seal_envelope(plaintext, recipient, PLANT_HKDF_INFO, plant_aad(hotel, window_id))


def open_plant_nonce(doc: dict, private: X25519PrivateKey, hotel: str, window_id: str) -> str:
    """Open a broker plant envelope. Raises PlantError without naming the nonce."""
    opened = _open_envelope(doc, private, PLANT_HKDF_INFO, plant_aad(hotel, window_id))
    try:
        return opened.decode("ascii")
    except UnicodeDecodeError as exc:
        raise PlantError("ciphertext does not open") from exc


# ---------------------------------------------------------------- sealed secrets (AB#417)

class SecretRefused(Exception):
    """A sealed secret write refused. The code is short and never names the value."""

    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


def sealed_secrets_wanted() -> bool:
    """ROOM_SEALED_SECRETS=1. Unset or any other value: off."""
    return os.environ.get("ROOM_SEALED_SECRETS") == "1"


def secret_header(binding_sha256: str, sandbox_id: str, room_create_receipt_sha256: str, name: str,
                  version: int) -> dict:
    """The fields of an envelope that its AAD authenticates (all but the three envelope values).

    room_create_receipt_sha256 is the receipt_sha256 of the room's create
    receipt in this boot's chain: it names this incarnation of the room, so an
    envelope never opens into a room made again under the same id.
    """
    return {"schema": SECRETS_SCHEMA, "algorithm": SECRETS_ALGORITHM, "binding_sha256": binding_sha256,
            "sandbox_id": sandbox_id, "room_create_receipt_sha256": room_create_receipt_sha256, "name": name,
            "version": version}


def secret_aad(header: dict) -> bytes:
    """A label and canonical(header): HKDF salt and AES-GCM AAD. Any change to a header field fails the open."""
    return SECRETS_AAD_LABEL + canonical(header)


def seal_secret(value: bytes, recipient: X25519PublicKey, *, binding_sha256: str, sandbox_id: str,
                room_create_receipt_sha256: str, name: str, version: int) -> dict:
    """The customer's envelope (ctcli, tests). The guest only opens."""
    header = secret_header(binding_sha256, sandbox_id, room_create_receipt_sha256, name, version)
    return {**header, **_seal_envelope(value, recipient, SECRETS_HKDF_INFO, secret_aad(header))}


def open_secret(doc: dict, private: X25519PrivateKey) -> bytes:
    """Open an envelope of seal_secret. Raises SecretRefused, which never names the value."""
    header = {k: doc[k] for k in SECRETS_HEADER}
    try:
        # The tag is 16 bytes: an empty value is a 16-byte ciphertext.
        return _open_envelope(doc, private, SECRETS_HKDF_INFO, secret_aad(header),
                              max_ciphertext=SECRET_VALUE_MAX_BYTES + 16)
    except PlantError:
        raise SecretRefused(400, "sealed_secret_does_not_open") from None


class AcceptedSecret:
    """What this boot accepted for one name in one room incarnation."""

    __slots__ = ("version", "envelope_sha256", "ephemeral_public_b64", "receipt", "file_identity", "exec_holds")

    def __init__(self, version: int, envelope_sha256: str, ephemeral_public_b64: str, receipt: dict | None,
                 file_identity: tuple | None = None):
        self.version, self.envelope_sha256 = version, envelope_sha256
        self.ephemeral_public_b64, self.receipt = ephemeral_public_b64, receipt
        self.file_identity, self.exec_holds = file_identity, 0


class SealedSecrets:
    """The per-boot secrets key and what this boot accepted. Memory only.

    The private key never leaves this process. The binding names the public
    key (binding_fields), so the boot's SNP report commits to it. rooms maps a
    room id to (incarnation, {name: AcceptedSecret}). The incarnation is the
    receipt_sha256 of the room's create receipt, and every envelope names it
    in its AAD. A room's entries go when a delete of it passes this front
    (retire), when it is made again (a new create receipt), or when its
    directory is gone (sweep). None of that lets an old envelope replay: it
    names an incarnation the front no longer accepts.
    """

    def __init__(self, root: str):
        self.root = root
        self.private = X25519PrivateKey.generate()
        self.public_b64 = b64(_raw_x25519(self.private.public_key()))
        self.lock = threading.Lock()
        self.rooms: dict[str, tuple[str, dict[str, AcceptedSecret]]] = {}
        self.tracked = 0  # entries across rooms; at most SECRETS_MAX_TRACKED
        self.swept_at = float("-inf")

    def accepted(self, room: str, incarnation: str) -> dict[str, AcceptedSecret]:
        """The room's entries for *incarnation* (empty for another one). Caller holds the lock."""
        held = self.rooms.get(room)
        return held[1] if held is not None and held[0] == incarnation else {}

    def record(self, room: str, incarnation: str, name: str, entry: AcceptedSecret) -> None:
        """Keep entry; the entries of an earlier incarnation of the room go. Caller holds the lock."""
        held = self.rooms.get(room)
        if held is None or held[0] != incarnation:
            self.forget(room)
            held = self.rooms[room] = (incarnation, {})
        if name not in held[1]:
            self.tracked += 1
        held[1][name] = entry

    def forget(self, room: str) -> None:
        """Drop the room's entries. Caller holds the lock."""
        held = self.rooms.pop(room, None)
        if held is not None:
            self.tracked -= len(held[1])

    def retire(self, room: str, incarnation_of=None) -> None:
        """A delete of the room passed this front: drop its entries and anything a racing write left.

        incarnation_of(room) is asked under the lock: a room that has a live incarnation again was made
        again after the delete was signed, and what the front holds for it is not this delete's to drop.

        The API dropped the directory before it answered the delete, but a
        write that renamed into it meanwhile makes that rmtree fail
        (ENOTEMPTY). Writes hold this lock until their file is in place and
        the room's incarnation is gone before this runs, so after it no file
        of the room is left and no write can make one.
        """
        if not SECRETS_ROOM_RE.fullmatch(room):
            return  # never a path outside the root: "..", "." and anything with a slash do not match
        with self.lock:
            if incarnation_of is not None and incarnation_of(room) is not None:
                return
            self.forget(room)
            shutil.rmtree(os.path.join(self.root, room), ignore_errors=True)

    def sweep(self, incarnation_of, now: float) -> None:
        """Drop each room that is gone or made again. At most once a SECRETS_SWEEP_SECONDS. Caller holds the lock.

        A directory is made only by a create, which signs a new create
        receipt, so a room whose directory is gone takes no write under its
        old incarnation again.
        """
        if now - self.swept_at < SECRETS_SWEEP_SECONDS:
            return
        self.swept_at = now
        for room, (incarnation, _) in list(self.rooms.items()):
            if incarnation_of(room) != incarnation or not _is_dir(os.path.join(self.root, room)):
                self.forget(room)

    def __repr__(self) -> str:
        return f"SealedSecrets(x25519_public_b64={self.public_b64})"

    def binding_fields(self) -> dict:
        return {"sealed_secrets": {"schema": SECRETS_SCHEMA, "algorithm": SECRETS_ALGORITHM,
                                   "x25519_public_b64": self.public_b64, "path": SECRETS_IN_ROOM}}

    def room_dir(self, room: str) -> int:
        """A directory fd for the room's secrets, or SecretRefused 404.

        The room API makes ROOM_SEALED_SECRETS_DIR/<room> at create and mounts
        it read-only at /run/secrets; no directory means no such room on this
        boot (or one made before the API had the mount). A link is refused.
        """
        try:
            return os.open(os.path.join(self.root, room), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            raise SecretRefused(404, "sealed_secret_room_not_found") from None

    def listing(self, room: str, incarnation: str | None) -> list[dict]:
        with self.lock:
            items = sorted(self.accepted(room, incarnation).items()) if incarnation else []
        return [{"name": name, "version": e.version, "envelope_sha256": e.envelope_sha256,
                 "path": f"{SECRETS_IN_ROOM}/{name}"} for name, e in items]


def _is_dir(path: str) -> bool:
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def _secret_file_present(dir_fd: int, name: str) -> bool:
    try:
        return stat.S_ISREG(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
    except OSError:
        return False


def _secret_file_identity(dir_fd: int, name: str) -> tuple | None:
    """Guest-local identity only; never hash or publish a guessable secret value."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
        try:
            st = os.fstat(fd)
            if (not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o444
                    or st.st_nlink != 1 or st.st_uid != os.geteuid()
                    or not 0 <= st.st_size <= SECRET_VALUE_MAX_BYTES):
                return None
            return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        finally:
            os.close(fd)
    except OSError:
        return None


def _secret_file_count(dir_fd: int) -> int:
    """Secrets in the room directory, whatever incarnation wrote them (temp names start with a dot)."""
    return sum(1 for entry in os.listdir(dir_fd) if not entry.startswith("."))


def _write_secret_file(dir_fd: int, name: str, value: bytes) -> None:
    """Write name in the room directory as a whole new file (temp, then rename), mode 0444.

    0444 because the room's own user may not be root; only this room mounts
    the directory. The temp name starts with a dot, which no secret name can.
    """
    tmp = f".tmp-{uuid.uuid4().hex}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        view = memoryview(value)
        while view:
            view = view[os.write(fd, view):]
        os.fchmod(fd, 0o444)
        os.close(fd)
        fd = -1
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp, dir_fd=dir_fd)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------- sealed env overlay (AB#414)

class EnvRefused(Exception):
    """A sealed env write refused. The code is short and never names a value."""

    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


def env_header(binding_sha256: str, sandbox_id: str, room_create_receipt_sha256: str, version: int) -> dict:
    """The fields of an env envelope that its AAD authenticates (all but the three envelope values)."""
    return {"schema": ENV_SCHEMA, "algorithm": ENV_ALGORITHM, "binding_sha256": binding_sha256,
            "sandbox_id": sandbox_id, "room_create_receipt_sha256": room_create_receipt_sha256, "version": version}


def env_aad(header: dict) -> bytes:
    return ENV_AAD_LABEL + canonical(header)


def seal_env(env: dict, recipient: X25519PublicKey, *, binding_sha256: str, sandbox_id: str,
             room_create_receipt_sha256: str, version: int) -> dict:
    """The customer's envelope (ctcli, tests): the whole overlay. The guest only opens."""
    header = env_header(binding_sha256, sandbox_id, room_create_receipt_sha256, version)
    return {**header, **_seal_envelope(canonical({"env": env}), recipient, ENV_HKDF_INFO, env_aad(header))}


def open_env(doc: dict, private: X25519PrivateKey) -> bytes:
    """Open an envelope of seal_env. Raises EnvRefused, which never names a value."""
    header = {k: doc[k] for k in ENV_HEADER}
    try:
        return _open_envelope(doc, private, ENV_HKDF_INFO, env_aad(header),
                              max_ciphertext=ENV_PLAINTEXT_MAX_BYTES + 16)
    except PlantError:
        raise EnvRefused(400, "sealed_env_does_not_open") from None


def env_overlay_problem(env) -> str | None:
    """None when *env* is an overlay the room API takes. The answer never names a value."""
    if not isinstance(env, dict) or len(env) > ENV_MAX_NAMES:
        return "shape"
    size = 0
    for name, value in env.items():
        if not isinstance(name, str) or not ENV_NAME_RE.fullmatch(name):
            return "name"
        if name in ENV_RESERVED or name.startswith(ENV_RESERVED_PREFIXES):
            return "reserved"
        if not isinstance(value, str) or not _utf8(value) or "\0" in value:
            # A lone surrogate escape parses as JSON and cannot be sent on; NUL cannot be in an env.
            return "value"
        size += len(name) + len(value.encode("utf-8"))
    return "size" if size > ENV_MAX_BYTES_SET else None


class AcceptedEnv:
    """The overlay this boot put on one room incarnation: names and digests, never values."""

    __slots__ = ("version", "envelope_sha256", "ephemeral_public_b64", "names", "receipt")

    def __init__(self, version: int, envelope_sha256: str, ephemeral_public_b64: str, names: list[str],
                 receipt: dict | None):
        self.version, self.envelope_sha256, self.ephemeral_public_b64 = version, envelope_sha256, ephemeral_public_b64
        self.names, self.receipt = names, receipt


class SealedEnv:
    """What this boot accepted for each room's env overlay. Memory only; the key is the sealed secrets key.

    rooms maps a room id to (incarnation, AcceptedEnv). lock guards rooms. A
    write holds its room's stripe for the whole check, apply, sign and record,
    so two writes to one room never cross, and the clear of a room made again
    (reconcile) never lands between a write's apply and its record.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.rooms: dict[str, tuple[str, AcceptedEnv]] = {}
        self.stripes = [threading.Lock() for _ in range(ENV_APPLY_STRIPES)]
        self.swept_at = float("-inf")

    def stripe(self, room: str) -> threading.Lock:
        return self.stripes[int(sha(room.encode())[:8], 16) % ENV_APPLY_STRIPES]

    def held(self, room: str, incarnation: str) -> AcceptedEnv | None:
        """The room's entry for *incarnation*, else None. Caller holds the lock."""
        entry = self.rooms.get(room)
        return entry[1] if entry is not None and entry[0] == incarnation else None

    def forget(self, room: str) -> None:
        """Caller holds the lock."""
        self.rooms.pop(room, None)

    def retire(self, room: str, incarnation_of=None) -> None:
        """A delete of the room passed this front; the room API dropped the overlay with the room.

        A room with a live incarnation again (made again since) keeps its entry."""
        with self.lock:
            if incarnation_of is not None and incarnation_of(room) is not None:
                return
            self.forget(room)

    def sweep(self, incarnation_of, room_present, now: float) -> None:
        """Drop rooms that are gone (deleted, or reaped past this front). At most once a second. Caller holds the lock.

        A room made again under the same id keeps its entry until reconcile
        clears its overlay on the room API: dropping it here would leave the
        old overlay in force with nothing to say so.
        """
        if now - self.swept_at < SECRETS_SWEEP_SECONDS:
            return
        self.swept_at = now
        for room in list(self.rooms):
            if incarnation_of(room) is None or not room_present(room):
                self.forget(room)

    def stale(self, incarnation_of) -> list[str]:
        """Rooms whose overlay names an incarnation that is no longer the room's own."""
        with self.lock:
            return [room for room, (incarnation, _) in self.rooms.items() if incarnation_of(room) != incarnation]

    def listing(self, room: str, incarnation: str | None) -> dict:
        with self.lock:
            entry = self.held(room, incarnation) if incarnation else None
            if entry is None:
                return {"version": None, "envelope_sha256": None, "names": []}
            return {"version": entry.version, "envelope_sha256": entry.envelope_sha256, "names": list(entry.names)}


# ---------------------------------------------------------------- sealed commands (AB#417)

class ExecRefused(Exception):
    """A sealed exec refused before it ran. The code is short and never names the command."""

    def __init__(self, status: int, code: str, extra: dict | None = None):
        super().__init__(code)
        self.status, self.code, self.extra = status, code, extra or {}


def sealed_exec_wanted() -> bool:
    """ROOM_SEALED_EXEC=1. Unset or any other value: off."""
    return os.environ.get("ROOM_SEALED_EXEC") == "1"


def exec_header(binding_sha256: str, sandbox_id: str, room_create_receipt_sha256: str, issued_at: int,
                timeout_seconds: int, response_public_b64: str) -> dict:
    """The fields of a sealed exec that its AAD authenticates (all but the three envelope values).

    Relays read them (the timeout sizes their own waits) and cannot change
    them: any change fails the open.
    """
    return {"schema": EXEC_SCHEMA, "algorithm": EXEC_ALGORITHM, "binding_sha256": binding_sha256,
            "sandbox_id": sandbox_id, "room_create_receipt_sha256": room_create_receipt_sha256,
            "issued_at": issued_at, "timeout_seconds": timeout_seconds, "response_public_b64": response_public_b64}


def exec_aad(header: dict) -> bytes:
    return EXEC_AAD_LABEL + canonical(header)


def exec_response_header(header: dict, request_sha256: str) -> dict:
    """What the answer's AAD names: this boot, this room incarnation, this exact request and its answer key."""
    return {"schema": EXEC_RESPONSE_SCHEMA, "algorithm": EXEC_ALGORITHM, "binding_sha256": header["binding_sha256"],
            "sandbox_id": header["sandbox_id"], "room_create_receipt_sha256": header["room_create_receipt_sha256"],
            "request_sha256": request_sha256, "response_public_b64": header["response_public_b64"]}


def exec_response_aad(header: dict, request_sha256: str) -> bytes:
    return EXEC_RESPONSE_AAD_LABEL + canonical(exec_response_header(header, request_sha256))


def seal_exec_request(request: dict, recipient: X25519PublicKey, *, binding_sha256: str, sandbox_id: str,
                      room_create_receipt_sha256: str, issued_at: int, timeout_seconds: int,
                      response_public_b64: str) -> dict:
    """The customer's sealed exec (ctcli, tests). The guest only opens."""
    header = exec_header(binding_sha256, sandbox_id, room_create_receipt_sha256, issued_at, timeout_seconds,
                         response_public_b64)
    return {**header, **_seal_envelope(canonical(request), recipient, EXEC_HKDF_INFO, exec_aad(header))}


def open_exec_request(doc: dict, private: X25519PrivateKey) -> bytes:
    """Open a sealed exec. Raises ExecRefused, which never names the command."""
    header = {k: doc[k] for k in EXEC_HEADER}
    try:
        return _open_envelope(doc, private, EXEC_HKDF_INFO, exec_aad(header),
                              max_ciphertext=EXEC_PLAINTEXT_MAX_BYTES + 16)
    except PlantError:
        raise ExecRefused(400, "sealed_exec_does_not_open") from None


def seal_exec_response(plaintext: bytes, header: dict, request_sha256: str) -> dict:
    """The answer, sealed to the key the request names: only the client that made the request opens it."""
    recipient = X25519PublicKey.from_public_bytes(base64.b64decode(header["response_public_b64"], validate=True))
    sealed = _seal_envelope(plaintext, recipient, EXEC_RESPONSE_HKDF_INFO, exec_response_aad(header, request_sha256))
    return {"schema": EXEC_RESPONSE_SCHEMA, "request_sha256": request_sha256, **sealed}


def open_exec_response(doc: dict, response_private: X25519PrivateKey, request_doc: dict) -> bytes:
    """Open an answer of seal_exec_response (ctcli, tests). Raises PlantError."""
    header = {k: request_doc[k] for k in EXEC_HEADER}
    request_sha256 = sha(canonical(request_doc))
    if not isinstance(doc, dict) or doc.get("schema") != EXEC_RESPONSE_SCHEMA \
            or doc.get("request_sha256") != request_sha256:
        raise PlantError("ciphertext does not open")
    return _open_envelope(doc, response_private, EXEC_RESPONSE_HKDF_INFO, exec_response_aad(header, request_sha256),
                          max_ciphertext=1 << 31)


def _canonical_b64(value) -> bytes | None:
    """The bytes of a base64 string written the one way b64encode writes them, else None.

    A 32-byte key has 2 spare bits in its last character, so four strings decode to one key.
    """
    try:
        raw = base64.b64decode(value, validate=True)
    except (TypeError, ValueError):
        return None
    return raw if b64(raw) == value else None


def _replay_key(ephemeral_b64: str) -> str:
    """The replay table's name for an envelope: its ephemeral key's bytes, base64 as b64encode writes them."""
    raw = _canonical_b64(ephemeral_b64)
    if raw is None:
        raw = base64.b64decode(ephemeral_b64, validate=True)
    return b64(raw)


def _usable_x25519(raw_b64) -> bool:
    """32 bytes of base64 that make a shared key (low-order points do not)."""
    try:
        raw = base64.b64decode(raw_b64, validate=True)
        if len(raw) != 32 or b64(raw) != raw_b64:
            return False
        X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(raw))
        return True
    except (TypeError, ValueError):
        return False


def _utf8(value) -> bool:
    """A string that encodes as UTF-8: a lone surrogate escape parses as JSON and does not."""
    try:
        value.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _exec_request_problem(request) -> str | None:
    """None when the opened request has the room API's exec shape (the API checks the values).

    Every string must encode as UTF-8, or the front could not hash the command or send the
    request on after recording the envelope as run.
    """
    if not isinstance(request, dict) or "cmd" not in request or not set(request) <= EXEC_REQUEST_KEYS:
        return "fields"
    cmd = request["cmd"]
    if isinstance(cmd, str):
        if not cmd.strip():
            return "cmd"
    elif not (isinstance(cmd, list) and cmd and all(isinstance(p, str) and p for p in cmd)):
        return "cmd"
    if "required_secrets" in request:
        required = request["required_secrets"]
        if not isinstance(required, list) or not 1 <= len(required) <= SECRETS_MAX_PER_ROOM:
            return "required_secrets"
        names = set()
        for item in required:
            if (not isinstance(item, dict) or set(item) != {"name", "version", "envelope_sha256"}
                    or not isinstance(item["name"], str) or not SECRET_NAME_RE.fullmatch(item["name"])
                    or item["name"] in names or type(item["version"]) is not int
                    or not 1 <= item["version"] <= SECRET_VERSION_MAX
                    or not isinstance(item["envelope_sha256"], str)
                    or not KEY_SHA256_RE.fullmatch(item["envelope_sha256"])):
                return "required_secrets"
            names.add(item["name"])
    env = request.get("env")
    if env is not None and not (isinstance(env, dict) and all(isinstance(k, str) and isinstance(v, str)
                                                              for k, v in env.items())):
        return "env"
    for key in ("stdin", "cwd", "user"):
        if request.get(key) is not None and not isinstance(request[key], str):
            return key
    # The types are checked above: every value here is a string or None.
    strings = [cmd] if isinstance(cmd, str) else list(cmd)
    strings += [request[k] for k in ("stdin", "cwd", "user") if request.get(k) is not None]
    strings += [x for kv in (env or {}).items() for x in kv]
    if not all(_utf8(x) for x in strings):
        return "encoding"
    return None


class SealedExec:
    """The per-boot sealed exec key and the ephemeral keys this boot ran. Memory only.

    rooms maps a room id to (incarnation, {ephemeral_public_b64: issued_at}).
    An envelope's ephemeral key is its identity: it is in the ECDH and the HKDF
    info, so a relay cannot change it without breaking the open. A room's
    entries go when a delete of it passes this front, when it is made again,
    or when its issued_at leaves the window; none of that lets an envelope run
    twice, because the window and the incarnation refuse it first.
    """

    def __init__(self):
        self.private = X25519PrivateKey.generate()
        self.public_b64 = b64(_raw_x25519(self.private.public_key()))
        self.lock = threading.Lock()
        self.rooms: dict[str, tuple[str, dict[str, int]]] = {}
        self.tracked = 0
        self.swept_at = float("-inf")
        self.latest = float("-inf")  # the highest time this boot has used

    def __repr__(self) -> str:
        return f"SealedExec(x25519_public_b64={self.public_b64})"

    def clock(self, now: float) -> float:
        """now, never below a time already used: a host that steps the guest clock back after
        an envelope's entry was dropped must not make that envelope fresh again."""
        with self.lock:
            self.latest = max(self.latest, now)
            return self.latest

    def binding_fields(self) -> dict:
        return {"sealed_exec": {"schema": EXEC_SCHEMA, "algorithm": EXEC_ALGORITHM,
                                "x25519_public_b64": self.public_b64}}

    def _prune(self, room: str, now: float) -> dict[str, int]:
        """The room's live entries; those whose issued_at left the window go. Caller holds the lock."""
        _, seen = self.rooms[room]
        stale = [eph for eph, at in seen.items() if at < now - EXEC_MAX_AGE_SECONDS]
        for eph in stale:
            del seen[eph]
        self.tracked -= len(stale)
        return seen

    def forget(self, room: str) -> None:
        """Drop the room's entries. Caller holds the lock."""
        held = self.rooms.pop(room, None)
        if held is not None:
            self.tracked -= len(held[1])

    def ran(self, room: str, incarnation: str, ephemeral: str) -> bool:
        """True when this envelope already ran in the room's incarnation. Caller holds the lock."""
        held = self.rooms.get(room)
        return held is not None and held[0] == incarnation and _replay_key(ephemeral) in held[1]

    def admit(self, room: str, incarnation: str, ephemeral: str, issued_at: int, now: float, incarnation_of) -> None:
        """Record the envelope as run, or raise ExecRefused. Caller holds the lock."""
        ephemeral = _replay_key(ephemeral)
        held = self.rooms.get(room)
        if held is None or held[0] != incarnation:
            self.forget(room)
            self.rooms[room] = (incarnation, {})
        seen = self._prune(room, now)
        if ephemeral in seen:
            raise ExecRefused(409, "sealed_exec_replayed")
        if len(seen) >= EXEC_MAX_PER_ROOM:
            raise ExecRefused(429, "sealed_exec_room_busy", {"retry_after_s": EXEC_MAX_AGE_SECONDS})
        if self.tracked >= EXEC_MAX_TRACKED:
            self.sweep(incarnation_of, now)
            if self.tracked >= EXEC_MAX_TRACKED:
                raise ExecRefused(503, "sealed_exec_full", {"retry_after_s": EXEC_MAX_AGE_SECONDS})
        seen[ephemeral] = issued_at
        self.tracked += 1

    def retire(self, room: str, incarnation_of=None) -> None:
        """A delete of the room passed this front. A room with a live incarnation again keeps its entries."""
        with self.lock:
            if incarnation_of is not None and incarnation_of(room) is not None:
                return
            self.forget(room)

    def sweep(self, incarnation_of, now: float) -> None:
        """Drop rooms that are gone or made again, and entries out of the window. At most once a second."""
        if now - self.swept_at < SECRETS_SWEEP_SECONDS:
            return
        self.swept_at = now
        for room, (incarnation, _) in list(self.rooms.items()):
            if incarnation_of(room) != incarnation:
                self.forget(room)
            else:
                self._prune(room, now)


# ---------------------------------------------------------------- miner hotel: guest TLS and key install

def install_aad(binding_sha256: str) -> bytes:
    return f"hotel-key-install:{binding_sha256}".encode()


def seal_hotel_key(plaintext: bytes, recipient: X25519PublicKey, binding_sha256: str) -> dict:
    """The control plane's envelope for POST /room/hotel-key (tests and tools; the guest only opens)."""
    return _seal_envelope(plaintext, recipient, INSTALL_HKDF_INFO, install_aad(binding_sha256))


def install_key_statement(x25519_public_b64: str, binding_sha256: str) -> dict:
    """Canonical fields the guest signs with the receipt key and the control plane verifies.

    Unlike the plant statement there is no hotel field: the broker hotel id is
    chosen by the control plane at join and travels in the signed request.
    """
    return {"algorithm": INSTALL_ALGORITHM, "binding_sha256": binding_sha256, "purpose": INSTALL_PURPOSE,
            "x25519_public_b64": x25519_public_b64}


def parse_install_signers(raw: str) -> list[bytes]:
    """ROOM_HOTEL_KEY_INSTALL_SIGNERS: 1 to 4 control plane Ed25519 public keys, base64 of the raw
    32 bytes, separated by spaces. Measured with room.env. Anything else stops the front."""
    out = []
    for item in (raw or "").split():
        try:
            key = base64.b64decode(item, validate=True)
        except ValueError:
            key = b""
        if len(key) != 32 or b64(key) != item:
            raise ValueError("ROOM_HOTEL_KEY_INSTALL_SIGNERS holds a value that is not a base64 Ed25519 public key")
        Ed25519PublicKey.from_public_bytes(key)
        if key not in out:
            out.append(key)
    if not 1 <= len(out) <= INSTALL_MAX_SIGNERS:
        raise ValueError(f"ROOM_HOTEL_KEY_INSTALL_SIGNERS must name 1 to {INSTALL_MAX_SIGNERS} keys")
    return out


def spki_sha256(public_key) -> str:
    """sha256 of the DER SubjectPublicKeyInfo: what a client pins (cathedral.channel.tls_spki_binding)."""
    return sha(public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))


def make_tls_identity(hotel: str) -> tuple[bytes, bytes, str]:
    """A P-256 key and a self-issued certificate, made in this process.

    Returns (certificate PEM, key PEM, SPKI sha256). No CA vouches for it:
    the binding names the SPKI and the client pins that value.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, (hotel or "room")[:64])])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    return cert.public_bytes(Encoding.PEM), key_pem, spki_sha256(key.public_key())


INGRESS_SCHEMA = "cathedral_guest_ingress_v1"


def guest_ingress_wanted() -> bool:
    """ROOM_GUEST_INGRESS=1. Unset or any other value: off."""
    return os.environ.get("ROOM_GUEST_INGRESS") == "1"


def vm_signer_wanted() -> bool:
    """ROOM_VM_SIGNER=1 (premade VM slot signer, AB 1033). Unset or any other value: off."""
    return os.environ.get("ROOM_VM_SIGNER") == "1"


class GuestIngress:
    """The per-boot TLS key for customer Preview URLs (AB#422). Memory only.

    Made here, inside the guest, so the host never holds it. The binding names
    its SPKI sha256 (binding_fields), so the boot's SNP report commits to it,
    and a client that pins that value knows the TLS session ends in this guest.
    The certificate is self-issued until room_ingress gets a Let's Encrypt one
    for the same key (ROOM_INGRESS_ZONE set). Kept apart from MinerHotel's key:
    that one is the control plane's channel, this one faces customers.
    """

    def __init__(self, hotel: str, zone: str | None = None):
        self.cert_pem, self._key_pem, self.tls_spki_sha256 = make_tls_identity(hotel)
        # ROOM_INGRESS_ZONE: named in the binding so a verifier can check an expose URL's host.
        self.zone = zone or None
        # room_ingress.IngressState once the front serves on this key (main), else None.
        self.serving = None

    def __repr__(self) -> str:
        return f"GuestIngress(tls_spki_sha256={self.tls_spki_sha256})"

    def key_pem(self) -> bytes:
        """The private key, for the TLS context and the certificate request. Memory only."""
        return self._key_pem

    def binding_fields(self) -> dict:
        fields = {"schema": INGRESS_SCHEMA, "tls_spki_sha256": self.tls_spki_sha256}
        if self.zone:
            fields["zone"] = self.zone
        return {"guest_ingress": fields}


class InstallRefused(Exception):
    """POST /room/hotel-key refused. The code is short and never names the key."""

    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status, self.code = status, code


class MinerHotel:
    """A miner hotel's guest-held secrets: TLS key, install key, installed hotel key.

    All three exist in this process only. The TLS key and the install key are
    made at start and named in the binding (binding_fields), so the boot's SNP
    report commits to them. The hotel key arrives only through
    POST /room/hotel-key; the latest accepted install wins.
    """

    def __init__(self, hotel: str, signers: list[bytes]):
        if not signers:
            raise ValueError("a miner hotel needs at least one pinned install signer")
        self.signers = [(b64(k), Ed25519PublicKey.from_public_bytes(k)) for k in signers]
        self.cert_pem, self._key_pem, self.tls_spki_sha256 = make_tls_identity(hotel)
        self.install_private = X25519PrivateKey.generate()
        self.install_public_b64 = b64(_raw_x25519(self.install_private.public_key()))
        self.lock = threading.Lock()
        self.key: bytes | None = None
        self.key_sha256: str | None = None
        self.hotel_id: str | None = None
        self.issued_at = -1
        self.request_sha256: str | None = None

    def __repr__(self) -> str:
        return f"MinerHotel(tls_spki_sha256={self.tls_spki_sha256})"

    def binding_fields(self) -> dict:
        return {
            "tls_spki_sha256": self.tls_spki_sha256,
            "hotel_key_install_x25519_b64": self.install_public_b64,
            "hotel_key_install_signers_ed25519_b64": [name for name, _ in self.signers],
            # The hotel key never comes from fw_cfg or a host file on this guest.
            "hotel_key_source": "install",
        }

    def tls_context(self, private_dir: str) -> ssl.SSLContext:
        """Server context with the boot TLS key. load_cert_chain reads a file only,
        so the PEM is written root-only into the guest's private store, loaded and removed."""
        if self._key_pem is None:
            raise RuntimeError("the TLS key was already loaded")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        fd, path = tempfile.mkstemp(prefix=".tls.", dir=private_dir)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, self._key_pem + self.cert_pem)
            os.close(fd)
            fd = -1
            ctx.load_cert_chain(path)
        finally:
            if fd >= 0:
                os.close(fd)
            os.unlink(path)
        self._key_pem = None
        return ctx

    def authorized(self, presented: bytes) -> bool:
        key = self.key
        return key is not None and hmac.compare_digest(presented, key)

    def signer(self, signature: bytes, message: bytes) -> str | None:
        for name, public in self.signers:
            try:
                public.verify(signature, message)
                return name
            except InvalidSignature:
                continue
        return None


def write_escape_nonce(base_dir: str, window_id: str, nonce: str) -> str:
    """Write <base>/<window_id>/nonce (0400 root) and return its path. Touches no other window."""
    if not WINDOW_DIR_RE.fullmatch(window_id):
        raise OSError("window id is not a safe directory name")
    if os.path.islink(base_dir):
        raise OSError("nonce base directory is a symlink")
    os.makedirs(base_dir, mode=0o700, exist_ok=True)
    os.chmod(base_dir, 0o700)
    window_dir = os.path.join(base_dir, window_id)
    if os.path.islink(window_dir):
        raise OSError("window directory is a symlink")
    os.makedirs(window_dir, mode=0o700, exist_ok=True)
    os.chmod(window_dir, 0o700)
    path = os.path.join(window_dir, "nonce")
    if os.path.islink(path):
        raise OSError("nonce file is a symlink")
    _replace_private_file(window_dir, path, nonce.encode() + b"\n", 0o400)
    return path


def prune_escape_windows(base_dir: str, keep_window_id: str, now: float | None = None) -> None:
    """Remove window directories older than the keep time. Never raises: a plant must not fail on it.

    An ended room's file stays until this age, so the AB#677 grace needs no extra rule.
    Refuses a symlinked or non-directory base so prune cannot delete outside the nonce directory.
    """
    try:
        base_st = os.lstat(base_dir)
        if stat.S_ISLNK(base_st.st_mode) or not stat.S_ISDIR(base_st.st_mode):
            return
        cutoff = (time.time() if now is None else now) - escape_nonce_keep_seconds()
        for name in os.listdir(base_dir):
            if name == keep_window_id or not WINDOW_DIR_RE.fullmatch(name):
                continue
            entry = os.path.join(base_dir, name)
            try:
                st = os.lstat(entry)
                if not stat.S_ISDIR(st.st_mode) or st.st_mtime >= cutoff:
                    continue
                shutil.rmtree(entry)
            except OSError:
                continue
    except OSError:
        pass


def _replace_private_file(directory: str, path: str, data: bytes, mode: int) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".plant.", dir=directory)
    try:
        os.fchmod(fd, mode)
        os.write(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, path)
        os.chmod(path, mode)
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------- premade VM slot signer (AB 1033)

def _kit_module(name: str):
    """A kit module the signer reuses: beside this file (install.sh puts it there with ROOM_VM_SIGNER=1) or, in a
    kit checkout, in vm/. Loaded only with the signer on, so a front without these files never needs them."""
    module = sys.modules.get(name)
    if module is not None:
        return module
    here = os.path.dirname(os.path.abspath(__file__))
    for directory in (here, os.path.join(here, "vm")):
        path = os.path.join(directory, name + ".py")
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location(name, path)
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module  # vm_mailbox's own "import vm_measure" then finds this one
            try:
                spec.loader.exec_module(module)
            except BaseException:
                sys.modules.pop(name, None)
                raise
            return module
    raise ImportError(f"{name}.py is not beside the receipts front")


def vm_slot_key_statement(hotel: str, binding_sha256: str, slot_id: str, public_key_hex: str) -> dict:
    """What the receipt key signs for a new slot key (vm_slot_proof_ref.slot_key_statement)."""
    return {"assignment_public_key": public_key_hex, "binding_sha256": binding_sha256, "hotel": hotel,
            "purpose": VM_SLOT_KEY_PURPOSE, "schema": VM_SLOT_KEY_SCHEMA, "slot_id": slot_id}


def vm_assignment_statement(hotel: str, binding_sha256: str, slot_id: str, assignment_sha256: str,
                            identity_sha256: str) -> dict:
    """What the receipt key signs for the one assignment of a slot (vm_slot_proof_ref.assignment_statement)."""
    return {"assignment_sha256": assignment_sha256, "binding_sha256": binding_sha256, "hotel": hotel,
            "identity_sha256": identity_sha256, "purpose": VM_ASSIGNMENT_STATEMENT_PURPOSE,
            "schema": VM_ASSIGNMENT_STATEMENT_SCHEMA, "slot_id": slot_id}


def vm_slot_proof_bytes(vm, assignment_raw: bytes, assignment_signature: bytes, assignment_statement: dict,
                        attestation: dict, slot_key_statement: dict) -> bytes:
    """The canonical slot proof (vm_slot_proof_ref.slot_proof_document). vm is vm_measure, whose canonical form is
    the proof's grammar: printable ASCII, and only strings, integers and objects."""
    return vm.canonical({
        "assignment_b64": b64(assignment_raw),
        "assignment_signature_b64": b64(assignment_signature),
        "assignment_statement": assignment_statement,
        "attestation": {"binding": attestation["binding"], "binding_sha256": attestation["binding_sha256"],
                        "report_b64": attestation["report_b64"]},
        "schema": VM_SLOT_PROOF_SCHEMA,
        "slot_key_statement": slot_key_statement,
    })


def _proof_shape_ok(value, depth: int) -> bool:
    """The slot proof grammar (vm_slot_proof_ref._check_shape, slotproof.go): objects at most depth deep, counting
    the proof as 1, holding strings, objects and integers that fit a signed 64-bit value."""
    if type(value) is dict:
        return depth >= 1 and all(_proof_shape_ok(item, depth - 1) for item in value.values())
    if type(value) is int:
        return -(1 << 63) <= value < (1 << 63)
    return type(value) is str


class VmSignerRefused(Exception):
    """A slot key or assign request refused. The message never names a key."""

    def __init__(self, status: int, code: str, message: str, reason: str | None = None):
        super().__init__(code)
        self.status, self.code, self.message, self.reason = status, code, message, reason

    def document(self) -> dict:
        error = {"code": self.code, "message": self.message}
        if self.reason is not None:
            error["reason"] = self.reason
        return {"error": error}


def vm_signer_request(body: bytes, fields: frozenset, code: str) -> dict:
    """Strict framing of a slot key or assign body: exactly these members, each a string in its one form."""
    try:
        doc = json.loads(body, object_pairs_hook=_unique_members)
        if not isinstance(doc, dict) or set(doc) != fields or not all(type(doc[name]) is str for name in fields):
            raise ValueError
        if not VM_SLOT_ID_RE.fullmatch(doc["slot_id"]):
            raise ValueError
        if "assignment_id" in doc and not VM_ASSIGNMENT_ID_RE.fullmatch(doc["assignment_id"]):
            raise ValueError
        for name in ("identity_b64", "authorized_keys_b64"):
            if name in doc and not _canonical_b64(doc[name]):
                raise ValueError
    except (ValueError, TypeError, RecursionError):
        raise VmSignerRefused(400, code, "the body is exactly " + ", ".join(sorted(fields))
                              + ": slot-<12 hex>, 32 hex, and non-empty canonical base64") from None
    return doc


class VmSlot:
    """One slot: its key until its one assignment is signed, then only the answers it gave."""
    __slots__ = ("public_key_hex", "key", "key_statement", "key_answer", "state", "inputs_sha256", "assign_answer")

    def __init__(self, public_key_hex: str, key, key_statement: dict, key_answer: bytes):
        self.public_key_hex = public_key_hex
        self.key = key
        self.key_statement = key_statement
        self.key_answer = key_answer
        self.state = "open"  # then "assigned", or "spent" when a sign failed after the slot key signed
        self.inputs_sha256: str | None = None
        self.assign_answer: bytes | None = None


class VmSigner:
    """The premade VM slot signer (ROOM_VM_SIGNER=1). Memory only: a new front process has no slots.

    A slot key is made here, in memory, and is never written, exported or derived. It signs exactly one
    assignment, and then the slot drops its reference: no Python reference to the key remains. That is all
    this code can show. CPython does not zero memory, and nobody can observe erasure (VM GA spec r5 3.1).
    Its lock is never held with the ledger lock, and nothing under it waits on the network or the disk.
    """

    def __init__(self, ledger: "Ledger", new_key=Ed25519PrivateKey.generate):
        self.ledger = ledger
        self._new_key = new_key
        self.lock = threading.Lock()
        self.slots: dict[str, VmSlot] = {}
        self.open = 0
        self.vm = self.mailbox = None
        self.refused: VmSignerRefused | None = None
        try:
            self._start()
        except VmSignerRefused as exc:
            self.refused = exc

    def __repr__(self) -> str:
        return f"VmSigner(slots={len(self.slots)}, open={self.open}, refused={self.refused and self.refused.reason})"

    @staticmethod
    def _refuse(reason: str, message: str) -> None:
        raise VmSignerRefused(403, "vm_signer_refused", message, reason)

    def _start(self) -> None:
        """The self-check, once per process: the binding and the report do not change while it runs."""
        ledger = self.ledger
        if not ledger.sealed:
            self._refuse("not_sealed", "a level 1 hotel has no SNP report to bind a slot key")
        try:
            rule = _kit_module("verify_receipts").sealed_policy_problem
            self.vm = _kit_module("vm_measure")
            self.mailbox = _kit_module("vm_mailbox")
        except (ImportError, AttributeError) as exc:
            self._refuse("kit_modules_missing", f"the signer's kit modules did not load ({type(exc).__name__})")
        # The verifier's rule (verify_receipts.py verify_attestation), on this front's own launch.
        problem = rule(int.from_bytes(ledger.report[0x08:0x10], "little"), ledger.binding.get("kernel_cmdline") or "")
        if problem is not None:
            self._refuse(VM_SIGNER_POLICY_REASONS.get(problem, "launch_policy"), problem)
        if ledger.miner is not None:
            self._refuse("miner_hotel", "a miner hotel does not sign VM slots")
        if ledger.binding.get("tenancy") != "shared":
            self._refuse("tenancy", "only a shared hotel signs VM slots: a dedicated machine signs for no other customer")
        # Every proof carries the binding whole, so the binding must fit the proof's grammar. A dry proof with an
        # empty assignment checks it: printable ASCII, the value types, depth and size.
        placeholder = {"signature_b64": b64(bytes(64))}
        try:
            dry = vm_slot_proof_bytes(self.vm, b"", bytes(64), placeholder, ledger.attestation(), placeholder)
            fits = len(dry) <= VM_SLOT_PROOF_MAX and _proof_shape_ok(json.loads(dry), VM_SLOT_PROOF_DEPTH)
        except self.vm.Refusal:
            fits = False
        if not fits:
            self._refuse("binding_shape", "this hotel's binding does not fit the slot proof "
                                          "(printable ASCII strings, 64-bit integers and objects only)")

    def _signed(self, statement: dict) -> dict:
        """The statement and the receipt key's signature over its canonical bytes, as plant_key_document."""
        return {**statement, "signature_b64": b64(self.ledger.key.sign(self.vm.canonical(statement)))}

    def slot_key(self, slot_id: str) -> bytes:
        """POST /room/vm-slot-key: a new slot key and its signed statement. A known slot id gets the bytes it got."""
        ledger = self.ledger
        with self.lock:
            slot = self.slots.get(slot_id)
            if slot is not None:
                return slot.key_answer
            if self.open >= VM_SLOTS_OPEN_MAX or len(self.slots) >= VM_SLOTS_MAX:
                raise VmSignerRefused(503, "vm_slot_table_full", "this front holds all the slots it may until it restarts")
            key = None
            try:
                key = self._new_key()
                public_key_hex = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
                statement = self._signed(vm_slot_key_statement(ledger.hotel, ledger.binding_sha256, slot_id,
                                                               public_key_hex))
            except Exception:  # noqa: BLE001 no slot without its statement
                key = None
                traceback.print_exc()
                raise VmSignerRefused(500, "vm_sign_failed", "the slot key statement could not be signed") from None
            answer = canonical({"public_key": public_key_hex, "slot_key_statement": statement})
            self.slots[slot_id] = VmSlot(public_key_hex, key, statement, answer)
            self.open += 1
            return answer

    def assign(self, request: dict) -> bytes:
        """POST /room/vm-assign: the slot key signs its one assignment, then the slot drops it.

        Refused before the sign, the slot stays open. The same four inputs again get the same bytes.
        """
        ledger, vm, mailbox = self.ledger, self.vm, self.mailbox
        inputs_sha256 = sha(canonical(request))
        with self.lock:
            slot = self.slots.get(request["slot_id"])
            if slot is None:
                raise VmSignerRefused(404, "slot_unknown", "this front process made no such slot")
            if slot.state == "assigned" and hmac.compare_digest(slot.inputs_sha256, inputs_sha256):
                return slot.assign_answer
            if slot.state != "open":
                raise VmSignerRefused(409, "already_assigned", "this slot's key has signed its one assignment")
            identity_raw = base64.b64decode(request["identity_b64"])
            keys_raw = base64.b64decode(request["authorized_keys_b64"])
            try:
                identity = vm.parse_identity_v2(identity_raw)
            except vm.Refusal:
                raise VmSignerRefused(400, "vm_assign_identity_invalid", "identity_b64 is not a v2 identity") from None
            if identity["assignment_public_key"] != slot.public_key_hex:
                raise VmSignerRefused(400, "vm_assign_identity_other_slot", "the identity names another slot's key")
            try:
                assignment = mailbox.assignment_document(identity_raw, request["assignment_id"], keys_raw)
            except mailbox.Refusal:
                raise VmSignerRefused(400, "vm_assign_keys_invalid",
                                      "authorized_keys_b64 is not one canonical key file the guest takes") from None
            statement = vm_assignment_statement(ledger.hotel, ledger.binding_sha256, request["slot_id"],
                                                sha(assignment), sha(identity_raw))
            attestation = ledger.attestation()
            # Signatures are always 64 bytes, so placeholders give the proof's exact size before anything signs.
            placeholder = {**statement, "signature_b64": b64(bytes(64))}
            if len(vm_slot_proof_bytes(vm, assignment, bytes(64), placeholder, attestation,
                                       slot.key_statement)) > VM_SLOT_PROOF_MAX:
                raise VmSignerRefused(400, "vm_assign_too_large", f"the slot proof would pass {VM_SLOT_PROOF_MAX} bytes")
            try:
                signed_statement = self._signed(statement)
            except Exception:  # noqa: BLE001 the slot key has not signed: the slot stays open
                traceback.print_exc()
                raise VmSignerRefused(500, "vm_sign_failed", "the assignment statement could not be signed") from None
            # The one sign that cannot be undone. From here the slot is spent whatever happens, and it keeps no key.
            key, slot.key = slot.key, None
            slot.state = "spent"
            self.open -= 1
            try:
                signature = key.sign(mailbox.assignment_message(assignment))
                key = None
                proof = vm_slot_proof_bytes(vm, assignment, signature, signed_statement, attestation,
                                            slot.key_statement)
            except Exception:  # noqa: BLE001 a spent slot never answers a proof
                traceback.print_exc()
                raise VmSignerRefused(500, "vm_sign_failed", "the assignment could not be signed; the slot is spent") from None
            finally:
                key = None
            slot.inputs_sha256 = inputs_sha256
            slot.assign_answer = canonical({"proof_b64": b64(proof), "proof_sha256": sha(proof)})
            slot.state = "assigned"
            return slot.assign_answer


# ---------------------------------------------------------------- bounded receipt chain (Bolt plan item 7)
#
# The front used to keep every receipt dict it signed this boot in a list, so a busy hotel's front grew without
# bound (about 1.7 KB of Python heap per receipt, beside the chain file). ReceiptChain keeps the newest receipts
# in memory and reads older ones back from this boot's chain-*.jsonl file, through an index of each line's byte
# offset and length (12 bytes per receipt). The file holds canonical(receipt) per line, so a receipt read back is
# equal to the one signed and every reply built from it is the same bytes. A receipt whose line did not reach the
# file (a failed or skipped write) stays in memory for good, so no read ever depends on a line that is not there.
# ROOM_RECEIPTS_CHAIN_WINDOW: receipts kept in memory (between it and twice it); 0 keeps every one, as before.
CHAIN_WINDOW_DEFAULT = 4096


def chain_window() -> int:
    raw = (os.environ.get("ROOM_RECEIPTS_CHAIN_WINDOW") or "").strip()
    if not raw:
        return CHAIN_WINDOW_DEFAULT
    try:
        window = int(raw)
    except ValueError:
        raise SystemExit("ROOM_RECEIPTS_CHAIN_WINDOW must be a whole number (0 keeps every receipt in memory)")
    if window < 0:
        raise SystemExit("ROOM_RECEIPTS_CHAIN_WINDOW must be 0 or more")
    return window


class ChainFileMismatch(RuntimeError):
    """A receipt read back from the chain file is not the line the index says was written there."""


class ReceiptChain:
    """This boot's receipts in order: the newest in memory, the rest read back from the chain file by index.

    Indexed like the list it replaces (chain[i] is the receipt with sequence i + 1). Every change happens under
    Ledger.lock. plan() under the lock and load() outside it serve a page without holding the lock across the
    file read; the lines on disk never change once written, so that is safe."""

    def __init__(self, path: str, window: int, size: int | None):
        self.path = path
        self.window = window
        self._tail: list[dict] = []
        self._base = 0  # index of self._tail[0]
        self._offsets = array("q")  # byte offset of each receipt's line, -1 while it is not known to be on disk
        self._lengths = array("q")
        self._pinned: dict[int, dict] = {}  # out of the window and not on disk: kept in memory for good
        self._size = size  # where the next line starts in the file; None once that is unknown
        self._fd: int | None = None
        self._fd_lock = threading.Lock()

    def __len__(self) -> int:
        return self._base + len(self._tail)

    def append(self, receipt: dict) -> None:
        self._offsets.append(-1)
        self._lengths.append(0)
        self._tail.append(receipt)
        if self.window and len(self._tail) >= 2 * self.window:
            drop = len(self._tail) - self.window
            for k in range(drop):
                i = self._base + k
                if self._offsets[i] < 0:
                    self._pinned[i] = self._tail[k]
            del self._tail[:drop]
            self._base += drop

    def write(self, store, line: bytes) -> None:
        """Write the last appended receipt's line to *store* and index it. An error propagates, as before."""
        i = len(self) - 1
        start = self._size
        try:
            done = 0
            while done < len(line):
                n = store.write(line if done == 0 else line[done:])
                if n is None:  # a file object that does not count: the whole line, as before this index
                    n = len(line) - done
                if n <= 0:
                    raise OSError(errno.EIO, "short write to the receipt chain")
                done += n
        except BaseException:
            try:
                self._size = os.fstat(store.fileno()).st_size
            except Exception:  # noqa: BLE001 unknown from here on: later receipts stay in memory
                self._size = None
            raise
        if start is not None:
            self._offsets[i] = start
            self._lengths[i] = len(line)
            self._size = start + len(line)

    def _slot(self, i: int):
        if i >= self._base:
            return self._tail[i - self._base]
        held = self._pinned.get(i)
        if held is not None:
            return held
        return (self._offsets[i], self._lengths[i], i)

    def plan(self, indices) -> list:
        """Under Ledger.lock: each receipt, or where its line is in the file. Pass the result to load()."""
        n = len(self)
        out = []
        for i in indices:
            if not 0 <= i < n:
                raise IndexError("receipt index out of range")
            out.append(self._slot(i))
        return out

    def load(self, plan: list) -> list[dict]:
        """The receipts a plan names, reading runs of adjacent lines in one read. Needs no lock."""
        out: list = list(plan)
        k = 0
        while k < len(out):
            if isinstance(out[k], dict):
                k += 1
                continue
            j = k
            while (j + 1 < len(out) and not isinstance(out[j + 1], dict)
                   and out[j + 1][0] == out[j][0] + out[j][1]):
                j += 1
            start, end = out[k][0], out[j][0] + out[j][1]
            raw = self._pread(start, end - start)
            for m in range(k, j + 1):
                off, length, i = out[m]
                line = raw[off - start:off - start + length]
                out[m] = self._parse(line, length, i)
            k = j + 1
        return out

    def _pread(self, offset: int, length: int) -> bytes:
        with self._fd_lock:
            if self._fd is None:
                self._fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
            fd = self._fd
        parts = []
        while length > 0:
            chunk = os.pread(fd, length, offset)
            if not chunk:
                break
            parts.append(chunk)
            offset += len(chunk)
            length -= len(chunk)
        return b"".join(parts)

    @staticmethod
    def _parse(line: bytes, length: int, i: int) -> dict:
        try:
            receipt = json.loads(line) if len(line) == length and line.endswith(b"\n") else None
        except (ValueError, RecursionError):
            receipt = None
        if (not isinstance(receipt, dict) or not isinstance(receipt.get("statement"), dict)
                or receipt["statement"].get("sequence") != i + 1):
            raise ChainFileMismatch(f"receipt {i + 1} in the chain file does not match its index")
        return receipt

    def __getitem__(self, key):
        if isinstance(key, slice):
            return self.load(self.plan(range(*key.indices(len(self)))))
        i = key + len(self) if key < 0 else key
        got = self.plan([i])[0]
        return got if isinstance(got, dict) else self.load([got])[0]

    def __iter__(self):
        for start in range(0, len(self), 1024):
            yield from self[start:start + 1024]

    def __eq__(self, other):
        if isinstance(other, (list, ReceiptChain)):
            return list(self) == list(other)
        return NotImplemented

    __hash__ = None

    def close(self) -> None:
        with self._fd_lock:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None


def _create_ok(statement: dict) -> bool:
    """create_receipt()'s rule: a create answered 2xx."""
    try:
        return statement.get("action") == "create" and 200 <= int(statement.get("status") or 0) < 300
    except (TypeError, ValueError):
        return False


class Ledger:
    """The receipt key, the binding and the chain of this boot."""

    def __init__(self, hotel: str, store: str, miner: MinerHotel | None = None,
                 secrets: SealedSecrets | None = None, sealed_exec: SealedExec | None = None,
                 ingress: GuestIngress | None = None,
                 snapshot_reseal: "SnapshotResealKey | None" = None, sealed_only: bool = False,
                 post_create_lock: bool = False):
        self.miner = miner
        # Wave 2A (ROOM_SEALED_ONLY_ENABLED / ROOM_DEDICATED_POST_CREATE_LOCK): sealed guests only, set below.
        self.sealed_only: SealedOnlyRooms | None = None
        self.post_create_lock = False
        self._want_sealed_only, self._want_post_create_lock = sealed_only, post_create_lock
        # Like the secrets key, the ingress key means something only under an SNP report.
        self.ingress = ingress
        # A secrets or sealed exec key means something only under an SNP report: level 1 drops both below.
        self.secrets = secrets
        self.sealed_exec = sealed_exec
        # Attested snapshot reseal key (Spec 068 / AB#897): sealed only; level 1 drops it below.
        self.snapshot_reseal = snapshot_reseal
        self.reseal_verifier: "SnapshotResealVerifier | None" = None
        # The env overlay (AB#414) opens with the secrets key: on with sealed secrets, off without.
        self.sealed_env = SealedEnv() if secrets is not None else None
        # In-room report call (AB#1001): set by main() on a sealed dedicated hotel, else None.
        self.room_reports: "RoomReports | None" = None
        # Premade VM slot signer (AB 1033): set by main() with ROOM_VM_SIGNER=1 on a sealed hotel, else None.
        self.vm_signer: "VmSigner | None" = None
        # Raw Ed25519 owner key on a dedicated sealed machine, else None (no gate).
        self.owner_key: bytes | None = None
        # AB#963: hex sha256 of the one create this machine was launched for, else None.
        self.bootstrap_sha256: str | None = None
        # Measured dedicated/TUN configuration may never silently serve shared
        # or fall back to the unsealed hotel chain when launch inputs are absent.
        dedicated = (
            os.environ.get("CATHEDRAL_HOTEL_TENANCY") == "dedicated"
            or os.environ.get("ROOM_ALLOW_TUN") == "1"
        )
        # AB#962: CATHEDRAL_OWNER_GATE=open comes only from the measured room.env
        # (build-guest.sh SEALED_OWNER_GATE), never fw_cfg, so the host cannot pick it.
        # Open: a dedicated build with no owner key serves, and the binding says so.
        gate = os.environ.get("CATHEDRAL_OWNER_GATE", "required")
        if gate not in ("required", "open"):
            raise OwnerBindingError(f"CATHEDRAL_OWNER_GATE is {gate!r}, expected required or open")
        if gate == "open" and not dedicated:
            raise OwnerBindingError("CATHEDRAL_OWNER_GATE=open needs the measured dedicated configuration")
        self.owner_gate_open = gate == "open"
        self.requires_owner = dedicated and not self.owner_gate_open
        if dedicated and tsm_provider() != "sev_guest":
            raise OwnerBindingError("dedicated configuration requires an SNP owner binding")
        if tsm_provider() == "sev_guest":
            self._init_sealed(hotel, store)
        elif miner is not None:
            # A miner hotel's TLS key means something only under an SNP report.
            raise RuntimeError("miner mode needs a sealed guest (TSM provider sev_guest)")
        else:
            self.secrets = None
            self.sealed_exec = None
            self.sealed_env = None
            self.ingress = None
            self.snapshot_reseal = None
            self._init_hotel(hotel, store)
        # Runtime guest key. Not in the binding: adding it there would change
        # REPORT_DATA. Authenticated by an Ed25519 signature over the plant-key
        # statement using the receipt key the binding already names
        # (receipt_key_ed25519_b64). TODO Mr Spock: pin move after rebuild.
        self.plant_private = (
            X25519PrivateKey.generate() if self.sealed and os.environ.get("ROOM_ESCAPE") == "1" else None
        )

    def plant_public_b64(self) -> str | None:
        if self.plant_private is None:
            return None
        return b64(_raw_x25519(self.plant_private.public_key()))

    def plant_key_document(self) -> dict | None:
        """Public plant key signed by the attested receipt key.

        The statement binds hotel (ROOM_HOTEL_NAME, the broker hotel id),
        this boot's binding_sha256, the X25519 key, and a purpose string so
        the signature cannot be replayed onto another hotel or room.
        """
        pub = self.plant_public_b64()
        if pub is None:
            return None
        statement = plant_key_statement(self.hotel, pub, self.binding_sha256)
        return {**statement, "signature_b64": b64(self.key.sign(canonical(statement)))}

    def _init_sealed(self, hotel: str, store: str) -> None:
        """SNP binding. Same schema, report and fields as the sealed guest."""
        self.sealed = True
        self.receipt_schema = RECEIPT_SCHEMA
        self.hotel = hotel
        self.key = Ed25519PrivateKey.generate()
        pub = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        # A first report (zero REPORT_DATA) gives the launch facts the binding names.
        facts = report_fields(snp_report(bytes(64)))
        # Before any key or binding exists: a dedicated machine whose fw_cfg
        # owner HOST_DATA does not name raises here and never serves.
        owner = owner_tenancy(facts["host_data"])
        if self.requires_owner and owner is None:
            raise OwnerBindingError("dedicated configuration requires an SNP owner binding")
        self.binding = {
            "schema": BINDING_SCHEMA,
            "hotel": hotel,
            "boot_id": read("/proc/sys/kernel/random/boot_id"),
            "created_at": int(time.time()),
            "receipt_key_ed25519_b64": b64(pub),
            "measurement": facts["measurement"],
            "chip_id": facts["chip_id"],
            "reported_tcb": facts["reported_tcb"],
            "policy": facts["policy"],
            "host_data": facts["host_data"],
            "kernel_cmdline": read("/proc/cmdline"),
            "kernel_release": os.uname().release,
            "software": {
                "room_kit": read("/opt/room-kit/KIT_COMMIT", "unknown"),
                "cathedral": read("/opt/pool-room/src/COMMIT", "unknown"),
            },
            "tenancy": "shared",
        }
        if self.miner is not None:
            # TLS key, install key and pinned signers: REPORT_DATA commits to them.
            self.binding.update(self.miner.binding_fields())
        if self.secrets is not None:
            # One added key, only with the flag on: a binding without it is unchanged,
            # and verifiers hash the binding whole, so they check this one as before.
            self.binding.update(self.secrets.binding_fields())
        if self.sealed_exec is not None:
            # The same rule for the sealed exec key: one added key, only with its flag on.
            self.binding.update(self.sealed_exec.binding_fields())
        if self.ingress is not None:
            # The same rule for the guest ingress key (AB#422).
            self.binding.update(self.ingress.binding_fields())
        if self.snapshot_reseal is not None:
            # Spec 068 / AB#897: one added key, only when ROOM_SNAPSHOT_OFFLOAD=1 and ROOM_SNAPSHOT_ATTESTED_RESEAL=1.
            self.binding.update(self.snapshot_reseal.binding_fields())
        if owner is None and self.owner_gate_open:
            # AB#962: dedicated build launched open (HOST_DATA is the shared-form
            # manifest digest). No owner gate runs; a verifier must see that.
            self.binding.update({"tenancy": "dedicated", "owner_gate": "open"})
        if owner is not None:
            # An owner key on an open build: the owner gate runs as on any
            # dedicated build (stricter, and the binding names the owner).
            # Enough to recompute HOST_DATA from published fields:
            # sha256(domain || manifest_sha256 || owner key) == host_data.
            self.owner_key, manifest, bootstrap = owner
            self.binding.update({"tenancy": "dedicated", "owner_ed25519_b64": b64(self.owner_key),
                                 "manifest_sha256": manifest.hex()})
            if bootstrap is not None:
                # Only with a bootstrap digest: a v1 binding stays byte for byte.
                self.bootstrap_sha256 = bootstrap.hex()
                self.binding.update({"host_data_version": 2, "bootstrap_sha256": self.bootstrap_sha256})
        if self._want_sealed_only:
            # One added key, only with the flag on: a customer sees in the attestation that this front
            # refuses plaintext routes on a sealed_only room.
            self.sealed_only = SealedOnlyRooms(store)
            self.binding.update({"sealed_only": {"schema": SEALED_ONLY_SCHEMA}})
        if self._want_post_create_lock and self.owner_key is not None:
            self.post_create_lock = True
            self.binding.update({"owner_post_create_lock": True})
        self.binding_sha256 = sha(canonical(self.binding))
        self.report = snp_report(bytes.fromhex(self.binding_sha256) + bytes(32))
        second = report_fields(self.report)
        if second["measurement"] != facts["measurement"]:
            raise RuntimeError("measurement changed between the two reports")
        if second["host_data"] != facts["host_data"]:
            raise RuntimeError("HOST_DATA changed between the two reports")
        self._open_store(store)

    def install_key_document(self) -> dict | None:
        """Miner hotels: the install X25519 key, signed by the attested receipt key."""
        if self.miner is None:
            return None
        statement = install_key_statement(self.miner.install_public_b64, self.binding_sha256)
        return {**statement, "signature_b64": b64(self.key.sign(canonical(statement)))}

    def install_hotel_key(self, doc, now: float | None = None) -> tuple[dict, dict | None]:
        """POST /room/hotel-key. Returns (answer, receipt); raises InstallRefused.

        Accepted only when the control plane signature verifies with a pinned
        signer, the request names this boot's binding, issued_at is fresh and
        newer than the last install, and the envelope opens with this boot's
        install key to a key whose sha256 the request names. The exact request
        that installed the current key answers again with no change (a retry
        after a lost answer); any other older or equal issued_at is a replay.
        """
        miner = self.miner
        if miner is None:
            raise InstallRefused(403, "install_disabled")
        if not isinstance(doc, dict) or set(doc) != INSTALL_FIELDS or doc["schema"] != INSTALL_SCHEMA:
            raise InstallRefused(400, "install_fields_invalid")
        signature = doc["signature_b64"]
        try:
            raw_sig = base64.b64decode(signature, validate=True) if isinstance(signature, str) else b""
        except ValueError:
            raw_sig = b""
        body = {k: v for k, v in doc.items() if k != "signature_b64"}
        try:
            message = canonical(body)
        except (TypeError, ValueError):
            raise InstallRefused(400, "install_fields_invalid") from None
        signer = miner.signer(raw_sig, message) if len(raw_sig) == 64 else None
        if signer is None:
            raise InstallRefused(403, "install_signature_invalid")
        if doc["binding_sha256"] != self.binding_sha256:
            raise InstallRefused(409, "install_wrong_binding")
        hotel_id, key_sha256, issued = doc["hotel_id"], doc["key_sha256"], doc["issued_at"]
        if (not isinstance(hotel_id, str) or not BROKER_HOTEL_ID_RE.fullmatch(hotel_id)
                or not isinstance(key_sha256, str) or not KEY_SHA256_RE.fullmatch(key_sha256)
                or type(issued) is not int):
            raise InstallRefused(400, "install_fields_invalid")
        now = time.time() if now is None else now
        if not now - INSTALL_MAX_AGE_SECONDS <= issued <= now + INSTALL_FUTURE_SKEW_SECONDS:
            raise InstallRefused(409, "install_not_fresh")
        request_sha256 = sha(canonical(doc))

        def answer(status: str) -> dict:
            return {"key_sha256": key_sha256, "hotel_id": hotel_id, "issued_at": issued, "status": status}

        with miner.lock:
            if request_sha256 == miner.request_sha256:
                return answer("unchanged"), None
            if issued <= miner.issued_at:
                raise InstallRefused(409, "install_replayed")
        try:
            opened = _open_envelope(doc["envelope"], miner.install_private, INSTALL_HKDF_INFO,
                                    install_aad(self.binding_sha256))
        except PlantError:
            # Sealed to another key (another boot or guest), or altered.
            raise InstallRefused(400, "install_envelope_does_not_open") from None
        if not HOTEL_KEY_RE.fullmatch(opened.decode("latin-1")):
            raise InstallRefused(400, "install_key_invalid")
        if sha(opened) != key_sha256:
            raise InstallRefused(400, "install_key_digest_mismatch")
        with miner.lock:
            if request_sha256 == miner.request_sha256:
                return answer("unchanged"), None
            if issued <= miner.issued_at:  # a newer install landed while this one was opened
                raise InstallRefused(409, "install_replayed")
            miner.key, miner.key_sha256, miner.hotel_id = opened, key_sha256, hotel_id
            miner.issued_at, miner.request_sha256 = issued, request_sha256
        receipt = self.sign({
            "action": INSTALL_ACTION,
            "target": "POST /room/hotel-key",
            "sandbox_id": None,
            "broker_hotel_id": hotel_id,
            "key_sha256": key_sha256,
            "install_issued_at": issued,
            "install_request_sha256": request_sha256,
            "signer_ed25519_b64": signer,
            "status": 200,
        })
        return answer("installed"), receipt

    def write_sealed_secret(self, room: str, doc, mark=None) -> tuple[dict, dict | None]:
        """POST /v1/sandboxes/<room>/sealed-secrets. Returns (answer, receipt); raises SecretRefused.

        mark() tells the room API a secret is about to land and returns the
        room's switch point (unix ns of its first install), or raises
        SecretRefused. It runs before the file is in place, so the API withholds
        every entrypoint line that could have read it (AB#791); the receipt
        names the switch point. The handler always passes it.

        Checked in this order: the fields, this boot's binding, the room in
        the path, the name and version, the room's incarnation (its create
        receipt in this boot's chain, with no delete after it), the room's
        directory, the version against the last one accepted (the exact
        request that wrote the current value answers again with no change and
        the receipt of that write), a fresh ephemeral key, then the envelope
        opens with this boot's key. The receipt signs the envelope sha256 and
        never a digest of the value: secrets are often guessable.
        """
        secrets = self.secrets
        if secrets is None:
            raise SecretRefused(403, "sealed_secrets_disabled")
        if not isinstance(doc, dict) or set(doc) != SECRETS_FIELDS:
            raise SecretRefused(400, "sealed_secret_fields_invalid")
        if not all(isinstance(doc[k], str) and doc[k].isascii() for k in SECRETS_ENVELOPE):
            # Base64 is ASCII. A lone surrogate escape parses as JSON but cannot be hashed below;
            # every other string field must equal an ASCII value or match an ASCII pattern.
            raise SecretRefused(400, "sealed_secret_fields_invalid")
        if doc["schema"] != SECRETS_SCHEMA or doc["algorithm"] != SECRETS_ALGORITHM:
            raise SecretRefused(400, "sealed_secret_algorithm_unsupported")
        if doc["binding_sha256"] != self.binding_sha256:
            # Sealed for another boot or guest: the client fetches the attestation again and reseals.
            raise SecretRefused(409, "sealed_secret_wrong_binding")
        if doc["sandbox_id"] != room or not SECRETS_ROOM_RE.fullmatch(room):
            raise SecretRefused(400, "sealed_secret_wrong_room")
        name, version, incarnation = doc["name"], doc["version"], doc["room_create_receipt_sha256"]
        if not isinstance(name, str) or not SECRET_NAME_RE.fullmatch(name):
            raise SecretRefused(400, "sealed_secret_name_invalid")
        if type(version) is not int or not 1 <= version <= SECRET_VERSION_MAX:
            raise SecretRefused(400, "sealed_secret_version_invalid")
        if not isinstance(incarnation, str) or not KEY_SHA256_RE.fullmatch(incarnation):
            raise SecretRefused(400, "sealed_secret_incarnation_invalid")

        def check_incarnation() -> None:
            current = self.room_incarnation(room)
            if current is None:
                # No create receipt for the room in this boot's chain, or a delete after it.
                raise SecretRefused(404, "sealed_secret_room_not_found")
            if current != incarnation:
                # Sealed for an earlier room under this id: read its create receipt again and reseal.
                raise SecretRefused(409, "sealed_secret_wrong_incarnation")

        check_incarnation()
        envelope_sha256 = sha(canonical(doc))
        path = f"{SECRETS_IN_ROOM}/{name}"

        def answer(status: str) -> dict:
            return {"sandbox_id": room, "room_create_receipt_sha256": incarnation, "name": name, "version": version,
                    "envelope_sha256": envelope_sha256, "path": path, "status": status}

        def check_order() -> AcceptedSecret | None:
            """The entry when this exact request already wrote the value now in place. Caller holds the lock."""
            check_incarnation()  # deleted or made again while this request waited
            accepted = secrets.accepted(room, incarnation)
            held = accepted.get(name)
            if held is not None:
                if (held.version, held.envelope_sha256) == (version, envelope_sha256) \
                        and _secret_file_present(dir_fd, name):
                    return held
                if held.exec_holds:
                    raise SecretRefused(409, "sealed_secret_in_use")
                if version <= held.version:
                    raise SecretRefused(409, "sealed_secret_replayed")
            if any(e.ephemeral_public_b64 == doc["ephemeral_public_b64"] for e in accepted.values()):
                # Every seal makes a new ephemeral key. A reused one is a broken client
                # (a constant key in its code opens every envelope it made): refuse it.
                raise SecretRefused(400, "sealed_secret_ephemeral_reused")
            if held is None:
                if not _secret_file_present(dir_fd, name) and _secret_file_count(dir_fd) >= SECRETS_MAX_PER_ROOM:
                    raise SecretRefused(409, "sealed_secrets_room_full")
                if secrets.tracked >= SECRETS_MAX_TRACKED:
                    secrets.sweep(self.room_incarnation, time.monotonic())
                    if secrets.tracked >= SECRETS_MAX_TRACKED:
                        raise SecretRefused(503, "sealed_secrets_full")
            return None

        dir_fd = secrets.room_dir(room)
        try:
            with secrets.lock:
                held = check_order()
                if held is not None:
                    return answer("unchanged"), held.receipt
            value = open_secret(doc, secrets.private)
            # Before the file is in place and outside the lock (an HTTP call): a mark for a
            # write that then fails only withholds more of the room's own log.
            sealed_since_ns = mark() if mark is not None else None
            with secrets.lock:
                # A newer write, a delete or a re-create may have landed while this one opened.
                held = check_order()
                if held is not None:
                    return answer("unchanged"), held.receipt
                try:
                    _write_secret_file(dir_fd, name, value)
                except FileNotFoundError:
                    # The directory was removed (the room is going): nothing was written.
                    raise SecretRefused(404, "sealed_secret_room_not_found") from None
                except OSError:
                    traceback.print_exc()
                    raise SecretRefused(500, "sealed_secret_write_failed") from None
                finally:
                    value = None
                # Signed under the lock, so an exact retry finds this write's receipt with its entry.
                try:
                    receipt = self.sign({
                        "action": SECRETS_ACTION,
                        "target": f"POST /v1/sandboxes/{room}/sealed-secrets",
                        "sandbox_id": room,
                        "room_create_receipt_sha256": incarnation,
                        "secret_name": name,
                        "secret_version": version,
                        "envelope_sha256": envelope_sha256,
                        "path": path,
                        "status": 200,
                        **({"entrypoint_log_withheld_from_ns": sealed_since_ns}
                           if sealed_since_ns is not None else {}),
                    })
                except Exception:  # noqa: BLE001 the file is written: answer, and say the receipt is missing
                    traceback.print_exc()
                    receipt = None
                secrets.record(room, incarnation, name,
                               AcceptedSecret(version, envelope_sha256, doc["ephemeral_public_b64"], receipt,
                                              _secret_file_identity(dir_fd, name)))
        finally:
            os.close(dir_fd)
        return answer("written"), receipt

    def write_sealed_env(self, room: str, doc, apply) -> tuple[dict, dict | None]:
        """POST /v1/sandboxes/<room>/sealed-env. Returns (answer, receipt); raises EnvRefused.

        apply(env) puts the overlay on the room API and returns (status, error
        code or None). Checked in this order: the fields, this boot's binding,
        the room, the version and incarnation formats, the room's current
        incarnation, the version against the last one accepted (the exact
        request that set the current overlay answers again with no change and
        its receipt), a fresh ephemeral key, then the envelope opens with this
        boot's secrets key to an overlay the room API takes. Nothing is
        recorded unless the room API took it, so a client retries the same
        envelope after any failure; the overlay is replaced whole, so a retry
        of one that did land changes nothing.
        """
        box, secrets = self.sealed_env, self.secrets
        if box is None or secrets is None:
            raise EnvRefused(403, "sealed_env_disabled")
        if not isinstance(doc, dict) or set(doc) != ENV_FIELDS:
            raise EnvRefused(400, "sealed_env_fields_invalid")
        if not all(isinstance(doc[k], str) and doc[k].isascii() and _canonical_b64(doc[k]) is not None
                   for k in SECRETS_ENVELOPE):
            # Base64 written one way only: one envelope has one sha256 and one ephemeral key.
            raise EnvRefused(400, "sealed_env_fields_invalid")
        if doc["schema"] != ENV_SCHEMA or doc["algorithm"] != ENV_ALGORITHM:
            raise EnvRefused(400, "sealed_env_algorithm_unsupported")
        if doc["binding_sha256"] != self.binding_sha256:
            raise EnvRefused(409, "sealed_env_wrong_binding")
        if doc["sandbox_id"] != room or not SECRETS_ROOM_RE.fullmatch(room):
            raise EnvRefused(400, "sealed_env_wrong_room")
        version, incarnation = doc["version"], doc["room_create_receipt_sha256"]
        if type(version) is not int or not 1 <= version <= SECRET_VERSION_MAX:
            raise EnvRefused(400, "sealed_env_version_invalid")
        if not isinstance(incarnation, str) or not KEY_SHA256_RE.fullmatch(incarnation):
            raise EnvRefused(400, "sealed_env_incarnation_invalid")

        def check_incarnation() -> None:
            current = self.room_incarnation(room)
            if current is None:
                raise EnvRefused(404, "sealed_env_room_not_found")
            if current != incarnation:
                raise EnvRefused(409, "sealed_env_wrong_incarnation")

        check_incarnation()
        envelope_sha256 = sha(canonical(doc))

        def answer(status: str, names: list[str]) -> dict:
            return {"sandbox_id": room, "room_create_receipt_sha256": incarnation, "version": version,
                    "envelope_sha256": envelope_sha256, "names": names, "status": status}

        def applied(env: dict) -> None:
            status, code = apply(env)
            if 200 <= status < 300:
                return
            if status == 501 or (status == 404 and code == "route_not_found"):
                # A room API from before AB#414 has no route: nothing was set.
                raise EnvRefused(501, "sealed_env_unsupported")
            if status == 404:
                raise EnvRefused(404, "sealed_env_room_not_found")
            if status == 409:
                raise EnvRefused(409, "sealed_env_room_not_ready")
            raise EnvRefused(502, "sealed_env_apply_failed")

        with box.stripe(room):
            with box.lock:
                check_incarnation()
                held = box.held(room, incarnation)
                if held is not None:
                    if (held.version, held.envelope_sha256) == (version, envelope_sha256):
                        return answer("unchanged", list(held.names)), held.receipt
                    if version <= held.version:
                        raise EnvRefused(409, "sealed_env_replayed")
                    if held.ephemeral_public_b64 == doc["ephemeral_public_b64"]:
                        raise EnvRefused(400, "sealed_env_ephemeral_reused")
                elif room not in box.rooms and len(box.rooms) >= ENV_MAX_TRACKED:
                    box.sweep(self.room_incarnation, lambda r: _is_dir(os.path.join(secrets.root, r)),
                              time.monotonic())
                    if len(box.rooms) >= ENV_MAX_TRACKED:
                        raise EnvRefused(503, "sealed_env_full")
            opened = open_env(doc, secrets.private)
            try:
                request = json.loads(opened)
            except (ValueError, RecursionError):
                request = None
            opened = None
            env = request.get("env") if isinstance(request, dict) and set(request) == {"env"} else None
            request = None
            if env_overlay_problem(env) is not None:
                raise EnvRefused(400, "sealed_env_request_invalid")
            names = sorted(env)
            try:
                applied(env)
            finally:
                env = None
            with box.lock:
                refusal = None
                try:
                    check_incarnation()  # deleted or made again while the API set it
                except EnvRefused as exc:
                    refusal = exc
                if refusal is None:
                    # Signed under the lock, so an exact retry finds this write's receipt with its entry.
                    try:
                        receipt = self.sign({
                            "action": ENV_ACTION,
                            "target": f"POST /v1/sandboxes/{room}/sealed-env",
                            "sandbox_id": room,
                            "room_create_receipt_sha256": incarnation,
                            "env_version": version,
                            "env_names": names,
                            "envelope_sha256": envelope_sha256,
                            "status": 200,
                        })
                    except Exception:  # noqa: BLE001 the overlay is set: answer, and say the receipt is missing
                        traceback.print_exc()
                        receipt = None
                    box.rooms[room] = (incarnation, AcceptedEnv(version, envelope_sha256,
                                                                doc["ephemeral_public_b64"], names, receipt))
            if refusal is not None:
                # The overlay may now sit on a room made again under this id: take it off (still
                # under the room's stripe, so no newer write to that room lands in between).
                try:
                    apply({})
                except Exception:  # noqa: BLE001 the refusal is the answer either way
                    traceback.print_exc()
                raise refusal
        return answer("set", names), receipt

    def reconcile_sealed_env(self, apply_for) -> None:
        """After a create: clear the overlay of each room whose incarnation moved under it.

        A create answered again for the same Idempotency-Key signs a new
        create receipt for a room the API kept, overlay and all. The front's
        entry names the old incarnation, so it must not stay in force unseen.
        apply_for(room) returns the apply of sealed-env for that room.
        """
        box = self.sealed_env
        if box is None:
            return
        for room in box.stale(self.room_incarnation):
            with box.stripe(room):
                with box.lock:
                    entry = box.rooms.get(room)
                    current = self.room_incarnation(room)
                    if entry is None or current == entry[0]:
                        continue
                    box.forget(room)
                if current is None:
                    continue  # deleted: the API dropped the overlay with the room
                try:
                    status, _code = apply_for(room)({})
                except Exception:  # noqa: BLE001 log and go on: the next room still needs its clear
                    traceback.print_exc()
                    continue
                if not 200 <= status < 300 and status != 404:
                    print(f"room-receipts: sealed env clear of {room} answered {status}", file=sys.stderr, flush=True)

    def hold_exec_secrets(self, room: str, incarnation: str, required: list[dict]) -> tuple:
        """Check and hold exact accepted files until confirmed command completion.

        The caller has validated required inside the sealed request. No network call
        happens under the short secrets lock. Uncertain commands retain their holds
        until the room incarnation ends; a timeout is not proof its children ended.
        """
        secrets = self.secrets
        if secrets is None:
            raise ExecRefused(409, "sealed_exec_secret_unconfirmed")
        with secrets.lock:
            if self.room_incarnation(room) != incarnation:
                raise ExecRefused(409, "sealed_exec_secret_unconfirmed")
            try:
                fd = secrets.room_dir(room)
            except SecretRefused:
                raise ExecRefused(409, "sealed_exec_secret_unconfirmed") from None
            try:
                held = []
                accepted = secrets.accepted(room, incarnation)
                for item in required:
                    entry = accepted.get(item["name"])
                    if (entry is None or entry.receipt is None or entry.file_identity is None
                            or (entry.version, entry.envelope_sha256) != (item["version"], item["envelope_sha256"])
                            or _secret_file_identity(fd, item["name"]) != entry.file_identity):
                        raise ExecRefused(409, "sealed_exec_secret_unconfirmed")
                    held.append(entry)
                # Commit only after every file passes; a refusal leaves no partial holds.
                for entry in held:
                    entry.exec_holds += 1
                return tuple(held)
            finally:
                os.close(fd)

    def finish_exec_secrets(self, held: tuple) -> None:
        """Only a completed, non-timeout reply releases holds. Retired entries are harmless."""
        if self.secrets is not None:
            with self.secrets.lock:
                for entry in held:
                    entry.exec_holds -= 1

    def open_sealed_exec(self, room: str, doc, now: float | None = None) -> tuple[dict, dict]:
        """POST /v1/sandboxes/<room>/sealed-exec, up to the run. Returns (header, request); raises ExecRefused.

        Checked in this order: the fields, this boot's binding, the room in
        the path, the incarnation, timeout and issued_at formats, freshness,
        the answer key, the room's current incarnation, a replay, then the
        envelope opens with this boot's key and its request has the room
        API's exec shape. Then, under the lock, the envelope is recorded as
        run: a second copy (a replay, or two racing) is refused.
        """
        box = self.sealed_exec
        if box is None:
            raise ExecRefused(403, "sealed_exec_disabled")
        if not isinstance(doc, dict) or set(doc) != EXEC_FIELDS:
            raise ExecRefused(400, "sealed_exec_fields_invalid")
        if not all(isinstance(doc[k], str) and doc[k].isascii() for k in EXEC_STRING_FIELDS):
            # Base64 is ASCII; a lone surrogate escape would parse and then fail the hash below.
            raise ExecRefused(400, "sealed_exec_fields_invalid")
        if any(_canonical_b64(doc[k]) is None for k in SECRETS_ENVELOPE):
            # One spelling per value: a relay must not make one envelope look like another
            # (the ephemeral key names the envelope in the replay table).
            raise ExecRefused(400, "sealed_exec_fields_invalid")
        if doc["schema"] != EXEC_SCHEMA or doc["algorithm"] != EXEC_ALGORITHM:
            raise ExecRefused(400, "sealed_exec_algorithm_unsupported")
        if doc["binding_sha256"] != self.binding_sha256:
            # Sealed for another boot or guest: the client fetches the evidence again and reseals.
            raise ExecRefused(409, "sealed_exec_wrong_binding")
        if doc["sandbox_id"] != room or not SECRETS_ROOM_RE.fullmatch(room):
            raise ExecRefused(400, "sealed_exec_wrong_room")
        incarnation, timeout, issued = doc["room_create_receipt_sha256"], doc["timeout_seconds"], doc["issued_at"]
        if not isinstance(incarnation, str) or not KEY_SHA256_RE.fullmatch(incarnation):
            raise ExecRefused(400, "sealed_exec_incarnation_invalid")
        if type(timeout) is not int or timeout < 1:
            raise ExecRefused(400, "sealed_exec_timeout_invalid")
        if timeout > EXEC_TIMEOUT_MAX:
            raise ExecRefused(400, "sealed_exec_timeout_too_long")
        if type(issued) is not int or not 0 <= issued <= SECRET_VERSION_MAX:
            raise ExecRefused(400, "sealed_exec_issued_at_invalid")
        now = box.clock(time.time() if now is None else now)
        if not now - EXEC_MAX_AGE_SECONDS <= issued <= now + EXEC_FUTURE_SKEW_SECONDS:
            # The guest's clock is not secret, and naming it lets the client see its own skew.
            raise ExecRefused(409, "sealed_exec_not_fresh", {"guest_time": int(now)})
        if not _usable_x25519(doc["response_public_b64"]):
            raise ExecRefused(400, "sealed_exec_response_key_invalid")
        ephemeral = doc["ephemeral_public_b64"]

        def check_incarnation() -> None:
            current = self.room_incarnation(room)
            if current is None:
                raise ExecRefused(404, "sealed_exec_room_not_found")
            if current != incarnation:
                raise ExecRefused(409, "sealed_exec_wrong_incarnation")

        check_incarnation()
        with box.lock:
            if box.ran(room, incarnation, ephemeral):
                raise ExecRefused(409, "sealed_exec_replayed")
        opened = open_exec_request(doc, box.private)
        try:
            request = json.loads(opened)
        except (ValueError, RecursionError):  # RecursionError: nesting past the parser's depth
            request = None
        opened = None
        if _exec_request_problem(request) is not None:
            raise ExecRefused(400, "sealed_exec_request_invalid")
        with box.lock:
            check_incarnation()  # deleted or made again while this one opened
            box.admit(room, incarnation, ephemeral, issued, now, self.room_incarnation)
        return {k: doc[k] for k in EXEC_HEADER}, request

    def _init_hotel(self, hotel: str, store: str) -> None:
        """Level 1: an Ed25519 hotel chain. No SNP report and no measurement."""
        self.sealed = False
        self.receipt_schema = HOTEL_RECEIPT_SCHEMA
        self.hotel = hotel
        self.key = Ed25519PrivateKey.generate()
        pub = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.binding = {
            "schema": HOTEL_BINDING_SCHEMA,
            "level": "hotel",
            "hotel": hotel,
            "boot_id": read("/proc/sys/kernel/random/boot_id"),
            "created_at": int(time.time()),
            "receipt_key_ed25519_b64": b64(pub),
            "kernel_cmdline": read("/proc/cmdline"),
            "kernel_release": os.uname().release,
            "software": {
                "room_kit": read("/opt/room-kit/KIT_COMMIT", "unknown"),
                "cathedral": read("/opt/pool-room/src/COMMIT", "unknown"),
            },
        }
        self.binding_sha256 = sha(canonical(self.binding))
        self.report = b""
        self._open_store(store)

    def _open_store(self, store: str) -> None:
        self.lock = threading.Lock()
        self.claims_zero = threading.Event()  # set while no claim is in flight; waited on without the lock
        self.claims_zero.set()
        self.attest_lock = threading.Lock()
        # Fresh-report slots keyed by guest id (X-Cathedral-Guest). A shared
        # hotel serves many guests; a per-hotel counter let one guest starve
        # the others (Spock / Escape capacity).
        self.attest_times: dict[str, list[float]] = {}
        # self.chain (a ReceiptChain) is made with the chain file below. by_room: room id -> its receipts' chain
        # indexes; room_heads: room id -> its last receipt_sha256; last_create: room id -> the index of its last
        # create answered 2xx (create_receipt()'s rule). Never pruned, like by_room before.
        self.by_room: dict[str, array] = {}
        self.room_heads: dict[str, str] = {}
        self.last_create: dict[str, int] = {}
        # Room id -> receipt_sha256 of its last successful create receipt, until a
        # successful delete of the room is signed (sealed secrets bind to it).
        self.incarnations: dict[str, str] = {}
        # Snapshot id -> {"content", "source", "receipt_sha256"}: the first 2xx snapshot receipt this boot signed
        # for it, until a 2xx snapshot_delete is signed. Guarded by self.lock, like every table here, and never
        # held across a call to the room API, so the lock order of this file does not change.
        self.snapshots: dict[str, dict] = {}
        # Snapshot ids whose 2xx snapshot_delete this boot signed, or that SNAPSHOT_MAP_CAP pushed out. Such an
        # id is never signed as a snapshot again and never forked, so per binding a fork always names the first
        # snapshot receipt of its id and no fork follows the delete of its id (the offline checker's rules).
        # Never evicted: forgetting an id would let it back. Once it holds SNAPSHOT_DELETED_CAP ids, new
        # snapshots are refused unsent until the front restarts; a delete that already ran is still recorded,
        # so the set may pass the cap. Guarded by self.lock.
        self.deleted_snapshots: set[str] = set()
        # Forks and snapshot deletes in flight, per snapshot id: a delete of an id with a fork in flight, and a
        # fork of an id with a delete in flight, are refused unsent, so a fork receipt never follows the delete
        # receipt of its snapshot. Guarded by self.lock.
        self.forks_in_flight: dict[str, int] = {}
        self.snapshot_deletes_in_flight: dict[str, int] = {}
        self.lives: dict[str, str] = {}  # room id -> the create receipt that began its current life
        # AB#683 (guarded by self.lock). fresh_used: every attempt_id and report_id a fresh create consumed this
        # boot, whatever its outcome, so no second create runs for one. fresh_rooms: room id -> the assignment and
        # create receipt_sha256 of its fresh create. fresh_planted: attempts whose one plant was admitted.
        self.fresh_used: set[str] = set()
        self.fresh_rooms: dict[str, tuple[dict, str]] = {}
        self.fresh_planted: set[str] = set()
        # Serial rooms (all guarded by self.lock). in_flight counts the authorized requests between enter and
        # leave; busy is the per-room token (taken without waiting, so nothing queues and nothing can deadlock),
        # always a subset of the in_flight keys; serial holds the rooms whose create was signed serial; broken the
        # rooms that lost or never signed an action. Marks go when a 2xx delete is signed.
        self.in_flight: dict[str, int] = {}
        self.busy: set[str] = set()
        # Rooms the TTL reaper is deleting (Server.reap_room): from its last look at expires_at to its signed
        # delete, no request that could move the limit is let in (AB#385).
        self.reaping: set[str] = set()
        self.serial: set[str] = set()
        self.broken: set[str] = set()
        # The flag of a serial or pool create needs that nothing ran in the room before the create was signed. The
        # in-flight count sees a request still running; touched sees one that finished without a receipt (an
        # unsigned write, or a request the API refused): a non-read request for an id with no create receipt is
        # recorded at enter and again at leave when a create is pending at that moment, so any request whose
        # life overlapped the time between a create being sent and its receipt being signed is in it.
        # creates_in_flight counts the creates forwarded and not yet signed; when it returns to zero touched is
        # cleared, since a request that ended before any create was pending cannot have run in a room whose
        # create was not yet sent. overflow withholds every flag while touched is full.
        self.creates_in_flight = 0
        self.touched: set[str] = set()
        self.overflow = False
        # A bulk delete by label names no room, so it cannot be matched to a pending create. One that is in
        # flight at any moment while a create is pending withholds every flag (it sets overflow, at both ends).
        self.bulk_in_flight = 0
        # A bulk delete does not name its rooms until the API runs it. Keep it and claims mutually exclusive so
        # a delayed successful lifetime answer cannot hand over a room the bulk delete already removed: a bulk
        # delete waits for the claims in flight (claims_in_flight) and then runs; bulk_pending counts the bulk
        # deletes that are waiting or running, and a new claim is refused while there is one. A repeat claim of an
        # already claimed room never calls the API, so it is answered either way.
        self.claims_in_flight = 0
        self.bulk_pending = 0
        # Pool rooms (unclaimed or claimed) the front cannot vouch for after a bulk delete whose outcome was not
        # certain. It changes two things only: a new claim on the room, and the replay of a stored claim answer.
        # A 2xx delete or a room_end of the room clears it.
        self.unknown: set[str] = set()
        # Pre-made rooms: pool maps an unclaimed room to its expires_at (epoch); claimed maps a claimed room to
        # (the sandbox id it was claimed for, the answer sent, the claim receipt) so a repeat gets the same answer.
        self.pool: dict[str, float] = {}
        self.pool_created_at: dict[str, str] = {}
        self.claimed: dict[str, tuple[str, bytes, dict]] = {}
        # Unclaimed pool rooms the API still has but this boot never signed a create for: closed until delete.
        self.pool_stale: set[str] = set()
        # Pool rooms an earlier front process of this boot claimed (room -> the sandbox id it was claimed for), read
        # from the claim marker at the startup scan. They run as ordinary rooms; their claim receipt is under the
        # earlier binding and is never served or signed again here.
        self.claimed_before: dict[str, str] = {}
        self.head = self.binding_sha256
        os.makedirs(store, mode=0o700, exist_ok=True)
        self.store_dir = store
        # Named by boot and binding: a front restart in the same boot makes a new key and binding, and must not
        # append to the earlier chain or overwrite the earlier attestation (its SNP report proves the earlier key).
        stem = f"{self.binding['boot_id']}-{self.binding_sha256[:16]}"
        path = os.path.join(store, f"chain-{stem}.jsonl")
        self.store = open(path, "ab", buffering=0)
        self.chain = ReceiptChain(path, chain_window(), os.fstat(self.store.fileno()).st_size)
        with open(os.path.join(store, f"attestation-{stem}.json"), "w") as f:
            json.dump(self.attestation(), f)

    def close(self) -> None:
        self.store.close()
        self.chain.close()

    def receipt_by_sha(self, room: str, receipt_sha256: str) -> dict | None:
        """The room's receipt with this hash, newest first. The caller holds self.lock."""
        at = self.last_create.get(room)
        if at is not None:
            got = self.chain[at]
            if got["receipt_sha256"] == receipt_sha256:
                return got
        for i in reversed(self.by_room.get(room, ())):
            got = self.chain[i]
            if got["receipt_sha256"] == receipt_sha256:
                return got
        return None

    def attestation(self) -> dict:
        doc = {"binding": self.binding, "binding_sha256": self.binding_sha256}
        if self.sealed:
            doc["report_b64"] = b64(self.report)
        return doc

    def attest_slot(self, guest: str, per_minute: int) -> float:
        """Take one fresh-report slot for *guest*. 0 when taken, else seconds to wait."""
        key = guest if guest else "_direct"
        now = time.monotonic()
        with self.attest_lock:
            times = self.attest_times.setdefault(key, [])
            times[:] = [t for t in times if now - t < 60]
            if len(times) >= per_minute:
                return max(0.001, 60 - (now - times[0]))
            times.append(now)
            return 0.0

    def attest(self, report_data: bytes, escape_claims: bytes | None = None) -> dict:
        """A fresh SNP report over the caller's 64 bytes, tied to this boot's binding.

        The boot binding's shape is refused unless `escape_claims` shows the head is an Escape
        claims digest (see escape_claims_bind)."""
        if binding_shaped(report_data) and not escape_claims_bind(report_data, escape_claims):
            raise ValueError("REPORT_DATA of the boot binding shape is reserved")
        report, chain = fresh_report(report_data)
        measurement = report_fields(report)["measurement"]
        if measurement != self.binding["measurement"]:
            raise RuntimeError("measurement changed since the binding")
        # Field name matches the receipt (cathedral_challenge_receipt_v1_1
        # tee.cert_chain): DER base64 for vcek/ask/ark, or null.
        return {"report_b64": b64(report), "cert_chain": chain, "binding_sha256": self.binding_sha256,
                "measurement": measurement, "generated_at": int(time.time())}

    def create_receipt(self, room: str) -> dict | None:
        """The last successful create receipt of *room* in this boot's chain, or None."""
        with self.lock:
            at = self.last_create.get(room)
            return None if at is None else self.chain[at]

    def room_life(self, room: str) -> str | None:
        """The create receipt that began the room's current life: unchanged by a create answered again."""
        with self.lock:
            return self.lives.get(room)

    def room_incarnation(self, room: str) -> str | None:
        """receipt_sha256 of the room's last successful create receipt, or None once a delete of it is signed."""
        with self.lock:
            return self.incarnations.get(room)

    def enter(self, room: str, kind: str) -> tuple[Turn | None, tuple[int, str, str] | None]:
        """Admit one authorized request for *room*: (turn, None), or (None, (status, code, message)).

        One locked step checks the room's marks, takes the token when the room needs one and counts the
        request. A busy room is refused at once, never waited on.
        """
        with self.lock:
            new_claim = kind == "claim" and room not in self.claimed
            if room in self.reaping and kind not in ("read", "record_read", "delete"):
                return None, (409, "room_reaping", "this room is past its limit and is being deleted")
            if new_claim and self.bulk_pending:
                return None, (409, "pool_bulk_delete_busy", "a bulk delete is waiting or running; the room is not handed over")
            token = False
            if room in self.broken:
                if kind != "delete":
                    return None, (409, "room_broken", "this room lost an answer; only a delete is accepted")
                token = True
            elif room in self.serial:
                if kind in ("signed", "delete"):
                    token = True
                elif kind not in ("read", "record_read"):
                    return None, (409, "room_serial_unsigned", "a serial room accepts signed requests and reads only")
            elif room in self.pool_stale:
                if kind in ("delete", "claim"):
                    token = True
                elif kind != "record_read":
                    return None, (409, "pool_room_stale", "this front has no receipt for the room")
            elif room in self.pool:
                if kind in ("delete", "claim"):
                    token = True
                elif kind != "record_read":
                    return None, (409, "pool_room_unclaimed", "this room is not claimed yet")
            if token and room in self.busy:
                return None, (409, "room_busy", "this room is running another request")
            nonread = kind not in ("read", "record_read")
            if nonread:
                self._touch(room)
            if token:
                self.busy.add(room)
            if new_claim:
                self.claims_in_flight += 1
                self.claims_zero.clear()
            self.in_flight[room] = self.in_flight.get(room, 0) + 1
            return Turn(room, token, len(self.by_room.get(room, [])), room in self.serial, nonread,
                        new_claim), None

    def _touch(self, room: str) -> None:
        """Remember a non-read request for an id with no create receipt while a create is pending. Caller holds self.lock."""
        if not self.creates_in_flight or room in self.by_room or room in self.touched:
            return
        if len(self.touched) >= TOUCHED_CAP:
            self.overflow = True  # a further id has to be remembered and does not fit
        else:
            self.touched.add(room)

    def begin_create(self) -> None:
        with self.lock:
            self.creates_in_flight += 1
            if self.bulk_in_flight:
                self.overflow = True

    def bulk_arrive(self, timeout: float) -> bool:
        """A bulk delete reached the front: from now on a new claim is refused, so the wait cannot be starved.

        The lock is taken for at most *timeout* seconds: a signer whose receipt write blocks holds it, and the
        bulk delete's wait must keep its own bound. False: not counted."""
        if not self.lock.acquire(timeout=max(0.0, timeout)):
            return False
        try:
            self.bulk_pending += 1
        finally:
            self.lock.release()
        return True

    def bulk_try_start(self, wait: float, until: float) -> str:
        """started, waiting (a claim is in flight; waited up to *wait* seconds for it), lock (not taken by *until*)
        or late (*until* had passed once the lock was taken).

        *until* is a time.monotonic() deadline. The wait for a claim to end holds no lock."""
        if not self.lock.acquire(timeout=max(0.0, until - time.monotonic())):
            return "lock"
        try:
            if time.monotonic() >= until:
                return "late"  # its bound passed while the thread was paused: no counter changes
            if not self.claims_in_flight:
                self.bulk_in_flight += 1
                if self.creates_in_flight:
                    self.overflow = True
                return "started"
        finally:
            self.lock.release()
        self.claims_zero.wait(max(0.0, min(wait, until - time.monotonic())))
        return "waiting"

    def mark_pool_unknown(self) -> None:
        """A bulk delete ended without a certain answer: mark every pool room the front knows. Before the guard clears."""
        with self.lock:
            self.unknown |= set(self.pool) | set(self.claimed)

    def bulk_abandon(self) -> None:
        """A bulk delete that never ran (refused, or its caller left) stops counting."""
        with self.lock:
            self.bulk_pending = max(0, self.bulk_pending - 1)

    def end_bulk(self) -> None:
        with self.lock:
            self.bulk_in_flight = max(0, self.bulk_in_flight - 1)
            self.bulk_pending = max(0, self.bulk_pending - 1)
            if self.creates_in_flight:
                self.overflow = True

    def end_create(self) -> None:
        with self.lock:
            self.creates_in_flight = max(0, self.creates_in_flight - 1)
            if not self.creates_in_flight:
                self.touched.clear()
                self.overflow = False

    def leave(self, turn: Turn) -> None:
        """End a turn: break a serial room that lost an answer or left an action unsigned, free the token, lower the count."""
        with self.lock:
            room = turn.room
            if turn.claim:
                self.claims_in_flight -= 1
                if not self.claims_in_flight:
                    self.claims_zero.set()
            if turn.nonread:
                self._touch(room)  # it may have run while a create was pending, though it entered before
            if turn.token and (room in self.serial or room in self.pool or room in self.pool_stale):
                signed = len(self.by_room.get(room, [])) > turn.receipts_before
                if turn.lost or (turn.called and not signed):
                    self.broken.add(room)
            if turn.token:
                self.busy.discard(room)
            left = self.in_flight.get(room, 0) - 1
            if left > 0:
                self.in_flight[room] = left
            else:
                self.in_flight.pop(room, None)

    def _room_gone(self, room: str) -> None:
        """A signed delete or room_end ends the room's incarnation and every mark kept for it. Caller holds self.lock."""
        self.incarnations.pop(room, None)
        self.lives.pop(room, None)
        self.fresh_rooms.pop(room, None)
        self.serial.discard(room)
        self.broken.discard(room)
        self.pool.pop(room, None)
        self.pool_created_at.pop(room, None)
        self.claimed.pop(room, None)
        self.claimed_before.pop(room, None)
        self.pool_stale.discard(room)
        self.unknown.discard(room)
        try:
            os.unlink(self._pool_claim_path(room))
        except FileNotFoundError:
            pass
        except OSError:
            # A stale marker alone never opens a room: recovery also matches its creation time.
            traceback.print_exc()

    def _pool_claim_path(self, room: str) -> str:
        return os.path.join(self.store_dir, f"pool-claim-{sha(room.encode())}.json")

    def _persist_pool_claim(self, room: str, cathedral_id: str, receipt: dict) -> None:
        """Record that the room was claimed, before the front sends 200. Caller holds self.lock.

        The record classifies the room for a later front process of this boot; it holds no answer and no receipt,
        so nothing signed under this binding can be served again under another."""
        created_at = self.pool_created_at[room]
        record = {"room": room, "cathedral_sandbox_id": cathedral_id,
                  "created_at": created_at, "boot_id": self.binding["boot_id"],
                  "binding_sha256": self.binding_sha256, "claim_receipt_sha256": receipt["receipt_sha256"]}
        target = self._pool_claim_path(room)
        temporary = target + f".{uuid.uuid4().hex}.tmp"
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(canonical(record))
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, target)
            directory = os.open(self.store_dir, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass

    def recovered_pool_claim(self, room: str, created_at: str) -> str | None:
        """The sandbox id an earlier front in this guest boot claimed this API room incarnation for, or None."""
        try:
            with open(self._pool_claim_path(room), "rb") as f:
                record = json.load(f)
            cid = record["cathedral_sandbox_id"]
            if (record["room"] != room or record["created_at"] != created_at
                    or record["boot_id"] != self.binding["boot_id"]
                    or record["binding_sha256"] == self.binding_sha256
                    or not isinstance(cid, str) or not SANDBOX_LINK_RE.fullmatch(cid)):
                return None
            return cid
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            return None

    def note_pool_stale(self, rooms: set[str]) -> None:
        """Unclaimed pool rooms left by a prior boot: fail closed until deleted. Caller holds no lock."""
        if not rooms:
            return
        with self.lock:
            self.pool_stale.update(rooms)

    def end_room(self, room: str, incarnation: str, status: int, reason: str, result_sha256: str) -> dict | None:
        """Sign room_end for *room* if it is still the incarnation that was looked at and nothing is in flight for it.

        One locked step, so two looks sign one end, and a room made again since the look is never ended.
        """
        with self.lock:
            if self.incarnations.get(room) != incarnation or self.in_flight.get(room):
                return None
            return self._sign_locked({
                "action": "room_end", "target": None, "sandbox_id": room,
                "room_create_receipt_sha256": incarnation, "status": status, "reason": reason,
                "result_sha256": result_sha256,
            })

    def claim_check(self, room: str, cathedral_id: str, now: float) -> tuple[tuple[int, bytes, dict] | None, tuple[str, str] | None, str | None]:
        """What a claim of *room* may do now: (stored answer, refusal, create receipt hash).

        A stored answer (status, body, receipt) is for the same sandbox id claiming again. Otherwise exactly
        one of refusal (code, message) or the hash of the room's create receipt is set. One locked step.
        """
        with self.lock:
            held = self.claimed.get(room)
            if held is not None:
                if held[0] == cathedral_id:
                    return (200, held[1], held[2]), None, None
                return None, ("pool_room_claimed", "this room is claimed for another sandbox"), None
            before = self.claimed_before.get(room)
            if before is not None and before != cathedral_id:
                # Claimed by an earlier front process for another sandbox: the caller must not touch it.
                return None, ("pool_room_claimed", "this room is claimed for another sandbox"), None
            history = self.by_room.get(room, [])
            if not history:
                return None, ("pool_room_stale", "this front has no receipt for the room"), None
            if room not in self.incarnations:
                return None, ("pool_room_gone", "the room has ended"), None
            if room in self.unknown:
                return None, ("pool_room_unknown", "a bulk delete that may have removed it did not finish cleanly"), None
            if room not in self.pool:
                return None, ("room_not_pool", "this room is not a pre-made room"), None
            if len(history) != 1:
                return None, ("pool_room_used", "the room has receipts besides its create"), None
            if now > self.pool[room] - POOL_CLAIM_MARGIN_SECONDS:
                return None, ("pool_room_expiring", "the room is too close to its time limit"), None
            return None, None, self.chain[history[0]]["receipt_sha256"]

    def sign_claim(self, room: str, fields: dict, answer: dict) -> dict:
        """Sign the claim and, when its lifetime call succeeded, open the room: one locked step.

        A 2xx claim clears the pool mark and stores the answer for a repeat. Any other ends the room's one
        try: the room is broken, so only a delete is accepted from then on.
        """
        with self.lock:
            receipt = self._sign_locked(fields)
            status = receipt["statement"]["status"]
            if isinstance(status, int) and 200 <= status < 300:
                try:
                    self._persist_pool_claim(room, fields["cathedral_sandbox_id"], receipt)
                except (OSError, KeyError):
                    self.broken.add(room)
                    raise
                self.pool.pop(room, None)
                self.pool_created_at.pop(room, None)
                self.claimed[room] = (fields["cathedral_sandbox_id"], canonical(answer), receipt)
            else:
                self.broken.add(room)
            return receipt

    def sign(self, fields: dict, create: dict | None = None) -> dict:
        with self.lock:
            return self._sign_locked(fields, create)

    def room_snapshot(self, room: str) -> tuple[str | None, dict | None, bool]:
        """(incarnation, its create receipt, temporarily unusable) for *room*, read under one lock (AB#1001).

        The incarnation is the receipt_sha256 of the room's last successful create receipt, so the two
        always name the same receipt. Unusable: the room is being reaped or lost an answer."""
        with self.lock:
            incarnation = self.incarnations.get(room)
            receipt = None
            if incarnation is not None:
                receipt = self.receipt_by_sha(room, incarnation)
            return incarnation, receipt, room in self.reaping or room in self.broken

    def launch_report_id(self) -> str | None:
        """REPORT_ID of this guest's SNP launch (64 hex), or None when unsealed or all zero (fail closed).

        Same field and offset as the broker's snpReportID (admission.go): ATTESTATION_REPORT 0x140, 32 bytes.
        The firmware sets it at launch, so a receipt front or key restart keeps it and a new launch changes it."""
        if not self.sealed or len(self.report) < 0x160:
            return None
        raw = self.report[0x140:0x160]
        return raw.hex() if any(raw) else None

    def _reserve_fresh_id(self, directory: str, key: str, record: bytes) -> bool:
        """Create the reservation file for *key*, durably and without replacing one. False: it exists.

        Written to a temporary name and fsynced, then linked to its final name (an atomic rename that refuses to
        replace) and the directory fsynced. Any OSError other than an existing name propagates: no dispatch."""
        target = os.path.join(directory, sha(key.encode()))
        temporary = os.path.join(directory, f".{uuid.uuid4().hex}.tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            try:
                os.write(fd, record)
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                os.link(temporary, target)
            except FileExistsError:
                return False
        finally:
            os.unlink(temporary)
        dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
        return True

    def consume_fresh(self, fresh: dict) -> bool:
        """Take one fresh attempt and launch for good, before its create is sent. False: already used.

        Reserved on disk under the receipt store, so a later front process or receipt key on this store refuses
        it too. The attempt is reserved before the launch; when the launch is already taken the attempt stays
        reserved (fail closed). OSError (the reservation could not be saved) propagates: the caller must not
        send the create."""
        with self.lock:
            ids = (f"attempt:{fresh['attempt_id']}", f"report:{fresh['report_id']}")
            if any(i in self.fresh_used for i in ids) or len(self.fresh_used) + 2 > ESCAPE_FRESH_MAX:
                return False
            # Marked before the disk is touched: a failed or partial save leaves the ids used in this process.
            self.fresh_used.update(ids)
            directory = os.path.join(self.store_dir, ESCAPE_FRESH_RESERVATION_DIR)
            if not os.path.isdir(directory):
                os.makedirs(directory, mode=0o700, exist_ok=True)
                # The new directory's entry lives in the store dir: fsync it so a crash cannot drop every reservation.
                storefd = os.open(self.store_dir, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(storefd)
                finally:
                    os.close(storefd)
            record = canonical({k: fresh[k] for k in ("attempt_id", "report_id", "request_sha256")}
                               | {"binding_sha256": self.binding_sha256})
            return all(self._reserve_fresh_id(directory, i, record) for i in ids)

    def retain_fresh(self, receipt: dict) -> None:
        """Keep a signed 2xx fresh create's assignment for its plant. Only what this front signed."""
        st = receipt["statement"]
        room, fresh, status = st.get("sandbox_id"), st.get("escape_fresh"), st.get("status")
        if st.get("action") != "create" or not isinstance(fresh, dict) or not isinstance(status, int) \
                or not 200 <= status < 300 or not isinstance(room, str) or not SECRETS_ROOM_RE.fullmatch(room):
            return
        with self.lock:
            if self.incarnations.get(room) == receipt["receipt_sha256"]:
                self.fresh_rooms[room] = (dict(fresh), receipt["receipt_sha256"])

    def admit_fresh_plant(self, room, fresh) -> bool:
        """The one plant of a fresh attempt: same assignment, live incarnation and create receipt. Consumed here."""
        if not isinstance(room, str) or not SECRETS_ROOM_RE.fullmatch(room) or not isinstance(fresh, dict) \
                or set(fresh) != ESCAPE_FRESH_KEYS | {"create_receipt_sha256"}:
            return False
        with self.lock:
            held = self.fresh_rooms.get(room)
            if held is None:
                return False
            assignment, create_sha = held
            if {k: fresh[k] for k in ESCAPE_FRESH_KEYS} != assignment \
                    or fresh["create_receipt_sha256"] != create_sha \
                    or self.incarnations.get(room) != create_sha \
                    or assignment["attempt_id"] in self.fresh_planted:
                return False
            self.fresh_planted.add(assignment["attempt_id"])
            return True

    def write_and_sign_fresh_plant(self, room: str, create_sha: str, write, fields: dict):
        """Write a fresh plant's nonce and sign its receipt while *room* is still *create_sha*: one locked step.

        admit_fresh_plant() checked the incarnation, but a delete, room_end or replacement create may sign in
        between. Holding self.lock across the check, the write and the sign means no lifecycle receipt can land
        inside that interval. None: the incarnation moved, nothing was written or signed. Otherwise (path,
        receipt or the exception signing raised); an OSError from *write* propagates with nothing signed.
        """
        with self.lock:
            if self.incarnations.get(room) != create_sha:
                return None
            path = write()
            try:
                return path, self._sign_locked({**fields, "path": path})
            except Exception as exc:  # noqa: BLE001 the file is written: the caller answers and says why
                return path, exc

    def snapshot_entry(self, snapshot_id: str) -> dict | None:
        """A copy of what this boot signed for *snapshot_id*, or None."""
        with self.lock:
            held = self.snapshots.get(snapshot_id)
            return dict(held) if held is not None else None

    def forkable_snapshot_ids(self) -> set[str]:
        """Snapshot ids this boot signed and has not deleted (exact set admit_fork accepts)."""
        with self.lock:
            return set(self.snapshots) - self.deleted_snapshots

    def snapshots_sold_out(self) -> bool:
        """Whether the deleted-id record is full, so a new snapshot is refused before it is sent."""
        with self.lock:
            return len(self.deleted_snapshots) >= SNAPSHOT_DELETED_CAP

    def admit_fork(self, snapshot_id: str) -> tuple[dict | None, tuple[int, bytes] | None]:
        """(entry, refusal) for a fork, in one locked step: the record lookup, the deleted check, the count.

        On success the fork is counted in flight; the caller gives it back with end_fork(). Refusals are sent
        unsent and unsigned: 404 for an id this boot never signed or has deleted, 409 while a delete of it runs.
        """
        with self.lock:
            held = self.snapshots.get(snapshot_id)
            if held is None or snapshot_id in self.deleted_snapshots:
                return None, (404, SNAPSHOT_NOT_FOUND_BODY)
            if self.snapshot_deletes_in_flight.get(snapshot_id):
                return None, (409, SNAPSHOT_DELETE_IN_FLIGHT_BODY)
            self.forks_in_flight[snapshot_id] = self.forks_in_flight.get(snapshot_id, 0) + 1
            return dict(held), None

    def end_fork(self, snapshot_id: str) -> None:
        with self.lock:
            left = self.forks_in_flight.get(snapshot_id, 0) - 1
            if left > 0:
                self.forks_in_flight[snapshot_id] = left
            else:
                self.forks_in_flight.pop(snapshot_id, None)

    def admit_snapshot_delete(self, snapshot_id: str) -> bool:
        """Count a snapshot delete in flight, unless a fork of that id is in flight (then False: refuse it)."""
        with self.lock:
            if self.forks_in_flight.get(snapshot_id):
                return False
            self.snapshot_deletes_in_flight[snapshot_id] = self.snapshot_deletes_in_flight.get(snapshot_id, 0) + 1
            return True

    def end_snapshot_delete(self, snapshot_id: str) -> None:
        with self.lock:
            left = self.snapshot_deletes_in_flight.get(snapshot_id, 0) - 1
            if left > 0:
                self.snapshot_deletes_in_flight[snapshot_id] = left
            else:
                self.snapshot_deletes_in_flight.pop(snapshot_id, None)

    def sign_snapshot(self, fields: dict, refused: dict, record: dict) -> tuple[dict, bool]:
        """Sign a snapshot receipt and remember the snapshot, in one locked step: (receipt, signed).

        An id already held for another source room or other content is not signed: *refused* (status 502, no
        snapshot member) is signed instead and the held entry stays. A repeat that agrees is signed and the
        first receipt stays the one forks name. An id whose delete this boot signed is not signed either, at any
        time: the delete won, and a later receipt for that id would not be the first.
        """
        with self.lock:
            if record["snapshot_id"] in self.deleted_snapshots:
                return self._sign_locked(refused), False
            held = self.snapshots.get(record["snapshot_id"])
            if held is not None and (held["content"] != record["snapshot_content_sha256"]
                                     or held["source"] != record["source"]):
                return self._sign_locked(refused), False
            try:
                receipt = self._sign_locked(fields)
            except BaseException:
                # The receipt may be in the chain already (the store write comes last) but is not recorded
                # here, so a later receipt for this id would not be its first: treat the id as deleted.
                if held is None:
                    self.deleted_snapshots.add(record["snapshot_id"])
                raise
            if held is None:
                while len(self.snapshots) >= SNAPSHOT_MAP_CAP:
                    # An id lost to the cap is treated as deleted: signing it again would not be its first
                    # receipt, which the offline checker requires of every fork's source.
                    evicted = next(iter(self.snapshots))
                    del self.snapshots[evicted]
                    self.deleted_snapshots.add(evicted)
                self.snapshots[record["snapshot_id"]] = {
                    "content": record["snapshot_content_sha256"], "source": record["source"],
                    "receipt_sha256": receipt["receipt_sha256"], "receipt": receipt}
            return receipt, True

    def sign_snapshot_import(self, fields: dict, refused: dict, record: dict) -> tuple[dict, bool]:
        """Sign a snapshot_import receipt and admit the imported snapshot for forks, in one locked step (AB#1187/AB#897).

        Same invariants as sign_snapshot: a deleted id or an id already held with other content/source is
        refused (502, unsigned) and never overwrites the held entry; an agreeing repeat keeps the first
        receipt as the one forks name.
        """
        with self.lock:
            snap_id = record["snapshot_id"]
            if snap_id in self.deleted_snapshots:
                return self._sign_locked(refused), False
            held = self.snapshots.get(snap_id)
            if held is not None and (held["content"] != record["snapshot_content_sha256"]
                                     or held["source"] != record["snapshot_source_sandbox_id"]):
                return self._sign_locked(refused), False
            try:
                receipt = self._sign_locked(fields)
            except BaseException:
                if held is None:
                    self.deleted_snapshots.add(snap_id)
                raise
            if held is None:
                while len(self.snapshots) >= SNAPSHOT_MAP_CAP:
                    evicted = next(iter(self.snapshots))
                    del self.snapshots[evicted]
                    self.deleted_snapshots.add(evicted)
                self.snapshots[snap_id] = {
                    "content": record["snapshot_content_sha256"],
                    "source": record["snapshot_source_sandbox_id"],
                    "receipt_sha256": receipt["receipt_sha256"],
                    "receipt": receipt,
                }
            return receipt, True

    def release_proof(self, room: str, challenge: dict, lookup) -> dict:
        """Sign a domain-specific freshness proof while this incarnation is current.

        Handler holds an admitted room turn. Lookup is a bounded, read-only call
        to the guest-local room API, outside the ledger lock. Recheck after it.
        This is not permission to release a secret and does not call SNP/KMS.
        """
        def check() -> None:  # caller holds self.lock
            if not self.sealed or self.secrets is None:
                raise ReleaseProofRefused(503, "release_proof_disabled")
            if not -RELEASE_PROOF_CLOCK_SKEW <= time.time() - challenge["issued_at"] <= RELEASE_PROOF_MAX_AGE:
                raise ReleaseProofRefused(409, "release_proof_expired")
            if challenge["binding_sha256"] != self.binding_sha256:
                raise ReleaseProofRefused(409, "release_proof_wrong_binding")
            incarnation = self.incarnations.get(room)
            if incarnation is None or incarnation != challenge["room_create_receipt_sha256"]:
                raise ReleaseProofRefused(409, "release_proof_wrong_incarnation")
            if (room in self.broken or room in self.pool or room in self.pool_stale
                    or room in self.unknown or self.bulk_pending or self.in_flight.get(room) != 1):
                raise ReleaseProofRefused(409, "release_proof_room_busy")
            claim = self.claimed.get(room)
            if claim is not None:
                st = claim[2]["statement"]
                linked = claim[0] if st.get("pooled_from") == incarnation else None
            else:
                create = self.receipt_by_sha(room, incarnation)
                linked = create["statement"].get("cathedral_sandbox_id") if create else None
            if linked != challenge["sandbox_id"]:
                raise ReleaseProofRefused(409, "release_proof_wrong_sandbox")

        with self.lock:
            check()
        got = lookup()
        try:
            live = json.loads(got[1]) if got is not None and got[0] == 200 else None
        except (ValueError, TypeError, RecursionError):
            live = None
        if not isinstance(live, dict) or live.get("id") != room:
            raise ReleaseProofRefused(409, "release_proof_room_unconfirmed")
        with self.lock:
            check()
            return self._sign_locked({
                "action": "release_proof", "purpose": RELEASE_PROOF_PURPOSE,
                "challenge_sha256": sha(canonical(challenge)), "sandbox_id": room,
                "room_create_receipt_sha256": self.incarnations[room], "status": 200,
            })

    def _sign_locked(self, fields: dict, create: dict | None = None) -> dict:
        """Sign and append one receipt. The caller holds self.lock.

        *create* is what the create request asked for. A 2xx create that asked for a serial room is signed
        serial only as the room's receipt 1 with no request in flight for it, so no request ran in the room
        before the flag.
        """
        statement = {"schema": self.receipt_schema, "binding_sha256": self.binding_sha256, "hotel": self.hotel,
                     "operation_id": str(uuid.uuid4()), "sequence": len(self.chain) + 1,
                     "previous_receipt_sha256": self.head, "issued_at": int(time.time()), **fields}
        named = fields.get("sandbox_id")
        if isinstance(named, str) and named:
            # A room's own count and link, taken after **fields so no statement field can set them. A
            # list that holds every number from 1 shows that no receipt of that room is missing from it.
            earlier = self.by_room.get(named, [])
            statement["room_sequence"] = len(earlier) + 1
            statement["room_previous_receipt_sha256"] = self.room_heads[named] if earlier else None
        status = statement.get("status")
        ok = isinstance(status, int) and 200 <= status < 300
        if create and ok and statement.get("action") == "create" and isinstance(named, str) and named:
            fresh = not self.in_flight.get(named) and named not in self.by_room \
                and named not in self.touched and not self.overflow
            if create.get("serial") and fresh:
                statement["serial"] = True
            elif create.get("pool") and fresh and statement.get("network_policy") == DENY_ALL \
                    and isinstance(create.get("expires_at"), float) and isinstance(create.get("created_at"), str):
                statement["pool"] = True
        signed = canonical(statement)  # encoded once: the bytes signed are the bytes hashed, as before
        receipt = {"statement": statement, "signature_b64": b64(self.key.sign(signed)), "receipt_sha256": sha(signed)}
        self.head = receipt["receipt_sha256"]
        self.chain.append(receipt)
        room = statement.get("sandbox_id")
        if room:
            self.by_room.setdefault(room, array("q")).append(len(self.chain) - 1)
            self.room_heads[room] = receipt["receipt_sha256"]
            if _create_ok(statement):
                self.last_create[room] = len(self.chain) - 1
            action = statement.get("action")
            if ok:
                # The same rule as create_receipt(): the last successful create names the room.
                if action == "create":
                    if room not in self.incarnations:
                        # A new life of the room id: its first create since a signed delete or room_end. A create
                        # answered again while the room lives is a new incarnation (the sealed stores treat it
                        # so) but the same life, which is what kept exec results belong to.
                        self.lives[room] = receipt["receipt_sha256"]
                    self.incarnations[room] = receipt["receipt_sha256"]
                    if statement.get("serial"):
                        self.serial.add(room)
                    if statement.get("pool"):
                        self.pool[room] = create["expires_at"]
                        self.pool_created_at[room] = create["created_at"]
                elif action == "delete":
                    self._room_gone(room)
            if action == "room_end":
                self._room_gone(room)
        if ok and statement.get("action") == "snapshot_delete" and isinstance(statement.get("snapshot_id"), str):
            gone = statement["snapshot_id"]
            self.snapshots.pop(gone, None)
            self.deleted_snapshots.add(gone)
        self.chain.write(self.store, canonical(receipt) + b"\n")
        return receipt


# ---------------------------------------------------------------- in-room report call (AB#1001)
#
# docs/IN_ROOM_REPORT_CALL.md. On a sealed dedicated hotel (ROOM_IN_ROOM_ATTEST=1) the room API makes
# ROOM_ROOM_ATTEST_DIR/<room>/ and mounts it read-only at /run/cathedral in that room only. This front
# serves <dir>/<room>/attest.sock for each room it signed a create for. A room posts its own 64 bytes;
# the front signs a statement naming the hotel, binding, room, incarnation and those bytes with the
# receipt key, and asks the chip for a report whose REPORT_DATA is SHA-512(domain || statement). Any
# broker guest can get a report over any 64 bytes from POST /room/attest, so the statement signature,
# which only this path makes, is what shows a report came from inside the room.

ROOM_REPORT_SCHEMA = "cathedral.room.report/v1"
ROOM_REPORT_DOMAIN = b"cathedral.room.report/v1\0"
ROOM_REPORT_SOCKET = "attest.sock"
ROOM_REPORT_ROUTE = "/v1/report"
ROOM_REPORT_BODY_MAX = 1024
ROOM_REPORT_DEADLINE_SECONDS = 5.0  # the room's answer; the chip slot stays held until the read returns
ROOM_REPORT_IO_SECONDS = 5.0  # per read and write on the room's connection
ROOM_REPORT_CONNECTIONS = 4  # open connections per room
ROOM_REPORT_API_SECONDS = 2.0  # the loopback room API check
ROOM_REPORT_SCAN_SECONDS = 1.0
DEFAULT_ROOM_ATTEST_DIR = "/run/room-attest"
BROKER_FRESH_GUEST = "_broker_fresh"  # broker/fresh_attest.go freshGuestID
ROOM_LEAVING_STATES = ("deleting", "stopped_deleting")  # cathedral/sandbox_provider.py _LEAVING


def room_report_wanted() -> bool:
    """ROOM_IN_ROOM_ATTEST=1 (install sets it on dedicated sealed hotels only). Anything else: off."""
    return os.environ.get("ROOM_IN_ROOM_ATTEST") == "1"


def room_report_data(statement: dict) -> bytes:
    """REPORT_DATA of an in-room report: SHA-512(ROOM_REPORT_DOMAIN || canonical(statement))."""
    return hashlib.sha512(ROOM_REPORT_DOMAIN + canonical(statement)).digest()


class ReportScheduler:
    """One fresh report at a time from this front, highest priority first (AB#1001).

    The kernel serializes SNP guest requests anyway; this decides the order. The broker's fresh check
    goes before the hotel attest route, which goes before in-room calls, so a broker check waits behind
    at most the one report already running. A holder keeps the slot until its TSM read returns."""

    BROKER, HOTEL, ROOM = 0, 1, 2

    def __init__(self) -> None:
        self.cond = threading.Condition()
        self.busy = False
        self.waiting = [0, 0, 0]

    def acquire(self, priority: int, deadline: float | None = None) -> bool:
        """Take the slot. With *deadline* (time.monotonic), give up when it passes and leave the queue."""
        with self.cond:
            self.waiting[priority] += 1
            try:
                while self.busy or any(self.waiting[p] for p in range(priority)):
                    if deadline is None:
                        self.cond.wait()
                        continue
                    left = deadline - time.monotonic()
                    if left <= 0:
                        return False
                    self.cond.wait(left)
                self.busy = True
                return True
            finally:
                self.waiting[priority] -= 1

    def release(self) -> None:
        with self.cond:
            self.busy = False
            self.cond.notify_all()


class _RoomReportServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    """The listener on one room's attest.sock. It knows its room: the socket is the caller's identity."""

    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, path: str, reports: "RoomReports", room: str):
        self.reports, self.room = reports, room
        self.conns: set = set()
        self.conns_lock = threading.Lock()
        super().__init__(path, _RoomReportHandler)

    def get_request(self):
        conn, addr = super().get_request()
        with self.conns_lock:
            self.conns.add(conn)
        return conn, addr

    def verify_request(self, request, client_address) -> bool:
        with self.conns_lock:
            return len(self.conns) <= ROOM_REPORT_CONNECTIONS

    def shutdown_request(self, request) -> None:
        with self.conns_lock:
            self.conns.discard(request)
        super().shutdown_request(request)

    def handle_error(self, request, client_address) -> None:
        # A room that hangs up, or a connection a close ended, is not the hotel's error.
        print(f"room-receipts: room report connection for {self.room} ended: {sys.exc_info()[1]!r}", flush=True)

    def close_connections(self) -> None:
        """End every accepted connection: closing the listener alone leaves them open."""
        with self.conns_lock:
            conns = list(self.conns)
        for conn in conns:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class _RoomReportHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = ROOM_REPORT_IO_SECONDS
    server: _RoomReportServer

    def log_message(self, fmt, *args) -> None:  # noqa: D102 the client address of a Unix socket is empty
        pass

    def reply(self, status: int, doc: dict, headers: dict | None = None) -> None:
        out = canonical(doc)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(out)

    def do_GET(self) -> None:
        self.reply(405, {"error": "method_not_allowed"}, {"Allow": "POST"})

    do_PUT = do_DELETE = do_PATCH = do_GET

    def do_POST(self) -> None:
        if urlsplit(self.path).path != ROOM_REPORT_ROUTE:
            return self.reply(404, {"error": "route_not_found"})
        try:
            length = int(self.headers.get("Content-Length") or "-1")
        except ValueError:
            length = -1
        if not 0 <= length <= ROOM_REPORT_BODY_MAX:
            self.close_connection = True
            return self.reply(413, {"error": "body_too_large", "max_bytes": ROOM_REPORT_BODY_MAX})
        try:
            doc = json.loads(self.rfile.read(length) or b"")
        except ValueError:
            doc = None
        raw = doc.get("report_data_hex") if isinstance(doc, dict) else None
        if not isinstance(raw, str) or not HEX64.fullmatch(raw):
            return self.reply(400, {"error": "report_data_hex must be 128 hex characters (64 bytes)"})
        status, answer, headers = self.server.reports.report(self.server.room, bytes.fromhex(raw))
        if status != 410:
            return self.reply(status, answer, headers)
        # Gone: the listener closes only after this answer is written. close() ends every accepted
        # connection, this one included, so a close that ran first cut the answer after its headers.
        self.close_connection = True
        try:
            self.reply(status, answer, headers)
        finally:
            threading.Thread(target=self.server.reports.close, args=(self.server.room,), daemon=True).start()


class RoomReports:
    """The per-room report sockets of a sealed dedicated hotel and the report each one answers (AB#1001)."""

    def __init__(self, root: str, ledger: "Ledger", per_minute: int = 30):
        self.root, self.ledger, self.per_minute = root, ledger, max(1, int(per_minute))
        self.scheduler = ReportScheduler()
        self.api_get = None  # Server.api_get, set by start()
        self.lock = threading.Lock()
        self.listeners: dict[str, _RoomReportServer] = {}
        self.active: set[str] = set()  # rooms with a report waiting or running
        self._stop = threading.Event()

    # -- sockets

    def start(self, api_get, scan_seconds: float | None = ROOM_REPORT_SCAN_SECONDS) -> None:
        """Clear sockets an earlier front left, then open one per room this front signed a create for.

        A front restart makes a new binding and receipt key and an empty incarnation table, so rooms made
        before it get no socket again: recreate the room to get reports (spec, Restarts)."""
        self.api_get = api_get
        for room in self._room_dirs():
            try:
                os.unlink(os.path.join(self.root, room, ROOM_REPORT_SOCKET))
            except OSError:
                pass
        self.scan()
        if scan_seconds:
            threading.Thread(target=self._scan_loop, args=(scan_seconds,), daemon=True, name="room-reports").start()

    def stop(self) -> None:
        self._stop.set()
        for room in list(self.listeners):
            self.close(room)

    def _scan_loop(self, seconds: float) -> None:
        while not self._stop.wait(seconds):
            try:
                self.scan()
            except Exception:  # noqa: BLE001 a scan failure must not end the loop
                traceback.print_exc()

    def _room_dirs(self) -> list[str]:
        try:
            names = os.listdir(self.root)
        except OSError:
            return []
        return [n for n in names if SECRETS_ROOM_RE.fullmatch(n) and self._is_room_dir(n)]

    def _is_room_dir(self, room: str) -> bool:
        try:
            st = os.lstat(os.path.join(self.root, room))
        except OSError:
            return False
        return stat.S_ISDIR(st.st_mode)  # lstat: a link is never a room directory

    def scan(self) -> None:
        """Open a socket for each room directory with a live incarnation; close the rest."""
        with self.ledger.lock:
            live = set(self.ledger.incarnations)
        dirs = set(self._room_dirs())
        for room in sorted(dirs & live):
            if room not in self.listeners:
                self.open(room)
        for room in list(self.listeners):
            if room not in live or room not in dirs:
                self.close(room)

    def open(self, room: str) -> None:
        path = os.path.join(self.root, room, ROOM_REPORT_SOCKET)
        with self.lock:
            if room in self.listeners or self._stop.is_set():
                return
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError:
                return
            try:
                srv = _RoomReportServer(path, self, room)
                # The directory is mounted in this one room only. 0666 lets a non-root room user connect.
                os.chmod(path, 0o666)
            except OSError as exc:
                print(f"room-receipts: room report socket for {room} NOT open: {exc}", flush=True)
                return
            # Started before it is listed, so a close() never waits on a loop that never ran.
            threading.Thread(target=srv.serve_forever, daemon=True, name=f"room-report-{room}").start()
            self.listeners[room] = srv

    def close(self, room: str) -> None:
        """Stop the room's listener, end its accepted connections and unlink its socket."""
        with self.lock:
            srv = self.listeners.pop(room, None)
        if srv is None:
            return
        srv.shutdown()
        srv.server_close()
        srv.close_connections()
        try:
            os.unlink(os.path.join(self.root, room, ROOM_REPORT_SOCKET))
        except OSError:
            pass

    def retire(self, room: str, incarnation_of=None) -> None:
        """A signed delete or room_end ended the room (retire_room). A room made again keeps its socket."""
        if incarnation_of is not None and incarnation_of(room) is not None:
            return
        self.close(room)

    # -- one report

    def report(self, room: str, caller: bytes) -> tuple[int, dict, dict]:
        """(status, answer, headers) for one in-room request. See docs/IN_ROOM_REPORT_CALL.md, Liveness."""
        wait = self.ledger.attest_slot("_room:" + room, self.per_minute)
        if wait:
            return 429, {"error": "room_report_rate_limit"}, {"Retry-After": str(int(wait) + 1)}
        with self.lock:
            if room in self.active:
                return 429, {"error": "room_report_busy"}, {"Retry-After": "1"}
            self.active.add(room)
        handed_off = False
        try:
            refused, incarnation, receipt = self._check(room)
            if refused is not None:
                return refused
            statement = {"schema": ROOM_REPORT_SCHEMA, "hotel": self.ledger.hotel,
                         "binding_sha256": self.ledger.binding_sha256, "sandbox_id": room,
                         "incarnation": incarnation, "caller_report_data_hex": caller.hex(),
                         "requested_at": int(time.time())}
            result: dict = {}
            done = threading.Event()
            expired = threading.Event()  # the room got its answer (503); a read not yet begun is skipped
            deadline = time.monotonic() + ROOM_REPORT_DEADLINE_SECONDS

            def work() -> None:
                # A waiter leaves the queue at the room's deadline without touching the chip. Once the
                # read starts, the slot and the room's place are held until it returns, even past the
                # deadline: a stalled read never lets a second in-room read in.
                acquired = False
                try:
                    acquired = self.scheduler.acquire(ReportScheduler.ROOM, deadline)
                    if not acquired or expired.is_set():
                        return  # no chip work for a caller that already has its 503
                    result["out"] = self.ledger.attest(room_report_data(statement))
                except Exception as exc:  # noqa: BLE001 a TSM failure is the hotel's
                    result["error"] = exc
                finally:
                    if acquired:
                        self.scheduler.release()
                    with self.lock:
                        self.active.discard(room)
                    done.set()

            threading.Thread(target=work, daemon=True, name=f"room-report-work-{room}").start()
            handed_off = True
            if not done.wait(max(0.0, deadline - time.monotonic())) or not result:
                expired.set()
                return 503, {"error": "room_report_slow"}, {"Retry-After": str(int(ROOM_REPORT_DEADLINE_SECONDS))}
            if "error" in result:
                return 500, {"error": "attest_failed", "detail": type(result["error"]).__name__}, {}
            # Check again: a room the API retired, or that was made again, while its report ran gets
            # no statement, even if its container still runs.
            refused, again, receipt = self._check(room)
            if refused is not None:
                return refused
            if again != incarnation:
                return 409, {"error": "retry", "message": "the room was made again during the report"}, {}
            attestation = self.ledger.attestation()
            # Fence: the ledger did not wait for the API call above. Read it again and sign under its lock,
            # so a signed delete or a new create that landed during that call gets no statement.
            with self.ledger.lock:
                now = self.ledger.incarnations.get(room)
                unusable = room in self.ledger.reaping or room in self.ledger.broken
                signature = self.ledger.key.sign(canonical(statement)) \
                    if now == incarnation and not unusable else None
            if now is None:
                return self._gone(room)
            if now != incarnation:
                return 409, {"error": "retry", "message": "the room was made again during the report"}, {}
            if signature is None:
                return 503, {"error": "room_not_ready"}, {"Retry-After": "5"}
            out = result["out"]
            answer = {**out, "statement": statement,
                      "statement_sig_b64": b64(signature),
                      "statement_sha256": sha(canonical(statement)),
                      "create_receipt": receipt, "attestation": attestation}
            if out.get("cert_chain") is None:
                fields = report_fields(base64.b64decode(out["report_b64"]))
                answer["chip_id"], answer["reported_tcb"] = fields["chip_id"], fields["reported_tcb"]
            return 200, answer, {}
        finally:
            if not handed_off:
                with self.lock:
                    self.active.discard(room)

    def _check(self, room: str) -> tuple[tuple[int, dict, dict] | None, str | None, dict | None]:
        """(refusal or None, incarnation, create receipt). 410 only when the room is surely gone."""
        incarnation, receipt, unusable = self.ledger.room_snapshot(room)
        if incarnation is None or receipt is None:
            return self._gone(room), None, None
        if unusable:
            return (503, {"error": "room_not_ready"}, {"Retry-After": "5"}), None, None
        answered = self.api_get(f"/v1/sandboxes/{room}", ROOM_REPORT_API_SECONDS, ROOM_REPORT_API_SECONDS) \
            if self.api_get is not None else None
        if answered is None:
            return (503, {"error": "room_not_ready"}, {"Retry-After": "5"}), None, None
        status, body = answered
        if status == 404:
            return self._gone(room), None, None
        state = None
        if status == 200:
            try:
                doc = json.loads(body)
                state = doc.get("state") if isinstance(doc, dict) else None
            except (ValueError, RecursionError):
                state = None
        if state in ROOM_LEAVING_STATES:
            return self._gone(room), None, None
        if state != "running":
            return (503, {"error": "room_not_ready"}, {"Retry-After": "5"}), None, None
        return None, incarnation, receipt

    def _gone(self, room: str) -> tuple[int, dict, dict]:
        # No close here: the handler closes the listener after it has written this answer (do_POST).
        return 410, {"error": "room_gone"}, {}


# ---------------------------------------------------------------- proxy

ROOM = r"/v1/sandboxes/(?P<id>[^/]+)"
SIGNED = [  # (method, path pattern, action)
    ("POST", re.compile(r"^/v1/sandboxes$"), "create"),
    ("POST", re.compile("^" + ROOM + r"/exec$"), "exec"),
    ("POST", re.compile("^" + ROOM + r"/exec/cancel$"), "exec_cancel"),
    ("POST", re.compile("^" + ROOM + r"/processes$"), "process_start"),
    ("POST", re.compile("^" + ROOM + r"/snapshot$"), "snapshot"),
    ("POST", re.compile(r"^/v1/snapshots/import$"), "snapshot_import"),
    ("DELETE", re.compile("^" + ROOM + r"$"), "delete"),
    ("PUT", re.compile("^" + ROOM + r"/network$"), "network_set"),
    ("POST", re.compile("^" + ROOM + r"/network$"), "network_set"),
    ("PATCH", re.compile("^" + ROOM + r"/network$"), "network_set"),
    ("DELETE", re.compile(r"^/v1/sandboxes$"), "bulk_delete"),
    ("PUT", re.compile("^" + ROOM + r"/files$"), "file_put"),
    ("GET", re.compile("^" + ROOM + r"/files$"), "file_get"),
    # AB#385 slice 2. Heartbeat, lifetime and PATCH /v1/sandboxes/{id} (also a heartbeat) stay
    # unsigned: the broker sends them as keepalives, and each receipt stays on the chain.
    ("PUT", re.compile("^" + ROOM + r"/tar$"), "tar_put"),
    ("GET", re.compile("^" + ROOM + r"/tar$"), "tar_get"),
    ("DELETE", re.compile("^" + ROOM + r"/processes/[^/]+$"), "process_stop"),
    ("POST", re.compile("^" + ROOM + r"/freeze$"), "freeze"),
    ("POST", re.compile("^" + ROOM + r"/thaw$"), "thaw"),
    ("POST", re.compile("^" + ROOM + r"/expose$"), "expose"),
]
# AB#385 slice 3: every other route of the room API that changes a room, the hotel or an account.
# tests/test_room_kit_signed_routes.py fails when the API gains a route that is neither signed nor on
# its list of unsigned routes with a reason.
SIGNED_SLICE3 = [
    ("PUT", re.compile("^" + ROOM + r"/directories$"), "mkdir"),
    ("DELETE", re.compile("^" + ROOM + r"/entries$"), "entry_delete"),
    ("POST", re.compile("^" + ROOM + r"/ports/[0-9]+/http$"), "port_http"),
    ("POST", re.compile("^" + ROOM + r"/access-tickets$"), "access_ticket"),
    ("POST", re.compile("^" + ROOM + r"/terminals$"), "terminal_create"),
    ("DELETE", re.compile("^" + ROOM + r"/terminals/[^/]+$"), "terminal_delete"),
    ("POST", re.compile("^" + ROOM + r"/terminals/[^/]+/connect$"), "terminal_connect"),
    ("POST", re.compile("^" + ROOM + r"/terminals/[^/]+/input$"), "terminal_input"),
    ("POST", re.compile("^" + ROOM + r"/terminals/[^/]+/resize$"), "terminal_resize"),
    ("POST", re.compile("^" + ROOM + r"/publish$"), "publish"),
    ("DELETE", re.compile(r"^/v1/snapshots/[^/]+$"), "snapshot_delete"),
    ("POST", re.compile(r"^/v1/workspaces$"), "workspace_create"),
    ("DELETE", re.compile(r"^/v1/workspaces/[^/]+$"), "workspace_delete"),
    ("POST", re.compile(r"^/v1/workspaces/[^/]+/versions$"), "workspace_version"),
    ("POST", re.compile(r"^/v1/workspaces/[^/]+/rollback$"), "workspace_rollback"),
    ("PUT", re.compile(r"^/v1/secrets/[^/]+$"), "secret_put"),
    ("DELETE", re.compile(r"^/v1/secrets/[^/]+$"), "secret_delete"),
    ("POST", re.compile(r"^/v1/images/prefetch$"), "image_prefetch"),
    ("POST", re.compile(r"^/v1/images/build$"), "image_build"),
    ("DELETE", re.compile(r"^/v1/images/pins/.+$"), "image_unpin"),
    # Anything else under /v1/images/ is an image ref; the pins route above wins at the API too.
    ("DELETE", re.compile(r"^/v1/images/(?!pins/).+$"), "image_delete"),
    ("POST", re.compile(r"^/v1/affline/validate-rerun$"), "affline_rerun"),
]
SIGNED += SIGNED_SLICE3
# Archive bodies are never JSON. Not parsing them keeps a large plain tar from
# being decoded into a str on every pass.
OPAQUE_BODY = {"tar_put", "tar_get"}
# Request bodies the front neither pre-checks nor reads fields from: a file's bytes (a JSON file with a
# lone surrogate escape or a "cmd" key is still just a file) and the slice 3 routes, whose receipts carry
# only what every receipt carries. customer_request_sha256 still covers the bytes.
RAW_REQUEST = OPAQUE_BODY | {"file_put"} | {a for _m, _p, a in SIGNED_SLICE3}
# A plain secret's value or Hippius storage sub-token is not hashed into a receipt anyone with the
# hotel key can read: a short value would fall to a guess. The receipt says the request hash is withheld.
REQUEST_WITHHELD = {"secret_put", "snapshot_import"}
# Answers the front never parses on success: an archive, or a file's bytes.
RAW_ANSWER = OPAQUE_BODY | {"file_get"}
# Answers the front never parses at all: a guest port's answer is whatever the room's own server sent.
GUEST_ANSWER = {"port_http"}
# Signed, but still refused on a serial room: a terminal runs commands no receipt orders, and a ticket
# only opens a terminal or desktop socket.
SERIAL_CLOSED = {"access_ticket", "terminal_create", "terminal_delete", "terminal_connect", "terminal_input",
                 "terminal_resize"}
# Dedicated machine: the requests that start code need the owner signature.
# A build runs Dockerfile steps in the guest, and the broker sends builds to
# every hotel, so it is gated like a create.
OWNER_GATED = [  # (method, path pattern, action in the signed message)
    ("POST", re.compile(r"^/v1/sandboxes$"), "create"),
    ("POST", re.compile(r"^/v1/images/build$"), "build"),
]
# Serial rooms. A create that carries SERIAL_LABEL = "1" makes a room that runs one signed request at a
# time, so the order of its receipts is the order things ran. The labels are ours: the API refuses them
# from customers.
SERIAL_LABEL = "cathedral_serial"
POOL_LABEL = "cathedral_pool"
# Snapshots (AB#604). The front remembers, in memory, each snapshot it signed (Ledger.snapshots). A restart
# empties that map: a fork of an unknown snapshot is refused unsent, a snapshot delete is still forwarded.
SNAPSHOT_CONTENT_SCHEMA = "cathedral_snapshot_content_v1"
SNAPSHOT_ID_RE = re.compile(r"snap_[0-9A-Za-z]{1,64}")
SNAPSHOT_IMAGE_ID_RE = re.compile(r"sha256:[0-9a-f]{64}")
SNAPSHOT_SHA256_RE = re.compile(r"[0-9a-f]{64}")
# At most this many snapshots are remembered, oldest first out. Eviction fails
# closed: a fork of a snapshot that is no longer remembered is refused unsent (404 snapshot_not_found).
SNAPSHOT_MAP_CAP = 4096
# At most this many deleted ids are held before new snapshots are refused (503, unsent) until the front restarts.
SNAPSHOT_DELETED_CAP = 65536
SNAPSHOT_PUSH = re.compile(r"^/v1/snapshots/[^/]+/push$")
SNAPSHOT_OFFLOAD_PATH = re.compile(r"^/v1/snapshots/(?P<id>[^/]+)/offload$")
SNAPSHOT_RESEAL_CHALLENGE_PATH = re.compile(r"^/v1/snapshots/(?P<id>[^/]+)/reseal-challenge$")
SNAPSHOT_RESEAL_PATH = re.compile(r"^/v1/snapshots/(?P<id>[^/]+)/reseal$")
SNAPSHOT_DELETE_PATH = re.compile(r"^/v1/snapshots/(?P<id>[^/]+)$")
SNAPSHOT_INTERNAL_HEADERS = frozenset({
    "x-room-snapshot-receipt",
    "x-room-snapshot-binding",
    "x-room-verified-target-x25519",
    "x-room-verified-target-binding",
    "x-room-verified-target-mac",
})
SNAPSHOT_NOT_FOUND_BODY = b'{"error":{"code":"snapshot_not_found","message":"no such snapshot"}}'
SNAPSHOT_DELETE_IN_FLIGHT_BODY = (b'{"error":{"code":"snapshot_delete_in_flight","message":"a delete of this snapshot is '
                                  b'running; nothing was sent"}}')
SNAPSHOT_FORK_IN_FLIGHT_BODY = (b'{"error":{"code":"snapshot_fork_in_flight","message":"a fork of this snapshot is running; '
                                b'retry the delete when it ends"}}')
SNAPSHOT_NAME_REFUSED_BODY = (b'{"error":{"code":"snapshot_name_invalid","message":"a snapshot name may not have the shape '
                              b'of a snapshot id (snap_...); nothing was sent"}}')
SNAPSHOT_SOLD_OUT_BODY = (b'{"error":{"code":"snapshots_sold_out","message":"snapshots on this machine are sold out until '
                          b'its receipts front restarts"}}')
SNAPSHOT_UNSIGNED_BODY = (b'{"error":{"code":"snapshot_unsigned","message":"the machine answer did not name a complete '
                          b'snapshot, so no snapshot receipt was signed"}}')
SNAPSHOT_IMPORT_UNSIGNED_BODY = (
    b'{"error":{"code":"snapshot_import_unsigned","message":"the imported snapshot did not carry a verifiable '
    b'source snapshot receipt and binding, so no snapshot_import receipt was signed"}}'
)


# ---------------------------------------------------------------- attested cross-hotel snapshot reseal (Spec 068 / AB#897)

SNAPSHOT_RESEAL_SCHEMA = "cathedral.snapshot.dek-wrap-x25519/v1"
SNAPSHOT_RESEAL_FRESH_DOMAIN = "cathedral.snapshot.reseal-fresh/v1"
SNAPSHOT_RESEAL_CHALLENGE_TTL = 60.0
SNAPSHOT_RESEAL_CHALLENGE_MAX = 256
SNAPSHOT_RESEAL_MAX_BYTES = 128 * 1024
SNAPSHOT_RESEAL_CHALLENGE_MAX_BYTES = 8 * 1024
SNAPSHOT_RESEAL_IPC_DOMAIN = b"reseal-v1\x00"
SNAPSHOT_RESEAL_HDR_X25519 = "X-Room-Verified-Target-X25519"
SNAPSHOT_RESEAL_HDR_BINDING = "X-Room-Verified-Target-Binding"
SNAPSHOT_RESEAL_HDR_MAC = "X-Room-Verified-Target-MAC"
SNAPSHOT_RESEAL_X25519_FILE = "/run/sealed-snapshot-x25519"
SNAPSHOT_RESEAL_BINDING_FILE = "/run/sealed-snapshot-binding"
SNAPSHOT_RESEAL_IPC_KEY_FILE = "/run/sealed-snapshot-ipc-key"
SNAPSHOT_RESEAL_HOTEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
SNAPSHOT_RESEAL_CHALLENGE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
SNAPSHOT_RESEAL_ATTESTED_KEYS = frozenset({
    "challenge_id",
    "target_hotel",
    "target_attestation",
    "target_fresh_report_b64",
    "target_cert_chain",
    "approved_list_b64",
})
# Pinned AMD ARK SHA-256 (DER) per product, matching broker/amd_chain.go.
PINNED_AMD_ARK_SHA256 = (
    "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd",  # Milan
    "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1",  # Genoa
    "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a",  # Turin
)


def snapshot_offload_wanted() -> bool:
    """ROOM_SNAPSHOT_OFFLOAD=1. Unset or any other value: off."""
    return os.environ.get("ROOM_SNAPSHOT_OFFLOAD", "0").strip() == "1"


def snapshot_attested_reseal_wanted() -> bool:
    """ROOM_SNAPSHOT_OFFLOAD=1 and ROOM_SNAPSHOT_ATTESTED_RESEAL=1 (default off)."""
    return snapshot_offload_wanted() and os.environ.get("ROOM_SNAPSHOT_ATTESTED_RESEAL", "0").strip() == "1"


def snapshot_reseal_report_data(
    source_hotel: str,
    target_hotel: str,
    snapshot_id: str,
    target_binding_sha256: str,
    nonce: bytes,
) -> bytes:
    """Expected 64-byte REPORT_DATA for a target hotel's fresh SNP reseal liveness report."""
    prefix = (
        f"{SNAPSHOT_RESEAL_FRESH_DOMAIN}\x00"
        f"{source_hotel}\x00"
        f"{target_hotel}\x00"
        f"{snapshot_id}\x00"
    ).encode("utf-8")
    return hashlib.sha512(prefix + bytes.fromhex(target_binding_sha256) + nonce).digest()


def _usable_x25519_public(pub_b64: str) -> bool:
    """True iff *pub_b64* is canonical base64 of a valid non-low-order 32-byte X25519 public key."""
    if not isinstance(pub_b64, str) or not pub_b64:
        return False
    try:
        raw = base64.b64decode(pub_b64, validate=True)
        if len(raw) != 32 or base64.b64encode(raw).decode("ascii") != pub_b64:
            return False
        pub = X25519PublicKey.from_public_bytes(raw)
        shared = X25519PrivateKey.generate().exchange(pub)
        return len(shared) == 32 and shared != bytes(32)
    except ValueError:
        return False


def _write_atomic_runtime_file(path: str, data: bytes, *, mode: int = 0o440, group_name: str = "poolroom") -> None:
    """Atomically write a tmpfs runtime key/binding file (mode 0440 root:poolroom when running as root)."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".reseal-", dir=parent)
    try:
        try:
            with os.fdopen(fd, "wb") as f:
                fd = -1
                f.write(data)
                f.flush()
        finally:
            if fd >= 0:
                os.close(fd)
        try:
            import grp

            gid = grp.getgrnam(group_name).gr_gid
            os.chown(tmp_path, -1, gid)
        except (ImportError, KeyError, PermissionError, OSError):
            pass
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


class SnapshotResealRefused(Exception):
    """Structured fail-closed refusal for attested snapshot reseal. Never carries secret bytes."""

    def __init__(self, status: int, code: str, message: str, *, retry_after: int | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.retry_after = retry_after


class SnapshotResealKey:
    """Per-boot X25519 snapshot reseal keypair + loopback IPC HMAC key inside the sealed TEE."""

    def __init__(self):
        self._private = X25519PrivateKey.generate()
        self.private_raw = self._private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        self.public_raw = self._private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.public_b64 = b64(self.public_raw)
        self.ipc_key = os.urandom(32)

    def binding_fields(self) -> dict:
        return {
            "snapshot_reseal": {
                "algorithm": SNAPSHOT_RESEAL_SCHEMA,
                "x25519_public_b64": self.public_b64,
            }
        }

    def write_runtime_files(
        self,
        binding_sha256: str,
        *,
        x25519_path: str | None = None,
        binding_path: str | None = None,
        ipc_key_path: str | None = None,
    ) -> None:
        env = os.environ
        xp = x25519_path or env.get("ROOM_SNAPSHOT_X25519_FILE", "").strip() or SNAPSHOT_RESEAL_X25519_FILE
        bp = binding_path or env.get("ROOM_SNAPSHOT_BINDING_FILE", "").strip() or SNAPSHOT_RESEAL_BINDING_FILE
        ip = ipc_key_path or env.get("ROOM_SNAPSHOT_IPC_KEY_FILE", "").strip() or SNAPSHOT_RESEAL_IPC_KEY_FILE
        _write_atomic_runtime_file(xp, self.private_raw)
        _write_atomic_runtime_file(bp, binding_sha256.encode("ascii"))
        _write_atomic_runtime_file(ip, self.ipc_key)

    def ipc_headers(
        self,
        *,
        snapshot_id: str,
        target_hotel: str,
        target_binding_sha256: str,
        target_x25519_public_b64: str,
    ) -> dict[str, str]:
        msg = (
            SNAPSHOT_RESEAL_IPC_DOMAIN
            + snapshot_id.encode("utf-8")
            + b"\x00"
            + target_hotel.encode("utf-8")
            + b"\x00"
            + target_binding_sha256.encode("utf-8")
            + b"\x00"
            + target_x25519_public_b64.encode("utf-8")
        )
        mac = hmac.new(self.ipc_key, msg, hashlib.sha256).hexdigest()
        return {
            SNAPSHOT_RESEAL_HDR_X25519: target_x25519_public_b64,
            SNAPSHOT_RESEAL_HDR_BINDING: target_binding_sha256,
            SNAPSHOT_RESEAL_HDR_MAC: mac,
        }


class ResealChallengeStore:
    """Single-use, bounded, monotonic-TTL challenge store for attested snapshot reseal."""

    def __init__(
        self,
        *,
        ttl: float = SNAPSHOT_RESEAL_CHALLENGE_TTL,
        max_entries: int = SNAPSHOT_RESEAL_CHALLENGE_MAX,
        clock=None,
    ):
        self.ttl = ttl
        self.max_entries = max_entries
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[str, str, str, bytes, float]] = {}

    def _evict_expired(self, now: float) -> None:
        expired = [cid for cid, entry in self._entries.items() if now > entry[4]]
        for cid in expired:
            del self._entries[cid]

    def issue(self, *, snapshot_id: str, guest: str, target_hotel: str) -> dict | None:
        now = self._clock()
        with self._lock:
            self._evict_expired(now)
            if len(self._entries) >= self.max_entries:
                return None
            cid = secrets.token_hex(16)
            nonce = os.urandom(32)
            self._entries[cid] = (snapshot_id, guest, target_hotel, nonce, now + self.ttl)
            return {
                "challenge_id": cid,
                "nonce_hex": nonce.hex(),
                "domain": SNAPSHOT_RESEAL_FRESH_DOMAIN,
                "expires_in_seconds": int(self.ttl),
            }

    def consume(self, challenge_id: str, *, snapshot_id: str, guest: str, target_hotel: str) -> bytes | None:
        now = self._clock()
        with self._lock:
            entry = self._entries.pop(challenge_id, None)
        if entry is None:
            return None
        e_sid, e_guest, e_target, nonce, expires_mono = entry
        if now > expires_mono:
            return None
        if e_sid != snapshot_id or e_guest != guest or e_target != target_hotel:
            return None
        return nonce


class SnapshotResealVerifier:
    """In-TEE verifier for Spec 068 attested cross-hotel snapshot reseal (never trusts the broker)."""

    def __init__(
        self,
        ledger: "Ledger",
        *,
        ark_sha256: tuple[str, ...] | list[str] | None = None,
        pins: dict | None = None,
        min_tcb: dict[str, dict[str, int]] | None = None,
        clock=None,
        now_fn=None,
    ):
        self.ledger = ledger
        self.challenges = ResealChallengeStore(clock=clock)
        self.ark_sha256 = tuple(ark_sha256) if ark_sha256 is not None else PINNED_AMD_ARK_SHA256
        self._explicit_pins = pins
        self._now_fn = now_fn or (lambda: datetime.datetime.now(datetime.UTC).replace(microsecond=0))
        self._watermark_lock = threading.Lock()
        self._prev_release: int | None = None
        self._prev_digest: str | None = None
        self.config_error: str | None = None
        self.min_tcb: dict[str, dict[str, int]] | None = min_tcb
        if self.min_tcb is None:
            raw_tcb = (os.environ.get("ROOM_SNAPSHOT_MIN_TCB") or "").strip()
            if raw_tcb:
                try:
                    vr = _kit_module("verify_receipts")
                    specs = [part.strip() for part in re.split(r"[;\s]+", raw_tcb) if part.strip()]
                    self.min_tcb = vr.parse_min_tcb(specs)
                except Exception as exc:  # noqa: BLE001 fail closed on invalid measured TCB floor
                    self.config_error = f"invalid ROOM_SNAPSHOT_MIN_TCB: {exc}"

    def _pins(self, vsh) -> dict:
        if self._explicit_pins is not None:
            return self._explicit_pins
        return vsh.load_pins({"schema": vsh.PINS_SCHEMA, "keys": vsh.PINNED_KEYS})

    def issue_challenge(self, *, snapshot_id: str, guest: str, target_hotel: str) -> dict:
        if not self.ledger.sealed or self.ledger.snapshot_reseal is None:
            raise SnapshotResealRefused(503, "snapshot_reseal_not_sealed", "source hotel is not sealed")
        if self.config_error is not None:
            raise SnapshotResealRefused(503, "snapshot_reseal_config_invalid", self.config_error)
        if not SNAPSHOT_ID_RE.fullmatch(snapshot_id):
            raise SnapshotResealRefused(400, "invalid_reseal_request", "invalid snapshot_id")
        if not isinstance(target_hotel, str) or not SNAPSHOT_RESEAL_HOTEL_RE.fullmatch(target_hotel):
            raise SnapshotResealRefused(400, "invalid_reseal_request", "invalid target_hotel")
        ch = self.challenges.issue(snapshot_id=snapshot_id, guest=guest, target_hotel=target_hotel)
        if ch is None:
            raise SnapshotResealRefused(
                429,
                "snapshot_reseal_challenge_busy",
                "too many active reseal challenges; retry shortly",
                retry_after=5,
            )
        return ch

    def verify_target(self, *, snapshot_id: str, guest: str, doc: dict) -> tuple[str, str, str, int]:
        """Verify all target proofs offline in RAM. Returns (target_hotel, target_binding_sha256, pub_b64, release)."""
        if not self.ledger.sealed or self.ledger.snapshot_reseal is None:
            raise SnapshotResealRefused(503, "snapshot_reseal_not_sealed", "source hotel is not sealed")
        if self.config_error is not None:
            raise SnapshotResealRefused(503, "snapshot_reseal_config_invalid", self.config_error)
        if not SNAPSHOT_ID_RE.fullmatch(snapshot_id):
            raise SnapshotResealRefused(400, "invalid_reseal_request", "invalid snapshot_id")
        if not isinstance(doc, dict):
            raise SnapshotResealRefused(400, "invalid_reseal_request", "request body must be a JSON object")
        if "target_x25519_public_b64" in doc:
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_x25519_unverified",
                "caller-supplied target_x25519_public_b64 is refused",
            )
        if set(doc) != SNAPSHOT_RESEAL_ATTESTED_KEYS:
            raise SnapshotResealRefused(400, "invalid_reseal_request", "missing or unknown reseal fields")

        challenge_id = doc["challenge_id"]
        target_hotel = doc["target_hotel"]
        target_attestation = doc["target_attestation"]
        target_fresh_report_b64 = doc["target_fresh_report_b64"]
        target_cert_chain = doc["target_cert_chain"]
        approved_list_b64 = doc["approved_list_b64"]

        if (
            not isinstance(challenge_id, str)
            or not SNAPSHOT_RESEAL_CHALLENGE_ID_RE.fullmatch(challenge_id)
            or not isinstance(target_hotel, str)
            or not SNAPSHOT_RESEAL_HOTEL_RE.fullmatch(target_hotel)
            or not isinstance(target_attestation, dict)
            or not isinstance(target_fresh_report_b64, str)
            or not target_fresh_report_b64
            or not isinstance(target_cert_chain, dict)
            or not isinstance(approved_list_b64, str)
            or not approved_list_b64
        ):
            raise SnapshotResealRefused(400, "invalid_reseal_request", "malformed reseal request fields")

        # 2. Atomic single-use challenge consume (deletes on pass or fail).
        nonce = self.challenges.consume(
            challenge_id,
            snapshot_id=snapshot_id,
            guest=guest,
            target_hotel=target_hotel,
        )
        if nonce is None:
            raise SnapshotResealRefused(
                409,
                "snapshot_reseal_challenge_invalid",
                "reseal challenge is unknown, expired, already used, or mismatched",
            )

        try:
            vr = _kit_module("verify_receipts")
            vsh = _kit_module("verify_sealed_hotels")
        except ImportError as exc:
            raise SnapshotResealRefused(503, "snapshot_reseal_verifier_missing", str(exc)) from None

        now = self._now_fn()

        # 3. Signed approved measurements list verification + monotonic anti-rollback.
        try:
            approved_raw = base64.b64decode(approved_list_b64, validate=True)
            if len(approved_raw) > vsh.MAX_BYTES:
                raise vsh.Refused("approved list exceeds maximum size")
            listed = vsh.verify(approved_raw, self._pins(vsh), now)
        except (ValueError, vsh.Refused) as exc:
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_approved_list_invalid",
                f"signed approved list refused: {exc}",
            ) from None

        with self._watermark_lock:
            try:
                vsh.check_previous(listed, self._prev_release, self._prev_digest)
            except vsh.Refused as exc:
                raise SnapshotResealRefused(
                    422,
                    "snapshot_reseal_approved_list_invalid",
                    f"signed approved list rollback/equivocation refused: {exc}",
                ) from None
            if self._prev_release is None or listed["release"] > self._prev_release:
                self._prev_release = listed["release"]
                self._prev_digest = listed["digest"]

        entry = listed["hotels"].get(target_hotel)
        if entry is None:
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_unapproved_target",
                f"target hotel {target_hotel} is not on the signed approved list",
            )

        # 4. Target boot attestation verification.
        try:
            vr.check_attestation_shape(target_attestation)
        except vr.Fail as exc:
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_attestation_invalid",
                f"target attestation malformed: {exc}",
            ) from None
        if vr.is_hotel_level(target_attestation):
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_attestation_invalid",
                "unsealed level-1 target hotel is refused",
            )
        binding = target_attestation["binding"]
        bsha = sha(canonical(binding))
        if bsha != target_attestation["binding_sha256"] or binding.get("hotel") != target_hotel:
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_attestation_invalid",
                "target binding hash or hotel mismatch",
            )
        try:
            boot_report = base64.b64decode(target_attestation["report_b64"], validate=True)
            boot_rep = vr.parse_report(boot_report)
        except (ValueError, vr.Fail) as exc:
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_attestation_invalid",
                f"target boot SNP report invalid: {exc}",
            ) from None
        if (
            boot_rep["report_data"] != bytes.fromhex(bsha) + bytes(32)
            or boot_rep["measurement"] != binding["measurement"]
            or boot_rep["chip_id"].hex() != binding["chip_id"]
            or boot_rep["reported_tcb"].hex() != binding["reported_tcb"]
            or boot_rep["host_data"] != binding["host_data"]
            or hex(boot_rep["policy"]) != binding["policy"]
        ):
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_attestation_invalid",
                "target boot report fields do not match binding",
            )

        try:
            vr.check_vmpl_and_version(boot_report, boot_rep, "target boot report")
        except vr.Fail as exc:
            raise SnapshotResealRefused(422, "snapshot_reseal_policy_refused", str(exc)) from None
        policy_prob = vr.sealed_policy_problem(boot_rep["policy"], binding.get("kernel_cmdline") or "")
        if policy_prob is not None:
            raise SnapshotResealRefused(422, "snapshot_reseal_policy_refused", policy_prob)

        if boot_rep["chip_id"].hex() != entry["chip_id"] or boot_rep["measurement"] not in entry["measurements"]:
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_unapproved_target",
                f"target hotel {target_hotel} chip_id or measurement is not approved",
            )

        # Tenancy isolation: dedicated stays dedicated with same owner; shared stays shared.
        src_tenancy = self.ledger.binding.get("tenancy") or "shared"
        dst_tenancy = binding.get("tenancy") or "shared"
        if src_tenancy == "dedicated":
            src_owner = self.ledger.binding.get("owner_ed25519_b64") or ""
            dst_owner = binding.get("owner_ed25519_b64") or ""
            if dst_tenancy != "dedicated" or not src_owner or src_owner != dst_owner:
                raise SnapshotResealRefused(
                    422,
                    "snapshot_reseal_tenancy_mismatch",
                    "dedicated snapshot cannot reseal across tenants or to a shared hotel",
                )
        elif dst_tenancy != "shared":
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_tenancy_mismatch",
                "shared snapshot cannot reseal to a non-shared hotel",
            )

        # Offline AMD chain verification (pinned ARKs, cert dates, issuer chain, VCEK/ASK/ARK, ECDSA P-384).
        if not all(isinstance(target_cert_chain.get(k), str) and target_cert_chain.get(k) for k in ("vcek", "ask", "ark")):
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_amd_chain_invalid",
                "target AMD certificate chain must provide vcek, ask and ark",
            )
        try:
            vcek, ask, ark = vr.load_bundle_certs(target_cert_chain)
            for cert_name, cert in (("ARK", ark), ("ASK", ask), ("VCEK", vcek)):
                nb = getattr(cert, "not_valid_before_utc", None)
                if nb is None:
                    nb = cert.not_valid_before.replace(tzinfo=datetime.UTC)
                na = getattr(cert, "not_valid_after_utc", None)
                if na is None:
                    na = cert.not_valid_after.replace(tzinfo=datetime.UTC)
                if not (nb <= now < na):
                    raise vr.Fail(f"{cert_name} certificate is not currently valid")
            if ark.issuer != ark.subject or ask.issuer != ark.subject or vcek.issuer != ask.subject:
                raise vr.Fail("AMD certificate issuer names do not form ARK -> ASK -> VCEK")
            boot_prod = vr.product(boot_rep, None)
            vr.verify_amd(
                boot_report,
                boot_rep,
                boot_prod,
                "",
                list(self.ark_sha256),
                certs=target_cert_chain,
                require_vmpl0=True,
            )
        except vr.Fail as exc:
            raise SnapshotResealRefused(422, "snapshot_reseal_amd_chain_invalid", str(exc)) from None

        if self.min_tcb:
            try:
                vr.check_tcb_floor(boot_report, boot_rep, self.min_tcb)
            except vr.Fail as exc:
                raise SnapshotResealRefused(422, "snapshot_reseal_policy_refused", str(exc)) from None

        # 5. Target fresh SNP report verification (live nonce + same launch REPORT_ID).
        try:
            fresh_report = base64.b64decode(target_fresh_report_b64, validate=True)
            fresh_rep = vr.parse_report(fresh_report)
        except (ValueError, vr.Fail) as exc:
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_freshness_invalid",
                f"target fresh SNP report invalid: {exc}",
            ) from None

        expected_rd = snapshot_reseal_report_data(self.ledger.hotel, target_hotel, snapshot_id, bsha, nonce)
        if fresh_rep["report_data"] != expected_rd:
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_freshness_invalid",
                "target fresh report REPORT_DATA does not match challenge",
            )
        try:
            vr.check_vmpl_and_version(fresh_report, fresh_rep, "target fresh report")
        except vr.Fail as exc:
            raise SnapshotResealRefused(422, "snapshot_reseal_policy_refused", str(exc)) from None
        fresh_policy_prob = vr.sealed_policy_problem(fresh_rep["policy"], "")
        if fresh_policy_prob is not None:
            raise SnapshotResealRefused(422, "snapshot_reseal_policy_refused", fresh_policy_prob)

        boot_report_id = boot_report[0x140:0x160]
        fresh_report_id = fresh_report[0x140:0x160]
        if boot_report_id == bytes(32) or fresh_report_id != boot_report_id:
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_freshness_invalid",
                "target fresh report REPORT_ID is zero or does not match boot report",
            )
        if (
            fresh_rep["measurement"] != boot_rep["measurement"]
            or fresh_rep["chip_id"] != boot_rep["chip_id"]
            or fresh_rep["policy"] != boot_rep["policy"]
            or fresh_report[0x1F0:0x1F8] != boot_report[0x1F0:0x1F8]
            or fresh_rep["host_data"] != boot_rep["host_data"]
        ):
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_freshness_invalid",
                "target fresh report launch fields differ from boot report",
            )

        try:
            fresh_prod = vr.product(fresh_rep, None)
            vr.verify_amd(
                fresh_report,
                fresh_rep,
                fresh_prod,
                "",
                list(self.ark_sha256),
                certs=target_cert_chain,
                require_vmpl0=True,
            )
        except vr.Fail as exc:
            raise SnapshotResealRefused(422, "snapshot_reseal_amd_chain_invalid", str(exc)) from None

        if self.min_tcb:
            try:
                vr.check_tcb_floor(fresh_report, fresh_rep, self.min_tcb)
            except vr.Fail as exc:
                raise SnapshotResealRefused(422, "snapshot_reseal_policy_refused", str(exc)) from None

        # 6. X25519 public key validation from target's attested binding.
        sr = binding.get("snapshot_reseal")
        if (
            not isinstance(sr, dict)
            or sr.get("algorithm") != SNAPSHOT_RESEAL_SCHEMA
            or not _usable_x25519_public(sr.get("x25519_public_b64"))
        ):
            raise SnapshotResealRefused(
                422,
                "snapshot_reseal_attestation_invalid",
                "target binding does not carry a valid snapshot_reseal X25519 public key",
            )
        return target_hotel, bsha, sr["x25519_public_b64"], int(listed["release"])



def snapshot_delete_id(path: str) -> str | None:
    """The snapshot id a DELETE /v1/snapshots/{id} names, percent-decoded as the room API reads it."""
    m = SNAPSHOT_DELETE_PATH.match(path)
    return unquote(m["id"]) if m else None


def snapshot_record(out: bytes, room: str) -> dict | None:
    """The snapshot a machine's 2xx answer names, or None unless the result is complete and well formed.

    Read from result: snapshot_id, size_bytes, committed_image_id, work_archive_sha256, and source_sandbox_id
    when present (it must equal *room*, the room in the request path). A snapshot with no committed image is
    never signed. The content hash is computed here from the two parts, never copied from the machine.
    """
    try:
        doc = json.loads(out)
    except (ValueError, RecursionError):
        return None
    result = doc.get("result") if isinstance(doc, dict) else None
    if not isinstance(result, dict):
        return None
    snap_id, size = result.get("snapshot_id"), result.get("size_bytes")
    image_id, archive = result.get("committed_image_id"), result.get("work_archive_sha256")
    if not (isinstance(snap_id, str) and SNAPSHOT_ID_RE.fullmatch(snap_id)):
        return None
    if not (isinstance(image_id, str) and SNAPSHOT_IMAGE_ID_RE.fullmatch(image_id)):
        return None
    if not (isinstance(archive, str) and SNAPSHOT_SHA256_RE.fullmatch(archive)):
        return None
    if type(size) is not int or size < 0:
        return None
    if "source_sandbox_id" in result and result["source_sandbox_id"] != room:
        return None
    content = sha(canonical({"schema": SNAPSHOT_CONTENT_SCHEMA, "image_id": image_id, "work_archive_sha256": archive}))
    return {"snapshot_id": snap_id, "snapshot_image_id": image_id, "snapshot_work_archive_sha256": archive,
            "snapshot_size_bytes": size, "snapshot_content_sha256": content, "source": room}


def verify_imported_snapshot_source(
    source_receipt: object,
    source_binding: object,
    *,
    snapshot_id: str,
    image_id: str,
    archive_sha256: str,
    content_sha256: str,
) -> dict | None:
    """Verify the source snapshot receipt embedded in an imported snapshot's manifest against its binding.

    Checks binding sha256, receipt sha256, Ed25519 signature under the binding's receipt_key_ed25519_b64,
    2xx snapshot/snapshot_import action, and exact match of snapshot_id, image_id, work archive sha256
    and content sha256. Returns source metadata on pass, else None (fail closed).
    """
    if not isinstance(source_receipt, dict) or not isinstance(source_binding, dict):
        return None
    pub_b64 = source_binding.get("receipt_key_ed25519_b64")
    if not isinstance(pub_b64, str) or not pub_b64:
        return None
    try:
        pub_raw = base64.b64decode(pub_b64, validate=True)
        if len(pub_raw) != 32:
            return None
        pub = Ed25519PublicKey.from_public_bytes(pub_raw)
        source_binding_sha = sha(canonical(source_binding))
    except (ValueError, TypeError):
        return None
    st = source_receipt.get("statement")
    rc_sha = source_receipt.get("receipt_sha256")
    sig_b64 = source_receipt.get("signature_b64")
    if not isinstance(st, dict) or not isinstance(rc_sha, str) or not isinstance(sig_b64, str):
        return None
    if not SNAPSHOT_SHA256_RE.fullmatch(rc_sha):
        return None
    try:
        st_bytes = canonical(st)
        if sha(st_bytes) != rc_sha:
            return None
        sig = base64.b64decode(sig_b64, validate=True)
        if len(sig) != 64:
            return None
        pub.verify(sig, st_bytes)
    except Exception:  # noqa: BLE001 invalid signature, bad base64 or non-canonical types
        return None
    if st.get("binding_sha256") != source_binding_sha:
        return None
    src_action = st.get("action")
    src_status = st.get("status")
    if src_action not in ("snapshot", "snapshot_import") or type(src_status) is not int or not 200 <= src_status < 300:
        return None
    if (
        st.get("snapshot_id") != snapshot_id
        or st.get("snapshot_image_id") != image_id
        or st.get("snapshot_work_archive_sha256") != archive_sha256
        or st.get("snapshot_content_sha256") != content_sha256
    ):
        return None
    src_room = st.get("sandbox_id") if src_action == "snapshot" else st.get("snapshot_source_sandbox_id")
    if not isinstance(src_room, str) or not src_room:
        return None
    return {
        "snapshot_source_sandbox_id": src_room,
        "source_receipt_sha256": rc_sha,
        "source_binding_sha256": source_binding_sha,
    }


def snapshot_import_record(out: bytes) -> dict | None:
    """Verified snapshot_import record from the machine's 2xx POST /v1/snapshots/import answer, or None."""
    try:
        doc = json.loads(out)
    except (ValueError, RecursionError):
        return None
    if not isinstance(doc, dict):
        return None
    snap_id, size = doc.get("snapshot_id"), doc.get("size_bytes")
    image_id, archive = doc.get("committed_image_id"), doc.get("work_archive_sha256")
    if not (isinstance(snap_id, str) and SNAPSHOT_ID_RE.fullmatch(snap_id)):
        return None
    if not (isinstance(image_id, str) and SNAPSHOT_IMAGE_ID_RE.fullmatch(image_id)):
        return None
    if not (isinstance(archive, str) and SNAPSHOT_SHA256_RE.fullmatch(archive)):
        return None
    if type(size) is not int or size < 0:
        return None
    content = sha(canonical({"schema": SNAPSHOT_CONTENT_SCHEMA, "image_id": image_id, "work_archive_sha256": archive}))
    verified = verify_imported_snapshot_source(
        doc.get("source_snapshot_receipt"),
        doc.get("source_binding"),
        snapshot_id=snap_id,
        image_id=image_id,
        archive_sha256=archive,
        content_sha256=content,
    )
    if verified is None:
        return None
    return {
        "snapshot_id": snap_id,
        "snapshot_image_id": image_id,
        "snapshot_work_archive_sha256": archive,
        "snapshot_size_bytes": size,
        "snapshot_content_sha256": content,
        **verified,
    }
CLAIM_ROUTE = re.compile("^" + ROOM + r"/claim$")
DENY_ALL = {"mode": "deny_all", "allow": []}  # the network a pool room is made with, in the form the broker sends
POOL_CREATE_KEYS = frozenset({"image", "resources", "network", "labels", "ttl_seconds"})
# Spec 2a (AB#894): a pool create may also carry start, only as "image": the image's allowlisted start
# command, which the API runs and waits on (its ready probe) before it answers. Receipt 1 names it.
POOL_CREATE_OPTIONAL_KEYS = frozenset({"start"})
# A claim is let in only this long before the room's own limit, so the API's clean-up of a room past its
# limit (which acts a while after it) cannot reach a claimed room. The lifetime call waits at most CLAIM_WAIT.
POOL_CLAIM_MARGIN_SECONDS = 300
CLAIM_WAIT_SECONDS = 10
CLAIM_LIFETIME_MAX = 172800
EXPIRES_MAX_SECONDS = 48 * 3600 + 60
# A bulk delete that arrives while a claim is in flight waits for it. A claim ends within its lifetime call, which
# waits at most CLAIM_WAIT_SECONDS (the upstream timeout in handle_claim), plus a margin for signing it and storing
# its answer. The wait checks every BULK_POLL_SECONDS whether the caller is still there.
BULK_CLAIM_WAIT_SECONDS = CLAIM_WAIT_SECONDS + 5
BULK_POLL_SECONDS = 0.2
# The front forwards a bulk delete and waits for its answer for at most this long, in total (monotonic clock). After
# that the caller gets 502 hotel_api_no_answer and the bulk delete counts as uncertain: the machine keeps running it.
BULK_FORWARD_SECONDS = 300
# TTL reaper (AB#385, Server.reap_due). The room API removes a room on its own from expires_at plus 300 s
# (cathedral/sandbox_api.py GC_GRACE_SECONDS). The front deletes it, signed, this long after expires_at:
# a heartbeat that comes just late still saves the room, and the front is well ahead of the API.
REAP_SECONDS = 15
REAP_AFTER_SECONDS = 30
REAP_AFTER_MAX_SECONDS = 240
REAP_NO_ANSWER = b'{"error":{"code":"hotel_api_no_answer","message":"the API did not answer; the delete may have run"}}'


def bulk_outcome_is_certain(status: int) -> bool:
    """Whether a bulk delete's answer says what it did.

    Certain: a 2xx (it ran to its end) or a 4xx (the machine sends one only before it acts: authentication, the
    label filter; once it starts removing rooms it raises no 4xx). Uncertain: any 5xx, no answer, a broken or
    unreadable answer, and the front's own deadline, all of which reach here as 5xx or 502. The machine keeps
    running a bulk delete the front stopped waiting for, and it picks its targets once, when it starts.
    """
    return 200 <= status < 300 or 400 <= status < 500


TIMER = threading.Timer  # the deadline timer; a test can replace it to show the deadline holds without it


def run_within(conn: http.client.HTTPConnection, seconds: float, call):
    """Run call() on *conn*, which must not be connected yet, and give up when *seconds* have passed in all.

    A socket timeout counts each read on its own, so a slow trickle of bytes never trips it. This bounds the
    whole call on a monotonic clock. The timer sets an expired flag and cuts the connection's socket, and that
    socket is kept here, because an answer with Connection: close detaches it from *conn* while its body is
    still being read. Expiry is never decided by what was parsed (a cut during the headers can read as a
    complete short answer), and not by the timer thread alone either: after call() the flag is checked first,
    then the monotonic clock itself, so an answer that arrives late is expired even if the timer thread was
    delayed. An expired call raises TimeoutError (an OSError), as a lost answer does. The connect and every read
    get the time that is left as their timeout, so neither outlives the deadline.
    """
    deadline_at = time.monotonic() + seconds
    expired = threading.Event()
    sockets: list = []

    def cut() -> None:
        expired.set()
        for sock in list(sockets):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    timer = TIMER(seconds, cut)
    timer.daemon = True
    timer.start()
    try:
        conn.timeout = max(0.001, min(conn.timeout or seconds, deadline_at - time.monotonic()))
        conn.connect()
        sockets.append(conn.sock)
        if expired.is_set():
            raise TimeoutError("the deadline passed before the request was sent")
        result = call()
    finally:
        timer.cancel()
    if expired.is_set() or time.monotonic() > deadline_at:
        raise TimeoutError("the answer came after the deadline")
    return result


# What an unclaimed pool room lets through unsigned: reads of the room's record.
RECORD_READS = [
    ("GET", re.compile("^" + ROOM + r"$")),
    ("POST", re.compile("^" + ROOM + r"/wait$")),
]
ROOM_PATH = re.compile(r"^/v1/sandboxes/(?P<id>[^/]+)(?:/|$)")
# What a serial room lets through unsigned: requests that read the room and change nothing. A route on no
# list here is refused, so a route added later is closed until it is listed. A terminal's output is not a
# read: reading it clears its buffer.
READS = [  # (method, path pattern)
    ("GET", re.compile("^" + ROOM + r"$")),
    ("POST", re.compile("^" + ROOM + r"/wait$")),
    ("GET", re.compile("^" + ROOM + r"/logs$")),
    ("GET", re.compile("^" + ROOM + r"/stat$")),
    ("GET", re.compile("^" + ROOM + r"/tar$")),
    ("GET", re.compile("^" + ROOM + r"/desktop$")),
    ("GET", re.compile("^" + ROOM + r"/terminals$")),
    ("GET", re.compile("^" + ROOM + r"/processes/[^/]+/logs$")),
    ("GET", re.compile("^" + ROOM + r"/sealed-secrets$")),
    ("GET", re.compile("^" + ROOM + r"/sealed-env$")),
    ("GET", re.compile("^" + ROOM + r"/entries$")),
]
# Room ids the front forwarded a non-read request for while it held no create receipt for them and a create
# was in flight (see Ledger.touched). Past this many, no create is flagged until the creates end.
TOUCHED_CAP = 4096
HEX64 = re.compile(r"[0-9a-fA-F]{128}")


def binding_shaped(report_data: bytes) -> bool:
    """True for sha256(something) || 32 zero bytes: the shape of the boot binding report.

    Every verifier accepts a binding when REPORT_DATA = sha256(canonical(binding)) || 32 zero
    bytes. If /room/attest signed caller bytes of that shape, its caller (the hotel bearer: our
    broker and API, and customers through POST /v1/hotels/{hotel}/attest) could get a fresh
    AMD-signed report over a binding this guest never made, naming keys the caller holds, and
    clients would seal to them (AB#392). So that shape comes only from the boot binding.
    """
    return len(report_data) == 64 and report_data[32:] == bytes(32)


# gt-challenge-sealed-sandbox receipt.py CLAIMS_DOMAIN. An Escape receipt v1.1 (binding
# rd-claims-v1) puts sha256(ESCAPE_CLAIMS_DOMAIN || canonical(claims)) || 32 zero bytes in
# REPORT_DATA, the same shape as the boot binding, and the API asks this route for it.
ESCAPE_CLAIMS_DOMAIN = b"cathedral-challenge-receipt-v1/claims\0"
ESCAPE_CLAIMS_MAX = 12 * 1024


def escape_claims_bind(report_data: bytes, claims: bytes | None) -> bool:
    """True when the caller showed the head is sha256(ESCAPE_CLAIMS_DOMAIN || claims).

    That head cannot also be sha256(canonical(binding)): canonical JSON of a binding starts with
    "{", this preimage starts with the domain, so equal heads would be a SHA-256 collision. A
    report over it vouches for those Escape claims only, never for a binding (AB#392)."""
    return (
        claims is not None
        and 0 < len(claims) <= ESCAPE_CLAIMS_MAX
        and len(report_data) == 64
        and hashlib.sha256(ESCAPE_CLAIMS_DOMAIN + claims).digest() == report_data[:32]
    )
HOP = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-authorization",
       "proxy-authenticate", "content-length", "host", "x-room-exec-handle", "x-escape-fresh",
       "x-escape-expected-launch"}

# Exec result memory (AB#756). The broker's background exec path sends its own exec handle in
# EXEC_HANDLE_HEADER; for those execs only, the front keeps the answer it signed, so a broker that
# restarted while the command ran reads it back with GET .../exec/result?handle= and drops it with
# DELETE once saved. Plain execs without the header are not kept. The header never reaches the API.
EXEC_HANDLE_HEADER = "X-Room-Exec-Handle"
EXEC_STATE_HEADER = "X-Room-Exec-State"
EXEC_HANDLE = re.compile(r"[0-9a-f]{32}")
EXEC_RESULT_ROUTE = re.compile("^" + ROOM + r"/exec/result$")
# Terminal WebSocket through the front (AB#385). The front strips Upgrade from what it forwards, so before this a
# terminal socket never reached the room API through it. Now the front opens the same handshake to the API itself,
# signs terminal_session_open on the API's answer (the 101 carries X-Room-Receipt), passes raw bytes both ways
# and signs terminal_session_close at the end with the byte count and sha256 of each direction, counted as the
# front wrote them to the other side's socket.
TERMINAL_WS_ROUTE = re.compile("^" + ROOM + r"/terminals/(?P<tid>[^/]+)/ws$")
PORT_WS_ROUTE = re.compile("^" + ROOM + r"/ports/(?P<port>[0-9]+)/ws$")
WS_FORWARD_HEADERS = ("Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Protocol",
                      "X-Cathedral-Access-Ticket")
PORT_WS_FORWARD_HEADERS = WS_FORWARD_HEADERS + ("X-Guest-Target",)
WS_SWITCH_HEADERS = ("Sec-WebSocket-Accept", "Sec-WebSocket-Protocol")
# The hotel PTY socket closes after 600 s with nothing from the caller (PTY_WS_IDLE_SECONDS in
# cathedral/sandbox_server.py, AB#405). The front is the backstop: 30 s later, so the hotel's own 1000 "idle"
# close frame reaches the caller first. Frame size is the hotel's limit too: frames pass unread, and the hotel
# closes 1009 terminal_input_too_large on an input frame over 64 KiB.
HOTEL_PTY_IDLE_SECONDS = 600
WS_IDLE_SECONDS = HOTEL_PTY_IDLE_SECONDS + 30
WS_HEAD_MAX = 64 << 10
WS_REFUSAL_MAX = 1 << 20
WS_NO_ANSWER = b'{"error":{"code":"hotel_api_no_answer","message":"the API did not answer the terminal handshake"}}'
EXEC_RESULT_KEEP_SECONDS = 3600  # a finished answer nobody dropped ages out after this
EXEC_RESULT_MAX = 256  # answers kept, running and finished
EXEC_RESULT_MAX_BYTES = 64 << 20  # body bytes of finished answers kept
EXEC_RESULT_MAX_WAIT = 25  # seconds one read may wait for a running exec
# What a kept exec ends with when the front failed between the API call and the store.
EXEC_RESULT_FRONT_FAILED = b'{"error":{"code":"hotel_api_no_answer","message":"the front failed before it kept the answer; the request may have run"}}'


class _ExecEntry:
    __slots__ = ("body", "ctype", "done_at", "event", "headers", "life", "status")

    def __init__(self, life: str | None = None):
        self.life = life  # the life of the room that ran it: only that life is served it
        self.event = threading.Event()
        self.done_at: float | None = None
        self.status = 0
        self.headers: dict = {}
        self.body = b""
        self.ctype = "application/json"


class ExecResults:
    """The answers of kept execs, by (room, handle). Bounded by count, bytes and age.

    A running entry is never evicted or replaced: a second exec with a running entry's handle is
    refused, and with the table full of running entries a new exec runs untracked.
    """

    def __init__(self, keep: float = EXEC_RESULT_KEEP_SECONDS, max_entries: int = EXEC_RESULT_MAX,
                 max_bytes: int = EXEC_RESULT_MAX_BYTES):
        self.keep, self.max_entries, self.max_bytes = keep, max_entries, max_bytes
        self.lock = threading.Lock()
        self.entries: dict[tuple[str, str], _ExecEntry] = {}
        self.bytes = 0

    def _drop(self, key) -> None:
        e = self.entries.pop(key, None)
        if e is not None and e.done_at is not None:
            self.bytes -= len(e.body)

    def _prune(self, now: float) -> None:
        for key, e in list(self.entries.items()):
            if e.done_at is not None and now - e.done_at > self.keep:
                self._drop(key)

    def _oldest_done(self, but=None):
        done = [(e.done_at, k) for k, e in self.entries.items() if e.done_at is not None and k != but]
        return min(done)[1] if done else None

    @staticmethod
    def _mine(e: _ExecEntry, room: str, life_of) -> bool:
        """The entry belongs to the room's current life. Asked under self.lock (lock order: this store, then the
        ledger, as for the sealed stores). Without life_of every entry counts."""
        return life_of is None or e.life == life_of(room)

    def begin(self, room: str, handle: str, life: str | None = None) -> str:
        """'tracked', 'busy' (a running exec holds this handle) or 'full' (run it untracked)."""
        key = (room, handle)
        with self.lock:
            self._prune(time.monotonic())
            e = self.entries.get(key)
            if e is not None and e.done_at is None:
                return "busy"
            self._drop(key)
            while len(self.entries) >= self.max_entries:
                old = self._oldest_done()
                if old is None:
                    return "full"
                self._drop(old)
            self.entries[key] = _ExecEntry(life)
            return "tracked"

    def finish(self, room: str, handle: str, status: int, headers: dict, body: bytes, ctype: str) -> None:
        key = (room, handle)
        with self.lock:
            e = self.entries.get(key)
            if e is None or e.done_at is not None:
                return
            if len(body) > self.max_bytes:
                # Too large to keep: forgotten, so a re-attach reads exec_unknown, not a cut answer.
                self.entries.pop(key, None)
                e.event.set()
                return
            e.status, e.headers, e.body, e.ctype = status, dict(headers), body, ctype
            e.done_at = time.monotonic()
            self.bytes += len(body)
            while self.bytes > self.max_bytes:
                old = self._oldest_done(but=key)
                if old is None:
                    break
                self._drop(old)
            e.event.set()

    def get(self, room: str, handle: str, wait: float, life_of=None) -> _ExecEntry | None:
        key = (room, handle)
        with self.lock:
            self._prune(time.monotonic())
            e = self.entries.get(key)
            if e is not None and not self._mine(e, room, life_of):
                e = None  # an earlier life's, or the room has ended: never served
        if e is None:
            return None
        if e.done_at is None and wait > 0:
            e.event.wait(wait)
        with self.lock:
            return e if self.entries.get(key) is e and self._mine(e, room, life_of) else None

    def drop(self, room: str, handle: str, life_of=None) -> str:
        """'dropped', 'running' (never dropped) or 'unknown'."""
        key = (room, handle)
        with self.lock:
            e = self.entries.get(key)
            if e is None or not self._mine(e, room, life_of):
                return "unknown"
            if e.done_at is None:
                return "running"
            self._drop(key)
            return "dropped"

    def forget_room(self, room: str, life_of=None) -> None:
        """An ended room's finished answers go; a running one is stored when it ends and ages out.

        With life_of, the answers of a live life of the room (made again since the delete or
        room_end was signed) stay: only the others go."""
        with self.lock:
            live = life_of(room) if life_of is not None else None
            for key in [k for k, e in self.entries.items()
                        if k[0] == room and e.done_at is not None and (live is None or e.life != live)]:
                self._drop(key)


def retire_room(ledger: "Ledger", room: str, exec_results: "ExecResults | None" = None) -> None:
    """Drop what the front keeps for a room whose incarnation a signed delete or room_end ended.

    A room made again since (it has a live incarnation) keeps its own: each store asks under its lock, store first and
    the ledger second (the exec results included).

    A window remains: a create signed after a store's check and before that store's cleanup finishes. It can
    only affect the front's own bookkeeping, and the files a store removes, for a room the API has deleted or
    is deleting (a deleting container can still be running), because a create that returns an existing id
    returns the room the API recorded earlier. A delete answered with a non-2xx status schedules no retire:
    the room keeps its incarnation until a later delete or room_end ends it."""
    if ledger.secrets is not None:
        ledger.secrets.retire(room, ledger.room_incarnation)
    if ledger.sealed_exec is not None:
        ledger.sealed_exec.retire(room, ledger.room_incarnation)
    if ledger.sealed_env is not None:
        ledger.sealed_env.retire(room, ledger.room_incarnation)
    if getattr(ledger, "sealed_only", None) is not None and ledger.room_incarnation(room) is None:
        ledger.sealed_only.forget(room)
    if exec_results is not None:
        exec_results.forget_room(room, ledger.room_life)
    if ledger.ingress is not None and ledger.ingress.serving is not None:
        ledger.ingress.serving.forget_room(room)  # its Preview URLs answer 404 from here on
    if ledger.room_reports is not None:
        ledger.room_reports.retire(room, ledger.room_incarnation)  # its report socket and connections go


def room_of(path: str) -> str | None:
    """The room id a request path names, or None for a path with no room.

    *path* must be the API's path form (``urlparse(...).path``), which drops a
    ``;params`` suffix. ``urlsplit`` keeps that suffix in the path and would
    make ``sbx_1;alias`` look like another room (AB#384).
    """
    m = ROOM_PATH.match(path)
    return m["id"] if m else None


def route_kind(method: str, path: str) -> str:
    """How the gate sees a request that names a room.

    delete, claim, signed (a row of SIGNED not in SERIAL_CLOSED), record_read (the reads an unclaimed pool room allows), read, or
    other (anything on no list).
    """
    if method == "DELETE" and re.match("^" + ROOM + "$", path):
        return "delete"
    if method == "POST" and CLAIM_ROUTE.match(path):
        return "claim"
    action = next((a for meth, pat, a in SIGNED if meth == method and pat.match(path)), None)
    if action is not None:
        return "other" if action in SERIAL_CLOSED else "signed"
    if any(meth == method and pat.match(path) for meth, pat in RECORD_READS):
        return "record_read"
    if any(meth == method and pat.match(path) for meth, pat in READS):
        return "read"
    return "other"


def api_request_path(raw_target: str) -> tuple[str, str]:
    """Path and query as the room API sees them (urlparse drops ``;params``).

    Returns ``(path, forward)`` where *forward* is path plus ``?query`` when
    present — the spelling passed to the upstream API.
    """
    parsed = urlparse(raw_target)
    path = parsed.path
    forward = path + (f"?{parsed.query}" if parsed.query else "")
    return path, forward


def iso_epoch(value) -> float | None:
    """The epoch of an ISO time with an offset (the API's expires_at), or None."""
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.datetime.fromisoformat(value)
    except ValueError:
        return None
    if moment.tzinfo is None or moment.utcoffset() is None:
        return None
    return moment.timestamp()


def parse_expires_at(value, now: float) -> float | None:
    """The epoch of the API's expires_at (an ISO time with an offset), or None unless it lies in (now, now + 48 h + 60 s]."""
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.datetime.fromisoformat(value)
    except ValueError:
        return None
    if moment.tzinfo is None or moment.utcoffset() is None:
        return None
    epoch = moment.timestamp()
    return epoch if now < epoch <= now + EXPIRES_MAX_SECONDS else None


# The port WebSocket over the guest-TLS line (miner hotels) is passed by ONE thread that owns both sockets.
# Why not the two-thread pump the plain line uses: an ssl.SSLSocket keeps one SSL object for reads and writes,
# and it is not safe for one thread to recv() while another send()s on it (a TLS read can need a write, a write
# can need a read, and both touch the same record state). Why not select() on blocking sockets: select() sees the
# kernel socket, but the SSL layer may already hold decrypted bytes it read ahead, so a silent peer would strand
# them until more bytes arrive. So: non-blocking sockets, select(), pending() drained before every wait,
# SSLWantRead / SSLWantWrite honoured, and a bounded buffer each way (a full buffer stops reading the other side,
# which is the back pressure).
PORT_WS_TLS_BUF_MAX = 256 << 10
PORT_WS_TLS_CHUNK = 64 << 10
# After one side ends, the bytes already read for the other side get this long to go out before both close.
PORT_WS_TLS_FLUSH_SECONDS = 2.0
# Backstop for a port socket's whole life, busy or not. The hotel API ends it at 2 hours itself
# (PORT_WS_MAX_SESSION_SECONDS in cathedral/guest_port_ws.py); the front is 30 s later so the API's close comes first.
PORT_WS_FRONT_MAX_SESSION_SECONDS = 2 * 60 * 60 + 30


def pump_tls_ws(client: socket.socket, room: socket.socket, *, from_client: bytes = b"", from_room: bytes = b"",
                sent=None, idle_seconds: float = WS_IDLE_SECONDS,
                max_session_seconds: float = PORT_WS_FRONT_MAX_SESSION_SECONDS) -> str:
    """Pass raw bytes between a client socket (TLS or plain) and the room socket from ONE thread.

    *from_client* are bytes already read from the client (past the handshake), *from_room* bytes already read from
    the room. *sent(side, data)* is called as bytes go out: side "client" for bytes written to the room (they came
    from the client), side "room" for bytes written to the client. Returns why it ended: "client_closed",
    "room_closed", "idle" or "session_bound". Both sockets are shut down on return.
    """
    ssl_client = isinstance(client, ssl.SSLSocket)
    client.setblocking(False)
    room.setblocking(False)
    to_room = bytearray(from_client)
    to_client = bytearray(from_room)
    started = last_moved = time.monotonic()
    reason = None
    ended_at = None  # when one side ended: the other direction's buffer gets a short time to flush
    client_wants = {"read": False, "write": False}  # an SSL call is waiting on this socket direction
    # epoll/poll, never select(): select() raises ValueError for any descriptor number of 1024 or more, and a
    # busy front (every room stream and exec holds descriptors) is well past that. Registered masks are kept
    # in step with what each loop round wants.
    sel = selectors.DefaultSelector()
    registered: dict[int, int] = {}

    def watch(sock, mask: int) -> None:
        fd = sock.fileno()
        if registered.get(fd) == mask:
            return
        if fd in registered:
            sel.unregister(sock)
            del registered[fd]
        if mask:
            sel.register(sock, mask)
            registered[fd] = mask

    def stop(why: str) -> None:
        nonlocal reason, ended_at
        if reason is None:
            reason = why
            ended_at = time.monotonic()

    def read_some(sock, buf, why_ended: str) -> bool:
        """Read what is ready into buf. True when bytes moved."""
        moved = False
        while len(buf) < PORT_WS_TLS_BUF_MAX:
            try:
                data = sock.recv(PORT_WS_TLS_CHUNK)
            except (BlockingIOError, InterruptedError):
                break
            except ssl.SSLWantReadError:
                if sock is client:
                    client_wants["read"] = True
                break
            except ssl.SSLWantWriteError:
                if sock is client:
                    client_wants["write"] = True
                break
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                stop(why_ended)
                break
            except (OSError, ValueError):
                stop(why_ended)
                break
            if not data:
                stop(why_ended)
                break
            buf += data
            moved = True
            if ssl_client and sock is client and client.pending() == 0:
                break
        return moved

    def write_some(sock, buf, side: str) -> bool:
        moved = False
        while buf:
            chunk = bytes(buf[:PORT_WS_TLS_CHUNK])
            try:
                n = sock.send(chunk)
            except (BlockingIOError, InterruptedError):
                break
            except ssl.SSLWantWriteError:
                if sock is client:
                    client_wants["write"] = True
                break
            except ssl.SSLWantReadError:
                if sock is client:
                    client_wants["read"] = True
                break
            except (OSError, ValueError):
                # A hard send error (reset, broken pipe): this socket takes nothing more. Drop what was queued
                # for it, or select() keeps reporting it writable and the flush wait becomes a busy loop.
                stop("client_closed" if sock is client else "room_closed")
                buf.clear()
                break
            if n <= 0:
                break
            del buf[:n]
            moved = True
            if sent is not None:
                sent(side, chunk[:n])
        return moved

    try:
        while True:
            now = time.monotonic()
            if reason is None:
                if now - started >= max_session_seconds:
                    stop("session_bound")
                elif now - last_moved >= idle_seconds:
                    stop("idle")
            if reason is not None:
                # Let what was already read for the surviving side go out, briefly, then close both.
                done = (not to_room and not to_client) or now - ended_at >= PORT_WS_TLS_FLUSH_SECONDS
                if reason in ("idle", "session_bound"):
                    done = True
                if done:
                    break
            client_wants["read"] = client_wants["write"] = False
            moved = False
            if reason is None:
                # SSL read-ahead first: pending() bytes never show up in select().
                moved |= read_some(client, to_room, "client_closed")
                moved |= read_some(room, to_client, "room_closed")
            moved |= write_some(room, to_room, "client")
            moved |= write_some(client, to_client, "room")
            if moved:
                last_moved = time.monotonic()
                continue  # more may be ready: go round before waiting
            if ssl_client and client.pending() and reason is None and len(to_room) < PORT_WS_TLS_BUF_MAX:
                continue
            want_client = want_room = 0
            if reason is None:
                if len(to_room) < PORT_WS_TLS_BUF_MAX:
                    want_client |= selectors.EVENT_READ
                if len(to_client) < PORT_WS_TLS_BUF_MAX:
                    want_room |= selectors.EVENT_READ
            if client_wants["read"]:
                want_client |= selectors.EVENT_READ
            if to_room:
                want_room |= selectors.EVENT_WRITE
            if to_client or client_wants["write"]:
                want_client |= selectors.EVENT_WRITE
            limits = [max_session_seconds - (now - started), idle_seconds - (now - last_moved), 1.0]
            if ended_at is not None:
                limits.append(PORT_WS_TLS_FLUSH_SECONDS - (now - ended_at))
            try:
                watch(client, want_client)
                watch(room, want_room)
                sel.select(max(min(limits), 0.01))
            except (OSError, ValueError):
                stop("client_closed")
    finally:
        sel.close()
        for sock in (room, client):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except (OSError, ValueError):
                pass
    return reason or "room_closed"


def wants_websocket(headers) -> bool:
    """Whether a request asks for a WebSocket: Upgrade: websocket and an upgrade token in Connection."""
    if (headers.get("Upgrade") or "").strip().lower() != "websocket":
        return False
    return any(tok.strip().lower() == "upgrade" for v in headers.get_all("Connection", []) for tok in v.split(","))


def read_ws_answer(sock: socket.socket) -> tuple[int, dict, bytes]:
    """The API's answer to a WebSocket handshake: (status, lower-case headers, rest).

    *rest* is what came after the head: for a 101, the first bytes of the socket (the API may send output at
    once); otherwise the body, bounded. Raises ValueError for an answer that is not HTTP.
    """
    buf = b""
    while b"\r\n\r\n" not in buf:
        if len(buf) > WS_HEAD_MAX:
            raise ValueError("handshake answer head too large")
        chunk = sock.recv(65536)
        if not chunk:
            raise ValueError("no handshake answer")
        buf += chunk
    raw, rest = buf.split(b"\r\n\r\n", 1)
    status_line, *header_lines = raw.decode("latin-1").split("\r\n")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or not parts[1].isdigit():
        raise ValueError("not an HTTP answer")
    head = {}
    for line in header_lines:
        name, sep, value = line.partition(":")
        if sep:
            head[name.strip().lower()] = value.strip()
    status = int(parts[1])
    if status != 101:
        want = min(int(head.get("content-length", "0") or 0), WS_REFUSAL_MAX)
        while len(rest) < want:
            chunk = sock.recv(65536)
            if not chunk:
                break
            rest += chunk
        rest = rest[:want]
    return status, head, rest

class Turn:
    """One authorized request between Ledger.enter and Ledger.leave."""

    __slots__ = ("room", "token", "receipts_before", "serial", "nonread", "claim", "called", "lost")

    def __init__(self, room: str, token: bool, receipts_before: int, serial: bool = False,
                 nonread: bool = False, claim: bool = False) -> None:
        self.room, self.token, self.receipts_before, self.serial = room, token, receipts_before, serial
        self.nonread = nonread  # not a read: it may change the room
        self.claim = claim
        self.called = False  # a request went to the API
        self.lost = False  # the API gave no answer


class Upstreams(threading.local):
    def conn(self, port: int) -> http.client.HTTPConnection:
        conns = self.__dict__.setdefault("conns", {})
        if port not in conns:
            conns[port] = http.client.HTTPConnection("127.0.0.1", port, timeout=1800)
        return conns[port]

    def drop(self, port: int) -> None:
        c = self.__dict__.get("conns", {}).pop(port, None)
        if c:
            c.close()


def max_body_bytes() -> int:
    """ROOM_RECEIPTS_MAX_BODY_BYTES: the largest body a caller with the key may send; 0 takes any length."""
    raw = (os.environ.get("ROOM_RECEIPTS_MAX_BODY_BYTES") or "").strip()
    if not raw:
        return BODY_MAX_BYTES_DEFAULT
    try:
        cap = int(raw)
    except ValueError:
        raise SystemExit("ROOM_RECEIPTS_MAX_BODY_BYTES must be a whole number (0 takes any length)")
    if cap < 0:
        raise SystemExit("ROOM_RECEIPTS_MAX_BODY_BYTES must be 0 or more")
    return cap


def _seconds_setting(name: str, public_default: int, public: bool) -> float | None:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return float(public_default) if public else None
    try:
        seconds = float(raw)
    except ValueError:
        raise SystemExit(f"{name} must be a number of seconds (0 turns it off)")
    if not seconds >= 0 or seconds == float("inf"):
        raise SystemExit(f"{name} must be 0 or more")
    return seconds or None


def read_seconds(public: bool) -> float | None:
    """ROOM_RECEIPTS_READ_SECONDS: the bound on each wait for a caller's bytes, or None for no bound."""
    return _seconds_setting("ROOM_RECEIPTS_READ_SECONDS", READ_SECONDS_PUBLIC, public)


def header_seconds(public: bool) -> float | None:
    """ROOM_RECEIPTS_HEADER_SECONDS: the bound on a whole request line and headers, or None for no bound."""
    return _seconds_setting("ROOM_RECEIPTS_HEADER_SECONDS", HEADER_SECONDS_PUBLIC, public)


class HeadDeadlineReader(io.RawIOBase):
    """The handler's raw reader: while armed, every read waits at most until one deadline for the request head.

    Armed at each request; the deadline starts at the head's first byte and the reader is disarmed once the
    headers are parsed. Disarmed, reads pass through untouched (a WebSocket's non-blocking reads included)."""

    def __init__(self, inner, sock, seconds: float, per_read: float | None):
        super().__init__()
        self.inner, self.sock, self.seconds, self.per_read = inner, sock, seconds, per_read
        self.armed = False
        self.deadline: float | None = None

    def arm(self) -> None:
        self.armed, self.deadline = True, None

    def disarm(self) -> None:
        if self.armed:
            self.armed, self.deadline = False, None
            self.sock.settimeout(self.per_read)

    def readable(self) -> bool:
        return True

    def readinto(self, b):
        if not self.armed:
            return self.inner.readinto(b)
        if self.deadline is None:
            self.sock.settimeout(self.per_read)  # waiting for a request: the read bound only
            n = self.inner.readinto(b)
            if n:
                self.deadline = time.monotonic() + self.seconds
            return n
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout("the request head did not arrive in time")
        self.sock.settimeout(min(left, self.per_read) if self.per_read else left)
        return self.inner.readinto(b)

    def close(self) -> None:
        try:
            self.inner.close()
        finally:
            super().close()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "room-receipts"

    def log_message(self, *args):  # no request logs
        pass

    turn: Turn | None = None
    fork_hold: str | None = None  # the snapshot id of a fork in flight (Ledger.forks_in_flight)
    snapshot_delete_hold: str | None = None  # the snapshot id of a delete in flight (Ledger.snapshot_deletes_in_flight)
    create_open = False  # a create was forwarded and its receipt is not yet signed
    bulk_open = False  # a bulk delete was forwarded and has not been answered
    bulk_wait_open = False  # a bulk delete is counted as pending and has not started

    def handle_one_request(self):
        self.turn = None
        self.fork_hold = None
        self.snapshot_delete_hold = None
        self.create_open = False
        self.bulk_open = False
        self.bulk_wait_open = False
        head = getattr(self, "head_reader", None)
        if head is not None:
            head.arm()
        try:
            super().handle_one_request()
        except socket.timeout:
            # Most often a caller that stalled mid-headers past ROOM_RECEIPTS_READ_SECONDS: drop the
            # connection with one line, not a traceback per stalled caller.
            print("room-receipts: a request timed out; connection closed", file=sys.stderr, flush=True)
            self.close_connection = True
        finally:
            self.release_turn()

    def setup(self):
        super().setup()
        bound = getattr(self.server, "read_seconds", None)
        if bound:
            # After the TLS handshake (TLSServer.finish_request clears its handshake bound first).
            self.connection.settimeout(bound)
        self.head_reader = None
        head = getattr(self.server, "header_seconds", None)
        if head:
            self.head_reader = HeadDeadlineReader(self.rfile.detach(), self.connection, head, bound or None)
            self.rfile = io.BufferedReader(self.head_reader)

    def parse_request(self):
        try:
            return super().parse_request()
        finally:
            if self.head_reader is not None:
                self.head_reader.disarm()

    def content_length(self) -> int | None:
        """The one Content-Length as a whole number of bytes, -1 when there is none, None when it is malformed.

        Several Content-Length headers, a sign, or anything but digits is malformed: never guessed at."""
        lengths = self.headers.get_all("Content-Length", [])
        if not lengths:
            return -1
        raw = lengths[0].strip()
        if len(lengths) != 1 or not raw.isascii() or not raw.isdigit():
            return None
        return int(raw)

    def client_gone(self) -> bool:
        """True when the caller closed its connection (a pipelined next request is data, not a close)."""
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(self.connection, selectors.EVENT_READ)
                readable = bool(sel.select(0))
            return readable and self.connection.recv(1, socket.MSG_PEEK) == b""
        except ValueError:
            return False  # a TLS socket takes no peek flags: the wait runs to its bound
        except BlockingIOError:
            return False
        except OSError:
            return True

    def hold_bulk_for_claims(self, ledger: "Ledger") -> bool:
        """Count the bulk delete, wait for the claims in flight, and start it. False: it is answered or dropped here.

        A new claim is refused from the moment the bulk delete is counted. If the caller leaves, nothing is
        forwarded. If a claim is still in flight after BULK_CLAIM_WAIT_SECONDS (it should not be), or the ledger
        lock cannot be taken within that time (a signer is stuck on its receipt write), the bulk delete is refused
        with 409 bulk_delete_claim_busy, not forwarded, and a log line. The wait has one monotonic deadline.
        """
        deadline = time.monotonic() + BULK_CLAIM_WAIT_SECONDS

        def refuse(why: str) -> bool:
            print(f"room-receipts: bulk delete refused: {why} after {BULK_CLAIM_WAIT_SECONDS} s", file=sys.stderr,
                  flush=True)
            # Written before the guard is released: releasing takes the ledger lock, which may be the stuck one.
            self.reply(409, canonical({"error": {"code": "bulk_delete_claim_busy",
                                                  "message": "a room claim is still running; retry the bulk delete"}}),
                       release=False)
            return False

        if not ledger.bulk_arrive(deadline - time.monotonic()):
            return refuse("the ledger lock was not free")
        self.bulk_wait_open = True
        while True:
            state = ledger.bulk_try_start(BULK_POLL_SECONDS, deadline)
            if state == "started":
                break
            if self.client_gone():
                self.close_connection = True
                return False
            if state in ("lock", "late"):
                return refuse("the ledger lock was not free in time")
            if time.monotonic() >= deadline:
                return refuse(f"{ledger.claims_in_flight} claim(s) still in flight")
        self.bulk_wait_open = False
        self.bulk_open = True
        if self.client_gone():  # once more, right before it is forwarded (the wake-up may have come late)
            self.close_connection = True
            return False
        return True

    def release_turn(self) -> None:
        """Give back the request's count and token, and its place among the creates in flight. Safe to call twice."""
        fork, self.fork_hold = self.fork_hold, None
        if fork is not None:
            self.server.ledger.end_fork(fork)
        deleting, self.snapshot_delete_hold = self.snapshot_delete_hold, None
        if deleting is not None:
            self.server.ledger.end_snapshot_delete(deleting)
        turn, self.turn = self.turn, None
        if turn is not None:
            self.server.ledger.leave(turn)
        if self.create_open:
            self.create_open = False
            self.server.ledger.end_create()
        if self.bulk_open:
            self.bulk_open = False
            self.bulk_wait_open = False
            self.server.ledger.end_bulk()
        elif self.bulk_wait_open:
            self.bulk_wait_open = False
            self.server.ledger.bulk_abandon()

    # -- helpers
    def reply(self, status: int, body: bytes, headers: dict | None = None, ctype="application/json",
              release: bool = True):
        # The turn ends after the receipt is signed and before the answer is written, so a caller that
        # sends its next request on seeing this answer finds the room free.
        if release:
            self.release_turn()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def authorized(self) -> bool:
        raw = self.headers.get("Authorization", "")
        if raw[:7].lower() != "bearer ":
            return False
        miner = getattr(self.server.ledger, "miner", None)
        if miner is not None:
            # Only the key the control plane installed; never the guest-internal API key.
            return miner.authorized(raw[7:].strip().encode())
        return hmac.compare_digest(raw[7:].strip().encode(), self.server.api_key)

    def upstream(self, port: int, body: bytes | None, *, method: str | None = None, path: str | None = None,
                 extra: dict | None = None, timeout: float = 1800, deadline: float | None = None):
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in HOP and k.lower() not in SNAPSHOT_INTERNAL_HEADERS}
        if extra:
            headers = {k: v for k, v in headers.items() if k.lower() not in {e.lower() for e in extra}}
            headers.update(extra)
        if getattr(self.server.ledger, "miner", None) is not None:
            # The caller's key was checked against the installed key before this
            # call. The API knows only the guest-internal key.
            headers = {k: v for k, v in headers.items() if k.lower() != "authorization"}
            headers["Authorization"] = "Bearer " + self.server.api_key.decode()
        method, path = method or self.command, path or self.path
        if self.turn is not None:
            self.turn.called = True
        if method not in ("GET", "HEAD") or (self.turn is not None and self.turn.serial):
            # A write may have run before its answer was lost, so it is never
            # sent twice: a fresh connection (no stale keep-alive) and no
            # retry. A lost answer is a 502, and the receipt records it. On a serial room every
            # request is sent once, so one receipt stands for exactly one request at the API.
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

            def call():
                c.request(method, path, body=body, headers=headers)
                r = c.getresponse()
                return r.status, r.getheaders(), r.read()

            try:
                return call() if deadline is None else run_within(c, deadline, call)
            except (http.client.HTTPException, OSError):
                if self.turn is not None:
                    self.turn.lost = True
                return 502, [], b'{"error":{"code":"hotel_api_no_answer","message":"the API did not answer; the request may have run"}}'
            finally:
                c.close()
        for attempt in (1, 2):
            c = UP.conn(port)
            try:
                c.request(method, path, body=body, headers=headers)
                r = c.getresponse()
                return r.status, r.getheaders(), r.read()
            except (http.client.HTTPException, OSError):
                UP.drop(port)
                if attempt == 2:
                    raise

    # -- routes
    def handle_any(self):
        gate = getattr(self.server, "handover_gate", None)
        if gate is None:  # ROOM_KEY_HANDOVER off: no gate object, the request goes straight in
            return self.handle_any_inner()
        self.handover_held = False
        try:
            return self.handle_any_inner()
        finally:
            if self.handover_held:
                self.handover_held = False
                gate.leave()  # counted from the gate until the answer is written

    def handle_any_inner(self):
        if self.server.attestation_only:
            # A miner hotel's plain HTTP port (the host's side of the tap): the
            # public attestation only. Nothing else, so no bearer and no room
            # traffic ever crosses it in the clear. The body is not read.
            if self.command == "GET" and urlsplit(self.path).path == "/room/attestation":
                return self.reply(200, canonical(self.server.ledger.attestation()))
            self.close_connection = True
            return self.reply(403, b'{"error":{"code":"https_required","message":"this port serves GET /room/attestation only; use the attested HTTPS port"}}')
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            # Only Content-Length bodies are read and signed; a chunked body
            # would be signed as empty and its bytes left on the connection.
            self.close_connection = True
            return self.reply(411, b'{"error":"length_required"}')
        path, forward_path = api_request_path(self.path)
        if path == "/room/release-proof":
            if self.command != "POST":
                self.close_connection = True
                return self.reply(405, b'{"error":"method_not_allowed"}', {"Allow": "POST"})
            if not self.authorized():
                self.close_connection = True
                return self.reply(401, b'{"error":"unauthorized"}')
            # Bound before reading, including a malformed/negative length. This
            # route never forwards an unrecognized body to the room API.
            length = self.content_length()
            if length is None or length < 0:
                self.close_connection = True
                return self.reply(411, b'{"error":"length_required"}')
            if length > RELEASE_PROOF_MAX_BYTES:
                self.close_connection = True
                return self.reply(413, b'{"error":"release_proof_too_large"}')
        if path in VM_SIGNER_ROUTES:
            # Reads its own bounded body; never forwarded to the room API.
            return self.handle_vm_signer(path)
        # Bounded before a byte of the body is read (Bolt #7); a refused body is never read, so the
        # connection closes with the answer.
        n = self.content_length()
        if n is None:
            self.close_connection = True
            return self.reply(400, b'{"error":{"code":"bad_content_length","message":"send one Content-Length of digits"}}')
        n = max(n, 0)
        if n > UNAUTHORIZED_BODY_MAX_BYTES and getattr(self.server.ledger, "miner", None) is not None \
                and not self.authorized():
            # A miner hotel's front is the only gate (the API behind takes the internal key it adds); on a
            # config hotel the API checks the caller's key itself, as before.
            self.close_connection = True
            if path == "/room/hotel-key":
                return self.reply(413, b'{"error":{"code":"install_too_large","message":"the request is too large"}}')
            return self.reply(401, b'{"error":"unauthorized"}')
        if n > KEY_HANDOVER_MAX_BYTES and path == KEY_HANDOVER_ROUTE \
                and getattr(self.server, "key_handover_route", None) is not None:
            # The 256 KiB cap is checked before a byte is read; auth still comes first.
            self.close_connection = True
            if not self.authorized():
                return self.reply(401, b'{"error":"unauthorized"}')
            return self.reply(413, b'{"error":"too_large"}')
        if n > KEY_HANDOVER_CHALLENGE_MAX_BYTES and path == KEY_HANDOVER_CHALLENGE_ROUTE \
                and getattr(self.server, "key_handover", None) is not None:
            # Same style: checked before a byte is read. Without a good bearer the answer is the one 401.
            self.close_connection = True
            if not self.authorized():
                return self.reply(401, b'{"error":"unauthorized"}')
            return self.reply(413, b'{"error":"too_large"}')
        if self.server.max_body and n > self.server.max_body:
            self.close_connection = True
            return self.reply(413, canonical({"error": {"code": "request_too_large",
                                                      "message": f"the request body is over {self.server.max_body} bytes"}}))
        try:
            body = self.rfile.read(n) if n else (b"" if self.command in ("POST", "PUT", "PATCH") else None)
        except socket.timeout:
            self.close_connection = True
            return self.reply(408, b'{"error":{"code":"request_timeout","message":"the request body did not arrive in time"}}')
        # Same path form as cathedral/sandbox_server.dispatch (urlparse): a
        # ";alias" suffix must not bypass the serial gate or mis-name a receipt.
        room = room_of(path)
        if room is not None and unquote(room) != room:
            # The room API decodes route parameters after matching. A different spelling would miss this
            # front's pool/serial marks, then reach the same room after the API decodes it.
            return self.reply(400, b'{"error":{"code":"non_canonical_room_id","message":"room id must use its canonical spelling"}}')
        ledger: Ledger = self.server.ledger
        if self.command == "GET" and path == "/room/attestation":
            return self.reply(200, canonical(ledger.attestation()))
        if path == "/room/attest":
            return self.handle_attest(ledger, body)
        if path == "/room/release-proof":
            return self.handle_release_proof(ledger, body)
        if self.command == "GET" and path == "/room/receipts":
            if not self.authorized():
                return self.reply(401, b'{"error":"unauthorized"}')
            q = parse_qs(urlparse(self.path).query)
            try:
                after, limit = int(q.get("after", ["0"])[0]), min(int(q.get("limit", ["1000"])[0]), 10000)
            except ValueError:
                after = limit = -1
            if after < 0 or limit < 1:
                return self.reply(400, b'{"error":"after must be >= 0 and limit >= 1"}')
            with ledger.lock:
                plan = ledger.chain.plan(range(after, min(after + limit, len(ledger.chain))))
                head = ledger.head
            try:
                page = ledger.chain.load(plan)  # older receipts are read from the chain file without the lock
            except (OSError, ChainFileMismatch):
                traceback.print_exc()
                return self.reply(500, b'{"error":"receipt_read_failed"}')
            return self.reply(200, canonical({"binding_sha256": ledger.binding_sha256, "head": head,
                                              "count": len(page), "receipts": page}))
        m = re.match("^" + ROOM + r"/receipts$", path)
        if self.command == "GET" and m:
            if not self.authorized():
                return self.reply(401, b'{"error":"unauthorized"}')
            try:
                self.server.look_one(m["id"])
            except Exception:  # noqa: BLE001 a look that fails must not fail the read
                traceback.print_exc()
            with ledger.lock:
                plan = ledger.chain.plan(ledger.by_room.get(m["id"], ()))
            try:
                page = ledger.chain.load(plan)
            except (OSError, ChainFileMismatch):
                traceback.print_exc()
                return self.reply(500, b'{"error":"receipt_read_failed"}')
            # count and room_head are read with the page, so a reader can hold the list against them.
            return self.reply(200, canonical({"sandbox_id": m["id"], "binding_sha256": ledger.binding_sha256,
                                              "count": len(page),
                                              "room_head": page[-1]["receipt_sha256"] if page else None,
                                              "receipts": page}))
        if path == "/room/health":
            # Served from the cache that health_loop fills. No upstream call,
            # no subprocess and no ledger lock in the request, so health
            # answers at once when the guest CPU is full.
            if not self.authorized():
                return self.reply(401, b'{"error":"unauthorized"}')
            with self.server.health_lock:
                status, out, at = self.server.health
            if out is None:
                return self.reply(503, b'{"error":"health_not_ready"}')
            return self.reply(status, out, {"X-Health-Age-Ms": str(int((time.time() - at) * 1000))})
        volumes = getattr(self.server, "volumes", None)
        if volumes is not None and path in volumes.PATHS:
            # Synced volumes (AB#789, ROOM_VOLUMES=1): the guest volume agent and its lease-holder
            # signing route. The install key read needs no bearer, like the hotel key install key.
            status, out = volumes.handle(path, self.command, body, self.authorized())
            return self.reply(status, canonical(out))
        successor = getattr(self.server, "data_successor", None)
        if successor is not None and path in successor.PATHS:
            # Option A key handover (SEALED_DATA_HANDOVER): off → 501 handover_off.
            status, out = successor.handle(path, self.command, body, self.authorized())
            return self.reply(status, canonical(out))
        challenges = getattr(self.server, "key_handover", None)
        handover = getattr(self.server, "key_handover_route", None)
        if challenges is not None and path == KEY_HANDOVER_CHALLENGE_ROUTE:
            # Key handover step 2B (SEALED_ROOM_KEY_HANDOVER=1). The bearer, or (when the route's modules
            # loaded) a valid signed approval for this guest in the body. One 401 for every refusal. Off:
            # this branch is never reached, the path falls through like any unknown one.
            if not self.authorized() and not (handover is not None and handover.caller_ok(body)):
                return self.reply(401, b'{"error":"unauthorized"}')
            if self.command != "POST":
                return self.reply(405, b'{"error":"method_not_allowed"}', {"Allow": "POST"})
            nonce = challenges.issue(strict=True)
            if nonce is None:
                return self.reply(429, b'{"error":"challenge_limit"}')
            return self.reply(200, canonical({"nonce": nonce.hex(), "ttl": int(challenges.ttl)}))
        if handover is not None and path == KEY_HANDOVER_ROUTE:
            # Key handover step 2C-2a. Auth first (the bearer, or a valid signed approval for this guest in
            # the body), then the method, then the route's own checks (decide() checks the approval in full).
            if not self.authorized() and not handover.caller_ok(body):
                return self.reply(401, b'{"error":"unauthorized"}')
            if self.command != "POST":
                return self.reply(405, b'{"error":"method_not_allowed"}', {"Allow": "POST"})
            status, out = handover.handle(body)
            return self.reply(status, canonical(out))
        if path == "/room/escape-plant-key":
            return self.handle_escape_plant_key(ledger)
        if path == "/room/escape-nonce":
            return self.handle_escape_nonce(ledger, body)
        miner = getattr(ledger, "miner", None)
        if miner is not None:
            if path == "/room/hotel-key-install-key":
                return self.handle_install_key(ledger)
            if path == "/room/hotel-key":
                return self.handle_hotel_key(ledger, body)
            if not self.authorized():
                # The API behind accepts the internal key the front adds, so the
                # front is the gate for every call it passes on.
                return self.reply(401, b'{"error":"unauthorized"}')
        refusal = self.sealed_only_gate(ledger, room, path, body)
        if refusal is not None:
            # Wave 2A: answered here, before any route that could reach the room's plaintext.
            return self.reply(refusal[0], canonical({"error": {"code": refusal[1], "message": refusal[2]}}))
        gate = getattr(self.server, "handover_gate", None)
        if gate is not None and self.command not in ("GET", "HEAD"):
            # Key handover door (ROOM_KEY_HANDOVER=1). Every write the front would pass on to the room API (or make
            # on the caller's behalf: claim, sealed exec and env) comes through here. While the handover holds the
            # door shut, the front answers and the API never sees the request. Reads pass. The routes above are
            # answered by the front alone and never reach the room API.
            if not gate.enter():
                return self.reply(503, b'{"error":"handover_in_progress"}', {"Retry-After": "5"})
            self.handover_held = True
        if CLAIM_ROUTE.match(path) and self.command != "POST":
            # Checked before the gate, so an unclaimed room answers a wrong method as every room does.
            return self.reply(405, b'{"error":{"code":"method_not_allowed","message":"method not allowed"}}', {"Allow": "POST"})
        m = EXEC_RESULT_ROUTE.match(path)
        if m and self.command in ("GET", "DELETE"):
            # Answered here, before the serial gate: it reads (or drops) what this front kept and
            # never reaches the API.
            if not self.authorized():
                return self.reply(401, b'{"error":"unauthorized"}')
            return self.handle_exec_result(m["id"])
        if not self.server.pool_scan_ready and self.authorized() and (
                room or (self.command in ("POST", "DELETE") and path == "/v1/sandboxes")):
            # Until the startup list is read no room traffic passes, and no create or bulk delete either: a pool
            # room made now could be listed by the scan as one this front never signed.
            return self.reply(503, canonical({"error": {"code": "pool_state_unknown",
                                                      "message": "room state is being checked; retry shortly"}}))
        if room and self.authorized():
            # Callers without the key are not counted: they never hold a token, and the API refuses them.
            self.turn, refusal = ledger.enter(room, route_kind(self.command, path))
            if refusal is not None:
                status, code, message = refusal
                return self.reply(status, canonical({"error": {"code": code, "message": message}}))
        m = SECRETS_ROUTE.match(path)
        if m:
            # Never passed to the API: the envelope stops here, opened or refused.
            return self.handle_sealed_secrets(ledger, m["id"], body)
        m = EXEC_ROUTE.match(path)
        if m:
            # Opened here; only the plaintext exec goes on, inside the guest, to the room API.
            return self.handle_sealed_exec(ledger, m["id"], body)
        m = ENV_ROUTE.match(path)
        if m:
            # Opened here; only the opened overlay goes on, inside the guest, to the room API.
            return self.handle_sealed_env(ledger, m["id"], body)
        if self.command == "POST" and SNAPSHOT_PUSH.match(path) and self.authorized():
            # A sealed machine does not push a snapshot to a registry: unsent, unsigned.
            return self.reply(403, b'{"error":{"code":"snapshot_push_refused","message":"a sealed machine does not push a snapshot"}}')
        m = SNAPSHOT_RESEAL_CHALLENGE_PATH.match(path)
        if m:
            return self.handle_snapshot_reseal_challenge(ledger, unquote(m["id"]), body)
        m = SNAPSHOT_RESEAL_PATH.match(path)
        if m and self.command == "POST":
            handled = self.handle_snapshot_reseal(ledger, unquote(m["id"]), forward_path, body)
            if handled:
                return None
        m = CLAIM_ROUTE.match(path)
        if m:
            return self.handle_claim(ledger, m["id"], body)
        m = TERMINAL_WS_ROUTE.match(path)
        if m and self.command == "GET" and wants_websocket(self.headers):
            return self.handle_terminal_ws(ledger, m["id"], m["tid"], forward_path)
        m = PORT_WS_ROUTE.match(path)
        if m and self.command == "GET" and wants_websocket(self.headers):
            return self.handle_port_ws(ledger, m["id"], m["port"], forward_path)
        if any(route.match(p) for route in INTERNAL_API_ROUTES for p in (path, unquote(path))):
            # The room API's sealed exec route runs an exec that leaves no history or log, and
            # its env-sealed route sets a room's env from an envelope this front opened; neither
            # is a signed route here: no caller may reach them. Matched as the API matches
            # them (urlparse drops a ";params" suffix, then the raw path), and decoded too; any
            # other path, flag on or off, passes as before.
            return self.reply(404, b'{"error":{"code":"route_not_found","message":"no such route"}}')
        if (self.command == "POST" and EXPOSE_ROUTE.match(path) and ledger.ingress is not None
                and ledger.ingress.serving is not None):
            # Guest ingress (AB#422): answered and signed here; the API's expose (501) is not called.
            return self.handle_expose(ledger, room, path, forward_path, body)
        # `path` is already the path the API routes on (api_request_path drops a ";params" suffix above),
        # so no spelling of a signed route reaches the API unsigned.
        action = next((a for meth, pat, a in SIGNED if meth == self.command and pat.match(path)), None)
        if action and body and action not in RAW_REQUEST:
            # A JSON escape of a lone surrogate parses, but cannot be encoded
            # when the statement is signed. Refuse it before the API runs
            # the action: an action with no receipt is the one thing this
            # front must never produce.
            try:
                canonical(json.loads(body))
            except UnicodeEncodeError:  # before ValueError: it is a subclass
                return self.reply(400, b'{"error":{"code":"invalid_request","message":"the body holds a lone surrogate escape"}}')
            except ValueError:
                pass  # not JSON: the API answers
        refusal, owner_fields = self.owner_gate(ledger, body)
        if refusal is None and action == "create" and self.asks_for_other_than_one_room(body):
            # One create, one room, so each room's list holds its own create. Refused unsent and unsigned,
            # as the surrogate refusal above is.
            return self.reply(400, b'{"error":{"code":"create_count_refused","message":"a create makes one room"}}')
        create_ask = None
        if refusal is None and action == "create":
            problem, create_ask = self.reserved_label_check(body)
            if problem is not None:
                return self.reply(400, canonical({"error": {"code": problem[0], "message": problem[1]}}))
        sealed_owner = None
        if refusal is None and action == "create" and getattr(ledger, "sealed_only", None) is not None:
            # Wave 2A: checked before the API runs; a bad ask is refused unsent and unsigned.
            sealed_owner, problem = sealed_only_create_ask(body)
            if problem is not None:
                return self.reply(400, canonical({"error": {"code": problem[0], "message": problem[1]}}))
            if sealed_owner is not None:
                owner_fields = {**owner_fields, "sealed_only": True, "room_owner_ed25519_b64": b64(sealed_owner)}
        fresh = None
        if action == "create" and self.headers.get_all(ESCAPE_FRESH_HEADER) is not None:
            # Checked and consumed before the API runs; any refusal is unsent and unsigned.
            fresh, problem = self.fresh_create_check(ledger, body, refusal, create_ask)
            if problem is not None:
                return self.reply(problem[0], canonical({"error": {"code": problem[1], "message": problem[2]}}))
        elif ESCAPE_FRESH_HEADER in self.headers:
            return self.reply(400, b'{"error":{"code":"escape_fresh_refused","message":"X-Escape-Fresh is for a create only"}}')
        elif ESCAPE_EXPECTED_HEADER in self.headers:
            # Both or neither: an expected launch alone is not a fresh create and must not reach the API.
            return self.reply(400, b'{"error":{"code":"escape_fresh_refused","message":"X-Escape-Expected-Launch goes with X-Escape-Fresh on a create"}}')
        fork = None
        if refusal is None and action == "snapshot" and self.authorized():
            if self.snapshot_name_is_id_shaped(body):
                # The machine resolves a fork's snapshot_id as an id, then as a name. A snapshot named like an id
                # could stand in for that id once it expires, and the fork would be signed as the first one.
                return self.reply(400, SNAPSHOT_NAME_REFUSED_BODY)
            if ledger.snapshots_sold_out():
                return self.reply(503, SNAPSHOT_SOLD_OUT_BODY)
        if refusal is None and action == "snapshot_import" and self.authorized():
            if ledger.snapshots_sold_out():
                return self.reply(503, SNAPSHOT_SOLD_OUT_BODY)
        if refusal is None and action == "create" and self.authorized():
            fork_id = self.fork_snapshot_id(body)
            if fork_id is not None:
                # No receipt of this boot names it (or its delete was signed, or runs now): refused unsent and
                # unsigned, as a restart leaves it.
                fork, problem = ledger.admit_fork(fork_id)
                if problem is not None:
                    return self.reply(*problem)
                self.fork_hold = fork_id
                fork["snapshot_id"] = fork_id
        if refusal is None and action == "snapshot_delete" and self.authorized():
            deleting = snapshot_delete_id(path)
            if deleting is not None:
                if not ledger.admit_snapshot_delete(deleting):
                    return self.reply(409, SNAPSHOT_FORK_IN_FLIGHT_BODY)
                self.snapshot_delete_hold = deleting
        track = None
        if refusal is None and action == "exec" and self.authorized() and EXEC_HANDLE_HEADER in self.headers:
            handle = self.headers.get(EXEC_HANDLE_HEADER, "")
            if not EXEC_HANDLE.fullmatch(handle):
                return self.reply(400, b'{"error":{"code":"invalid_request","message":"X-Room-Exec-Handle must be 32 lowercase hex characters"}}')
            started = self.server.exec_results.begin(room, handle, ledger.room_life(room))
            if started == "busy":
                # Never replace a running exec's entry: its broker would read another command's answer.
                return self.reply(409, b'{"error":{"code":"exec_handle_in_use","message":"a running exec holds this handle; nothing was started"}}')
            if started == "tracked":
                track = (room, handle)
            # "full": the exec runs untracked; a re-attach reads exec_unknown.
        kept = False
        try:
            if refusal is not None:
                status, headers, out = 403, [], refusal
            else:
                if action == "create" and self.authorized():
                    ledger.begin_create()
                    self.create_open = True
                elif action == "bulk_delete" and self.authorized():
                    if not self.hold_bulk_for_claims(ledger):
                        return
                # Forward the canonical path (no ";params") so gate, receipt and API agree.
                forward_extra: dict | None = None
                if self.command == "POST" and self.authorized():
                    offload_m = SNAPSHOT_OFFLOAD_PATH.match(path)
                    if offload_m:
                        held_snap = ledger.snapshot_entry(unquote(offload_m["id"]))
                        if held_snap and isinstance(held_snap.get("receipt"), dict):
                            forward_extra = {
                                "X-Room-Snapshot-Receipt": base64.urlsafe_b64encode(
                                    canonical(held_snap["receipt"])
                                ).decode(),
                                "X-Room-Snapshot-Binding": base64.urlsafe_b64encode(
                                    canonical(ledger.binding)
                                ).decode(),
                            }
                status, headers, out = self.upstream(
                    self.server.api_port, body, path=forward_path,
                    **({"extra": forward_extra} if forward_extra else {}),
                    **({"timeout": plain_exec_wait(body)} if action == "exec" else {}),
                    **({"deadline": BULK_FORWARD_SECONDS} if action == "bulk_delete" else {}))
                if self.bulk_open and not bulk_outcome_is_certain(status):
                    ledger.mark_pool_unknown()  # before the reply releases the guard
            extra = {}
            if create_ask and create_ask.get("pool"):
                # The API's own answer says when the room's limit falls; the claim's time-left rule reads it.
                try:
                    result = json.loads(out)
                    expiry = result.get("expires_at")
                    created_at = result.get("created_at")
                except (ValueError, RecursionError, AttributeError):
                    expiry = None
                    created_at = None
                create_ask = {**create_ask, "expires_at": parse_expires_at(expiry, time.time()),
                              "created_at": created_at}
            if sealed_owner is not None and 200 <= status < 300:
                # Wave 2A: bound (locked shut, no incarnation yet) before its create receipt is signed. The gate
                # refuses plaintext on a room with no create receipt, and reads the receipt before the list, so
                # there is no moment where the room is neither bound nor refused.
                self.register_sealed_only(ledger, sealed_owner, out, None)
            if action and self.authorized():
                try:
                    if action == "snapshot":
                        receipt, status, headers, out = self.sign_snapshot(ledger, path, forward_path, body, status,
                                                                           headers, out, owner_fields)
                    elif action == "snapshot_import":
                        receipt, status, headers, out = self.sign_snapshot_import(ledger, path, forward_path, body, status,
                                                                                  headers, out, owner_fields)
                    else:
                        receipt = ledger.sign(
                            {**self.fields(action, path, body, status, out, target_path=forward_path, fork=fork),
                             **owner_fields, **({"escape_fresh": fresh} if fresh is not None else {})},
                            **({"create": create_ask} if create_ask else {}))
                        if fresh is not None:
                            ledger.retain_fresh(receipt)
                    extra["X-Room-Receipt"] = base64.urlsafe_b64encode(canonical(receipt)).decode()
                except Exception as exc:  # noqa: BLE001 the action ran: answer, and say the receipt is missing
                    traceback.print_exc()
                    extra["X-Room-Receipt-Error"] = type(exc).__name__
                    receipt = None
                if sealed_owner is not None and 200 <= status < 300:
                    self.register_sealed_only(ledger, sealed_owner, out, receipt)
                if action == "create" and 200 <= status < 300 and ledger.sealed_env is not None:
                    # A create answered again for a room the API kept moves its incarnation: an
                    # overlay set under the old one comes off before the room is used again.
                    ledger.reconcile_sealed_env(self.env_apply)
                deleted = re.match("^" + ROOM + "$", path) if action == "delete" and 200 <= status < 300 else None
                if deleted:
                    # After the receipt, which ends the room's incarnation: no write lands from here on.
                    retire_room(ledger, deleted["id"], self.server.exec_results)
            ctype = next((v for k, v in headers if k.lower() == "content-type"), "application/json")
            passthrough = {k: v for k, v in headers if k.lower() not in HOP and k.lower() != "content-type"}
            if self.command == "GET" and path == "/v1/snapshots" and self.authorized() and status == 200:
                # Spec 070 v2 Finding 5 invariant: never list a snapshot admit_fork would refuse.
                try:
                    doc = json.loads(out)
                    if isinstance(doc, dict) and isinstance(doc.get("snapshots"), list):
                        allowed = ledger.forkable_snapshot_ids()
                        doc["snapshots"] = [
                            item
                            for item in doc["snapshots"]
                            if isinstance(item, dict) and item.get("snapshot_id") in allowed
                        ]
                        out = json.dumps(doc).encode()
                        passthrough = {k: v for k, v in passthrough.items() if k.lower() != "content-length"}
                except (ValueError, RecursionError):
                    pass
            if track is not None:
                self.server.exec_results.finish(*track, status, {**passthrough, **extra}, out, ctype)
                kept = True
            return self.reply(status, out, {**passthrough, **extra}, ctype)
        finally:
            if track is not None and not kept:
                # Whatever went wrong after the mark, the entry ends: a running entry is never evicted.
                self.server.exec_results.finish(*track, 502, {}, EXEC_RESULT_FRONT_FAILED, "application/json")

    def handle_terminal_ws(self, ledger: "Ledger", room: str, terminal: str, forward_path: str):
        """A terminal WebSocket: signed open, raw bytes both ways, signed close. The API checks the ticket."""
        self.close_connection = True
        if not self.authorized():
            return self.reply(401, b'{"error":"unauthorized"}')
        if isinstance(self.connection, ssl.SSLSocket):
            # Raw bytes are passed by two threads, which one TLS socket does not allow. Terminals never reach a
            # miner hotel (the broker's terminalsRefused), the one front that serves TLS.
            return self.reply(501, b'{"error":{"code":"websocket_unsupported","message":"no terminal socket over this port"}}')
        base = {"target": f"GET {forward_path}", "sandbox_id": room, "terminal_id": terminal,
                "customer_request_sha256": sha(b""), "command_sha256": None, "image": None, "image_digest": None}
        lines = [f"GET {forward_path} HTTP/1.1", f"Host: 127.0.0.1:{self.server.api_port}", "Upgrade: websocket",
                 "Connection: Upgrade", "Authorization: Bearer " + self.server.api_key.decode()]
        for name in WS_FORWARD_HEADERS:
            lines += [f"{name}: {v}" for v in self.headers.get_all(name, []) if not set(v) & {"\r", "\n"}]
        if self.turn is not None:
            self.turn.called = True
        up = None
        try:
            up = socket.create_connection(("127.0.0.1", self.server.api_port), timeout=30)
            up.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            status, head, rest = read_ws_answer(up)
        except (OSError, ValueError, UnicodeEncodeError):
            if up is not None:
                up.close()
            up, status, head, rest = None, 502, {}, WS_NO_ANSWER
            if self.turn is not None:
                self.turn.lost = True
        if status != 101:
            if up is not None:
                up.close()
            extra = {}
            try:
                extra["X-Room-Receipt"] = base64.urlsafe_b64encode(canonical(ledger.sign({
                    **base, "action": "terminal_session_open", "status": status, "result_sha256": sha(rest)}))).decode()
            except Exception as exc:  # noqa: BLE001 nothing was opened: answer, and say the receipt is missing
                traceback.print_exc()
                extra["X-Room-Receipt-Error"] = type(exc).__name__
            return self.reply(status, rest, extra, head.get("content-type", "application/json"))
        session = uuid.uuid4().hex
        try:
            opened = ledger.sign({**base, "action": "terminal_session_open", "status": 101,
                                  "result_sha256": sha(b""), "session_id": session})
        except Exception:  # noqa: BLE001 a session with no open receipt must not run
            traceback.print_exc()
            up.close()
            return self.reply(503, b'{"error":{"code":"receipt_failed","message":"the terminal session was not opened"}}')
        self.close_connection = True
        reply = ["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade"]
        reply += [f"{k}: {head[k.lower()]}" for k in WS_SWITCH_HEADERS if k.lower() in head]
        reply.append("X-Room-Receipt: " + base64.urlsafe_b64encode(canonical(opened)).decode())
        started = time.monotonic()
        streams = {"client": [0, hashlib.sha256()], "room": [0, hashlib.sha256()]}
        ended: list[str] = []

        def send(sock: socket.socket, side: str, data: bytes) -> None:
            # Counted as the socket takes them, so a send cut short counts only what went out.
            view = memoryview(data)
            while view:
                n = sock.send(view)
                streams[side][0] += n
                streams[side][1].update(view[:n])
                view = view[n:]

        def end(reason: str) -> None:
            if not ended:
                ended.append(reason)
            for sock in (up, self.connection):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        def from_client() -> None:
            # Through rfile, so bytes already read past the handshake are kept.
            while True:
                try:
                    data = self.rfile.read1(65536)
                except TimeoutError:
                    return end("idle")
                except (OSError, ValueError):
                    return end("client_closed")
                if not data:
                    return end("client_closed")
                try:
                    send(up, "client", data)
                except OSError:
                    return end("room_closed")

        reader = None
        try:
            self.wfile.write(("\r\n".join(reply) + "\r\n\r\n").encode("latin-1"))
            self.connection.settimeout(WS_IDLE_SECONDS)
            up.settimeout(None)
            reader = threading.Thread(target=from_client, daemon=True, name="room-terminal-ws")
            reader.start()
            data = rest
            while True:
                if data:
                    try:
                        send(self.connection, "room", data)
                    except OSError:
                        end("client_closed")
                        break
                data = up.recv(65536)
                if not data:
                    end("room_closed")
                    break
        except OSError:
            end("room_closed")
        finally:
            end("room_closed")
            if reader is not None:
                reader.join(5)
            up.close()
            try:
                ledger.sign({**base, "action": "terminal_session_close", "status": None, "result_sha256": None,
                             "session_id": session, "session_open_receipt_sha256": opened["receipt_sha256"],
                             "close_reason": ended[0], "duration_ms": int((time.monotonic() - started) * 1000),
                             "client_bytes": streams["client"][0], "client_sha256": streams["client"][1].hexdigest(),
                             "room_bytes": streams["room"][0], "room_sha256": streams["room"][1].hexdigest()})
            except Exception:  # noqa: BLE001 the session already ran; its open receipt stands
                traceback.print_exc()
            self.release_turn()

    def client_bytes_read_ahead(self) -> bytes:
        """Bytes the buffered request reader already took past the handshake, without waiting for more."""
        self.connection.setblocking(False)
        try:
            return self.rfile.read1(PORT_WS_TLS_CHUNK) or b""
        except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
            return b""
        except (OSError, ValueError):
            return b""

    def handle_port_ws(self, ledger: "Ledger", room: str, port: str, forward_path: str):
        """A guest port WebSocket: signed open, raw bytes both ways, signed close (like port_http auth)."""
        self.close_connection = True
        if not self.authorized():
            return self.reply(401, b'{"error":"unauthorized"}')
        base = {"target": f"GET {forward_path}", "sandbox_id": room, "port": port,
                "customer_request_sha256": sha(b""), "command_sha256": None, "image": None, "image_digest": None}
        lines = [f"GET {forward_path} HTTP/1.1", f"Host: 127.0.0.1:{self.server.api_port}", "Upgrade: websocket",
                 "Connection: Upgrade", "Authorization: Bearer " + self.server.api_key.decode()]
        for name in PORT_WS_FORWARD_HEADERS:
            lines += [f"{name}: {v}" for v in self.headers.get_all(name, []) if not set(v) & {"\r", "\n"}]
        if self.turn is not None:
            self.turn.called = True
        up = None
        try:
            up = socket.create_connection(("127.0.0.1", self.server.api_port), timeout=30)
            up.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            status, head, rest = read_ws_answer(up)
        except (OSError, ValueError, UnicodeEncodeError):
            if up is not None:
                up.close()
            up, status, head, rest = None, 502, {}, WS_NO_ANSWER
            if self.turn is not None:
                self.turn.lost = True
        if status != 101:
            if up is not None:
                up.close()
            extra = {}
            try:
                extra["X-Room-Receipt"] = base64.urlsafe_b64encode(canonical(ledger.sign({
                    **base, "action": "port_session_open", "status": status, "result_sha256": sha(rest)}))).decode()
            except Exception as exc:  # noqa: BLE001
                traceback.print_exc()
                extra["X-Room-Receipt-Error"] = type(exc).__name__
            return self.reply(status, rest, extra, head.get("content-type", "application/json"))
        session = uuid.uuid4().hex
        try:
            opened = ledger.sign({**base, "action": "port_session_open", "status": 101,
                                  "result_sha256": sha(b""), "session_id": session})
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            up.close()
            return self.reply(503, b'{"error":{"code":"receipt_failed","message":"the port session was not opened"}}')
        self.close_connection = True
        reply = ["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade"]
        reply += [f"{k}: {head[k.lower()]}" for k in WS_SWITCH_HEADERS if k.lower() in head]
        reply.append("X-Room-Receipt: " + base64.urlsafe_b64encode(canonical(opened)).decode())
        started = time.monotonic()
        streams = {"client": [0, hashlib.sha256()], "room": [0, hashlib.sha256()]}
        ended: list[str] = []

        def send(sock: socket.socket, side: str, data: bytes) -> None:
            view = memoryview(data)
            while view:
                n = sock.send(view)
                streams[side][0] += n
                streams[side][1].update(view[:n])
                view = view[n:]

        def end(reason: str) -> None:
            if not ended:
                ended.append(reason)
            for sock in (up, self.connection):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        def from_client() -> None:
            while True:
                try:
                    data = self.rfile.read1(65536)
                except TimeoutError:
                    return end("idle")
                except (OSError, ValueError):
                    return end("client_closed")
                if not data:
                    return end("client_closed")
                try:
                    send(up, "client", data)
                except OSError:
                    return end("room_closed")

        reader = None
        try:
            self.wfile.write(("\r\n".join(reply) + "\r\n\r\n").encode("latin-1"))
            if isinstance(self.connection, ssl.SSLSocket):
                # The guest-TLS line: one thread owns both sockets (see pump_tls_ws).
                def count(side: str, data: bytes) -> None:
                    streams[side][0] += len(data)
                    streams[side][1].update(data)

                end(pump_tls_ws(self.connection, up, from_client=self.client_bytes_read_ahead(), from_room=rest,
                                sent=count, idle_seconds=WS_IDLE_SECONDS,
                                max_session_seconds=PORT_WS_FRONT_MAX_SESSION_SECONDS))
                return
            self.connection.settimeout(WS_IDLE_SECONDS)
            up.settimeout(None)
            reader = threading.Thread(target=from_client, daemon=True, name="room-port-ws")
            reader.start()
            data = rest
            while True:
                if data:
                    try:
                        send(self.connection, "room", data)
                    except OSError:
                        end("client_closed")
                        break
                data = up.recv(65536)
                if not data:
                    end("room_closed")
                    break
        except OSError:
            end("room_closed")
        finally:
            end("room_closed")
            if reader is not None:
                reader.join(5)
            up.close()
            try:
                ledger.sign({**base, "action": "port_session_close", "status": None, "result_sha256": None,
                             "session_id": session, "session_open_receipt_sha256": opened["receipt_sha256"],
                             "close_reason": ended[0], "duration_ms": int((time.monotonic() - started) * 1000),
                             "client_bytes": streams["client"][0], "client_sha256": streams["client"][1].hexdigest(),
                             "room_bytes": streams["room"][0], "room_sha256": streams["room"][1].hexdigest()})
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            self.release_turn()

    def handle_exec_result(self, room: str):
        """GET: a kept exec's answer (running, or the signed answer as it was) by handle. DELETE: drop it."""
        q = parse_qs(urlsplit(self.path).query)
        handle = (q.get("handle") or [""])[0]
        if not EXEC_HANDLE.fullmatch(handle):
            return self.reply(400, b'{"error":{"code":"invalid_request","message":"handle must be 32 lowercase hex characters"}}')
        results: ExecResults = self.server.exec_results
        if self.command == "DELETE":
            outcome = results.drop(room, handle, self.server.ledger.room_life)
            if outcome == "running":
                return self.reply(409, b'{"error":{"code":"exec_running","message":"the exec is still running"}}')
            if outcome == "unknown":
                return self.reply(404, b'{"error":{"code":"exec_unknown","message":"no kept exec with this handle"}}')
            return self.reply(200, b'{"dropped":true}')
        try:
            wait = int((q.get("wait") or ["0"])[0])
        except ValueError:
            wait = -1
        if not 0 <= wait <= EXEC_RESULT_MAX_WAIT:
            return self.reply(400, canonical({"error": {"code": "invalid_request",
                                                        "message": f"wait must be 0 to {EXEC_RESULT_MAX_WAIT}"}}))
        e = results.get(room, handle, wait, self.server.ledger.room_life)
        if e is None:
            return self.reply(404, b'{"error":{"code":"exec_unknown","message":"this hotel does not hold an exec with this handle"}}')
        if e.done_at is None:
            return self.reply(200, b'{"state":"running"}', {EXEC_STATE_HEADER: "running"})
        # The bytes and receipt of the original answer, so its result_sha256 still checks. Not signed again.
        return self.reply(e.status, e.body, {**e.headers, EXEC_STATE_HEADER: "done"}, e.ctype)

    @staticmethod
    def snapshot_name_is_id_shaped(body: bytes | None) -> bool:
        """Whether a snapshot request names its snapshot with a string shaped like a snapshot id."""
        try:
            doc = json.loads(body or b"")
        except (ValueError, RecursionError):
            return False
        name = doc.get("name") if isinstance(doc, dict) else None
        return isinstance(name, str) and SNAPSHOT_ID_RE.fullmatch(name) is not None

    @staticmethod
    def fork_snapshot_id(body: bytes | None) -> str | None:
        """The snapshot id a create asks to fork, or None when it names none the machine could accept."""
        try:
            doc = json.loads(body or b"")
        except (ValueError, RecursionError):
            return None
        value = doc.get("snapshot_id") if isinstance(doc, dict) else None
        return value if isinstance(value, str) and value else None

    def sign_snapshot(self, ledger: "Ledger", path: str, forward_path: str, body: bytes | None, status: int,
                      headers, out: bytes, owner_fields: dict):
        """Sign a snapshot action: (receipt, status, headers, out) with the answer the caller now gets.

        A 2xx answer that does not name a complete snapshot for this room is answered 502 snapshot_unsigned
        and signed with status 502 and no snapshot member; the snapshot is not remembered.
        """
        room = re.match("^" + ROOM, path)["id"]
        record = snapshot_record(out, room) if 200 <= status < 300 else None
        if 200 <= status < 300 and record is None:
            status, headers, out = 502, [], SNAPSHOT_UNSIGNED_BODY
        if record is None:
            return (ledger.sign({**self.fields("snapshot", path, body, status, out, target_path=forward_path),
                                 **owner_fields}), status, headers, out)
        ok_fields = {**self.fields("snapshot", path, body, status, out, target_path=forward_path, snap=record),
                     **owner_fields}
        refused = {**self.fields("snapshot", path, body, 502, SNAPSHOT_UNSIGNED_BODY, target_path=forward_path),
                   **owner_fields}
        receipt, signed = ledger.sign_snapshot(ok_fields, refused, record)
        if not signed:
            status, headers, out = 502, [], SNAPSHOT_UNSIGNED_BODY
        return receipt, status, headers, out

    def sign_snapshot_import(self, ledger: "Ledger", path: str, forward_path: str, body: bytes | None, status: int,
                             headers, out: bytes, owner_fields: dict):
        """Sign a snapshot_import action after verifying the source snapshot receipt and binding."""
        record = snapshot_import_record(out) if 200 <= status < 300 else None
        if 200 <= status < 300 and record is None:
            status, headers, out = 502, [], SNAPSHOT_IMPORT_UNSIGNED_BODY
        if record is None:
            return (ledger.sign({**self.fields("snapshot_import", path, body, status, out, target_path=forward_path),
                                 **owner_fields}), status, headers, out)
        ok_fields = {**self.fields("snapshot_import", path, body, status, out, target_path=forward_path, snap_import=record),
                     **owner_fields}
        refused = {**self.fields("snapshot_import", path, body, 502, SNAPSHOT_IMPORT_UNSIGNED_BODY, target_path=forward_path),
                   **owner_fields}
        receipt, signed = ledger.sign_snapshot_import(ok_fields, refused, record)
        if not signed:
            status, headers, out = 502, [], SNAPSHOT_IMPORT_UNSIGNED_BODY
        return receipt, status, headers, out

    def fresh_create_check(self, ledger: "Ledger", body: bytes | None, refusal, create_ask) -> tuple[dict | None, tuple | None]:
        """(assignment, refusal) for a create that carries X-Escape-Fresh. Fail closed on anything unexpected."""
        def bad(status: int, code: str, message: str) -> tuple[None, tuple]:
            return None, (status, code, message)

        if not self.authorized():
            return bad(401, "unauthorized", "unauthorized")
        if refusal is not None or not escape_plant_open(ledger):
            return bad(403, "escape_fresh_disabled", "this hotel does not take a fresh Escape create")
        invalid = (400, "escape_fresh_invalid", "X-Escape-Fresh must be one JSON object of schema, attempt_id, "
                                               "report_id and request_sha256")
        fresh = self.fresh_header_object(ESCAPE_FRESH_HEADER, ESCAPE_FRESH_KEYS, ESCAPE_FRESH_SCHEMA)
        if fresh is None:
            return None, invalid
        # The expected launch goes with every fresh create: without it the guest would sign whatever launch the
        # caller named.
        expected = self.fresh_header_object(ESCAPE_EXPECTED_HEADER, ESCAPE_EXPECTED_KEYS, ESCAPE_EXPECTED_SCHEMA)
        if expected is None or not SHA256_HEX_RE.fullmatch(expected["binding_sha256"]):
            return bad(400, "escape_expected_launch_invalid", "a fresh create carries one X-Escape-Expected-Launch "
                                                              "object of schema, attempt_id, report_id, "
                                                              "request_sha256 and binding_sha256")
        if self.headers.get_all("Idempotency-Key") is not None:
            # A replayed create answers an old room: one attempt, one create actually performed.
            return bad(400, "escape_fresh_idempotency_refused", "a fresh create is made without an Idempotency-Key")
        if create_ask is not None or self.fork_snapshot_id(body) is not None:
            return bad(400, "escape_fresh_plain_create_required", "a fresh create is not a serial, pool or fork create")
        own_report = ledger.launch_report_id()
        if any(expected[k] != fresh[k] for k in ("attempt_id", "report_id", "request_sha256")) \
                or own_report is None or expected["report_id"] != own_report \
                or expected["binding_sha256"] != ledger.binding_sha256:
            # Checked before anything is reserved: a mismatch leaves this guest's launch unused.
            return bad(409, "escape_expected_launch_mismatch", "the expected launch is not this guest's launch "
                                                               "and binding")
        try:
            consumed = ledger.consume_fresh(fresh)
        except OSError:
            traceback.print_exc()
            return bad(503, "escape_fresh_reservation_failed", "the launch reservation could not be saved")
        if not consumed:
            return bad(409, "escape_fresh_consumed", "this attempt or launch was already used on this hotel")
        return fresh, None

    def fresh_header_object(self, header: str, keys: frozenset, schema: str) -> dict | None:
        """The one JSON object in *header*: exactly *keys*, *schema*, id fields and request_sha256 well formed.

        None for anything else (absent, repeated, oversize, duplicate keys, wrong shape)."""
        values = self.headers.get_all(header)
        if values is None or len(values) != 1 or len(values[0]) > ESCAPE_FRESH_HEADER_MAX:
            return None

        def unique(pairs):
            out = {}
            for k, v in pairs:
                if k in out:
                    raise ValueError("duplicate key")
                out[k] = v
            return out
        try:
            doc = json.loads(values[0], object_pairs_hook=unique)
        except (ValueError, RecursionError):
            return None
        if not isinstance(doc, dict) or set(doc) != keys or doc["schema"] != schema \
                or not all(isinstance(doc[k], str) and ESCAPE_FRESH_ID_RE.fullmatch(doc[k])
                           for k in ("attempt_id", "report_id")) \
                or not all(isinstance(doc[k], str) and SHA256_HEX_RE.fullmatch(doc[k])
                           for k in keys - {"schema", "attempt_id", "report_id"}):
            return None
        return doc

    def reserved_label_check(self, body: bytes | None) -> tuple[tuple[str, str] | None, dict | None]:
        """(refusal, ask) for a create. The ask says what the create requested, for the signing step.

        The serial label must be the string "1", alone (not with the pool label). A serial create always
        makes a new room, so it carries no Idempotency-Key.
        """
        try:
            doc = json.loads(body or b"")
        except (ValueError, RecursionError):
            return None, None
        labels = doc.get("labels") if isinstance(doc, dict) else None
        # A fork that carries the pool label is refused by pool_create_check: snapshot_id is not a pool create key.
        if not isinstance(labels, dict):
            return None, None
        if SERIAL_LABEL not in labels:
            return self.pool_create_check(doc, labels) if POOL_LABEL in labels else (None, None)
        if labels[SERIAL_LABEL] != "1" or type(labels[SERIAL_LABEL]) is not str or POOL_LABEL in labels:
            return ("reserved_label_invalid", f"{SERIAL_LABEL} must be the string 1 and not set with {POOL_LABEL}"), None
        if self.headers.get_all("Idempotency-Key") is not None:
            return ("idempotency_key_refused", "a serial room is made without an Idempotency-Key"), None
        return None, {"serial": True}

    def pool_create_check(self, doc: dict, labels: dict) -> tuple[tuple[str, str] | None, dict | None]:
        """The rules of a pre-made room's create. The room runs the machine's own main process, or with
        start "image" its allowlisted start command (spec 2a)."""
        invalid = ("pool_create_invalid", "a pool create has an image, resources, the deny_all network, labels, "
                                          "ttl_seconds and optionally start \"image\", and nothing else")
        if labels[POOL_LABEL] != "1" or type(labels[POOL_LABEL]) is not str:
            return ("reserved_label_invalid", f"{POOL_LABEL} must be the string 1"), None
        if self.headers.get_all("Idempotency-Key") is not None:
            return ("idempotency_key_refused", "a pool room is made without an Idempotency-Key"), None
        if SANDBOX_LINK_LABEL in labels or not set(doc) <= POOL_CREATE_KEYS | POOL_CREATE_OPTIONAL_KEYS:
            return invalid, None
        if not set(doc) >= POOL_CREATE_KEYS:
            return invalid, None
        if "start" in doc and doc["start"] != "image":
            return invalid, None
        image, resources, ttl = doc["image"], doc["resources"], doc["ttl_seconds"]
        if not isinstance(image, str) or not image or not isinstance(resources, dict) or not resources:
            return invalid, None
        if type(ttl) is not int or ttl < 1 or doc["network"] != DENY_ALL:
            return invalid, None
        return None, {"pool": True}

    @staticmethod
    def asks_for_other_than_one_room(body: bytes | None) -> bool:
        try:
            doc = json.loads(body or b"")
        except (ValueError, RecursionError):
            return False  # not JSON: the API answers
        return isinstance(doc, dict) and "count" in doc and not (type(doc["count"]) is int and doc["count"] == 1)

    def sealed_only_gate(self, ledger: Ledger, room: str | None, path: str,
                         body: bytes | None) -> tuple[int, str, str] | None:
        """Wave 2A: None to go on, else (status, code, message). Off (no sealed_only rooms list, no post-create
        lock): always None. *path* is the API's path form, so no spelling of a room route passes unchecked."""
        sealed_only = getattr(ledger, "sealed_only", None)  # off, or a stand-in ledger: no attribute, no gate
        post_create_lock = getattr(ledger, "post_create_lock", False)
        if sealed_only is None and not post_create_lock:
            return None  # both off: no new code runs for this request
        method = self.command
        if sealed_only is not None and room is not None:
            # The receipt first, then the list. The create path binds a sealed_only room before it signs the
            # room's create receipt, so a room seen here with a receipt is already on the list when it is read.
            known = ledger.room_incarnation(room) is not None or room in sealed_only.earlier
            entry = sealed_only.get(room)
            if entry is None and not known:
                # No create receipt yet: the room may be a sealed_only room the API made a moment ago and the
                # front has not bound yet. Only lifecycle passes until its receipt is signed.
                if not self.authorized():
                    return 401, "unauthorized", "no caller reaches a room without the bearer"
                if any(m == method and p.match(path) for m, p in SEALED_ONLY_BEARER):
                    return None
                return (409, "room_not_bound",
                        "this room has no create receipt on this front yet; retry once its create has answered")
            if entry is not None:
                if not self.authorized():
                    return 401, "unauthorized", "a sealed_only room answers no caller without the bearer"
                if any(m == method and p.match(path) for m, p in SEALED_ONLY_BEARER):
                    return None
                if not any(m == method and p.match(path) for m, p in SEALED_ONLY_OWNER_SIGNED):
                    return (403, "sealed_only_plaintext_refused",
                            "this room is sealed_only: plaintext routes are closed, the bearer included")
                return ledger.sealed_only.check(base64.b64decode(entry["owner_ed25519_b64"]), room, ledger.binding_sha256,
                                                entry.get("incarnation") or "", method, path, self.headers, body,
                                                time.time())
        if post_create_lock and ledger.owner_key is not None and self.authorized():
            if any(meth == method and pat.match(path) for meth, pat, _a in OWNER_GATED):
                return None  # create and build: the owner gate below, as before
            if room is None and any(m == method and p.match(path) for m, p in POST_CREATE_LOCK_OPEN):
                return None  # hotel reads that carry no room's content (list, status, quota)
            # Closed by default: any other call that names no room (snapshots, volumes, workspaces, images,
            # templates, secrets, a route the API gains later) needs the owner's signature, scope "-".
            if room is not None and any(m == method and p.match(path) for m, p in SEALED_ONLY_BEARER):
                return None
            scope = room or DEDICATED_OWNER_SCOPE
            if sealed_only is None:
                return (503, "room_owner_state_unavailable",
                        "the post-create lock needs ROOM_SEALED_ONLY_ENABLED=1 for its watermark")
            return ledger.sealed_only.check(ledger.owner_key, scope, ledger.binding_sha256,
                                            ledger.room_incarnation(room) or "" if room else "", method, path,
                                            self.headers, body, time.time())
        return None

    def register_sealed_only(self, ledger: Ledger, owner: bytes, out: bytes, receipt: dict | None) -> None:
        """Bind a new sealed_only room to its owner key. Without a receipt the room is still bound, with no
        incarnation the owner can sign for: locked shut (fail closed), the owner can only delete it."""
        try:
            room = json.loads(out).get("id")
        except (ValueError, RecursionError, AttributeError):
            room = None
        statement = receipt.get("statement") if isinstance(receipt, dict) else None
        if isinstance(statement, dict) and isinstance(statement.get("sandbox_id"), str):
            room = statement["sandbox_id"]
        if not isinstance(room, str) or not room:
            console_line("room-receipts: a sealed_only create answered no room id; nothing to bind")
            return
        incarnation = ledger.room_incarnation(room) if receipt is not None else None
        ledger.sealed_only.add(room, b64(owner), incarnation or "")

    def owner_gate(self, ledger: "Ledger", body: bytes | None) -> tuple[bytes | None, dict]:
        """Dedicated machine: (403 body, {}) for a gated request without a
        valid owner signature, else (None, owner fields for a create receipt).

        The path is parsed as the API parses it (urlparse, which drops a
        ";params" suffix), so no spelling reaches the API's create route
        without passing here.
        """
        if ledger.owner_key is None:
            return None, {}
        api_path = urlparse(self.path).path
        action = next((a for meth, pat, a in OWNER_GATED if meth == self.command and pat.match(api_path)), None)
        if action is None:
            return None, {}
        code, msg, fields = check_owner_signature(ledger.owner_key, action, self.headers, body, time.time())
        if code:
            return canonical({"error": {"code": code, "message": msg}}), {}
        if ledger.bootstrap_sha256 is not None:
            # AB#963: launched for one create. The signature check ran first, so only the owner learns
            # the digest of a create that does not match.
            refusal, launch_fields = launch_gate(ledger.bootstrap_sha256, action, body)
            if refusal is not None:
                return refusal, {}
            fields = {**fields, **launch_fields}
        return None, (fields if action == "create" else {})

    def handle_release_proof(self, ledger: "Ledger", body: bytes | None):
        """POST /room/release-proof: sign only the fixed release-proof statement."""
        if self.command != "POST":
            return self.reply(405, b'{"error":"method_not_allowed"}', {"Allow": "POST"})
        if not self.authorized():
            return self.reply(401, b'{"error":"unauthorized"}')
        if not self.server.pool_scan_ready:
            return self.reply(503, b'{"error":"pool_state_unknown"}')
        try:
            room, challenge = release_proof_request(body or b"")
            self.turn, refusal = ledger.enter(room, "signed")
            if refusal is not None:
                raise ReleaseProofRefused(refusal[0], refusal[1])
            receipt = ledger.release_proof(room, challenge, lambda: self.server.api_get(
                f"/v1/sandboxes/{room}", RELEASE_PROOF_LOOKUP_SECONDS, total=RELEASE_PROOF_LOOKUP_SECONDS))
        except ReleaseProofRefused as exc:
            return self.reply(exc.status, canonical({"error": {"code": exc.code}}))
        except Exception:  # noqa: BLE001 signing failure never returns a successful proof
            return self.reply(503, b'{"error":"release_proof_failed"}')
        return self.reply(200, canonical({"receipt": receipt}))

    def handle_vm_signer(self, path: str):
        """POST /room/vm-slot-key and POST /room/vm-assign (AB 1033). Refused in this order: method, bearer,
        setting and self-check, length (before the body is read), framing, the slot, then the content.
        No receipt: the slot proof is signed by the same receipt key and carries the attestation."""
        def early(status: int, body: bytes, headers: dict | None = None):
            # The body is unread, so the connection cannot carry another request.
            self.close_connection = True
            return self.reply(status, body, headers)

        if self.command != "POST":
            return early(405, b'{"error":"method_not_allowed"}', {"Allow": "POST"})
        if not self.authorized():
            return early(401, b'{"error":"unauthorized"}')
        signer = self.server.ledger.vm_signer
        if signer is None:
            return early(403, canonical({"error": {"code": "vm_signer_disabled",
                                                   "message": "this hotel does not sign VM slots (ROOM_VM_SIGNER)"}}))
        if signer.refused is not None:
            return early(403, canonical(signer.refused.document()))
        try:
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
                raise ValueError
            length = int(lengths[0])
        except ValueError:
            return early(411, b'{"error":"length_required"}')
        if length > VM_SIGNER_MAX_BYTES[path]:
            return early(413, canonical({"error": {"code": "vm_signer_request_too_large",
                                                   "message": f"at most {VM_SIGNER_MAX_BYTES[path]} bytes"}}))
        body = self.rfile.read(length)
        try:
            if path == VM_SLOT_KEY_ROUTE:
                answer = signer.slot_key(vm_signer_request(body, VM_SLOT_KEY_FIELDS, "vm_slot_key_request_invalid")["slot_id"])
            else:
                answer = signer.assign(vm_signer_request(body, VM_ASSIGN_FIELDS, "vm_assign_request_invalid"))
        except VmSignerRefused as exc:
            return self.reply(exc.status, canonical(exc.document()))
        return self.reply(200, answer)

    def handle_attest(self, ledger: "Ledger", body: bytes | None):
        """POST /room/attest {"report_data_hex": <128 hex>, "escape_claims_b64"?}: a fresh SNP report.

        REPORT_DATA is the caller's 64 bytes verbatim. The caller must put a
        digest of what it binds there (for example sha512 of its statement);
        the hotel does not hash it again.
        """
        if self.command != "POST":
            return self.reply(405, b'{"error":"method_not_allowed"}', {"Allow": "POST"})
        if not self.authorized():
            return self.reply(401, b'{"error":"unauthorized"}')
        if not ledger.sealed:
            return self.reply(503, b'{"error":"not_sealed"}')
        try:
            doc = json.loads(body or b"")
        except ValueError:
            doc = None
        raw = doc.get("report_data_hex") if isinstance(doc, dict) else None
        if not isinstance(raw, str) or not HEX64.fullmatch(raw):
            return self.reply(400, b'{"error":"report_data_hex must be 128 hex characters (64 bytes)"}')
        claims_b64 = doc.get("escape_claims_b64")
        claims = None
        if claims_b64 is not None:
            try:
                if not isinstance(claims_b64, str) or len(claims_b64) > 4 * ESCAPE_CLAIMS_MAX // 3 + 4:
                    raise ValueError
                claims = base64.b64decode(claims_b64, validate=True)
            except ValueError:
                return self.reply(400, b'{"error":"escape_claims_b64 must be base64 of at most 12 KiB"}')
            if not escape_claims_bind(bytes.fromhex(raw), claims):
                return self.reply(400, b'{"error":"escape_claims_mismatch","message":"the first 32 bytes of '
                                       b'report_data_hex must be sha256(escape claims domain || escape_claims)"}')
        if binding_shaped(bytes.fromhex(raw)) and claims is None:
            return self.reply(400, b'{"error":"report_data_reserved","message":"the last 32 bytes must not all be zero: '
                                   b'that shape is reserved for the boot binding report (an Escape rd-claims-v1 '
                                   b'report sends its claims in escape_claims_b64)"}')
        room = doc.get("sandbox_id")
        if room is not None and (not isinstance(room, str) or not re.fullmatch(r"[^/\s]{1,200}", room)):
            return self.reply(400, b'{"error":"sandbox_id must be a room id"}')
        # Broker sets X-Cathedral-Guest; a direct hotel-key call has no guest
        # and shares the "_direct" bucket. Limit is per guest, not per hotel.
        guest = (self.headers.get("X-Cathedral-Guest") or "").strip()
        wait = ledger.attest_slot(guest, self.server.attest_per_minute)
        if wait:
            return self.reply(429, b'{"error":"attest_rate_limit"}', {"Retry-After": str(int(wait) + 1)})
        reports = ledger.room_reports
        if reports is not None:
            # AB#1001: with in-room reports on, the broker's fresh check goes first, then this route.
            reports.scheduler.acquire(ReportScheduler.BROKER if guest == BROKER_FRESH_GUEST else ReportScheduler.HOTEL)
        try:
            out = ledger.attest(bytes.fromhex(raw), claims)
        except Exception as exc:  # noqa: BLE001 a TSM failure is the hotel's, not the caller's
            traceback.print_exc()
            return self.reply(500, canonical({"error": "attest_failed", "detail": type(exc).__name__}))
        finally:
            if reports is not None:
                reports.scheduler.release()
        if room is not None:
            # The room's signed create receipt (its tunables and tunables_sha256, when it
            # has them), under the receipt key of the binding this report names.
            out["room"] = {"sandbox_id": room, "create_receipt": ledger.create_receipt(room)}
        return self.reply(200, canonical(out))

    def handle_snapshot_reseal_challenge(self, ledger: "Ledger", snapshot_id: str, body: bytes | None):
        """POST /v1/snapshots/{id}/reseal-challenge (Spec 068): issue a 60s single-use monotonic nonce."""
        if self.command != "POST":
            return self.reply(405, b'{"error":{"code":"method_not_allowed","message":"method not allowed"}}', {"Allow": "POST"})
        if not self.authorized():
            return self.reply(401, b'{"error":"unauthorized"}')
        if not snapshot_offload_wanted():
            return self.reply(404, b'{"error":{"code":"snapshot_offload_disabled","message":"snapshot offload is disabled on this hotel"}}')
        if not snapshot_attested_reseal_wanted():
            return self.reply(404, b'{"error":{"code":"snapshot_attested_reseal_disabled","message":"attested snapshot reseal is disabled on this hotel"}}')
        if not ledger.sealed or ledger.reseal_verifier is None:
            return self.reply(503, b'{"error":{"code":"snapshot_reseal_not_sealed","message":"attested snapshot reseal requires a sealed hotel"}}')
        if body is None or len(body) > SNAPSHOT_RESEAL_CHALLENGE_MAX_BYTES:
            return self.reply(400, b'{"error":{"code":"invalid_reseal_request","message":"challenge body is missing or too large"}}')
        try:
            doc = json.loads(body)
        except ValueError:
            doc = None
        if not isinstance(doc, dict) or set(doc) != {"target_hotel"}:
            return self.reply(400, b'{"error":{"code":"invalid_reseal_request","message":"body must be {target_hotel}"}}')
        guest = (self.headers.get("X-Cathedral-Guest") or "").strip()
        try:
            out = ledger.reseal_verifier.issue_challenge(
                snapshot_id=snapshot_id,
                guest=guest,
                target_hotel=doc["target_hotel"],
            )
        except SnapshotResealRefused as exc:
            hdrs = {"Retry-After": str(exc.retry_after)} if exc.retry_after is not None else None
            return self.reply(exc.status, canonical({"error": {"code": exc.code, "message": exc.message}}), hdrs)
        return self.reply(200, canonical(out))

    def handle_snapshot_reseal(self, ledger: "Ledger", snapshot_id: str, forward_path: str, body: bytes | None) -> bool:
        """POST /v1/snapshots/{id}/reseal (Spec 068): verify target proofs in TEE before forwarding IPC directive.

        Returns True if answered here, False to pass non-attested requests (e.g. cluster-KEK or same-hotel K1)
        through to the API with X-Room-Verified-Target-* headers stripped.
        """
        if not self.authorized():
            self.reply(401, b'{"error":"unauthorized"}')
            return True
        if body is not None and len(body) > SNAPSHOT_RESEAL_MAX_BYTES:
            self.reply(400, b'{"error":{"code":"invalid_reseal_request","message":"reseal request body exceeds 128 KiB"}}')
            return True
        try:
            doc = json.loads(body or b"")
        except ValueError:
            doc = None
        if isinstance(doc, dict) and "target_x25519_public_b64" in doc:
            self.reply(422, b'{"error":{"code":"snapshot_reseal_x25519_unverified","message":"caller-supplied target_x25519_public_b64 is refused"}}')
            return True
        is_attested = isinstance(doc, dict) and bool(set(doc) & (SNAPSHOT_RESEAL_ATTESTED_KEYS - {"target_hotel"}))
        if not is_attested:
            # Preserve existing cluster-KEK and same-hotel K1 reseal path unchanged (internal headers still stripped).
            return False
        if not snapshot_offload_wanted():
            self.reply(404, b'{"error":{"code":"snapshot_offload_disabled","message":"snapshot offload is disabled on this hotel"}}')
            return True
        if not snapshot_attested_reseal_wanted():
            self.reply(404, b'{"error":{"code":"snapshot_attested_reseal_disabled","message":"attested snapshot reseal is disabled on this hotel"}}')
            return True
        if not ledger.sealed or ledger.reseal_verifier is None or ledger.snapshot_reseal is None:
            self.reply(503, b'{"error":{"code":"snapshot_reseal_not_sealed","message":"attested snapshot reseal requires a sealed hotel"}}')
            return True
        guest = (self.headers.get("X-Cathedral-Guest") or "").strip()
        try:
            target_hotel, target_binding, target_pub, release = ledger.reseal_verifier.verify_target(
                snapshot_id=snapshot_id,
                guest=guest,
                doc=doc,
            )
        except SnapshotResealRefused as exc:
            print(
                f"room-receipts: snapshot reseal refused snapshot_id={snapshot_id} "
                f"target_hotel={doc.get('target_hotel')!r} code={exc.code}",
                flush=True,
            )
            hdrs = {"Retry-After": str(exc.retry_after)} if exc.retry_after is not None else None
            self.reply(exc.status, canonical({"error": {"code": exc.code, "message": exc.message}}), hdrs)
            return True

        forward_body = canonical({"target_hotel": target_hotel, "target_binding_sha256": target_binding})
        forward_extra = {
            **ledger.snapshot_reseal.ipc_headers(
                snapshot_id=snapshot_id,
                target_hotel=target_hotel,
                target_binding_sha256=target_binding,
                target_x25519_public_b64=target_pub,
            ),
            "Content-Type": "application/json",
            "Content-Length": str(len(forward_body)),
        }
        status, headers, out = self.upstream(
            self.server.api_port,
            forward_body,
            path=forward_path,
            extra=forward_extra,
        )
        print(
            f"room-receipts: snapshot reseal verified snapshot_id={snapshot_id} "
            f"target_hotel={target_hotel} target_binding={target_binding[:16]}... "
            f"approved_list_release={release} api_status={status}",
            flush=True,
        )
        out_hdrs = {k: v for k, v in headers if k.lower() not in HOP and k.lower() not in ("content-length", "content-type")}
        ctype = next((v for k, v in headers if k.lower() == "content-type"), "application/json")
        self.reply(status, out, out_hdrs, ctype=ctype)
        return True

    def handle_install_key(self, ledger: "Ledger"):
        """GET /room/hotel-key-install-key: the install key, signed by the attested receipt key.

        No bearer: the control plane has no key yet. It reads this over TLS
        pinned to the binding's tls_spki_sha256 and checks the signature with
        the binding's receipt key.
        """
        if self.command != "GET":
            return self.reply(405, b'{"error":"method_not_allowed"}', {"Allow": "GET"})
        return self.reply(200, canonical(ledger.install_key_document()))

    def handle_hotel_key(self, ledger: "Ledger", body: bytes | None):
        """POST /room/hotel-key: install the per-hotel API key. Never echoes it."""
        if self.command != "POST":
            return self.reply(405, b'{"error":"method_not_allowed"}', {"Allow": "POST"})
        if body is None or len(body) > INSTALL_MAX_BYTES:
            return self.reply(413, b'{"error":{"code":"install_too_large","message":"the request is too large"}}')
        try:
            doc = json.loads(body)
        except ValueError:
            doc = None
        try:
            out, receipt = ledger.install_hotel_key(doc)
        except InstallRefused as exc:
            return self.reply(exc.status, canonical({"error": {"code": exc.code, "message": exc.code.replace("_", " ")}}))
        extra = {}
        if receipt is not None:
            extra["X-Room-Receipt"] = base64.urlsafe_b64encode(canonical(receipt)).decode()
        return self.reply(200, canonical(out), extra)

    def handle_sealed_secrets(self, ledger: "Ledger", room: str, body: bytes | None):
        """POST: write one customer-sealed secret. GET: names and versions. Never echoes a value."""
        if self.command not in ("GET", "POST"):
            return self.reply(405, b'{"error":"method_not_allowed"}', {"Allow": "GET, POST"})
        if not self.authorized():
            return self.reply(401, b'{"error":"unauthorized"}')
        if ledger.secrets is None:
            return self.reply(403, b'{"error":{"code":"sealed_secrets_disabled","message":"this hotel does not accept sealed secrets"}}')
        if not SECRETS_ROOM_RE.fullmatch(room):
            return self.reply(400, b'{"error":{"code":"sealed_secret_wrong_room","message":"not a room id"}}')
        if self.command == "GET":
            incarnation = ledger.room_incarnation(room)
            return self.reply(200, canonical({"sandbox_id": room, "binding_sha256": ledger.binding_sha256,
                                              "room_create_receipt_sha256": incarnation,
                                              "secrets": ledger.secrets.listing(room, incarnation)}))
        if body is None or len(body) > SECRETS_MAX_BYTES:
            return self.reply(413, b'{"error":{"code":"sealed_secret_too_large","message":"the request is too large"}}')
        try:
            doc = json.loads(body)
        except ValueError:
            doc = None
        try:
            out, receipt = ledger.write_sealed_secret(room, doc, self.secret_mark(room))
        except SecretRefused as exc:
            return self.reply(exc.status, canonical({"error": {"code": exc.code, "message": exc.code.replace("_", " ")}}))
        extra = {}
        if receipt is not None:
            # written: this write's receipt. unchanged: the receipt of the write that put this envelope in place.
            extra["X-Room-Receipt"] = base64.urlsafe_b64encode(canonical(receipt)).decode()
        else:
            extra["X-Room-Receipt-Error"] = "sign_failed"
        return self.reply(200, canonical(out), extra)

    def secret_mark(self, room: str):
        """The mark of a sealed secret write: tell the room API, before the file lands (AB#791).

        Returns the room's switch point, unix ns. Anything but a 200 with one
        refuses the write: no secret lands in a room whose log is still served.
        """
        def mark() -> int:
            try:
                status, _headers, out = self.upstream(
                    self.server.api_port, b"{}", method="POST",
                    path=f"/v1/sandboxes/{room}/{MARK_API_TAIL}", extra={"Content-Type": "application/json"},
                    timeout=MARK_TIMEOUT_SECONDS)
            except Exception:  # noqa: BLE001 no answer is no mark
                traceback.print_exc()
                raise SecretRefused(502, "sealed_secret_mark_failed") from None
            try:
                doc = json.loads(out)
            except (ValueError, RecursionError):
                doc = None
            doc = doc if isinstance(doc, dict) else {}
            error = doc.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            if status == 404 and code != "route_not_found":
                raise SecretRefused(404, "sealed_secret_room_not_found")
            since = doc.get("sealed_since_ns")
            if status != 200 or type(since) is not int or since < 0:
                raise SecretRefused(502, "sealed_secret_mark_failed")
            return since
        return mark

    def env_apply(self, room: str):
        """The apply of a sealed env write: PUT the opened overlay on the room API over loopback.

        Returns (status, error code or None). The API's answer is never passed to
        the caller: its messages could name what it was sent.
        """
        def apply(env: dict) -> tuple[int, str | None]:
            status, _headers, out = self.upstream(
                self.server.api_port, canonical({"env": env}), method="PUT",
                path=f"/v1/sandboxes/{room}/{ENV_API_TAIL}", extra={"Content-Type": "application/json"},
                timeout=ENV_APPLY_TIMEOUT_SECONDS)
            try:
                code = json.loads(out)["error"]["code"]
            except (ValueError, TypeError, KeyError, RecursionError):
                code = None
            return status, code if isinstance(code, str) else None
        return apply

    def handle_sealed_env(self, ledger: "Ledger", room: str, body: bytes | None):
        """POST: set a room's env overlay from one customer-sealed envelope. GET: names and version. Never a value."""
        if self.command not in ("GET", "POST"):
            return self.reply(405, b'{"error":"method_not_allowed"}', {"Allow": "GET, POST"})
        if not self.authorized():
            return self.reply(401, b'{"error":"unauthorized"}')
        if ledger.sealed_env is None:
            return self.reply(403, b'{"error":{"code":"sealed_env_disabled","message":"this hotel does not accept a sealed env"}}')
        if not SECRETS_ROOM_RE.fullmatch(room):
            return self.reply(400, b'{"error":{"code":"sealed_env_wrong_room","message":"not a room id"}}')
        if self.command == "GET":
            incarnation = ledger.room_incarnation(room)
            return self.reply(200, canonical({"sandbox_id": room, "binding_sha256": ledger.binding_sha256,
                                              "room_create_receipt_sha256": incarnation,
                                              **ledger.sealed_env.listing(room, incarnation)}))
        if body is None or len(body) > ENV_MAX_BYTES:
            return self.reply(413, b'{"error":{"code":"sealed_env_too_large","message":"the request is too large"}}')
        try:
            doc = json.loads(body)
        except (ValueError, RecursionError):  # RecursionError: nesting past the parser's depth
            doc = None
        try:
            out, receipt = ledger.write_sealed_env(room, doc, self.env_apply(room))
        except EnvRefused as exc:
            return self.reply(exc.status, canonical({"error": {"code": exc.code, "message": exc.code.replace("_", " ")}}))
        extra = {}
        if receipt is not None:
            # set: this write's receipt. unchanged: the receipt of the write that set this overlay.
            extra["X-Room-Receipt"] = base64.urlsafe_b64encode(canonical(receipt)).decode()
        else:
            extra["X-Room-Receipt-Error"] = "sign_failed"
        return self.reply(200, canonical(out), extra)

    def replay_refusal(self, ledger: "Ledger", room: str) -> tuple[str, str] | None:
        """Why a stored claim answer must not be replayed, or None. One GET of the room, bounded as the claim is.

        A claim leaves the room's labels alone, so a bulk delete can remove a claimed room: the stored 200 is
        replayed only while the room is there and not marked unknown.
        """
        with ledger.lock:
            if room in ledger.unknown:
                return ("pool_room_unknown", "a bulk delete that may have removed the room did not finish cleanly")
        got = self.server.api_get(f"/v1/sandboxes/{room}", CLAIM_WAIT_SECONDS, total=CLAIM_WAIT_SECONDS)
        if got is not None and got[0] == 200:
            # A bulk delete that ended uncertainly may have marked the room while the GET was in flight.
            with ledger.lock:
                if room in ledger.unknown:
                    return ("pool_room_unknown", "a bulk delete that may have removed the room did not finish cleanly")
                if room not in ledger.claimed:
                    return ("pool_room_gone", "the room is not claimed any more")
            return None
        if got is not None and got[0] in (404, 409):
            return ("pool_room_gone", "the room is not there")
        return ("pool_room_unknown", "the room could not be looked at")

    def handle_claim(self, ledger: "Ledger", room: str, body: bytes | None):
        """POST /v1/sandboxes/<room>/claim {"cathedral_sandbox_id", "lifetime_seconds"}: bind a pre-made room to a sandbox.

        The gate holds the room's token, so no delete and no second claim runs beside this one. One try per
        room: if the lifetime call does not succeed the claim is signed as failed and the room is broken.
        """
        if self.command != "POST":
            return self.reply(405, b'{"error":{"code":"method_not_allowed","message":"method not allowed"}}', {"Allow": "POST"})
        if not self.authorized():
            return self.reply(401, b'{"error":"unauthorized"}')

        def refuse(status: int, code: str, message: str, extra: dict | None = None):
            return self.reply(status, canonical({"error": {"code": code, "message": message}}), extra)

        try:
            doc = json.loads(body or b"")
        except (ValueError, RecursionError):
            doc = None
        cid = doc.get("cathedral_sandbox_id") if isinstance(doc, dict) else None
        lifetime = doc.get("lifetime_seconds") if isinstance(doc, dict) else None
        if not (isinstance(doc, dict) and set(doc) == {"cathedral_sandbox_id", "lifetime_seconds"}
                and isinstance(cid, str) and SANDBOX_LINK_RE.fullmatch(cid)
                and type(lifetime) is int and 1 <= lifetime <= CLAIM_LIFETIME_MAX):
            return refuse(400, "claim_request_invalid", "the body is exactly cathedral_sandbox_id (a lower-case UUID) "
                                                         "and lifetime_seconds (1 to 172800)")
        stored, refusal, create_sha = ledger.claim_check(room, cid, time.time())
        if stored is not None:
            replay_refusal = self.replay_refusal(ledger, room)
            if replay_refusal is not None:
                return refuse(409, *replay_refusal)
            status, answer_body, receipt = stored
            return self.reply(status, answer_body, {"X-Room-Receipt": base64.urlsafe_b64encode(canonical(receipt)).decode()})
        if refusal is not None:
            return refuse(409, *refusal)
        try:
            status, _headers, out = self.upstream(
                self.server.api_port, canonical({"ttl_seconds": lifetime}), method="POST",
                path=f"/v1/sandboxes/{room}/lifetime", extra={"Content-Type": "application/json"},
                timeout=CLAIM_WAIT_SECONDS, deadline=CLAIM_WAIT_SECONDS)
            try:
                result = json.loads(out)
            except (ValueError, RecursionError):
                result = None
            expires = result.get("expires_at") if isinstance(result, dict) else None
            expires = expires if isinstance(expires, str) else None
            answer = {"sandbox_id": room, "cathedral_sandbox_id": cid, "lifetime_seconds": lifetime,
                      "pooled_from": create_sha, "expires_at": expires, "status": "claimed"}
            receipt = ledger.sign_claim(room, {
                "action": "claim", "target": f"POST /v1/sandboxes/{room}/claim", "sandbox_id": room,
                "customer_request_sha256": sha(body or b""), "cathedral_sandbox_id": cid,
                "lifetime_seconds": lifetime, "pooled_from": create_sha, "status": status,
                "result_sha256": sha(out), "expires_at": expires}, answer)
        except BaseException:
            # The lifetime call may have run: the room must not be left open to a second try.
            with ledger.lock:
                ledger.broken.add(room)
            traceback.print_exc()
            return refuse(409, "pool_claim_failed", "the claim could not be recorded; delete the room",
                          {"X-Room-Receipt-Error": "sign_failed"})
        header = {"X-Room-Receipt": base64.urlsafe_b64encode(canonical(receipt)).decode()}
        if 200 <= status < 300:
            return self.reply(200, canonical(answer), header)
        return refuse(409, "pool_claim_failed", "the room's lifetime could not be set; delete the room", header)

    def handle_sealed_exec(self, ledger: "Ledger", room: str, body: bytes | None):
        """POST: open one customer-sealed exec, run it in the room, seal the room API's answer back.

        The answer is 200 whenever the exec ran, whatever the room API said:
        its status, exit code and output are all inside the sealed answer.
        Only a room that died under the command is said in the clear
        (room_alive, oom_killed), because the API stops billing on it.
        """
        if self.command != "POST":
            return self.reply(405, b'{"error":"method_not_allowed"}', {"Allow": "POST"})
        if not self.authorized():
            return self.reply(401, b'{"error":"unauthorized"}')
        if ledger.sealed_exec is None:
            return self.reply(403, b'{"error":{"code":"sealed_exec_disabled","message":"this hotel does not accept sealed commands"}}')
        if not SECRETS_ROOM_RE.fullmatch(room):
            return self.reply(400, b'{"error":{"code":"sealed_exec_wrong_room","message":"not a room id"}}')
        if body is None or len(body) > EXEC_MAX_BYTES:
            return self.reply(413, b'{"error":{"code":"sealed_exec_too_large","message":"the request is too large"}}')
        try:
            doc = json.loads(body)
        except (ValueError, RecursionError):  # RecursionError: nesting past the parser's depth
            doc = None
        try:
            header, request = ledger.open_sealed_exec(room, doc)
        except ExecRefused as exc:
            return self.reply(exc.status, canonical({"error": {"code": exc.code, "message": exc.code.replace("_", " "),
                                                               **exc.extra}}),
                              {"Retry-After": str(exc.extra["retry_after_s"])} if "retry_after_s" in exc.extra else None)
        request_sha256 = sha(canonical(doc))
        command_sha256 = sha(canonical(request["cmd"]))
        inner = canonical({"cmd": request["cmd"], "env": request.get("env") or {}, "stdin": request.get("stdin"),
                           "cwd": request.get("cwd"), "user": request.get("user"),
                           "timeout_seconds": header["timeout_seconds"]})
        held = ()
        try:
            if "required_secrets" in request:
                held = ledger.hold_exec_secrets(room, header["room_create_receipt_sha256"], request["required_secrets"])
        except ExecRefused as exc:
            # Sign and seal the refusal just like an internal API refusal; no command was dispatched.
            status, out = exc.status, canonical({"error": {"code": exc.code, "message": "required secret not confirmed"}})
        else:
            status, _headers, out = self.upstream(
                self.server.api_port, inner, method="POST", path=f"/v1/sandboxes/{room}/{EXEC_API_TAIL}",
                extra={"Content-Type": "application/json"},
                timeout=header["timeout_seconds"] + EXEC_ANSWER_MARGIN_SECONDS)
        request = inner = None
        try:
            answer = json.loads(out) if out else None
        except ValueError:
            answer = None
        if (held and status == 200 and isinstance(answer, dict)
                and type(answer.get("exit_code")) is int and answer.get("timed_out") is False
                and (answer.get("cancelled") is None or answer.get("cancelled") is False)
                and isinstance(answer.get("stdout"), str) and isinstance(answer.get("stderr"), str)):
            ledger.finish_exec_secrets(held)
        # Any exception, malformed/failed response or timeout leaves holds in place.
        plain = {"status": status, "answer": answer}
        if answer is None and out:
            plain["answer_b64"] = b64(out)
        sealed = seal_exec_response(canonical(plain), header, request_sha256)
        plain = out = None
        fate = {}
        if status == 200 and isinstance(answer, dict) and answer.get("room_alive") is False:
            # The API ends a dead room's billing on these two (cathedral_broker_sealed.room_fate).
            fate = {"room_alive": False, "oom_killed": answer.get("oom_killed") is True}
        answer = None
        reply = canonical({"sealed_response": sealed, **fate})
        extra = {}
        try:
            receipt = ledger.sign({
                "action": "exec",
                "target": f"{self.command} {api_request_path(self.path)[1]}",
                "sandbox_id": room,
                "customer_request_sha256": sha(body),
                # As for every exec: sha256 of the command the room ran, here the opened one.
                "command_sha256": command_sha256,
                "image": None,
                "image_digest": None,
                # The front's answer. The room API's own status is inside the sealed answer.
                "status": 200,
                "result_sha256": sha(reply),
                "sealed": True,
                "room_create_receipt_sha256": header["room_create_receipt_sha256"],
                "sealed_request_sha256": request_sha256,
                "sealed_response_sha256": sha(canonical(sealed)),
            })
            extra["X-Room-Receipt"] = base64.urlsafe_b64encode(canonical(receipt)).decode()
        except Exception as exc:  # noqa: BLE001 the command ran: answer, and say the receipt is missing
            traceback.print_exc()
            extra["X-Room-Receipt-Error"] = type(exc).__name__
        return self.reply(200, reply, extra)

    def handle_expose(self, ledger: "Ledger", room: str, path: str, forward_path: str, body: bytes | None):
        """POST /v1/sandboxes/<id>/expose with the guest ingress serving (AB#422).

        The room must be one the API answers as running for this caller. The URL is
        https://<room label>-<port>.<hotel>.<zone>/, served by room_ingress with the key the
        binding names. Every answer to a caller with the key is signed; a success names the
        port, the URL, its host and the ingress key's SPKI sha256.
        """
        if not self.authorized():
            return self.reply(401, b'{"error":"unauthorized"}')
        serving = ledger.ingress.serving
        port = None
        try:
            doc = json.loads(body) if body else None
            canonical(doc)
            port = doc.get("port") if isinstance(doc, dict) else None
        except UnicodeEncodeError:
            return self.reply(400, b'{"error":{"code":"invalid_request","message":"the body holds a lone surrogate escape"}}')
        except ValueError:
            pass
        extra: dict = {}
        with ledger.lock:
            serial = room in ledger.serial
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            status, out = 400, {"error": {"code": "invalid_port", "message": "port must be between 1 and 65535"}}
        elif serial:
            # A serial room takes signed requests and reads only; a Preview URL would let unsigned traffic in.
            status, out = 409, {"error": {"code": "room_serial_unsigned",
                                          "message": "a serial room serves no Preview URL: its traffic would be unsigned"}}
        else:
            try:
                got = self.upstream(self.server.api_port, None, method="GET", path=f"/v1/sandboxes/{room}",
                                    timeout=30)
            except (http.client.HTTPException, OSError):
                got = (502, [], b'{"error":{"code":"hotel_api_no_answer","message":"the API did not answer"}}')
            state = None
            try:
                state = json.loads(got[2]).get("state") if got[0] == 200 else None
            except (ValueError, AttributeError):
                pass
            if got[0] != 200:
                status, out = got[0], None
                try:
                    out = json.loads(got[2])
                except ValueError:
                    out = {"error": {"code": "sandbox_unavailable", "message": "the room could not be read"}}
            elif state != "running":
                status, out = 409, {"error": {"code": "sandbox_not_running", "message": "only a running room can be exposed"}}
            elif not serving.ready:
                status, out = 503, {"error": {"code": "ingress_not_ready",
                                              "message": "this hotel has no Preview URL certificate yet; retry shortly"}}
            else:
                try:
                    host, url = serving.expose(room, port)
                except ValueError as exc:
                    status, out = 409, {"error": {"code": "expose_refused", "message": str(exc)}}
                else:
                    spki = ledger.ingress.tls_spki_sha256
                    status, out = 200, {"port": port, "url": url, "host": host, "status": "exposed",
                                        "tls_spki_sha256": spki}
                    extra = {"expose_port": port, "expose_url": url, "expose_host": host,
                             "ingress_tls_spki_sha256": spki}
        raw = canonical(out)
        headers = {}
        try:
            headers["X-Room-Receipt"] = base64.urlsafe_b64encode(canonical(ledger.sign(
                {**self.fields("expose", path, body, status, raw, target_path=forward_path), **extra}))).decode()
        except Exception as exc:  # noqa: BLE001 answer, and say the receipt is missing
            traceback.print_exc()
            headers["X-Room-Receipt-Error"] = type(exc).__name__
        return self.reply(status, raw, headers)

    def handle_escape_plant_key(self, ledger: "Ledger"):
        """GET /room/escape-plant-key: the guest X25519 public key (Escape hotels only)."""
        if self.command != "GET":
            return self.reply(405, b'{"error":"method_not_allowed"}', {"Allow": "GET"})
        if not self.authorized():
            return self.reply(401, b'{"error":"unauthorized"}')
        doc = ledger.plant_key_document() if escape_plant_open(ledger) else None
        if doc is None:
            return self.reply(403, b'{"error":{"code":"escape_disabled","message":"this hotel does not accept an Escape nonce plant"}}')
        return self.reply(200, canonical(doc))

    def handle_escape_nonce(self, ledger: "Ledger", body: bytes | None):
        """POST /room/escape-nonce: write the window nonce. Never echo it."""
        if self.command != "POST":
            return self.reply(405, b'{"error":"method_not_allowed"}', {"Allow": "POST"})
        if not self.authorized():
            return self.reply(401, b'{"error":"unauthorized"}')
        if not escape_plant_open(ledger) or ledger.plant_private is None:
            return self.reply(403, b'{"error":{"code":"escape_disabled","message":"this hotel does not accept an Escape nonce plant"}}')
        try:
            doc = json.loads(body or b"")
        except ValueError:
            return self.reply(400, b'{"error":{"code":"invalid_request","message":"request body is not JSON"}}')
        if not isinstance(doc, dict):
            return self.reply(400, b'{"error":{"code":"invalid_request","message":"request body is not JSON"}}')
        window_id = doc.get("window_id")
        if not isinstance(window_id, str) or not WINDOW_ID_RE.fullmatch(window_id) or not WINDOW_DIR_RE.fullmatch(window_id):
            return self.reply(400, b'{"error":{"code":"invalid_request","message":"window_id must be 1 to 128 of [A-Za-z0-9._:-], not starting with a dot"}}')
        encrypted = False
        nonce = None
        if doc.get("ciphertext_b64"):
            try:
                nonce = open_plant_nonce(doc, ledger.plant_private, ledger.hotel, window_id)
                encrypted = True
            except PlantError:
                return self.reply(400, b'{"error":{"code":"invalid_request","message":"ciphertext does not open"}}')
        elif isinstance(doc.get("nonce"), str):
            if os.environ.get("ROOM_ESCAPE_ALLOW_PLAINTEXT") != "1":
                return self.reply(409, b'{"error":{"code":"plaintext_forbidden","message":"this hotel requires an encrypted plant"}}')
            nonce = doc["nonce"]
        else:
            return self.reply(400, b'{"error":{"code":"invalid_request","message":"ciphertext_b64 or nonce is required"}}')
        if not isinstance(nonce, str) or not NONCE_RE.fullmatch(nonce):
            return self.reply(400, b'{"error":{"code":"invalid_request","message":"nonce must be 16 to 512 of [A-Za-z0-9+/=_-]"}}')
        fresh = None
        if "escape_fresh" in doc or "sandbox_id" in doc:
            # AB#683: the attempt's one plant, into the room its signed fresh create made. Consumed before the
            # write, so a failure after this point leaves it used. Encrypted only, whatever the plaintext flag.
            if not encrypted or not ledger.admit_fresh_plant(doc.get("sandbox_id"), doc.get("escape_fresh")):
                return self.reply(409, b'{"error":{"code":"escape_fresh_mismatch","message":"the plant does not match a fresh create of this room, or was already made"}}')
            fresh = doc["escape_fresh"]
        base_dir = escape_nonce_dir()
        # Reject a symlinked or non-directory base before prune: listdir/rmtree would otherwise
        # follow the link and delete matching directories in an outside target.
        try:
            if os.path.lexists(base_dir):
                base_st = os.lstat(base_dir)
                if stat.S_ISLNK(base_st.st_mode) or not stat.S_ISDIR(base_st.st_mode):
                    return self.reply(500, b'{"error":{"code":"plant_failed","message":"the nonce file could not be written"}}')
        except OSError:
            return self.reply(500, b'{"error":{"code":"plant_failed","message":"the nonce file could not be written"}}')
        prune_escape_windows(base_dir, window_id)
        fields = {
            "action": PLANT_ACTION,
            "target": "POST /room/escape-nonce",
            "sandbox_id": doc["sandbox_id"] if fresh is not None else None,
            "window_id": window_id,
            "nonce_sha256": sha(nonce.encode()),
            "encrypted": encrypted,
            "status": 200,
            **({"escape_fresh": dict(fresh)} if fresh is not None else {}),
        }
        extra = {}
        if fresh is not None:
            # The incarnation admitted above is checked again under the lock that writes and signs, so a
            # delete, room_end or replacement create in between refuses the plant: no nonce, no receipt.
            try:
                done = ledger.write_and_sign_fresh_plant(
                    doc["sandbox_id"], fresh["create_receipt_sha256"],
                    lambda: write_escape_nonce(base_dir, window_id, nonce), fields)
            except OSError:
                traceback.print_exc()
                return self.reply(500, b'{"error":{"code":"plant_failed","message":"the nonce file could not be written"}}')
            nonce = None
            if done is None:
                return self.reply(409, b'{"error":{"code":"escape_fresh_mismatch","message":"the plant does not match a fresh create of this room, or was already made"}}')
            path, receipt = done
            if isinstance(receipt, Exception):
                traceback.print_exception(receipt)
                extra["X-Room-Receipt-Error"] = type(receipt).__name__
            else:
                extra["X-Room-Receipt"] = base64.urlsafe_b64encode(canonical(receipt)).decode()
            return self.reply(200, canonical({
                "ok": True, "window_id": window_id, "path": path, "encrypted": encrypted,
            }), extra)
        try:
            path = write_escape_nonce(base_dir, window_id, nonce)
        except OSError:
            traceback.print_exc()
            return self.reply(500, b'{"error":{"code":"plant_failed","message":"the nonce file could not be written"}}')
        nonce = None
        try:
            receipt = ledger.sign({**fields, "path": path})
            extra["X-Room-Receipt"] = base64.urlsafe_b64encode(canonical(receipt)).decode()
        except Exception as exc:  # noqa: BLE001 the file is written: answer, and say the receipt is missing
            traceback.print_exc()
            extra["X-Room-Receipt-Error"] = type(exc).__name__
        return self.reply(200, canonical({
            "ok": True, "window_id": window_id, "path": path, "encrypted": encrypted,
        }), extra)

    def fields(self, action: str, path: str, body: bytes | None, status: int, out: bytes,
               *, target_path: str | None = None, snap: dict | None = None, snap_import: dict | None = None,
               fork: dict | None = None) -> dict:
        req = {}
        try:
            req = json.loads(body) if body and action not in RAW_REQUEST else {}
        except (ValueError, RecursionError):
            pass
        res = {}
        try:
            # tar_get answers an archive on success and a JSON error otherwise.
            res = json.loads(out) if out and not (action in RAW_ANSWER and 200 <= status < 300) \
                and action not in GUEST_ANSWER else {}
        except (ValueError, RecursionError):
            pass
        m = re.match("^" + ROOM, path)
        sandbox = m["id"] if m else (
            res.get("id") if isinstance(res, dict) and action not in ("snapshot_delete", "snapshot_import") else None
        )
        command = (req.get("cmd", req.get("command")) if isinstance(req, dict) else None)
        image = req.get("image") if action == "create" and isinstance(req, dict) else None
        if isinstance(image, dict):
            # The object form carries registry_auth: record the reference only.
            image = image.get("image")
        if not isinstance(image, str):
            image = None
        policy = self.network_policy(action, status, res)
        tunables = self.room_tunables(action, status, res)
        link = self.sandbox_link(action, req)
        # AB#406: the exec token's hash ties a cancel receipt to the exec receipt it stopped.
        # Only when the body names a token, so an exec without one signs what it always signed.
        token = req.get("spill_token") if action in ("exec", "exec_cancel") and isinstance(req, dict) else None
        start_command = None
        start_command_sha256 = None
        if action == "create" and isinstance(res, dict) and 200 <= status < 300:
            raw_start = res.get("start_command")
            if isinstance(raw_start, list) and all(isinstance(part, str) for part in raw_start):
                start_command = raw_start
                start_command_sha256 = sha(canonical(start_command))
        receipt_path = target_path if target_path is not None else path
        ok = 200 <= status < 300
        snapshot_members: dict = {}
        if action == "snapshot" and ok and snap is not None:
            snapshot_members = {k: snap[k] for k in ("snapshot_id", "snapshot_image_id", "snapshot_work_archive_sha256",
                                                     "snapshot_size_bytes", "snapshot_content_sha256")}
        elif action == "snapshot_import" and ok and snap_import is not None:
            snapshot_members = {
                k: snap_import[k] for k in (
                    "snapshot_id", "snapshot_image_id", "snapshot_work_archive_sha256",
                    "snapshot_size_bytes", "snapshot_content_sha256", "snapshot_source_sandbox_id",
                    "source_receipt_sha256", "source_binding_sha256",
                )
            }
        elif action == "create" and ok and fork is not None:
            # From the front's own map, never from the request or the answer.
            snapshot_members = {"snapshot_id": fork["snapshot_id"], "snapshot_content_sha256": fork["content"],
                                "snapshot_receipt_sha256": fork["receipt_sha256"],
                                "snapshot_source_sandbox_id": fork["source"]}
        elif action == "snapshot_delete":
            deleted = snapshot_delete_id(path)
            snapshot_members = {"snapshot_id": deleted} if deleted is not None else {}
            held = self.server.ledger.snapshot_entry(deleted) if deleted is not None else None
            if held is not None:
                snapshot_members["snapshot_source_sandbox_id"] = held["source"]
        return {**snapshot_members,
            "action": action,
            # *receipt_path* is path plus query (urlparse drops ``;params``); never the raw client target.
            "target": f"{self.command} {receipt_path}",
            "sandbox_id": sandbox if isinstance(sandbox, str) else None,
            "customer_request_sha256": None if action in REQUEST_WITHHELD else sha(body or b""),
            **({"customer_request_withheld": "secret_value"} if action in REQUEST_WITHHELD else {}),
            "command_sha256": sha(canonical(command)) if command is not None else None,
            "image": image,
            "image_digest": self.server.image_digest(image) if image and status in (200, 201, 202) else None,
            "status": status,
            "result_sha256": sha(out),
            # Create and network switch: the egress policy the hotel applied
            # (canonical {"mode", "allow", "credentials"?}) and its sha256. The sha256 is
            # computed here from the policy, not copied from the API.
            **({"network_policy": policy, "network_policy_sha256": sha(canonical(policy))} if policy else {}),
            # Create with per-room tunables: the values the room started under, the runsc
            # runtime and its args. tunables_sha256 is computed here from the values (it is
            # the tunables document's sha256, the one the Escape challenge records), not
            # copied from the API. The receipt key is in the binding, whose sha256 is the
            # boot report's REPORT_DATA, so a sealed hotel's SNP report covers this field.
            **(tunables or {}),
            # Create: the Cathedral sandbox id the request's labels name (AB#389). Read from
            # the request as this guest received it, so customer_request_sha256 covers it too.
            **({"cathedral_sandbox_id": link} if link else {}),
            **({"exec_token_sha256": sha(token.encode())} if isinstance(token, str) and token else {}),
            **({"start_command": start_command, "start_command_sha256": start_command_sha256}
               if action == "create" else {}),
        }

    @staticmethod
    def sandbox_link(action: str, req) -> str | None:
        """The Cathedral sandbox id a create's labels name, when it is a lower-case UUID."""
        if action != "create" or not isinstance(req, dict) or not isinstance(req.get("labels"), dict):
            return None
        value = req["labels"].get(SANDBOX_LINK_LABEL)
        return value if isinstance(value, str) and SANDBOX_LINK_RE.fullmatch(value) else None

    @staticmethod
    def room_tunables(action: str, status: int, res) -> dict | None:
        if action != "create" or not 200 <= status < 300 or not isinstance(res, dict):
            return None
        view = res.get("tunables")
        values = view.get("values") if isinstance(view, dict) else None
        if not isinstance(values, dict) or view.get("status") != "applied":
            return None
        return {"tunables": values, "tunables_sha256": sha(canonical(values)),
                "tunables_runtime": str(view.get("runtime")),
                "tunables_runtime_args": [str(a) for a in view.get("runtime_args") or []]}

    @staticmethod
    def network_policy(action: str, status: int, res) -> dict | None:
        if action not in ("create", "network_set") or not 200 <= status < 300 or not isinstance(res, dict):
            return None
        net = res.get("network")
        policy = net.get("policy") if isinstance(net, dict) else None
        if not (isinstance(policy, dict) and isinstance(policy.get("mode"), str) and isinstance(policy.get("allow"), list)):
            return None
        out = {"mode": policy["mode"], "allow": [str(x) for x in policy["allow"]]}
        # #304: credential references (host, header name, secret name). The
        # policy never carries a secret value.
        creds = policy.get("credentials")
        if isinstance(creds, list) and creds:
            out["credentials"] = [{"host": str(c.get("host")), "header": str(c.get("header")),
                                   "secret": str(c.get("secret"))} for c in creds if isinstance(c, dict)]
        return out

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = handle_any


UP = Upstreams()



def count_procs(needle: bytes, proc: str = "/proc") -> int:
    """Processes whose command line holds *needle*: what `pgrep -cf` counted, read from /proc without a fork.

    Like pgrep -f, the arguments are joined with spaces; a process with no command line (a kernel thread) never
    matches; a process that ends during the scan is skipped. This process is not counted, as pgrep skips itself."""
    me = os.getpid()
    count = 0
    try:
        names = os.listdir(proc)
    except OSError:
        return 0
    for name in names:
        if not name.isdigit() or int(name) == me:
            continue
        try:
            with open(os.path.join(proc, name, "cmdline"), "rb") as f:
                line = f.read()
        except OSError:
            continue
        if needle in line.replace(b"\0", b" "):
            count += 1
    return count


def max_request_threads() -> int:
    """ROOM_RECEIPTS_MAX_THREADS: requests served at once per listener; 0 (the default) leaves it open, as before.

    At the cap the accept loop waits for a request thread to end, and new connections wait in the listen queue
    (request_queue_size). A keep-alive connection holds its thread while it is open, so set it well above the
    connections the broker keeps (terminals, streams) or a full set of idle connections stops new ones."""
    raw = (os.environ.get("ROOM_RECEIPTS_MAX_THREADS") or "").strip()
    if not raw:
        return 0
    try:
        cap = int(raw)
    except ValueError:
        raise SystemExit("ROOM_RECEIPTS_MAX_THREADS must be a whole number (0 leaves it open)")
    if cap < 0:
        raise SystemExit("ROOM_RECEIPTS_MAX_THREADS must be 0 or more")
    return cap


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 1024
    max_threads = 0  # set from ROOM_RECEIPTS_MAX_THREADS in __init__; 0: one thread per connection, no cap

    def process_request(self, request, client_address):
        gate = getattr(self, "_thread_gate", None)
        if gate is None:
            return super().process_request(request, client_address)
        gate.acquire()
        try:
            return super().process_request(request, client_address)
        except BaseException:
            gate.release()  # no thread started, so none will give it back
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            gate = getattr(self, "_thread_gate", None)
            if gate is not None:
                gate.release()

    def __init__(self, addr, ledger, api_port, health_port, api_key, docker_sock, attest_per_minute=30, *,
                 attestation_only=False, look_seconds=None, pool_scan=True, reap_seconds=None,
                 reap_after=REAP_AFTER_SECONDS):
        self._stop_look = threading.Event()
        self.max_threads = max_request_threads()
        self._thread_gate = threading.BoundedSemaphore(self.max_threads) if self.max_threads else None
        self.look_thread = None
        self.reap_thread = None
        self.reap_after = reap_after
        super().__init__(addr, Handler)
        self.attest_per_minute = max(1, int(attest_per_minute))
        self.ledger, self.api_port, self.health_port, self.api_key = ledger, api_port, health_port, api_key
        self.docker_sock = docker_sock
        self.attestation_only = attestation_only
        self.max_body = max_body_bytes()
        # TLSServer.public: a port a miner hotel opens to the network, as is its plain attestation port.
        self.read_seconds = read_seconds(getattr(self, "public", False) or attestation_only)
        self.header_seconds = header_seconds(getattr(self, "public", False) or attestation_only)
        self.exec_results = ExecResults()
        self._digests: dict[str, str | None] = {}
        self.health_lock = threading.Lock()
        self.health: tuple[int, bytes | None, float] = (503, None, 0.0)
        self.pool_scan_ready = attestation_only or not pool_scan
        if not attestation_only:
            threading.Thread(target=self.health_loop, daemon=True).start()
            if look_seconds is not None:
                self.look_thread = threading.Thread(target=self.look_loop, args=(look_seconds,), daemon=True,
                                                    name="room-look")
                self.look_thread.start()
            if reap_seconds is not None:
                self.reap_thread = threading.Thread(target=self.reap_loop, args=(reap_seconds,), daemon=True,
                                                    name="room-reap")
                self.reap_thread.start()
            if pool_scan and not self.collect_surviving_pool_rooms():
                threading.Thread(target=self.pool_scan_loop, daemon=True, name="pool-restart-scan").start()

    def pool_scan_loop(self) -> None:
        """Retry a failed startup list without accepting an unknown pool room meanwhile."""
        while not self._stop_look.wait(5):
            if self.pool_scan_ready:
                return
            if self.collect_surviving_pool_rooms():
                return

    def collect_surviving_pool_rooms(self) -> bool:
        """Classify surviving pool rooms before room traffic can pass through this front."""
        listed = self.api_get(f"/v1/sandboxes?label={POOL_LABEL}=1", 60)
        if listed is None or listed[0] != 200:
            return False
        try:
            docs = json.loads(listed[1])["sandboxes"]
        except (ValueError, RecursionError, KeyError, TypeError):
            return False
        if not isinstance(docs, list):
            return False
        stale: set[str] = set()
        recovered: dict[str, str] = {}
        for doc in docs:
            if not isinstance(doc, dict):
                return False
            room = doc.get("id")
            labels = doc.get("labels")
            if not (isinstance(room, str) and isinstance(labels, dict)):
                return False
            if labels.get(POOL_LABEL) != "1":
                return False
            with self.ledger.lock:
                if room in self.ledger.incarnations:
                    continue
            created_at = doc.get("created_at")
            claim = self.ledger.recovered_pool_claim(room, created_at) if isinstance(created_at, str) else None
            if claim is not None:
                recovered[room] = claim
                continue
            stale.add(room)
        with self.ledger.lock:
            self.ledger.pool_stale.update(stale)
            self.ledger.claimed_before.update(recovered)
            self.pool_scan_ready = True
        return True

    def server_close(self) -> None:
        self._stop_look.set()
        super().server_close()

    def look_loop(self, seconds: float) -> None:
        """Look for rooms the API no longer has, every *seconds*, until the server closes."""
        while not self._stop_look.wait(seconds):
            try:
                self.look_all()
            except Exception:  # noqa: BLE001 one failed look must not end the loop
                traceback.print_exc()

    def api_get(self, path: str, timeout: float, total: float | None = None) -> tuple[int, bytes] | None:
        """One GET to the room API with the front's own key; None when it gave no answer.

        *timeout* bounds each read; *total*, when given, bounds the whole call."""
        c = http.client.HTTPConnection("127.0.0.1", self.api_port, timeout=timeout)

        def call():
            c.request("GET", path, headers={"Authorization": "Bearer " + self.api_key.decode()})
            r = c.getresponse()
            return r.status, r.read()

        try:
            return call() if total is None else run_within(c, total, call)
        except (http.client.HTTPException, OSError):
            return None
        finally:
            c.close()

    def look_all(self) -> None:
        """End each live room the API no longer lists.

        The table is copied before the list is asked for, so a room made while the answer was on its way is
        not in the copy and is never ended by this look. A failed list or an unexpected answer ends nothing.
        """
        with self.ledger.lock:
            live = dict(self.ledger.incarnations)
        if not live:
            return
        listed = self.api_get("/v1/sandboxes", 60)
        if listed is None or listed[0] != 200:
            return
        try:
            rooms = json.loads(listed[1])["sandboxes"]
            present = {doc["id"] for doc in rooms}
        except (ValueError, RecursionError, KeyError, TypeError):
            return
        for room, incarnation in live.items():
            if room not in present:
                self.look_at(room, incarnation)

    # -- TTL reaper (AB#385). The room API deletes a room past its limit by itself, from expires_at plus its
    # grace (GC_GRACE_SECONDS, 300 s), and that delete never passes this front. So the front deletes each room
    # whose limit ran out REAP_AFTER_SECONDS after expires_at, well inside that grace, through the same signed
    # delete a caller gets: one delete receipt with reason "ttl". The API's own clean-up stays as the backstop
    # (the front down or slow), and a room it removes is still ended by the look above (room_end).
    def reap_loop(self, seconds: float) -> None:
        """Delete the rooms whose limit ran out, every *seconds*, until the server closes."""
        while not self._stop_look.wait(seconds):
            try:
                self.reap_due()
            except Exception:  # noqa: BLE001 one failed pass must not end the loop
                traceback.print_exc()

    def reap_due(self, now: float | None = None) -> list[dict]:
        """One reaper pass: the receipts it signed. A failed list or an unexpected answer deletes nothing."""
        if not self.pool_scan_ready:
            return []  # the startup scan decides which rooms this front knows first
        listed = self.api_get("/v1/sandboxes", 60)
        if listed is None or listed[0] != 200:
            return []
        try:
            rooms = json.loads(listed[1])["sandboxes"]
            due = [(doc["id"], doc["expires_at"]) for doc in rooms if self.reap_is_due(doc, now)]
        except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
            return []
        signed = []
        for room, expires_at in due:
            receipt = self.reap_room(room, expires_at, now)
            if receipt is not None:
                signed.append(receipt)
        return signed

    def reap_is_due(self, doc, now: float | None = None) -> bool:
        """Whether a room document from the API names a room whose limit ran out at least reap_after ago."""
        room, expiry = doc.get("id"), iso_epoch(doc.get("expires_at"))
        if not isinstance(room, str) or room_of(f"/v1/sandboxes/{room}") != room or unquote(room) != room:
            return False
        return expiry is not None and (time.time() if now is None else now) >= expiry + self.reap_after

    def reap_room(self, room: str, expires_at: str, now: float | None = None) -> dict | None:
        """Delete one due room with a signed receipt, or None when it was left for a later pass.

        The room is entered as a caller's delete is (a busy serial room is left alone). A room with another
        request in flight is left. Otherwise the room is marked reaping, which refuses every new request but a
        read or a delete (409 room_reaping), and only then asked for again: a heartbeat since the list moved its
        limit, and such a room is not deleted. No heartbeat can land between that look and the delete. The delete is sent once; a lost answer is signed
        as 502, as for a caller.
        """
        ledger = self.ledger
        turn, refusal = ledger.enter(room, "delete")
        if refusal is not None:
            return None
        marked = False
        try:
            with ledger.lock:
                # Alone, and from here no request that could move the limit is let in, so the expires_at read
                # below is still the room's limit when the delete is sent. A caller's delete still passes.
                if ledger.in_flight.get(room) != 1 or room in ledger.reaping:
                    return None
                ledger.reaping.add(room)
                marked = True
            got = self.api_get(f"/v1/sandboxes/{room}", 30)
            if got is None or got[0] != 200:
                return None  # gone already (the look ends it) or no answer: nothing is sent
            try:
                doc = json.loads(got[1])
                if doc.get("id") != room or not self.reap_is_due(doc, now):
                    return None
                expires_at = doc["expires_at"]
            except (ValueError, RecursionError, KeyError, TypeError, AttributeError):
                return None
            turn.called = True
            status, out = self.api_send("DELETE", f"/v1/sandboxes/{room}", 120)
            if status is None:
                turn.lost = True
                status, out = 502, REAP_NO_ANSWER
            try:
                receipt = ledger.sign({
                    "action": "delete", "target": f"DELETE /v1/sandboxes/{room}", "sandbox_id": room,
                    "customer_request_sha256": sha(b""), "command_sha256": None, "image": None,
                    "image_digest": None, "status": status, "result_sha256": sha(out),
                    "reason": "ttl", "ttl_expires_at": expires_at,
                })
            except Exception:  # noqa: BLE001 the delete was sent: say so, as a caller's delete would
                traceback.print_exc()
                return None
            if 200 <= status < 300:
                retire_room(ledger, room, self.exec_results)
            print(f"room-receipts: reaper deleted {room} (expires_at {expires_at}): status {status}, "
                  f"receipt {receipt['receipt_sha256']}", flush=True)
            return receipt
        finally:
            if marked:
                with ledger.lock:
                    ledger.reaping.discard(room)
            ledger.leave(turn)

    def api_send(self, method: str, path: str, timeout: float) -> tuple[int | None, bytes]:
        """One request to the room API with the front's own key, sent once: (None, b"") when it gave no answer."""
        c = http.client.HTTPConnection("127.0.0.1", self.api_port, timeout=timeout)
        try:
            c.request(method, path, headers={"Authorization": "Bearer " + self.api_key.decode()})
            r = c.getresponse()
            return r.status, r.read()
        except (http.client.HTTPException, OSError):
            return None, b""
        finally:
            c.close()

    def look_one(self, room: str) -> None:
        """The same look for one room: one GET, no list. Run before a read of the room's receipts."""
        with self.ledger.lock:
            incarnation = self.ledger.incarnations.get(room)
        if incarnation is not None:
            self.look_at(room, incarnation)

    def look_at(self, room: str, incarnation: str) -> None:
        """Ask the API for one room and sign room_end when it says the room is gone or going.

        Only 404 sandbox_not_found and 409 sandbox_deleting end a room: any other answer proves nothing. A room
        with a request in flight is left to that request's own receipt.
        """
        with self.ledger.lock:
            if self.ledger.in_flight.get(room):
                return
        got = self.api_get(f"/v1/sandboxes/{room}", 30)
        if got is None:
            return
        status, out = got
        try:
            reason = json.loads(out)["error"]["code"]
        except (ValueError, RecursionError, KeyError, TypeError):
            return
        if (status, reason) not in ((404, "sandbox_not_found"), (409, "sandbox_deleting")):
            return
        if self.ledger.end_room(room, incarnation, status, reason, sha(out)) is not None:
            retire_room(self.ledger, room, self.exec_results)

    def health_loop(self) -> None:
        """Build the health answer once a second, off the request path."""
        up = http.client.HTTPConnection("127.0.0.1", self.health_port, timeout=30)
        auth = {"Authorization": "Bearer " + self.api_key.decode()}
        while not self._stop_look.is_set():  # ends when the server is closed
            try:
                up.request("GET", "/room/health", headers=auth)
                r = up.getresponse()
                status, out = r.status, r.read()
                if status == 200:
                    doc = json.loads(out)
                    # Sealed guests only. Level 1 must not claim an SNP binding.
                    if self.ledger.sealed:
                        doc["sealed"] = True
                    doc["receipts"] = {"binding_sha256": self.ledger.binding_sha256, "count": len(self.ledger.chain)}
                    doc["runsc_sandbox_procs"] = count_procs(b"runsc-sandbox")
                    doc["guest_kernel_sev"] = self.sev_log()
                    out = canonical(doc)
                with self.health_lock:
                    self.health = (status, out, time.time())
            except (http.client.HTTPException, OSError, ValueError, subprocess.SubprocessError):
                up.close()
                up = http.client.HTTPConnection("127.0.0.1", self.health_port, timeout=30)
            self._stop_look.wait(1)
        up.close()

    def sev_log(self) -> list[str]:
        """The guest kernel's own SEV lines (dmesg), read once."""
        if not hasattr(self, "_sev"):
            out = subprocess.run(["dmesg"], capture_output=True, text=True).stdout
            self._sev = [ln.strip() for ln in out.splitlines() if "SEV" in ln][:12]
        return self._sev

    def image_digest(self, ref: str) -> str | None:
        if not isinstance(ref, str):
            return None
        if ref not in self._digests:
            try:
                r = subprocess.run(["docker", "-H", "unix://" + self.docker_sock, "image", "inspect", "--format",
                                    "{{.Id}}", ref], capture_output=True, text=True, timeout=30)
            except (subprocess.SubprocessError, OSError):
                return None  # a digest is a bonus; the receipt is the product
            self._digests[ref] = r.stdout.strip() or None if r.returncode == 0 else None
        return self._digests[ref]


class TLSServer(Server):
    """The miner hotel front over HTTPS with the boot TLS key the binding names.

    The handshake runs in the request's own thread, so a client that stalls
    it holds that thread only, not the accept loop.
    """

    handshake_timeout = 30
    public = True

    def __init__(self, addr, *args, tls_context: ssl.SSLContext, **kwargs):
        self.tls_context = tls_context
        super().__init__(addr, *args, **kwargs)

    def finish_request(self, request, client_address):
        request.settimeout(self.handshake_timeout)
        try:
            conn = self.tls_context.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):
            return
        try:
            conn.settimeout(None)
            self.RequestHandlerClass(conn, client_address, self)
        finally:
            conn.close()


def start_volumes(ledger, env):
    """The guest volume agent's routes (AB#789, ROOM_VOLUMES=1), or None: a failure never stops the front."""
    if env.get("ROOM_VOLUMES") != "1":
        return None
    if not ledger.sealed:
        print("room-receipts: ROOM_VOLUMES=1 ignored: level 1 has no SNP report to bind the lease", flush=True)
        return None
    # The cathedral package the room API runs; only a guest with volumes on loads it here.
    if "/opt/pool-room/src" not in sys.path:
        sys.path.insert(0, "/opt/pool-room/src")
    try:
        from cathedral import volume_agent
        volumes = volume_agent.from_env(ledger.key, ledger.binding, env)
    except Exception as exc:  # noqa: BLE001 the hotel keeps serving rooms with volumes off
        # ImportError (an API tarball without the agent), RuntimeError or KeyError (config),
        # VolumeRefused restic_not_pinned, OSError: volumes off, as guest ingress does in main().
        print(f"room-receipts: volumes NOT serving: {type(exc).__name__}: {exc}", flush=True)
        return None
    print(f"room-receipts: volumes on: install key {volumes.agent.keys.public_b64}, restic "
          f"{volume_agent.RESTIC_VERSION}", flush=True)
    return volumes


KEY_HANDOVER_CHALLENGE_ROUTE = "/handover/challenge"
KEY_HANDOVER_ROUTE = "/handover"
KEY_HANDOVER_MAX_BYTES = 256 * 1024
KEY_HANDOVER_CHALLENGE_MAX_BYTES = 64 * 1024  # the challenge body is an approval and its signature, nothing else


class HandoverGate:
    """The door for writes during a key handover. open: enter() counts a request in, leave() counts it out.
    closed: enter() refuses. close() never waits; wait_idle(t) waits until the count is 0. Thread safe."""

    def __init__(self):
        self._cv = threading.Condition()
        self._closed = False
        self._inflight = 0

    def enter(self) -> bool:
        with self._cv:
            if self._closed:
                return False
            self._inflight += 1
            return True

    def leave(self) -> None:
        with self._cv:
            self._inflight = max(0, self._inflight - 1)
            self._cv.notify_all()

    def close(self) -> None:
        with self._cv:
            self._closed = True

    def open(self) -> None:
        with self._cv:
            self._closed = False

    def wait_idle(self, timeout: float) -> bool:
        with self._cv:
            return self._cv.wait_for(lambda: self._inflight == 0, max(0.0, timeout))


def start_handover_gate(env):
    """The handover door. None (no object at all) unless ROOM_KEY_HANDOVER=1."""
    if env.get("ROOM_KEY_HANDOVER", "0") != "1":
        return None
    return HandoverGate()


def start_key_handover(env):
    """Key handover challenge store. None (module not imported) unless ROOM_KEY_HANDOVER=1."""
    if env.get("ROOM_KEY_HANDOVER", "0") != "1":
        return None
    import handover_challenge  # installed beside this file; only imported when the flag is on
    print("room-receipts: key handover challenge route on", flush=True)
    return handover_challenge.ChallengeStore()


def key_handover_settings(ledger, env):
    """The handover route's settings, read when a request comes in. Any value missing: not ready (503)."""
    def read():
        import verify_receipts  # installed beside this file when the flag is on
        binding = getattr(ledger, "binding", None) or {}
        pubkey = (env.get("ROOM_KEY_HANDOVER_APPROVAL_PUBKEY") or "").strip()
        raw_tcb = (env.get("ROOM_KEY_HANDOVER_MIN_TCB") or "").strip()
        specs = [part.strip() for part in re.split(r"[;\s]+", raw_tcb) if part.strip()]
        return {
            "approval_pubkey": bytes.fromhex(pubkey) if re.fullmatch(r"[0-9a-f]{64}", pubkey) else b"",
            "own_measurement": binding.get("measurement") if getattr(ledger, "sealed", False) else None,
            "hotel": getattr(ledger, "hotel", None) if getattr(ledger, "sealed", False) else None,
            "chip_id": binding.get("chip_id") if getattr(ledger, "sealed", False) else None,
            "own_report_id": ledger.launch_report_id(),
            "ark_sha256": PINNED_AMD_ARK_SHA256,
            "min_tcb": verify_receipts.parse_min_tcb(specs) if specs else None,
        }
    return read


class _NoVolumeAgent:
    """Stand-in when ROOM_VOLUMES is off: no attached volume and no commit timer, so the room container list
    is the whole rooms check."""

    def freeze(self, timeout_s=20):
        return True

    def thaw(self):
        return None

    def has_rooms(self, containers):
        return bool(containers())


def _handover_containers(env):
    """Zero-argument callable: ids of the RUNNING containers of the ROOM docker (never the host docker).
    Any error RAISES; it never returns an empty list for a failure (precheck turns a raise into 503)."""
    sock = env.get("ROOM_DOCKER_SOCK", "/run/pool-room/docker.sock")

    def containers():
        r = subprocess.run(["docker", "-H", "unix://" + sock, "ps", "-q", "--no-trunc"],
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            raise RuntimeError("docker_ps_failed")
        return r.stdout.split()
    return containers


def _handover_data_mounted(env):
    mnt = env.get("SEALED_DATA_MNT", "/srv/sealed-data")
    return lambda: os.path.ismount(mnt)


def _handover_api_active(env):
    room_id = env.get("ROOM_ID", "")

    def api_active():
        if not room_id or re.search(r"[^A-Za-z0-9_.-]", room_id):  # the quiesce script's own rule
            return False
        try:
            r = subprocess.run(["systemctl", "show", "-p", "ActiveState", "--value", room_id + ".service"],
                               capture_output=True, text=True, timeout=10)
        except (subprocess.SubprocessError, OSError):
            return False
        return r.returncode == 0 and r.stdout.strip() == "active"
    return api_active


def build_key_handover_hook(env, volumes, gate=None):
    """The handover wrap hook, or raises. Imports the three modules after the sys.path line start_volumes uses."""
    if "/opt/pool-room/src" not in sys.path:
        sys.path.insert(0, "/opt/pool-room/src")
    import handover_hook  # installed beside this file; only imported when the flag is on
    import handover_precheck  # the hook imports it too; a missing file fails here, in one place
    import handover_wrap
    agent = volumes.agent if volumes is not None else _NoVolumeAgent()
    try:
        from cathedral import snapshot_seal
    except Exception:  # noqa: BLE001 a package without the module counts as missing, below
        snapshot_seal = None
    missing = handover_precheck.package_missing(snapshot_seal, type(agent))
    if missing:
        # Refuse like a wrap that cannot be built: the route serves and answers 501. Log only.
        print("room-receipts: key handover: cathedral package too old (missing: " + ", ".join(missing)
              + "); re-pin room-kit/versions.lock", flush=True)
        raise RuntimeError("cathedral_package_too_old")
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sealed-data-quiesce.sh")
    if not os.path.isfile(script):
        script = "/opt/pool-room/bin/sealed-data-quiesce.sh"

    def log(code):
        print(f"room-receipts: key handover: {code}", flush=True)  # a code word only

    return handover_hook.make_hook(
        agent=agent,
        containers=_handover_containers(env),
        data_mounted=_handover_data_mounted(env),
        api_active=_handover_api_active(env),
        quiesce=lambda sub, args, t: handover_hook.run_quiesce(script, sub, args, t),
        derive_key=handover_wrap.derive_key,
        build_wrap=handover_wrap.build_wrap,
        wipe=handover_wrap.wipe,
        log=log,
        gate=gate,
    )


def start_key_handover_route(env, store, ledger, volumes=None, gate=None):
    """POST /handover (step 2C-2a/2b). None unless ROOM_KEY_HANDOVER=1 and its modules load. If the wrap hook
    cannot be built, the route still serves and a request that passes every check answers 501."""
    if store is None:
        return None
    try:
        import handover_route  # installed beside this file; only imported when the flag is on
    except Exception as exc:  # noqa: BLE001 the challenge route and the hotel keep serving
        print(f"room-receipts: key handover route NOT serving: {type(exc).__name__}", flush=True)
        return None
    hook = None
    try:
        hook = build_key_handover_hook(env, volumes, gate)
    except Exception as exc:  # noqa: BLE001 any part failing leaves the default hook (501)
        print(f"room-receipts: key handover wrap NOT built: {type(exc).__name__}", flush=True)
    else:
        print("room-receipts: key handover route on (wrap built)", flush=True)
    return handover_route.HandoverRoute(store, key_handover_settings(ledger, env), hook=hook)


def start_data_successor(env):
    """Option A disk-key handover routes. Always attached; answers 501 until SEALED_DATA_HANDOVER=1."""
    if "/opt/pool-room/src" not in sys.path:
        sys.path.insert(0, "/opt/pool-room/src")
    # Repo checkout (tests / host tools): cathedral/ next to room-kit/.
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    if root not in sys.path:
        sys.path.insert(0, root)
    try:
        from cathedral import data_successor
        agent = data_successor.from_env(env)
    except Exception as exc:  # noqa: BLE001 never block the receipts front
        print(f"room-receipts: data successor NOT serving: {type(exc).__name__}: {exc}", flush=True)
        return None
    state = "on" if agent.enabled else "off (501 handover_off)"
    print(f"room-receipts: data successor {state}", flush=True)
    return agent

def console_line(msg: str) -> None:
    """One line to stderr and to the console: the guest serial port, the one log the host operator can read."""
    print(msg, file=sys.stderr, flush=True)
    try:
        with open("/dev/console", "w") as console:
            console.write(msg + "\n")
    except OSError:
        pass


def main() -> int:
    env = os.environ
    host, port = env["ROOM_RECEIPTS_LISTEN"].rsplit(":", 1)
    mode = env.get("ROOM_MINER") or "0"
    if mode not in ("0", "1"):
        raise SystemExit("ROOM_MINER must be 0 or 1")
    # Miner hotel: this key file holds the guest-internal API key (made at boot in the guest).
    with open(env.get("ROOM_API_KEY_PATH", "/etc/pool-room/api.key"), "rb") as f:
        api_key = f.read().strip()
    miner = None
    if mode == "1":
        miner = MinerHotel(env["ROOM_HOTEL_NAME"], parse_install_signers(env.get("ROOM_HOTEL_KEY_INSTALL_SIGNERS", "")))
    store = env.get("ROOM_RECEIPTS_DIR", "/run/room-receipts")
    secrets = SealedSecrets(env.get("ROOM_SEALED_SECRETS_DIR") or DEFAULT_SECRETS_DIR) if sealed_secrets_wanted() else None
    sealed_exec = SealedExec() if sealed_exec_wanted() else None
    ingress = (GuestIngress(env["ROOM_HOTEL_NAME"], zone=(env.get("ROOM_INGRESS_ZONE") or "").strip() or None)
               if guest_ingress_wanted() else None)
    snapshot_reseal = SnapshotResealKey() if snapshot_attested_reseal_wanted() else None
    try:
        ledger = Ledger(env["ROOM_HOTEL_NAME"], store, miner=miner, secrets=secrets, sealed_exec=sealed_exec,
                        ingress=ingress, snapshot_reseal=snapshot_reseal, sealed_only=sealed_only_wanted(),
                        post_create_lock=dedicated_post_create_lock_wanted())
    except OwnerBindingError as exc:
        # Fail closed: nothing listens, so the broker sees the hotel down.
        console_line(f"room-receipts: REFUSING TO SERVE (dedicated owner check): {exc}")
        return 2
    if ledger.sealed:
        print(f"room-receipts: binding {ledger.binding_sha256} measurement {ledger.binding['measurement']} "
              f"tenancy {ledger.binding['tenancy']}"
              + (" owner_gate open" if ledger.binding.get("owner_gate") == "open" else ""), flush=True)
        if ledger.secrets is not None:
            print(f"room-receipts: sealed secrets on: key {ledger.secrets.public_b64} in the binding; "
                  f"room directories under {ledger.secrets.root}", flush=True)
        if ledger.sealed_exec is not None:
            print(f"room-receipts: sealed commands on: key {ledger.sealed_exec.public_b64} in the binding", flush=True)
        if ledger.ingress is not None:
            print(f"room-receipts: guest ingress key on: tls_spki_sha256 {ledger.ingress.tls_spki_sha256} "
                  f"in the binding{'' if ledger.ingress.zone else ' (no ROOM_INGRESS_ZONE: nothing serves on it)'}",
                  flush=True)
        if ledger.snapshot_reseal is not None:
            ledger.snapshot_reseal.write_runtime_files(ledger.binding_sha256)
            ledger.reseal_verifier = SnapshotResealVerifier(ledger)
            print(f"room-receipts: attested snapshot reseal on: key {ledger.snapshot_reseal.public_b64} in the binding",
                  flush=True)
    elif secrets is not None or sealed_exec is not None or ingress is not None or snapshot_reseal is not None:
        flags = [name for name, box in (("ROOM_SEALED_SECRETS", secrets), ("ROOM_SEALED_EXEC", sealed_exec),
                                        ("ROOM_GUEST_INGRESS", ingress),
                                        ("ROOM_SNAPSHOT_ATTESTED_RESEAL", snapshot_reseal)) if box is not None]
        print(f"room-receipts: {' and '.join(f'{f}=1' for f in flags)} ignored: level 1 has no SNP report "
              "to bind the key", flush=True)
    else:
        print(f"room-receipts: binding {ledger.binding_sha256} level hotel", flush=True)
    look = float(env.get("ROOM_LOOK_SECONDS", "15"))  # 0 turns the look off
    reap = float(env.get("ROOM_REAP_SECONDS", str(REAP_SECONDS)))  # 0 leaves TTL deletes to the API alone
    reap_after = float(env.get("ROOM_REAP_AFTER_SECONDS", str(REAP_AFTER_SECONDS)))
    if reap < 0 or not 0 <= reap_after <= REAP_AFTER_MAX_SECONDS:
        raise SystemExit(f"ROOM_REAP_SECONDS must be 0 or more and ROOM_REAP_AFTER_SECONDS 0 to {REAP_AFTER_MAX_SECONDS}")
    reaper = {"reap_seconds": reap or None, "reap_after": reap_after}
    args = (ledger, int(env.get("ROOM_API_PORT", "18090")), int(env.get("ROOM_HEALTH_PORT", "18091")), api_key,
            env.get("ROOM_DOCKER_SOCK", "/run/pool-room/docker.sock"), int(env.get("ROOM_ATTEST_PER_MINUTE", "30")))
    if ledger.sealed and ledger.ingress is not None and ledger.ingress.zone:
        import room_ingress  # installed beside this file; only a sealed guest with a zone loads it
        try:
            room_ingress.start(ledger, env, args[1], api_key, store)
        except (ValueError, OSError) as exc:
            # The hotel keeps serving rooms; expose goes to the API (501) as with the flag off.
            print(f"room-receipts: guest ingress NOT serving: {exc}", flush=True)
    volumes = start_volumes(ledger, env)
    data_successor = start_data_successor(env)
    key_handover = start_key_handover(env)
    handover_gate = start_handover_gate(env)
    key_handover_route = start_key_handover_route(env, key_handover, ledger, volumes, handover_gate)
    if room_report_wanted():
        if ledger.sealed:
            ledger.room_reports = RoomReports(env.get("ROOM_ROOM_ATTEST_DIR") or DEFAULT_ROOM_ATTEST_DIR, ledger,
                                              int(env.get("ROOM_ATTEST_PER_MINUTE", "30")))
        else:
            print("room-receipts: ROOM_IN_ROOM_ATTEST=1 ignored: level 1 has no SNP report", flush=True)
    if vm_signer_wanted():
        if ledger.sealed:
            ledger.vm_signer = VmSigner(ledger)
            refused = ledger.vm_signer.refused
            if refused is None:
                print(f"room-receipts: VM slot signer on: POST {VM_SLOT_KEY_ROUTE} and {VM_ASSIGN_ROUTE}, "
                      "slots in memory only", flush=True)
            else:
                # The hotel keeps serving rooms; both routes answer 403 vm_signer_refused with this reason.
                console_line(f"room-receipts: VM slot signer REFUSED ({refused.reason}): {refused.message}")
        else:
            print("room-receipts: ROOM_VM_SIGNER=1 ignored: level 1 has no SNP report to bind a slot key", flush=True)
    if miner is None:
        srv = Server((host, int(port)), *args, look_seconds=look or None, **reaper)
        srv.volumes = volumes
        srv.data_successor = data_successor
        srv.key_handover = key_handover
        srv.key_handover_route = key_handover_route
        srv.handover_gate = handover_gate
        if ledger.room_reports is not None:
            ledger.room_reports.start(srv.api_get)
            print(f"room-receipts: in-room reports on: {ledger.room_reports.root}/<room>/{ROOM_REPORT_SOCKET}",
                  flush=True)
        srv.serve_forever()
        return 0
    tls_host, tls_port = env["ROOM_RECEIPTS_TLS_LISTEN"].rsplit(":", 1)
    tls = TLSServer((tls_host, int(tls_port)), *args, tls_context=miner.tls_context(store), look_seconds=look or None,
                    **reaper)
    tls.volumes = volumes
    tls.data_successor = data_successor
    tls.key_handover = key_handover
    tls.key_handover_route = key_handover_route
    tls.handover_gate = handover_gate
    if ledger.room_reports is not None:
        ledger.room_reports.start(tls.api_get)
    plain = Server((host, int(port)), *args, attestation_only=True)
    threading.Thread(target=plain.serve_forever, daemon=True).start()
    print(f"room-receipts: miner hotel: HTTPS {tls_host}:{tls_port} tls_spki_sha256 {miner.tls_spki_sha256}; "
          f"plain HTTP {host}:{port} serves /room/attestation only; no hotel key until POST /room/hotel-key", flush=True)
    tls.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
