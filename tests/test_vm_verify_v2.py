"""AB 1033 piece 8: verify_vm.py v2, the customer's check of a premade VM (VM GA spec r6 2.4, r5 3.9).

The front's report and the VM's live and ack reports are signed by the synthetic AMD chains of
test_vm_verify.py. Identity, assignment, ack and live REPORT_DATA come from the shared vectors
(tests/fixtures/vm_identity_v2.json, vm_slot_proof_v1.json) and their Python references. A fake
guest answers as vmattest.RunV2 does (PR 876). No SNP hardware, no network, no real ssh.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from test_vm_verify import (FAKE_SSH, HOST_KEY, OTHER_HOST_KEY, PRODUCT, SPL_OIDS, _cert, ark_pin,  # noqa: F401
                            blob, cli, crl, files, make_report, pin_home, roots, tcb, vr, vv)

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("vm_slot_proof_ref_for_v2", REPO / "scripts" / "vm_slot_proof_ref.py")
ref = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ref)
gen = ref.gen

V2 = json.loads((REPO / "tests" / "fixtures" / "vm_identity_v2.json").read_text())
SP = json.loads((REPO / "tests" / "fixtures" / "vm_slot_proof_v1.json").read_text())
ID_A, ID_B = V2["identities"]["a"], V2["identities"]["b"]
ID_A_RAW = ID_A["identity_utf8"].encode("ascii")
ASG = V2["assignments"]["a-one-key"]
SHA = ASG["assignment_sha256"]
CUSTOMER = gen.ssh_ed25519_line(gen.key_public("customer-1"))
OPERATOR = gen.ssh_ed25519_line(gen.key_public("operator"))
CUSTOMER_PUB = CUSTOMER + " customer@example\n"  # the customer's .pub, comment and all
SLOT = "slot-000000000001"
FRONT_FAMILY = "genoa"
FRONT_CHIP = hashlib.sha512(b"v2 front chip").digest()
FRONT_MEASUREMENT = hashlib.sha384(b"v2 front build").hexdigest()
HOST = "203.0.113.10"


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def vm_measurement(identity: dict, vcpus: int = 4) -> str:
    """What the fake sev-snp-measure answers for an identity it has no table row for."""
    return hashlib.sha384((f"{vcpus}|" + identity["cmdline"]).encode()).hexdigest()


# ---- reports signed by one VCEK per chip, so a live report and an ack verify together ----------

_VCEKS: dict = {}


def sign_v(report: bytes, family: str, cache: Path, *, foreign_ask: bool = False) -> bytes:
    _, ask_key, ark, ask = roots(family)
    reported, chip = report[0x180:0x188], report[0x1A0:0x1E0]
    key = (family, chip, reported, foreign_ask)
    if key not in _VCEKS:
        vcek_key = ec.generate_private_key(ec.SECP384R1())
        exts = [("1.3.6.1.4.1.3704.1.4", chip[:8] if family == "turin" else chip)]
        for name, index in vr.TCB_COMPONENTS[family].items():
            n = reported[index]
            exts.append((SPL_OIDS[name], bytes([2, 2, 0, n]) if n >= 128 else bytes([2, 1, n])))
        issuer = rsa.generate_private_key(65537, 2048) if foreign_ask else ask_key
        _VCEKS[key] = (vcek_key, _cert("SEV-VCEK", f"SEV-{PRODUCT[family]}", vcek_key.public_key(), issuer, 3, exts))
    vcek_key, vcek = _VCEKS[key]
    r = bytearray(report)
    sig_r, sig_s = decode_dss_signature(vcek_key.sign(bytes(r[:0x2A0]), ec.ECDSA(hashes.SHA384())))
    r[0x2A0:0x2A0 + 72], r[0x2E8:0x2E8 + 72] = sig_r.to_bytes(72, "little"), sig_s.to_bytes(72, "little")
    cache.mkdir(parents=True, exist_ok=True)
    pem = serialization.Encoding.PEM
    (cache / f"{PRODUCT[family]}-cert_chain.pem").write_bytes(ask.public_bytes(pem) + ark.public_bytes(pem))
    (cache / f"vcek-{chip.hex()[:16]}-{reported.hex()}.der").write_bytes(vcek.public_bytes(serialization.Encoding.DER))
    return bytes(r)


# ---- the front and its slot proof -----------------------------------------------------------

def front_binding(receipt: str = "receipt-1", **change) -> dict:
    binding = {"schema": vv.FRONT_BINDING_SCHEMA, "hotel": "test-hotel-1", "boot_id": "00000000-0000-4000-8000-000000000001",
               "created_at": 1790000000, "receipt_key_ed25519_b64": b64(gen.key_public(receipt)),
               "measurement": FRONT_MEASUREMENT, "chip_id": FRONT_CHIP.hex(), "reported_tcb": tcb(FRONT_FAMILY).hex(),
               "policy": "0x30000", "host_data": "00" * 32, "kernel_cmdline": "rdinit=/init",
               "kernel_release": "6.12.0-test", "software": {"cathedral": "test", "room_kit": "test"}, "tenancy": "shared"}
    return {**binding, **change}


def other_assignment(lines: list[str], identity: dict = ID_A, key: str = "assignment-a", aid: str = "aa" * 16) -> dict:
    raw = gen.assignment_document(identity["identity_utf8"].encode("ascii"), aid, gen.authorized_keys(lines))
    return {"assignment_utf8": raw.decode("ascii"), "signature_hex": gen.key_sign(key, gen.assignment_message(raw)).hex(),
            "assignment_sha256": hashlib.sha256(raw).hexdigest()}


def make_proof(cache: Path | None, *, identity: dict = ID_A, assignment: dict = ASG, binding: dict | None = None,
               signer: str = "receipt-1", report_knobs: dict | None = None, foreign_ask: bool = False,
               report: bytes | None = None, drop: tuple = ()) -> bytes:
    """A slot proof as the front makes it (room_receipts.vm_slot_proof_bytes) over a sealed binding. With
    cache None the front's report is synthetic and unsigned: enough for the proof bytes alone."""
    binding = binding or front_binding()
    bsha = ref.binding_sha256(binding)
    if report is None:
        data = bytes.fromhex(bsha) + bytes(32)
        if cache is None:
            report = gen.synthetic_report(data)
        else:
            knobs = {"policy": int(binding["policy"], 16), "chip": bytes.fromhex(binding["chip_id"]), **(report_knobs or {})}
            report = sign_v(make_report(FRONT_FAMILY, report_data=data, measurement_hex=binding["measurement"],
                                        host_data_hex=binding["host_data"], **knobs), FRONT_FAMILY, cache,
                            foreign_ask=foreign_ask)
    sk = ref.slot_key_statement(binding["hotel"], bsha, SLOT, identity["assignment_public_key"])
    st = ref.assignment_statement(binding["hotel"], bsha, SLOT, assignment["assignment_sha256"], identity["identity_sha256"])
    raw = ref.slot_proof_document(assignment["assignment_utf8"].encode("ascii"), bytes.fromhex(assignment["signature_hex"]),
                                  ref.signed_statement(st, gen.key_sign(signer, ref.statement_message(st))), binding, report,
                                  ref.signed_statement(sk, gen.key_sign(signer, ref.statement_message(sk))))
    if drop:
        doc = json.loads(raw)
        target = doc
        for part in drop[:-1]:
            target = target[part]
        del target[drop[-1]]
        raw = gen.vm.canonical(doc)
    return raw


# ---- a v2 guest, as vmattest.RunV2 answers --------------------------------------------------

class GuestV2:
    """Stands in for exchange() on a claimed v2 VM: the live report v2 over the challenge, the host key and
    the installed assignment, and the ack this launch wrote, in one answer (PR 876 cathedral-attest)."""

    def __init__(self, family: str, cache: Path, *, installed: str = SHA, answer_sha: str | None = None,
                 ack_sha: str | None = None, ack_state: str = "installed", ack_host=HOST_KEY, shown=HOST_KEY,
                 measurement_hex: str | None = None, host_data_hex: str = ID_A["host_data_hex"],
                 live_knobs: dict | None = None, ack_knobs: dict | None = None, ack_report_id: bytes | None = None,
                 ack_body: bytes | None = None, drop: tuple = ()):
        self.family, self.cache, self.installed, self.shown = family, cache, installed, shown
        self.answer_sha = answer_sha or installed
        self.ack_sha, self.ack_state, self.ack_host = ack_sha or installed, ack_state, ack_host
        self.measurement = measurement_hex or vm_measurement(ID_A)
        self.host_data, self.live_knobs, self.ack_knobs = host_data_hex, live_knobs or {}, ack_knobs or {}
        self.ack_report_id, self.ack_body, self.drop = ack_report_id, ack_body, drop
        self.seen, self.remotes = [], []

    def __call__(self, host, port, user, ssh_key, challenge, remote=None):
        self.seen.append((host, port, user, ssh_key, challenge))
        self.remotes.append(remote)
        launch = {"measurement_hex": self.measurement, "host_data_hex": self.host_data}
        live = make_report(self.family, report_data=gen.live_report_data_v2(challenge, blob(HOST_KEY), self.installed),
                           **{**launch, **self.live_knobs})
        host_sha = gen.host_key_sha256(blob(self.ack_host))
        ack = bytearray(make_report(self.family, report_data=gen.ack_report_data(self.ack_state, self.ack_sha, host_sha),
                                    **{**launch, **self.ack_knobs}))
        if self.ack_report_id is not None:
            ack[0x140:0x160] = self.ack_report_id
        live, ack = sign_v(live, self.family, self.cache), sign_v(bytes(ack), self.family, self.cache)
        body = self.ack_body or gen.ack_body(self.ack_state, self.ack_sha, host_sha, ack)
        answer = {"schema": "cathedral.vm.guest-report/v2", "verification": "not_checked", "source": "SNP_GET_REPORT",
                  "report_b64": b64(live), "assignment_sha256": self.answer_sha, "ack_b64": b64(body)}
        for name in self.drop:
            del answer[name]
        return json.dumps(answer, separators=(",", ":")).encode() + b"\n", blob(self.shown)


def run_v2(files: dict, family: str, guest, proof: bytes | None = None, **override) -> dict:
    kwargs = {"bundle": files[family], "identity_raw": ID_A_RAW, "ssh_keys": CUSTOMER_PUB,
              "slot_proof_raw": proof if proof is not None else make_proof(files["cache"]),
              "front_measurements": [FRONT_MEASUREMENT], "front_ark_sha256": [ark_pin(FRONT_FAMILY)],
              "front_ark_crl": crl(FRONT_FAMILY), "vcpus": 4, "cpu_family": family, "ark_sha256": ark_pin(family),
              "host": HOST, "port": 22001, "user": "cathedral", "ssh_key": files["key"],
              "floor": vv.floor_for(family, None), "cache": str(files["cache"]), "ark_crl": crl(family),
              "tool": files["tool"], "exchange": guest}
    return vv.verify_v2(**{**kwargs, **override})


def refused_v2(files: dict, family: str, guest, proof: bytes | None = None, **override) -> vv.Refused:
    with pytest.raises(vv.Refused) as caught:
        run_v2(files, family, guest, proof, **override)
    return caught.value


# ---- PASS -----------------------------------------------------------------------------------

@pytest.mark.parametrize("family", ["genoa", "turin"])
def test_v2_happy_path_passes(files, family):
    guest = GuestV2(family, files["cache"])
    result = run_v2(files, family, guest)
    assert result["verdict"] == "PASS" and result["schema"] == "cathedral.vm.verify/v2"
    assert result["vm_id"] == ID_A["vm_id"] and result["identity_sha256"] == ID_A["identity_sha256"]
    assert result["assignment"] == {"sha256": SHA, "assignment_id": json.loads(ASG["assignment_utf8"])["assignment_id"],
                                    "slot_id": SLOT, "authorized_keys": [CUSTOMER]}
    assert result["front"]["hotel"] == "test-hotel-1" and result["front"]["measurement"] == FRONT_MEASUREMENT
    assert result["front"]["amd"]["certificate_status"]["ask_revocation"] == "not revoked"
    assert result["front"]["tcb_floor"]["generation"] == FRONT_FAMILY
    assert result["report"]["measurement"] == vm_measurement(ID_A)
    assert result["report"]["host_data"] == ID_A["host_data_hex"] == vv.vm_measure.host_data_v2(ID_A_RAW).hex()
    assert result["ack"]["state"] == "installed" and result["ack"]["report_id"] == result["report"]["report_id"]
    assert result["ssh"]["host_key"] == "ssh-ed25519 " + b64(blob(HOST_KEY))
    assert guest.remotes == [f"sudo -n /run/cathedral/bin/cathedral-attest {guest.seen[0][4].hex()}"]
    assert any("second instance" in line for line in result["does_not_prove"])


def test_v2_front_on_the_vm_family_uses_the_vm_crl(files):
    # The front is Genoa, like this VM: with no --front-ark-crl, --ark-crl serves both.
    result = run_v2(files, "genoa", GuestV2("genoa", files["cache"]), front_ark_crl=None)
    assert result["front"]["amd"]["certificate_status"]["ask_revocation"] == "not revoked"


def test_v2_front_ark_defaults_to_the_vm_ark(files):
    result = run_v2(files, "genoa", GuestV2("genoa", files["cache"]), front_ark_sha256=None)
    assert result["verdict"] == "PASS"


# ---- the front's attestation: wrong measurement, failing sealed policy, absent ----------------

@pytest.mark.parametrize("binding,knobs,words", [
    ({"measurement": hashlib.sha384(b"another front build").hexdigest()}, {}, "measurement differs"),
    ({"policy": hex(0x30000 | 1 << 19)}, {}, "debug"),
    ({"policy": hex(0x30000 | 1 << 18)}, {}, "migration agent"),
    ({"kernel_cmdline": "rdinit=/init cathedral.debug=1"}, {}, "debug build"),
    ({"reported_tcb": tcb(FRONT_FAMILY, snp=1).hex()}, {"tcbs": {o: tcb(FRONT_FAMILY, snp=1) for o in
                                                                (0x38, 0x180, 0x1E0, 0x1F0)}}, "TCB floor"),
])
def test_valid_slot_proof_with_a_bad_front_attestation_fails(files, binding, knobs, words):
    proof = make_proof(files["cache"], binding=front_binding(**binding), report_knobs=knobs)
    vv.check_slot_proof(proof, ID_A_RAW)  # the proof bytes alone check
    guest = GuestV2("turin", files["cache"])
    exc = refused_v2(files, "turin", guest, proof)
    assert exc.code == "front_attestation" and words in str(exc) and exc.exit_code == 1
    assert guest.seen == []  # refused before any connection


def test_front_report_from_an_unpinned_root_or_a_foreign_ask_fails(files):
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"]), front_ark_sha256=[ark_pin("turin")])
    assert exc.code == "front_attestation" and "pinned" in str(exc)
    proof = make_proof(files["cache"], foreign_ask=True)
    assert refused_v2(files, "turin", GuestV2("turin", files["cache"]), proof).code == "front_attestation"


def test_front_with_a_revoked_ask_fails(files):
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"]), front_ark_crl=crl(FRONT_FAMILY, revoked=True))
    assert exc.code == "front_attestation"


@pytest.mark.parametrize("drop", [("attestation",), ("attestation", "report_b64"), ("attestation", "binding")])
def test_slot_proof_without_its_attestation_fails(files, drop):
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"]), make_proof(files["cache"], drop=drop))
    assert exc.code == "slot_proof_invalid" and exc.exit_code == 1


def test_valid_proof_bytes_with_an_unsigned_front_report_fail(files):
    # The proof checks byte for byte, but its report is not signed by any AMD chain.
    proof = make_proof(None)
    vv.check_slot_proof(proof, ID_A_RAW)
    assert refused_v2(files, "turin", GuestV2("turin", files["cache"]), proof).code == "front_attestation"


def test_shared_vector_proof_has_no_sealed_front_and_fails(files):
    # PR 842's proof passes the proof checks, but its binding names no SNP launch: verify_attestation must run.
    proof = base64.b64decode(SP["proofs"]["a-one-key"]["proof_b64"])
    vv.check_slot_proof(proof, ID_A_RAW)
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"]), proof)
    assert exc.code == "front_attestation" and not isinstance(exc, vv.CannotCheck)


def test_front_measurements_are_required(files):
    for given in (None, [], ["00" * 47], ["zz" * 48]):
        exc = refused_v2(files, "turin", GuestV2("turin", files["cache"]), front_measurements=given)
        assert isinstance(exc, vv.CannotCheck) and exc.code == "front_measurement"


# ---- the VM's live report -------------------------------------------------------------------

def test_live_report_with_the_wrong_measurement_or_host_data_fails(files):
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"], measurement_hex=vm_measurement(ID_B)))
    assert exc.code == "measurement_mismatch"
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"]), vcpus=2)
    assert exc.code == "measurement_mismatch"
    # HOST_DATA v1 of the same identity bytes: a v1 launch never reads as v2.
    v1_domain = hashlib.sha256(b"cathedral-vm-v1\0" + hashlib.sha256(ID_A_RAW).digest()).hexdigest()
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"], host_data_hex=v1_domain))
    assert exc.code == "host_data_mismatch"


def test_live_report_with_a_failing_policy_or_chain_fails(files):
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"], live_knobs={"policy": 0x30000 | 1 << 19}))
    assert exc.code == "policy"
    exc = refused_v2(files, "genoa", GuestV2("genoa", files["cache"]), ark_sha256=ark_pin("turin"))
    assert exc.code == "amd_chain"


def test_live_report_bound_to_another_host_key_fails(files):
    assert refused_v2(files, "turin", GuestV2("turin", files["cache"], shown=OTHER_HOST_KEY)).code == "report_data_mismatch"


def test_answer_without_a_report_or_ack_fails(files):
    for drop in (("report_b64",), ("ack_b64",), ("assignment_sha256",)):
        exc = refused_v2(files, "turin", GuestV2("turin", files["cache"], drop=drop))
        assert exc.code == "answer_invalid", drop


# ---- the binding: this identity, this assignment, keys the front pinned ------------------------

def test_slot_proof_for_a_different_identity_fails(files):
    other = make_proof(files["cache"], identity=ID_B, assignment=V2["assignments"]["b-three-keys"])
    assert refused_v2(files, "turin", GuestV2("turin", files["cache"]), other).code == "slot_proof_identity"
    vector_b = base64.b64decode(SP["proofs"]["b-three-keys"]["proof_b64"])
    assert refused_v2(files, "turin", GuestV2("turin", files["cache"]), vector_b).code == "slot_proof_identity"


@pytest.mark.parametrize("lines", [[CUSTOMER, OPERATOR], [OPERATOR], [gen.ssh_ed25519_line(gen.key_public("customer-2"))]])
def test_slot_proof_for_a_different_assignment_fails(files, lines):
    """A proof the front signed for this slot, whose assignment is not the customer's key list:
    [customer, operator] is the r5 two-assignment attack."""
    proof = make_proof(files["cache"], assignment=other_assignment(lines))
    vv.check_slot_proof(proof, ID_A_RAW)
    guest = GuestV2("turin", files["cache"])
    assert refused_v2(files, "turin", guest, proof).code == "assignment_keys_mismatch" and guest.seen == []


def test_front_vouching_for_another_slot_key_fails(files):
    """The front signed a slot key statement for slot key B, and B signed an assignment naming identity a:
    every signature checks, but the slot is not the one identity a's assignment key names."""
    named_b = {**ID_A, "assignment_public_key": ID_B["assignment_public_key"]}
    signed_by_b = other_assignment([CUSTOMER], key="assignment-b")
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"]),
                     make_proof(files["cache"], identity=named_b, assignment=signed_by_b))
    assert exc.code == "slot_proof_identity"


def test_statements_signed_by_a_key_the_attested_binding_does_not_name_fail(files):
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"]), make_proof(files["cache"], signer="receipt-2"))
    assert exc.code == "slot_proof_signature"


def test_assignment_signed_by_another_slot_key_fails(files):
    forged = other_assignment([CUSTOMER], key="assignment-b")
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"]), make_proof(files["cache"], assignment=forged))
    assert exc.code == "assignment_signature"


def test_vm_that_installed_someone_elses_assignment_fails(files):
    theirs = other_assignment([OPERATOR])["assignment_sha256"]
    # The guest says so: the live answer names their assignment.
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"], installed=theirs))
    assert exc.code == "assignment_not_installed"
    # The answer names ours, but the signed live REPORT_DATA commits to theirs.
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"], installed=theirs, answer_sha=SHA, ack_sha=SHA))
    assert exc.code == "report_data_mismatch"


# ---- the ack ----------------------------------------------------------------------------------

def test_ack_digest_mismatch_fails(files):
    theirs = other_assignment([OPERATOR])["assignment_sha256"]
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"], ack_sha=theirs))
    assert exc.code == "ack_mismatch" and "another assignment" in str(exc)


@pytest.mark.parametrize("knobs,code", [
    ({"ack_state": "refused"}, "ack_mismatch"),
    ({"ack_host": OTHER_HOST_KEY}, "ack_mismatch"),
    ({"ack_report_id": hashlib.sha256(b"an earlier launch").digest()}, "ack_stale"),
    ({"ack_knobs": {"measurement_hex": vm_measurement(ID_B)}}, "ack_measurement_mismatch"),
    ({"ack_knobs": {"policy": 0x30000 | 1 << 18}}, "ack_policy"),
    ({"ack_knobs": {"chip": hashlib.sha256(b"another turin chip").digest()[:8] + bytes(56)}}, "ack_chip_mismatch"),
])
def test_ack_that_is_not_this_launchs_install_fails(files, knobs, code):
    assert refused_v2(files, "turin", GuestV2("turin", files["cache"], **knobs)).code == code


@pytest.mark.parametrize("case", V2["refused"]["acks"], ids=lambda c: c["name"])
def test_edited_or_malformed_ack_fails(files, case):
    guest = GuestV2("turin", files["cache"], ack_body=case["ack_body_utf8"].encode("ascii"))
    assert refused_v2(files, "turin", guest).code == "ack_invalid"


# ---- parity with the shared vectors -------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(SP["proofs"]))
def test_every_vector_proof_passes_the_proof_checks(name):
    case = SP["proofs"][name]
    identity = V2["identities"][case["identity"]]["identity_utf8"].encode("ascii")
    got = vv.check_slot_proof(base64.b64decode(case["proof_b64"]), identity)
    expect = case["expect"]
    assert (got["slot_id"], got["hotel"], got["binding_sha256"], got["assignment_sha256"], b64(got["authorized_keys"])) == \
        (expect["slot_id"], expect["hotel"], expect["binding_sha256"], expect["assignment_sha256"],
         expect["authorized_keys_b64"])


TYPED = {"slot_proof_invalid", "slot_proof_signature", "slot_proof_identity", "assignment_signature"}


@pytest.mark.parametrize("case", SP["refused"], ids=lambda c: c["name"])
def test_every_refused_vector_proof_is_refused(case):
    identity = V2["identities"][case["identity"]]["identity_utf8"].encode("ascii")
    with pytest.raises(vv.Refused) as caught:
        vv.check_slot_proof(base64.b64decode(case["proof_b64"]), identity)
    assert caught.value.code in TYPED and not isinstance(caught.value, vv.CannotCheck)


@pytest.mark.parametrize("case", V2["refused"]["assignments"], ids=lambda c: c["name"])
def test_every_refused_vector_assignment_is_refused_inside_a_proof(case):
    """Each refused assignment of PR 842, carried in a proof the front signed correctly for it."""
    try:
        identity = gen.parse_identity_v2(case["identity_utf8"].encode("ascii"))
    except gen.Refusal:
        pytest.skip("a v1 identity: verify_v2 never gets this far with it")
    raw = case["assignment_utf8"].encode("ascii")
    named = {"identity_utf8": case["identity_utf8"], "assignment_public_key": identity["assignment_public_key"],
             "identity_sha256": hashlib.sha256(case["identity_utf8"].encode("ascii")).hexdigest()}
    proof = make_proof(None, identity=named, assignment={"assignment_utf8": case["assignment_utf8"],
                                                         "signature_hex": case["signature_hex"],
                                                         "assignment_sha256": hashlib.sha256(raw).hexdigest()})
    with pytest.raises(vv.Refused) as caught:
        vv.check_slot_proof(proof, case["identity_utf8"].encode("ascii"))
    assert caught.value.code in TYPED and not isinstance(caught.value, vv.CannotCheck)


def test_live_report_data_v2_equals_the_shared_vectors():
    for case in V2["live_attest"]:
        got = vv.live_report_data_v2(bytes.fromhex(case["challenge_hex"]), bytes.fromhex(case["host_key_blob_hex"]),
                                     case["assignment_sha256"])
        assert got.hex() == case["report_data_hex"]


def test_constants_match_the_references():
    assert vv.SLOT_PROOF_SCHEMA == ref.SLOT_PROOF_SCHEMA and vv.SLOT_PROOF_FIELDS == ref.SLOT_PROOF_FIELDS
    assert vv.SLOT_PROOF_MAX == ref.SLOT_PROOF_MAX and vv.SLOT_PROOF_DEPTH == ref.SLOT_PROOF_DEPTH == vv.vm_measure.NESTING_MAX
    assert vv.SLOT_KEY_STATEMENT == (ref.SLOT_KEY_SCHEMA, ref.SLOT_KEY_PURPOSE, ref.SLOT_KEY_FIELDS)
    assert vv.ASSIGNMENT_STATEMENT == (ref.ASSIGNMENT_STATEMENT_SCHEMA, ref.ASSIGNMENT_STATEMENT_PURPOSE,
                                       ref.ASSIGNMENT_STATEMENT_FIELDS)
    assert vv.REPORT_DATA_DOMAIN_V2 == gen.REPORT_DOMAIN_V2


# ---- malformed, oversize and deeply nested inputs: a typed refusal, never a traceback ----------

def _deep(n: int) -> bytes:
    return b'{"a":' * n + b"1" + b"}" * n


PROOF = make_proof(None)
BAD_PROOFS = {
    "empty": b"",
    "oversize": b"{" + b" " * vv.SLOT_PROOF_MAX + b"}",
    "nested 7 deep": _deep(7),
    "nested 30000 deep": b"[" * 30000,
    "not JSON": b"not json",
    "not ASCII": PROOF.replace(b"test-hotel-1", "test-hötel".encode()),
    "a duplicate member": PROOF.replace(b'{"assignment_b64"', b'{"schema":"x","assignment_b64"', 1),
    "NaN": PROOF.replace(b'"created_at":1790000000', b'"created_at":NaN', 1),
    "a float": PROOF.replace(b'"created_at":1790000000', b'"created_at":1.5', 1),
    "a bool": PROOF.replace(b'"created_at":1790000000', b'"created_at":true', 1),
    "a list": PROOF.replace(b'"created_at":1790000000', b'"created_at":[1]', 1),
    "beyond int64": PROOF.replace(b'"created_at":1790000000', b'"created_at":9223372036854775808', 1),
    "a 5000 digit integer": PROOF.replace(b'"created_at":1790000000', b'"created_at":' + b"9" * 5000, 1),
    "a JSON array": b"[]",
    "not canonical": PROOF.replace(b'{"assignment_b64"', b'{ "assignment_b64"', 1),
}


@pytest.mark.parametrize("name", sorted(BAD_PROOFS))
def test_malformed_proofs_are_refused_with_a_type(name):
    with pytest.raises(vv.Refused) as caught:
        vv.check_slot_proof(BAD_PROOFS[name], ID_A_RAW)
    assert caught.value.code == "slot_proof_invalid" and not isinstance(caught.value, vv.CannotCheck)


@pytest.mark.parametrize("raw,code", [
    (b'{"report_b64":"' + b64(bytes(1184)).encode() + b'"}', "answer_invalid"),
    (b'{"report_b64":"' + b64(bytes(1184)).encode() + b'","assignment_sha256":"' + SHA.upper().encode()
     + b'","ack_b64":"AA=="}', "answer_invalid"),
    (b'{"report_b64":"' + b64(bytes(1184)).encode() + b'","assignment_sha256":"' + SHA.encode()
     + b'","ack_b64":"' + b"A" * (vv.ACK_B64_MAX + 4) + b'"}', "answer_invalid"),
    (b'{"report_b64":"' + b64(bytes(1184)).encode() + b'","assignment_sha256":"' + SHA.encode()
     + b'","ack_b64":"@@@@"}', "ack_invalid"),
    (b"[" * 60000, "answer_invalid"),
    (_deep(5000), "answer_invalid"),
])
def test_malformed_v2_answers_are_refused_with_a_type(raw, code):
    with pytest.raises(vv.Refused) as caught:
        vv.parse_answer_v2(raw)
    assert caught.value.code == code


@pytest.mark.parametrize("text", ["", "ssh-ed25519 not-base64\n", "no-pty " + CUSTOMER + "\n", "ssh-dss AAAA\n"])
def test_unreadable_key_list_cannot_be_checked(files, text):
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"]), ssh_keys=text)
    assert isinstance(exc, vv.CannotCheck) and exc.code == "ssh_keys"


def test_key_list_is_canonical_whatever_its_order_and_comments():
    assert vv.local_key_list(f"\n{OPERATOR} op\n{CUSTOMER} me\n{CUSTOMER}\n") == gen.authorized_keys([CUSTOMER, OPERATOR])


# ---- v1 input never takes the v2 path -----------------------------------------------------------

def test_identity_version_takes_v2_only_for_a_v2_identity(files):
    assert vv.identity_version(ID_A_RAW) == 2
    for raw in (files["identity"], b"{}", b"", b"not json", _deep(10), ID_A_RAW + b"\n"):
        assert vv.identity_version(raw) == 1


def test_v1_cli_never_calls_the_v2_path(cli, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("the v2 path ran for a v1 identity")
    monkeypatch.setattr(vv, "verify_v2", boom)
    monkeypatch.setattr(vv, "_main_v2", boom)
    code, result = cli()
    assert code == 0 and result["schema"] == "cathedral.vm.verify/v1" and result["verdict"] == "PASS"


def test_v2_flags_with_a_v1_identity_are_refused(cli, tmp_path):
    proof = tmp_path / "proof.json"
    proof.write_bytes(PROOF)
    code, result = cli("--slot-proof", str(proof))
    assert code == 2 and result["code"] == "identity_version"
    code, result = cli("--front-measurement", FRONT_MEASUREMENT)
    assert code == 2 and result["code"] == "identity_version"


def test_verify_v2_refuses_a_v1_identity(files):
    exc = refused_v2(files, "turin", GuestV2("turin", files["cache"]), identity_raw=files["identity"])
    assert isinstance(exc, vv.CannotCheck) and exc.code == "identity_invalid"


# ---- the command line for a v2 identity -----------------------------------------------------------

@pytest.fixture
def cli_v2(files, tmp_path, monkeypatch, capsys):
    """main() on a v2 identity, with a fake ssh that plays a prepared v2 answer."""
    ssh = tmp_path / "fake-ssh"
    ssh.write_text(FAKE_SSH.format(python=sys.executable))
    ssh.chmod(0o755)
    challenge = hashlib.sha256(b"v2 cli challenge").digest()
    monkeypatch.setattr(vv, "SSH_BIN", str(ssh))
    monkeypatch.setattr(vv, "new_challenge", lambda: challenge)
    paths = {name: tmp_path / name for name in ("identity.json", "proof.json", "answer.json", "ark.crl", "front.crl")}
    paths["identity.json"].write_bytes(ID_A_RAW)
    paths["proof.json"].write_bytes(make_proof(files["cache"]))
    paths["ark.crl"].write_bytes(crl("turin"))
    paths["front.crl"].write_bytes(crl(FRONT_FAMILY))
    out, _ = GuestV2("turin", files["cache"])(HOST, 22001, "cathedral", files["key"], challenge)
    paths["answer.json"].write_bytes(out)
    monkeypatch.setenv("FAKE_SSH_ARGV", str(tmp_path / "argv.json"))
    monkeypatch.setenv("FAKE_SSH_ANSWER", str(paths["answer.json"]))
    monkeypatch.setenv("FAKE_SSH_KNOWN", f"[{HOST}]:22001 ssh-ed25519 " + b64(blob(HOST_KEY)) + "\n")
    Path(files["key"] + ".pub").write_text(CUSTOMER_PUB)
    argv = ["--bundle", str(files["turin"]), "--identity", str(paths["identity.json"]), "--vcpus", "4",
            "--cpu-family", "turin", "--ark-sha256", ark_pin("turin"), "--host", HOST, "--port", "22001",
            "--ssh-key", files["key"], "--ark-crl", str(paths["ark.crl"]), "--kds-cache", str(files["cache"]),
            "--tool", files["tool"], "--slot-proof", str(paths["proof.json"]), "--front-measurement", FRONT_MEASUREMENT,
            "--front-ark-sha256", ark_pin(FRONT_FAMILY), "--front-ark-crl", str(paths["front.crl"])]

    def call(*extra: str, command: str = "verify", drop: tuple = ()) -> tuple[int, dict]:
        args = [a for i, a in enumerate(argv) if a not in drop and (i == 0 or argv[i - 1] not in drop)]
        code = vv.main([command] + args + list(extra))
        captured = capsys.readouterr()
        lines = captured.out.strip().splitlines()
        assert len(lines) == 1 and "Traceback" not in captured.err
        return code, json.loads(lines[0])

    call.paths = paths
    return call


def test_cli_v2_pass(cli_v2):
    code, result = cli_v2()
    assert code == 0 and result["verdict"] == "PASS" and result["schema"] == "cathedral.vm.verify/v2"


def test_cli_v2_needs_a_slot_proof_and_refuses_pin_and_create_key(cli_v2, files):
    code, result = cli_v2(drop=("--slot-proof",))
    assert code == 2 and result["code"] == "slot_proof_missing"
    code, result = cli_v2(command="pin")
    assert code == 2 and result["code"] == "pin_v2"
    code, result = cli_v2("--create-key", files["key"] + ".pub")
    assert code == 2 and result["code"] == "identity_version"
    code, result = cli_v2(drop=("--front-measurement",))
    assert code == 2 and result["code"] == "front_measurement"


@pytest.mark.parametrize("raw,verdict,exit_code", [
    (b"{" + b" " * (vv.SLOT_PROOF_MAX + 10) + b"}", "FAIL", 1),
    (b"{" * (4 * vv.SLOT_PROOF_MAX + 1), "ERROR", 2),
    (_deep(100000)[:vv.SLOT_PROOF_MAX], "FAIL", 1),
    (b"\xff\xfe", "FAIL", 1),
])
def test_cli_v2_malformed_proof_file_is_one_typed_json_line(cli_v2, raw, verdict, exit_code):
    cli_v2.paths["proof.json"].write_bytes(raw)
    code, result = cli_v2()
    assert code == exit_code and result["verdict"] == verdict and result["code"] == "slot_proof_invalid"
