"""vm_measure.py identity v2 (AB 1033, premade VMs): the real parser against the PR 842 vectors.

The vectors are written by scripts/make_vm_identity_v2_vectors.py, which has its own v2 reference.
This file holds the shipped functions to those bytes, and holds the v1 functions to refusing v2, so
every caller fails closed until it is taught v2. The host's create (--pool) and launcher take v2 only
through vm_measure.parse_identity_v1_or_v2 and launch_values(v2=True) (tests/test_vm_pool_assign.py);
verify_vm still refuses it.

Nothing here writes authorized_keys: a v2 identity has no SSH key field at all.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
KIT = ROOT / "room-kit" / "vm"
FIXTURES = ROOT / "tests" / "fixtures"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


vm = _load("vm_measure_for_v2_parser", KIT / "vm_measure.py")
VEC = json.loads((FIXTURES / "vm_identity_v2.json").read_text())
V1 = json.loads((FIXTURES / "vm_measure_v1.json").read_text())
IDS, REFUSED = VEC["identities"], VEC["refused"]["identities"]


def raw(text: str) -> bytes:
    return text.encode("ascii")


@pytest.mark.parametrize("name", sorted(IDS))
def test_v2_identity_vectors(name: str) -> None:
    want = IDS[name]
    data = raw(want["identity_utf8"])
    doc = vm.parse_identity_v2(data)
    assert (doc["version"], doc["schema"]) == (2, "cathedral.vm.identity/v2")
    assert "ssh_public_key" not in doc
    assert vm.identity_sha256_v2(data) == want["identity_sha256"]
    assert vm.host_data_v2(data).hex() == want["host_data_hex"]
    # Built from its parts, the document is the vector byte for byte.
    assert vm.identity_document_v2(want["vm_id"], want["assignment_public_key"], doc["base_root_verity"],
                                   doc["base_root_data_bytes"], salt_hex=want["salt_hex"]) == data
    # The measured cmdline is v1's: only the identity hash it names differs.
    assert want["cmdline"] == vm.cmdline(vm.CMDLINE_TEMPLATE_V1, want["identity_sha256"])


@pytest.mark.parametrize("case", [pytest.param(c, id=c["name"]) for c in REFUSED])
def test_v2_refusals(case: dict) -> None:
    data = raw(case["identity_utf8"])
    for refuse in (vm.parse_identity_v2, vm.identity_sha256_v2, vm.host_data_v2):
        with pytest.raises(vm.Refusal):
            refuse(data)


@pytest.mark.parametrize("name", sorted(IDS))
def test_the_v1_functions_still_refuse_v2(name: str) -> None:
    data = raw(IDS[name]["identity_utf8"])
    for refuse in (vm.parse_identity, vm.identity_sha256, vm.host_data):
        with pytest.raises(vm.Refusal):
            refuse(data)


@pytest.mark.parametrize("name", sorted(V1["identities"]))
def test_v1_is_byte_identical_and_not_v2(name: str) -> None:
    data = raw(V1["identities"][name]["identity_utf8"])
    assert vm.host_data(data).hex() == V1["identities"][name]["host_data_hex"]
    for refuse in (vm.parse_identity_v2, vm.identity_sha256_v2, vm.host_data_v2):
        with pytest.raises(vm.Refusal):
            refuse(data)


def test_the_v2_domain_is_its_own() -> None:
    assert vm.HOST_DATA_DOMAIN_V2 == b"cathedral-vm-v2\0" != vm.HOST_DATA_DOMAIN
    for want in IDS.values():
        data = raw(want["identity_utf8"])
        digest = hashlib.sha256(data).digest()
        assert vm.host_data_v2(data) == hashlib.sha256(b"cathedral-vm-v2\0" + digest).digest()
        assert vm.host_data_v2(data) != hashlib.sha256(vm.HOST_DATA_DOMAIN + digest).digest()


def _swap(text: str, old: str, new: str) -> bytes:
    assert text.count(old) == 1, old
    return raw(text.replace(old, new))


def test_a_v2_identity_takes_no_ssh_key_and_no_wrong_version_pair() -> None:
    good = IDS[sorted(IDS)[0]]["identity_utf8"]
    v1_key = json.loads(V1["identities"][sorted(V1["identities"])[0]]["identity_utf8"])["ssh_public_key"]
    for bad in (
        _swap(good, '"version":2', f'"ssh_public_key":"{v1_key}","version":2'),   # a login key beside the assignment key
        _swap(good, '"version":2', '"version":1'),                                  # v2 schema, version 1
        _swap(good, "identity/v2", "identity/v1"),                                  # v1 schema, version 2
        _swap(_swap(good, "identity/v2", "identity/v1").decode(), '"version":2', '"version":1'),  # v2 fields as v1
    ):
        with pytest.raises(vm.Refusal):
            vm.parse_identity_v2(bad)
        with pytest.raises(vm.Refusal):
            vm.parse_identity(bad)


def test_identity_document_v2_refuses_an_ssh_key_line_as_the_assignment_key() -> None:
    want = IDS[sorted(IDS)[0]]
    doc = json.loads(want["identity_utf8"])
    line = json.loads(V1["identities"][sorted(V1["identities"])[0]]["identity_utf8"])["ssh_public_key"]
    for key in (line, "AA" * 32, want["assignment_public_key"].upper(), want["assignment_public_key"][:-2]):
        with pytest.raises(vm.Refusal):
            vm.identity_document_v2(want["vm_id"], key, doc["base_root_verity"], doc["base_root_data_bytes"],
                                    salt_hex=want["salt_hex"])


def test_a_fresh_v2_identity_gets_a_random_salt() -> None:
    want = IDS[sorted(IDS)[0]]
    doc = json.loads(want["identity_utf8"])
    one = vm.identity_document_v2(want["vm_id"], want["assignment_public_key"], doc["base_root_verity"],
                                  doc["base_root_data_bytes"])
    two = vm.identity_document_v2(want["vm_id"], want["assignment_public_key"], doc["base_root_verity"],
                                  doc["base_root_data_bytes"])
    assert one != two


# ---- nesting: the PR 842 follow-up --------------------------------------------------------------

def _nested(depth: int) -> bytes:
    return b'{"a":' * depth + b"1" + b"}" * depth


@pytest.mark.parametrize("depth", [1000, 1100, 5000, 100000])
def test_deep_nesting_is_a_refusal_not_a_recursion_error(depth: int) -> None:
    data = _nested(depth)
    for parse in (vm.parse_identity_v2, vm.parse_identity):
        with pytest.raises(vm.Refusal):
            parse(data)


def test_nesting_just_under_the_python_limit_is_refused_too() -> None:
    # Before the guard, about 950 levels parsed and about 1000 raised RecursionError out of canonical().
    for depth in (7, 50, 900, 950):
        with pytest.raises(vm.Refusal):
            vm.parse_document(_nested(depth), "x")


def test_the_nesting_limit_counts_the_document_as_one() -> None:
    assert vm.NESTING_MAX == 6
    vm.parse_document(b'{"a":{"a":{"a":{"a":{"a":{"a":1}}}}}}', "x")  # 6 objects: allowed
    with pytest.raises(vm.Refusal):
        vm.parse_document(b'{"a":{"a":{"a":{"a":{"a":{"a":{"a":1}}}}}}}', "x")        # 7 objects


@pytest.mark.parametrize("depth", [7, 950, 1000, 100000])
def test_parse_manifest_refuses_deep_nesting_with_a_refusal(depth: int) -> None:
    with pytest.raises(vm.Refusal):
        vm.parse_manifest(_nested(depth))


@pytest.mark.parametrize("family", sorted(V1["bundles"]))
def test_a_real_manifest_still_parses_and_nests_two_deep(family: str) -> None:
    data = raw(V1["bundles"][family]["manifest_utf8"])
    assert vm._nesting_ok(data)
    doc = vm.parse_manifest(data)
    # sha256 and bytes are the only nested objects: depth 2, well inside NESTING_MAX.
    assert all(type(v) is not dict or all(type(x) is not dict for x in v.values()) for v in doc.values())
    assert any(type(v) is dict for v in doc.values())


def test_braces_inside_strings_do_not_count_as_nesting() -> None:
    doc = {"a": "{" * 100 + '\\"' + "{" * 100}
    vm.parse_document(vm.canonical(doc), "x")
    assert vm.parse_document(vm.canonical({"a": "[" * 50}), "x")["a"] == "[" * 50


def test_the_existing_documents_nest_within_the_limit() -> None:
    for want in V1["identities"].values():
        vm.parse_document(raw(want["identity_utf8"]), "x")


# ---- the callers keep failing closed ------------------------------------------------------------

def test_verify_vm_refuses_a_v2_identity_until_it_is_taught_v2() -> None:
    verify_vm = _load("verify_vm_for_v2_parser", KIT / "verify_vm.py")
    key = json.loads(V1["identities"][sorted(V1["identities"])[0]]["identity_utf8"])["ssh_public_key"]
    for want in IDS.values():
        with pytest.raises(verify_vm.CannotCheck) as caught:
            verify_vm.identity_key(raw(want["identity_utf8"]), key)
        assert caught.value.code == "identity_invalid"


def test_nothing_in_the_v2_path_writes_authorized_keys() -> None:
    src = (KIT / "vm_measure.py").read_text()
    assert "authorized_keys" not in src
