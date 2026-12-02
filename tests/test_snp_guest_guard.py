import importlib.util
import shutil
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("watch_tests_for_guard", REPO / "tests" / "test_snp_capacity_watch.py")
watch_tests = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(watch_tests)
GIB = 1 << 30


def ledger(mod, kits=(), vms=()):
    return types.SimpleNamespace(kits=list(kits), holding=lambda skip=None: [v for v in vms if v.name != skip])


def kit(mod, name, mem):
    return types.SimpleNamespace(name=name, mem_gib=mem)


@pytest.fixture
def frankfurt(tmp_path, monkeypatch):
    root = tmp_path / "host"
    host = watch_tests.FakeHost(root)
    host.meminfo()
    host.zone(nr_free_pages=66330764, nr_free_pages_blocks=4377805, nr_free_cma=12395270, min=618618,
              cma=12837888, nr_zone_inactive_file=150000, nr_zone_active_file=62337)
    host.guest(101, "sealed-nc-sealed", "384G", "384G", "/system.slice/room-sealed-nc-sealed.service", int(171.3 * GIB))
    host.guest(102, "sealed-nc-sealed-2", "128G", "128G", "/system.slice/room-sealed-nc-sealed-2.service", int(128.0 * GIB))
    host.guest(103, "sealed-nc-sealed-3", "128G", "128G", "/system.slice/room-sealed-nc-sealed-3.service", int(128.1 * GIB))
    host.guest(104, "sealed-nc-sealed-4", "48G", "48G", "/system.slice/room-sealed-nc-sealed-4.service", int(48.1 * GIB))
    host.guest(105, "sealed-nc-miner-test", "16G", "16G", "/system.slice/room-sealed-nc-miner-test.service", int(5.7 * GIB))
    host.guest(106, "sealed-nc-signer-1", "4G", "4G", "/system.slice/room-sealed-nc-signer-1.service", int(3.8 * GIB))
    host.guest(107, "cathedral-sn94-miner-fra", "8G", None, "/system.slice/cathedral-sn94-miner-guest.service", int(0.3 * GIB))
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(root))
    return host, watch_tests.load_capacity()


def test_frankfurt_backs_688_and_declares_716(frankfurt):
    _host, mod = frankfurt
    model = mod.guest_model()
    assert round(model["backable"] / GIB, 1) == 688.7
    assert mod.guest_declared(ledger(mod), model) == 716 * GIB


def test_frankfurt_refuses_any_new_vm(frankfurt):
    _host, mod = frankfurt
    model = mod.guest_model()
    with pytest.raises(mod.CapacityRefusal) as e:
        mod.refuse_backable(ledger(mod), model, 1 * GIB + 1024 * (1 << 20), "VM create")
    assert e.value.resource == "memory"
    assert "over by" in e.value.detail


def test_frankfurt_refuses_any_new_kit(frankfurt):
    _host, mod = frankfurt
    with pytest.raises(mod.CapacityRefusal) as e:
        mod.kit_backable(ledger(mod), mod.guest_model(), "nc-new", 4, 0)
    assert e.value.resource == "memory"


def test_like_for_like_roll_passes_with_a_warning(frankfurt):
    _host, mod = frankfurt
    model = mod.guest_model()
    led = ledger(mod, kits=[kit(mod, "nc-sealed", 384)])
    res = mod.kit_backable(led, model, "nc-sealed", 384, 384)
    assert "like for like" in res["warning"]
    assert res["over_gib"] == 27.3
    with pytest.raises(mod.CapacityRefusal) as e:
        mod.kit_backable(led, model, "nc-sealed", 392, 384)
    assert e.value.resource == "memory"
    res = mod.kit_backable(led, model, "nc-sealed", 352, 384)
    assert res["over_gib"] < 0
    assert res["warning"] is None


def test_an_env_edited_in_place_is_growth_not_like_for_like(frankfurt):
    # Reviewbot HOLD at b380da60: SEALED_MEM_GIB raised in the installed sealed.env makes the
    # ledger read the new size; what the kit holds is its running QEMU, 384 GiB.
    _host, mod = frankfurt
    led = ledger(mod, kits=[kit(mod, "nc-sealed", 400)])
    assert mod.running_gib(mod.guest_model(), "nc-sealed") == 384
    with pytest.raises(mod.CapacityRefusal) as e:
        mod.kit_memory_rule(led, "nc-sealed", 400)
    assert e.value.resource == "memory"
    assert "like for like" in mod.kit_memory_rule(led, "nc-sealed", 384)["warning"]
    # A re-assess of the same install keeps what its first assess judged.
    assert "like for like" in mod.kit_memory_rule(led, "nc-sealed", 400, own_gib=400)["warning"]


def test_a_stopped_kit_holds_nothing_so_its_start_is_growth(frankfurt):
    _host, mod = frankfurt
    assert mod.running_gib(mod.guest_model(), "nc-cold") == 0
    with pytest.raises(mod.CapacityRefusal):
        mod.kit_memory_rule(ledger(mod, kits=[kit(mod, "nc-cold", 16)]), "nc-cold", 16)


def test_ledger_size_wins_over_a_smaller_running_qemu(frankfurt):
    _host, mod = frankfurt
    model = mod.guest_model()
    small = mod.guest_declared(ledger(mod, kits=[kit(mod, "nc-sealed", 384)]), model)
    big = mod.guest_declared(ledger(mod, kits=[kit(mod, "nc-sealed", 400)]), model)
    assert big - small == 16 * GIB


def test_a_stopped_kit_does_not_count_and_a_running_one_counts_once(frankfurt):
    # A stopped kit (nc-miner-test after 03:31Z) has touched nothing and starts only through
    # install-sealed.sh, which checks it then: counting it would block VMs for no reason.
    _host, mod = frankfurt
    model = mod.guest_model()
    led = ledger(mod, kits=[kit(mod, "nc-sealed", 384), kit(mod, "nc-cold", 32)])
    assert mod.guest_declared(led, model) == 716 * GIB


def _enforce(host_root):
    f = host_root / "etc" / "cathedral" / "snp-guest-guard.enforce"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("")


def test_guard_warns_by_default_and_refuses_only_when_enforced(frankfurt, capsys):
    host, mod = frankfurt
    model = mod.guest_model()
    rule = lambda: mod.refuse_backable(ledger(mod), model, 1 * GIB, "VM create")  # noqa: E731
    assert mod.guard_enforced() is False
    assert mod.guard(rule) is None
    assert "warn only" in capsys.readouterr().err
    _enforce(host.root)
    assert mod.guard_enforced() is True
    with pytest.raises(mod.CapacityRefusal):
        mod.guard(rule)


def test_guard_that_cannot_run_only_warns_by_default(frankfurt, capsys):
    host, mod = frankfurt
    def broken():
        raise KeyError("guests")
    assert mod.guard(broken) is None
    assert "did not run" in capsys.readouterr().err
    _enforce(host.root)
    with pytest.raises(KeyError):
        mod.guard(broken)


def test_the_sn94_guest_counts(tmp_path, monkeypatch):
    root = tmp_path / "host"
    host = watch_tests.FakeHost(root)
    host.meminfo()
    host.zone(nr_free_pages=262144 * 40, nr_free_pages_blocks=0, nr_free_cma=0, min=0, cma=0,
              nr_zone_inactive_file=0, nr_zone_active_file=0)
    host.guest(201, "sealed-a", "16G", "16G", "/system.slice/room-sealed-a.service", 16 * GIB)
    host.guest(107, "cathedral-sn94-miner-fra", "8G", None, "/system.slice/cathedral-sn94-miner-guest.service", 0)
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(root))
    mod = watch_tests.load_capacity()
    model = mod.guest_model()
    assert round(model["backable"] / GIB) == 56
    assert mod.guest_declared(ledger(mod), model) == 24 * GIB
    mod.refuse_backable(ledger(mod), model, 24 * GIB + GIB, "VM create")
    with pytest.raises(mod.CapacityRefusal) as e:
        mod.refuse_backable(ledger(mod), model, 32 * GIB + GIB, "VM create")
    assert e.value.resource == "memory"
    shutil.rmtree(root / "proc" / "107")
    model = mod.guest_model()
    mod.refuse_backable(ledger(mod), model, 32 * GIB + GIB, "VM create")


def test_unreadable_model_refuses(tmp_path, monkeypatch):
    root = tmp_path / "host"
    host = watch_tests.FakeHost(root)
    host.meminfo()
    monkeypatch.setenv("VM_CAPACITY_ROOT", str(root))
    mod = watch_tests.load_capacity()
    with pytest.raises(mod.CapacityRefusal) as e:
        mod.guest_model()
    assert e.value.resource == "memory"


def test_check_kit_memory_cli_line(frankfurt):
    _host, mod = frankfurt
    assert "check-kit-memory" in mod.USAGE


def test_check_kit_memory_cli_warns_by_default_and_stops_when_enforced(frankfurt, tmp_path, capsys):
    # What install-sealed.sh runs: a new 64 GiB kit on a host over at full touch.
    host, mod = frankfurt
    sealed_dir = tmp_path / "srv" / "sealed-hotel-new"
    sealed_dir.mkdir(parents=True)
    env = sealed_dir / "sealed.env"
    env.write_text(f"SEALED_NAME=nc-new\nSEALED_DIR={sealed_dir}\nSEALED_VCPUS=8\nSEALED_MEM_GIB=64\n"
                   "SEALED_SCRATCH_GIB=100\nSEALED_MIN_HOST_FREE_GIB=0\n")
    assert mod.main(["check-kit-memory", str(env)]) == 0
    out = capsys.readouterr()
    assert "WARNING" in out.err and "warn only" in out.err
    assert '"enforced": false' in out.out
    _enforce(host.root)
    assert mod.main(["check-kit-memory", str(env)]) == 1
    assert "not enough memory" in capsys.readouterr().err


def test_a_declared_extra_guest_counts_once_in_the_guard_and_holds_in_the_ledger(frankfurt):
    # #916: the SN94 miner guest declared in the host file holds its room in the ledger commit.
    # The guard counts it through its running QEMU, once; stopped, the guard counts nothing while
    # the ledger keeps its room (an enabled guest comes back).
    host, mod = frankfurt
    hf = host.root / "etc" / "cathedral" / "snp-vm-host.json"
    hf.parent.mkdir(parents=True, exist_ok=True)
    hf.write_text('{"extra_snp_guests": [{"unit": "cathedral-sn94-miner-guest.service", "mem_gib": 8, "vcpus": 4}]}')
    led = mod.snapshot()
    assert [e.unit for e in led.extras] == ["cathedral-sn94-miner-guest.service"]
    assert led.unaccounted == []
    assert mod.guest_declared(led, mod.guest_model()) == 716 * GIB
    held = led.mem_commit_kib()
    shutil.rmtree(host.root / "proc" / "107")
    led = mod.snapshot()
    assert mod.guest_declared(led, mod.guest_model()) == 708 * GIB
    assert led.mem_commit_kib() == held
