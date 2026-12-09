"""needrestart must list, never restart, on every host the kit installs (2 Dec 2026: automatic package
updates ran needrestart on the Chicago hotel hosts, restarted the guest units and ended 46 customer rooms)."""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "room-kit" / "lib" / "needrestart-conf.sh"
REL = "etc/needrestart/conf.d/zz-cathedral-no-autorestart.conf"
LINE = "$nrconf{restart} = 'l';"


def write(root, *, arg=True, env=None):
    call = f'write_needrestart_conf "{root}"' if arg else "write_needrestart_conf"
    return subprocess.run(["bash", "-c", f'set -euo pipefail; source "{LIB}"; {call}'],
                          capture_output=True, text=True, env=env, timeout=30)


def test_writes_the_list_only_setting_under_a_temp_root(tmp_path):
    r = write(tmp_path)
    assert r.returncode == 0, r.stderr
    f = tmp_path / REL
    assert f.is_file() and oct(f.stat().st_mode & 0o777) == "0o644"
    assert LINE in f.read_text().splitlines()
    # the one live setting is the list-only one, not a comment
    live = [x for x in f.read_text().splitlines() if x.strip() and not x.lstrip().startswith("#")]
    assert live == [LINE]
    assert not list(f.parent.glob("*.part"))
    u = tmp_path / "etc/apt/apt.conf.d/zz-cathedral-no-autoreboot.conf"
    assert u.is_file() and 'Automatic-Reboot "false"' in u.read_text()


def test_is_idempotent_and_does_not_touch_a_file_that_is_right(tmp_path):
    write(tmp_path)
    f = tmp_path / REL
    u = tmp_path / "etc/apt/apt.conf.d/zz-cathedral-no-autoreboot.conf"
    before = (f.read_text(), f.stat().st_mtime_ns, f.stat().st_ino, u.read_text(), u.stat().st_mtime_ns, u.stat().st_ino)
    r = write(tmp_path)
    assert r.returncode == 0 and r.stdout == ""  # silent: nothing written the second time
    assert (f.read_text(), f.stat().st_mtime_ns, f.stat().st_ino, u.read_text(), u.stat().st_mtime_ns, u.stat().st_ino) == before
    assert f.read_text().count(LINE) == 1


def test_replaces_a_file_that_says_something_else(tmp_path):
    f = tmp_path / REL
    f.parent.mkdir(parents=True)
    f.write_text("$nrconf{restart} = 'a';\n")  # automatic restart
    assert write(tmp_path).returncode == 0
    assert f.read_text().count(LINE) == 1 and "'a'" not in f.read_text()


def test_root_defaults_to_room_destdir(tmp_path):
    import os
    env = dict(os.environ, ROOM_DESTDIR=str(tmp_path))
    assert write(tmp_path, arg=False, env=env).returncode == 0
    assert (tmp_path / REL).is_file()


def test_both_host_installers_call_the_writer():
    for rel in ("room-kit/sealed/install-sealed.sh", "room-kit/install.sh"):
        text = (ROOT / rel).read_text()
        assert 'source "$KIT/lib/needrestart-conf.sh"' in text, rel
        assert text.index("# <<< host lock") < text.index("write_needrestart_conf ||") if "sealed" in rel else True
        assert "write_needrestart_conf ||" in text, rel


def test_the_hotel_runbook_names_the_file():
    text = (ROOT / "docs" / "SEALED_CAPACITY_ADD_HOTEL.md").read_text()
    assert "zz-cathedral-no-autorestart.conf" in text and "$nrconf{restart} = 'l';" in text
