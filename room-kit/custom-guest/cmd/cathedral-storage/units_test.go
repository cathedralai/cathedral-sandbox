package main

import (
	"os"
	"strings"
	"testing"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmstorage"
)

// unit returns the key=value lines of a unit file under units/, by section.
func unit(t *testing.T, name string) map[string]map[string]string {
	t.Helper()
	raw, err := os.ReadFile("units/" + name)
	if err != nil {
		t.Fatal(err)
	}
	out, section := map[string]map[string]string{}, ""
	for _, line := range strings.Split(string(raw), "\n") {
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "["):
			section = line
			out[section] = map[string]string{}
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok || section == "" {
				t.Fatalf("%s: not a unit line: %q", name, line)
			}
			if _, dup := out[section][k]; dup {
				t.Fatalf("%s: %s twice", name, k)
			}
			out[section][k] = v
		}
	}
	return out
}

func want(t *testing.T, name string, got map[string]map[string]string, section, key, value string) {
	t.Helper()
	if got[section][key] != value {
		t.Errorf("%s %s %s=%q, want %q", name, section, key, got[section][key], value)
	}
}

func TestSyncUnitAndTimer(t *testing.T) {
	sync := unit(t, "cathedral-storage-sync.service")
	want(t, "sync", sync, "[Service]", "Type", "oneshot")
	want(t, "sync", sync, "[Service]", "ExecStart", "/run/cathedral/bin/cathedral-storage sync")
	want(t, "sync", sync, "[Service]", "TimeoutStartSec", "30min")
	if _, ok := sync["[Install]"]; ok {
		t.Error("the sync service is started by its timer only")
	}
	timer := unit(t, "cathedral-storage-sync.timer")
	want(t, "timer", timer, "[Timer]", "OnUnitActiveSec", "30s")
	want(t, "timer", timer, "[Timer]", "OnBootSec", "5s")
	want(t, "timer", timer, "[Install]", "WantedBy", "timers.target")
}

func TestMountUnit(t *testing.T) {
	name := vmstorage.MountUnit
	mount := unit(t, name)
	want(t, name, mount, "[Unit]", "ConditionPathExists", "/"+vmstorage.ConfPath)
	want(t, name, mount, "[Unit]", "StartLimitIntervalSec", "0")
	want(t, name, mount, "[Service]", "Type", "notify")
	want(t, name, mount, "[Service]", "Restart", "always")
	want(t, name, mount, "[Service]", "RestartSec", "30")
	want(t, name, mount, "[Service]", "ExecStopPost", "-/usr/bin/umount -l /"+vmstorage.MountPoint)
	want(t, name, mount, "[Install]", "WantedBy", "multi-user.target")
	exec := " " + mount["[Service]"]["ExecStart"] + " "
	for _, part := range []string{
		" /usr/bin/rclone mount storage: /" + vmstorage.MountPoint + " ",
		" --config /" + vmstorage.ConfPath + " ",
		" --cache-dir /var/cache/cathedral-storage ",
		" --uid 1000 --gid 1000 --allow-other ",
		" --vfs-cache-mode writes ", " --vfs-cache-max-size 4G ", " --dir-cache-time 30s ",
	} {
		if !strings.Contains(exec, part) {
			t.Errorf("ExecStart lacks %q", part)
		}
	}
}
