// host_probe_test.go: the block is read-only: a host that stops answering
// changes no free_rooms; old reads are flagged, never shown as fresh.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func probeTestBroker(t *testing.T) *vmTestBroker {
	t.Helper()
	c := vmConfig(t, true, t.TempDir())
	c.HostProbeSeconds = 30
	tb := loadVMTestBroker(t, writeConfig(t, c))
	h := newHotel(hotelConfig{ID: "nc-sealed", Name: "nc-sealed", API: "http://127.0.0.1:9", Health: "http://127.0.0.1:9", Concurrency: 4, Sealed: true}, joinKey)
	ungatedSealed(h)
	if err := tb.b.addHotel(h); err != nil {
		t.Fatal(err)
	}
	tb.b.mu.Lock()
	h.ok, h.slots = true, 10
	tb.b.mu.Unlock()
	return tb
}

func hostLedgerAnswer(kit string, watchAt float64, level string) []byte {
	doc := map[string]any{
		"enforced": true,
		"host": map[string]any{
			"mem_total_mib":     770000,
			"mem_available_mib": 600000,
			"threads":           192,
			"asid_capacity":     9,
			"asid_current":      7,
		},
		"commit": map[string]any{"mem_mib": 740000, "vcpus": 100, "asids": 7},
		"kits": []any{
			map[string]any{"name": kit, "mem_gib": 384, "vcpus": 32, "active": true, "env": "/etc/x/sealed.env", "dirs": []any{"/a"}},
		},
		"vms":         []any{},
		"filesystems": []any{map[string]any{"device": 1, "files": []any{map[string]any{"path": "/big"}}}},
		"watch":       map[string]any{"schema": "cathedral.snp.capacity-watch/v1", "at": watchAt, "level": level},
	}
	b, _ := json.Marshal(doc)
	return append(b, '\n')
}

func hostEntry(doc map[string]any, id string) map[string]any {
	hosts, _ := doc["hosts"].([]any)
	for _, h := range hosts {
		hm, _ := h.(map[string]any)
		if hm["id"] == id {
			return hm
		}
	}
	return nil
}

func hotelDoc(doc map[string]any, id string) map[string]any {
	hotels, _ := doc["hotels"].([]any)
	for _, h := range hotels {
		hm, _ := h.(map[string]any)
		if hm["id"] == id {
			return hm
		}
	}
	return nil
}

func TestHostProbeBlockShowsEachHostAndMapsHotels(t *testing.T) {
	tb := probeTestBroker(t)
	tb.host.answer = func(args []string) ([]byte, int, error) {
		if args[0] != "capacity" {
			return []byte("{\"ok\":true}\n"), 0, nil
		}
		host := tb.host.last()[0]
		if host == "vmh-a" {
			return hostLedgerAnswer("nc-sealed", float64(tb.now.Add(-10*time.Second).Unix()), "CRIT"), 0, nil
		}
		return hostLedgerAnswer("chi-escape", float64(tb.now.Add(-10*time.Second).Unix()), "OK"), 0, nil
	}
	tb.b.probeHostsOnce(context.Background())
	code, doc := tb.call(t, "operator-key", "GET", "/v1/broker/capacity", nil)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	hosts, _ := doc["hosts"].([]any)
	if len(hosts) != 2 {
		t.Fatalf("hosts len %d", len(hosts))
	}
	a := hostEntry(doc, "vmh-a")
	if a == nil {
		t.Fatal("no vmh-a")
	}
	if a["stale"] != false {
		t.Errorf("stale %v", a["stale"])
	}
	if a["error"] != nil {
		t.Errorf("error %v", a["error"])
	}
	if a["observed_at"] != tb.now.UTC().Format(time.RFC3339) {
		t.Errorf("observed_at %v", a["observed_at"])
	}
	ledger, _ := a["ledger"].(map[string]any)
	host, _ := ledger["host"].(map[string]any)
	if host["asid_capacity"] != float64(9) {
		t.Errorf("asid_capacity %v", host["asid_capacity"])
	}
	kits, _ := ledger["kits"].([]any)
	kit, _ := kits[0].(map[string]any)
	if _, ok := kit["env"]; ok {
		t.Error("env kept")
	}
	if _, ok := kit["dirs"]; ok {
		t.Error("dirs kept")
	}
	if _, ok := ledger["filesystems"]; ok {
		t.Error("filesystems kept")
	}
	watch, _ := a["watch"].(map[string]any)
	if watch["level"] != "CRIT" {
		t.Errorf("watch level %v", watch["level"])
	}
	if a["watch_stale"] != false {
		t.Errorf("watch_stale %v", a["watch_stale"])
	}
	hotels, _ := a["hotels"].([]any)
	if len(hotels) != 1 || hotels[0] != "nc-sealed" {
		t.Errorf("hotels %v", hotels)
	}
	hd := hotelDoc(doc, "nc-sealed")
	if hd["host"] != "vmh-a" {
		t.Errorf("hotel host %v", hd["host"])
	}
	if n := countHostCalls(tb, "capacity"); n != 2 {
		t.Errorf("capacity calls %d", n)
	}
}

func TestHostProbeDownFlagsStaleAndKeepsFreeRooms(t *testing.T) {
	tb := probeTestBroker(t)
	tb.host.answer = func(args []string) ([]byte, int, error) {
		if args[0] != "capacity" {
			return []byte("{\"ok\":true}\n"), 0, nil
		}
		return hostLedgerAnswer("nc-sealed", float64(tb.now.Unix()), "OK"), 0, nil
	}
	tb.b.probeHostsOnce(context.Background())
	_, doc := tb.call(t, "operator-key", "GET", "/v1/broker/capacity", nil)
	hd := hotelDoc(doc, "nc-sealed")
	freeBefore, _ := hd["free_rooms"].(float64)
	if freeBefore <= 0 {
		t.Fatalf("free_rooms %v", freeBefore)
	}
	firstObserved := hostEntry(doc, "vmh-a")["observed_at"]
	tb.host.answer = func(args []string) ([]byte, int, error) {
		if args[0] != "capacity" {
			return []byte("{\"ok\":true}\n"), 0, nil
		}
		return nil, 0, errors.New("ssh: connect: refused")
	}
	tb.now = tb.now.Add(2 * time.Minute)
	tb.b.probeHostsOnce(context.Background())
	_, doc = tb.call(t, "operator-key", "GET", "/v1/broker/capacity", nil)
	a := hostEntry(doc, "vmh-a")
	if a["stale"] != true {
		t.Errorf("stale %v", a["stale"])
	}
	if a["error"] != "vm_host_unreachable" {
		t.Errorf("error %v", a["error"])
	}
	if a["observed_at"] != firstObserved {
		t.Errorf("observed_at changed")
	}
	if a["ledger"] == nil {
		t.Error("ledger dropped")
	}
	if a["age_seconds"] != float64(120) {
		t.Errorf("age_seconds %v", a["age_seconds"])
	}
	hd = hotelDoc(doc, "nc-sealed")
	if hd["free_rooms"] != freeBefore {
		t.Errorf("free_rooms changed %v -> %v", freeBefore, hd["free_rooms"])
	}
	if hd["host"] != "vmh-a" {
		t.Errorf("hotel host %v", hd["host"])
	}
}

func TestHostProbeWatchOldIsFlagged(t *testing.T) {
	tb := probeTestBroker(t)
	tb.host.answer = func(args []string) ([]byte, int, error) {
		if args[0] != "capacity" {
			return []byte("{\"ok\":true}\n"), 0, nil
		}
		return hostLedgerAnswer("nc-sealed", float64(tb.now.Add(-600*time.Second).Unix()), "OK"), 0, nil
	}
	tb.b.probeHostsOnce(context.Background())
	_, doc := tb.call(t, "operator-key", "GET", "/v1/broker/capacity", nil)
	a := hostEntry(doc, "vmh-a")
	if a["watch_stale"] != true {
		t.Errorf("watch_stale %v", a["watch_stale"])
	}
	if a["watch_age_seconds"] != float64(600) {
		t.Errorf("watch_age_seconds %v", a["watch_age_seconds"])
	}
}

func TestHostProbeNeverReadIsStale(t *testing.T) {
	tb := probeTestBroker(t)
	_, doc := tb.call(t, "operator-key", "GET", "/v1/broker/capacity", nil)
	a := hostEntry(doc, "vmh-a")
	if a["observed_at"] != nil {
		t.Errorf("observed_at %v", a["observed_at"])
	}
	if a["stale"] != true {
		t.Errorf("stale %v", a["stale"])
	}
	if a["ledger"] != nil {
		t.Errorf("ledger %v", a["ledger"])
	}
	if hotels, ok := a["hotels"].([]any); !ok || len(hotels) != 0 {
		t.Errorf("hotels %v", hotels)
	}
	hd := hotelDoc(doc, "nc-sealed")
	if hd["host"] != nil {
		t.Errorf("hotel host %v", hd["host"])
	}
}

func TestHostProbeHiddenFromGuests(t *testing.T) {
	tb := probeTestBroker(t)
	tb.host.answer = func(args []string) ([]byte, int, error) {
		if args[0] != "capacity" {
			return []byte("{\"ok\":true}\n"), 0, nil
		}
		return hostLedgerAnswer("nc-sealed", float64(tb.now.Unix()), "OK"), 0, nil
	}
	tb.b.probeHostsOnce(context.Background())
	_, doc := tb.call(t, "key1", "GET", "/v1/broker/capacity", nil)
	if _, ok := doc["hosts"]; ok {
		t.Error("hosts visible to guest")
	}
	if hotels, _ := doc["hotels"].([]any); len(hotels) == 0 {
		t.Fatal("the guest sees no hotel, so the host check below would prove nothing")
	}
	for _, h := range doc["hotels"].([]any) {
		hm := h.(map[string]any)
		if _, ok := hm["host"]; ok {
			t.Error("host visible on hotel")
		}
	}
}

func TestHostProbeOffByDefault(t *testing.T) {
	c := vmConfig(t, true, t.TempDir())
	tb := loadVMTestBroker(t, writeConfig(t, c))
	_, doc := tb.call(t, "operator-key", "GET", "/v1/broker/capacity", nil)
	if _, ok := doc["hosts"]; ok {
		t.Error("hosts present when off")
	}
}

func TestHostProbeConfigRefused(t *testing.T) {
	c := vmConfig(t, true, t.TempDir())
	c.HostProbeSeconds = 5
	mustNotLoad(t, c, "host_probe_seconds must be 0 (off) or 10 to 3600")
	c2 := vmConfig(t, false, t.TempDir())
	c2.HostProbeSeconds = 30
	mustNotLoad(t, c2, "host_probe_seconds needs vms_enabled")
}
