package main

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Spec 7: the VM view carries storage {kind, state} for a Hippius VM and
// nothing for a local one; no bucket, prefix, token id or key ever shows.
// The operator capacity view carries the storage block.
func TestVMStorageAPIShape(t *testing.T) {
	st := newStorageTest(t, 50)
	_, cat := st.call(t, "operator-key", "GET", "/v1/broker/capacity", nil)
	if !reflect.DeepEqual(cat["storage"], map[string]any{"hippius_vms": float64(0), "fallback_on": false, "balance_usd": nil}) {
		t.Fatalf("capacity storage, switch off: %v", cat["storage"])
	}
	st.open(t)
	local := st.create(t, map[string]any{"disk_gib": 10})["id"].(string)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+3600, "")
	if err := st.b.vms.storageEnsure(context.Background(), id, vmStorageByAuthorize); err != nil {
		t.Fatal(err)
	}
	e := st.entry(id)
	_, doc := st.call(t, "operator-key", "GET", "/v1/broker/vms/"+id, nil)
	if !reflect.DeepEqual(doc["storage"], map[string]any{"kind": "hippius", "state": "attached"}) || doc["disk_gib"] != float64(100) {
		t.Fatalf("hippius view: %v", doc)
	}
	raw, _ := json.Marshal(doc)
	for _, s := range []string{e.Bucket, e.Prefix, e.TokenID, "hip_sub", "sub-secret"} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("the view shows %q", s)
		}
	}
	if _, doc = st.call(t, "operator-key", "GET", "/v1/broker/vms/"+local, nil); doc["storage"] != nil {
		t.Fatalf("local view: %v", doc)
	}
	_, list := st.call(t, "operator-key", "GET", "/v1/broker/vms?account=acct-1", nil)
	raw, _ = json.Marshal(list)
	if !strings.Contains(string(raw), `"storage":{"kind":"hippius","state":"attached"}`) || strings.Count(string(raw), `"storage"`) != 1 {
		t.Fatalf("list: %s", raw)
	}
	_, cat = st.call(t, "operator-key", "GET", "/v1/broker/capacity", nil)
	if !reflect.DeepEqual(cat["storage"], map[string]any{"hippius_vms": float64(1), "fallback_on": true, "balance_usd": float64(5)}) {
		t.Fatalf("capacity storage: %v", cat["storage"])
	}
	plain := newVMTestBroker(t, true)
	if _, cat = plain.call(t, "operator-key", "GET", "/v1/broker/capacity", nil); cat["storage"] != nil {
		t.Fatalf("no hippius block: %v", cat["storage"])
	}
}

// B2: after a lost create, the record, the list and the journal birth all
// carry the ordered size; the host was asked for the boot disk.
func TestVMStorageAPIShapeAfterALostCreate(t *testing.T) {
	dir := t.TempDir()
	c := storageConfig(t, dir, 50)
	c.VMReservationJournal = true
	st := loadStorageTest(t, writeConfig(t, c))
	st.open(t)
	st.exec.refuse = func(string, int) string { return "lost" }
	code, doc := st.call(t, "operator-key", "POST", "/v1/broker/vms", storageCreateBody(map[string]any{"request_id": "req-7"}))
	if code != 502 {
		t.Fatalf("lost create: %d %v", code, doc)
	}
	if got := st.exec.createCalls(); len(got) != 1 || got[0] != "vmh-a 20" {
		t.Fatalf("host creates %v", got)
	}
	_, list := st.call(t, "operator-key", "GET", "/v1/broker/vms?account=acct-1", nil)
	vms, _ := list["vms"].([]any)
	if len(vms) != 1 {
		t.Fatalf("list %v", list)
	}
	v := vms[0].(map[string]any)
	if v["vcpus"] != float64(2) || v["mem_gib"] != float64(4) || v["disk_gib"] != float64(100) || v["storage"] == nil {
		t.Fatalf("listed %v", v)
	}
	births := 0
	for _, l := range resvLines(resvRead(t, dir)) {
		var line map[string]any
		_ = json.Unmarshal([]byte(l), &line)
		if line["vm"] == v["id"] && line["disk_gib"] != nil {
			births++
			if line["disk_gib"] != float64(100) {
				t.Fatalf("journal line %s", l)
			}
		}
	}
	if births == 0 {
		t.Fatal("no journal line names the VM's size")
	}
}
