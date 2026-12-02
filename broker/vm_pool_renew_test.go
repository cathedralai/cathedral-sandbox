package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func TestVMPoolRenewsOnTheSameGeneration(t *testing.T) {
	pt := newPoolTest(t, 1)
	pt.pass(t)
	id := pt.only(t)
	p0 := pt.vm(id).PaidThrough

	pt.now = pt.now.Add(200 * time.Second)
	pt.pass(t)
	if got := len(hostCalls(pt.host, "authorize", id)); got != 1 {
		t.Fatalf("authorize calls = %d, want 1", got)
	}

	pt.now = pt.now.Add(101 * time.Second)
	pt.pass(t)
	auth := hostCalls(pt.host, "authorize", id)
	if len(auth) != 2 {
		t.Fatalf("authorize calls = %d, want 2", len(auth))
	}
	want := []string{"authorize", id, strconv.FormatInt(pt.now.Unix()+600, 10), "1"}
	if !reflect.DeepEqual(auth[1], want) {
		t.Fatalf("authorize call = %v, want %v", auth[1], want)
	}
	v := pt.vm(id)
	if v.PaidThrough != pt.now.Unix()+600 {
		t.Fatalf("PaidThrough = %d, want %d", v.PaidThrough, pt.now.Unix()+600)
	}
	if v.PaidThrough <= p0 {
		t.Fatalf("PaidThrough = %d, want > %d", v.PaidThrough, p0)
	}
	if v.Generation != 1 {
		t.Fatalf("Generation = %d, want 1", v.Generation)
	}
	if v.AuthorizedGeneration != 1 {
		t.Fatalf("AuthorizedGeneration = %d, want 1", v.AuthorizedGeneration)
	}
	if v.DesiredState != "running" {
		t.Fatalf("DesiredState = %q, want running", v.DesiredState)
	}
	if got := len(hostCalls(pt.host, "start", id)); got != 1 {
		t.Fatalf("start calls = %d, want 1", got)
	}
	for _, cmd := range []string{"stop", "cancel", "delete"} {
		if got := len(hostCalls(pt.host, cmd, id)); got != 0 {
			t.Fatalf("%s calls = %d, want 0", cmd, got)
		}
	}
	if pt.rec(id).State != "ready" {
		t.Fatalf("state = %q, want ready", pt.rec(id).State)
	}
}

func TestVMPoolLapsedVMIsRetired(t *testing.T) {
	pt := newPoolTest(t, 1)
	pt.pass(t)
	id := pt.only(t)
	p0 := pt.vm(id).PaidThrough

	pt.host.answer = func(args []string) ([]byte, int, error) {
		if args[0] == "authorize" {
			return []byte(`{"error":{"code":"unpaid","message":"no"}}` + "\n"), 1, nil
		}
		return poolHost(poolWaiting)(args)
	}

	pt.now = pt.now.Add(301 * time.Second)
	pt.pass(t)
	if pt.vm(id).PaidThrough != p0 {
		t.Fatalf("PaidThrough = %d, want %d", pt.vm(id).PaidThrough, p0)
	}
	if pt.rec(id).State != "ready" {
		t.Fatalf("state = %q, want ready", pt.rec(id).State)
	}

	pt.now = time.Unix(p0, 0)
	pt.pass(t)
	if pt.rec(id) != nil {
		t.Fatalf("rec not nil")
	}
	if pt.vm(id) != nil {
		t.Fatalf("vm not nil")
	}
	if got := len(hostCalls(pt.host, "delete", id)); got != 1 {
		t.Fatalf("delete calls = %d, want 1", got)
	}
	lines := poolLines(t, pt.dir, id)
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	if lines[1]["event"] != "pool_retire" {
		t.Fatalf("event = %v, want pool_retire", lines[1]["event"])
	}
	if lines[1]["reason"] != "lapsed" {
		t.Fatalf("reason = %v, want lapsed", lines[1]["reason"])
	}
}

func TestVMPoolTargetZeroRetiresReadyVMs(t *testing.T) {
	dir := t.TempDir()
	pt := loadPoolTest(t, writeConfig(t, poolConfig(t, dir, 1)), dir)
	pt.pass(t)
	id := pt.only(t)

	pt2 := loadPoolTest(t, writeConfig(t, poolConfig(t, dir, 0)), dir)
	pt2.now = pt.now

	if pt2.rec(id).State != "ready" {
		t.Fatalf("state = %q, want ready", pt2.rec(id).State)
	}

	pt2.pass(t)
	if pt2.rec(id) != nil {
		t.Fatalf("rec not nil")
	}
	if pt2.vm(id) != nil {
		t.Fatalf("vm not nil")
	}
	if got := len(hostCalls(pt2.host, "delete", id)); got != 1 {
		t.Fatalf("delete calls = %d, want 1", got)
	}

	pt2.host.mu.Lock()
	creates := 0
	for _, c := range pt2.host.calls {
		if len(c) > 1 && c[1] == "create" {
			creates++
		}
	}
	pt2.host.mu.Unlock()
	if creates != 0 {
		t.Fatalf("create calls = %d, want 0", creates)
	}
	if got := len(pt2.front.asked()); got != 0 {
		t.Fatalf("asked = %d, want 0", got)
	}

	lines := poolLines(t, dir, id)
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	if lines[1]["event"] != "pool_retire" {
		t.Fatalf("event = %v, want pool_retire", lines[1]["event"])
	}
	if lines[1]["reason"] != "over_target" {
		t.Fatalf("reason = %v, want over_target", lines[1]["reason"])
	}
}

func TestVMPoolRestartRetiresAnInterruptedPrep(t *testing.T) {
	dir := t.TempDir()
	pt := loadPoolTest(t, writeConfig(t, poolConfig(t, dir, 1)), dir)
	pt.pass(t)
	id := pt.only(t)

	statePath := filepath.Join(dir, "vm-pool-state.json")
	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("unmarshal state: %v", err)
	}
	rec := doc["vms"].([]any)[0].(map[string]any)
	rec["state"] = "prepping"
	delete(rec, "ready_at")
	delete(rec, "launch_id")
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal state: %v", err)
	}
	if err := os.WriteFile(statePath, out, 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}

	pt2 := loadPoolTest(t, writeConfig(t, poolConfig(t, dir, 1)), dir)
	pt2.now = pt.now

	if pt2.rec(id).State != "prepping" {
		t.Fatalf("state = %q, want prepping", pt2.rec(id).State)
	}

	pt2.pass(t)
	if pt2.rec(id) != nil {
		t.Fatalf("rec not nil")
	}
	if pt2.vm(id) != nil {
		t.Fatalf("vm not nil")
	}
	if got := len(hostCalls(pt2.host, "delete", id)); got != 1 {
		t.Fatalf("delete calls = %d, want 1", got)
	}
	lines := poolLines(t, dir, id)
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	if lines[1]["event"] != "pool_retire" {
		t.Fatalf("event = %v, want pool_retire", lines[1]["event"])
	}
	if lines[1]["reason"] != "prep_interrupted" {
		t.Fatalf("reason = %v, want prep_interrupted", lines[1]["reason"])
	}
}
