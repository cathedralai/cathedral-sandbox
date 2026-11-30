package main

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestVMPoolOperatorRoutesAreFenced(t *testing.T) {
	pt := newPoolTest(t, 1)
	pt.pass(t)
	id := pt.only(t)
	n := pt.host.count()

	routes := []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"authorize", "POST", "/v1/broker/vms/" + id + "/authorize", map[string]any{"paid_through": pt.now.Unix() + 3600, "generation": 1}},
		{"start", "POST", "/v1/broker/vms/" + id + "/start", map[string]any{}},
		{"stop", "POST", "/v1/broker/vms/" + id + "/stop", map[string]any{"generation": 1}},
		{"reboot", "POST", "/v1/broker/vms/" + id + "/reboot", map[string]any{}},
		{"rebundle", "POST", "/v1/broker/vms/" + id + "/rebundle", map[string]any{}},
		{"rewrap", "POST", "/v1/broker/vms/" + id + "/rewrap", map[string]any{}},
		{"delete", "DELETE", "/v1/broker/vms/" + id, map[string]any{"confirm": id}},
	}

	for _, r := range routes {
		t.Run(r.name, func(t *testing.T) {
			code, doc := pt.call(t, "operator-key", r.method, r.path, r.body)
			if code != 409 {
				t.Fatalf("code = %d, want 409", code)
			}
			if got := vmErrCode(doc); got != "vm_in_pool" {
				t.Fatalf("vmErrCode = %q, want %q", got, "vm_in_pool")
			}
		})
	}

	if got := pt.host.count(); got != n {
		t.Fatalf("host.count = %d, want %d", got, n)
	}
	if got := pt.rec(id).State; got != "ready" {
		t.Fatalf("pool state = %q, want %q", got, "ready")
	}
	if pt.vm(id) == nil {
		t.Fatalf("vm record missing")
	}

	code, _ := pt.call(t, "operator-key", "GET", "/v1/broker/vms/"+id, nil)
	if code != 200 {
		t.Fatalf("GET code = %d, want 200", code)
	}

	cid := pt.create(t, nil)["id"].(string)
	code, _ = pt.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+cid, map[string]any{"confirm": cid})
	if code != 200 {
		t.Fatalf("customer delete code = %d, want 200", code)
	}
}

func TestVMPoolSaveFailureStartsNothing(t *testing.T) {
	pt := newPoolTest(t, 1)
	pt.b.vms.poolSaveHook = func() error { return errors.New("disk full") }
	pt.pass(t)

	pt.b.vms.mu.Lock()
	if got := len(pt.b.vms.poolRecs); got != 0 {
		pt.b.vms.mu.Unlock()
		t.Fatalf("poolRecs len = %d, want 0", got)
	}
	for _, r := range pt.b.vms.recs {
		if strings.HasPrefix(r.Account, "pool:") {
			pt.b.vms.mu.Unlock()
			t.Fatalf("found pool record in recs")
		}
	}
	pt.b.vms.mu.Unlock()

	if got := pt.host.count(); got != 0 {
		t.Fatalf("host.count = %d, want 0", got)
	}
	if got := len(pt.front.asked()); got != 0 {
		t.Fatalf("front.asked len = %d, want 0", got)
	}
	if got := poolLines(t, pt.dir, ""); got != nil {
		t.Fatalf("poolLines = %v, want nil", got)
	}
	if got := diskPool(t, pt.dir); got != nil {
		t.Fatalf("diskPool = %v, want nil", got)
	}

	pt.b.vms.poolSaveHook = nil
	pt.now = pt.now.Add(300 * time.Second) // past the backoff of the failed prep
	pt.pass(t)
	id := pt.only(t)
	if got := pt.rec(id).State; got != "ready" {
		t.Fatalf("pool state = %q, want %q", got, "ready")
	}
	n := pt.host.count()

	pt.b.vms.poolSaveHook = func() error { return errors.New("disk full") }
	pt.now = time.Unix(pt.vm(id).PaidThrough, 0)
	pt.pass(t)

	if got := pt.rec(id).State; got != "ready" {
		t.Fatalf("pool state = %q, want %q", got, "ready")
	}
	if got := diskPool(t, pt.dir)[id].State; got != "ready" {
		t.Fatalf("disk pool state = %q, want %q", got, "ready")
	}
	if got := len(hostCalls(pt.host, "cancel", id)); got != 0 {
		t.Fatalf("cancel calls = %d, want 0", got)
	}
	if got := len(hostCalls(pt.host, "delete", id)); got != 0 {
		t.Fatalf("delete calls = %d, want 0", got)
	}
	if pt.vm(id) == nil {
		t.Fatalf("vm record missing")
	}
	if got := len(poolLines(t, pt.dir, id)); got != 1 {
		t.Fatalf("poolLines len = %d, want 1", got)
	}
	if got := pt.host.count(); got != n {
		t.Fatalf("host.count = %d, want %d", got, n)
	}
}
