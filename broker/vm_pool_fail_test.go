package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestVMPoolPrepFailuresRetireAndDelete(t *testing.T) {
	cases := []struct {
		name    string
		front   func(pt *poolTest) func(slotID string) (int, []byte)
		host    func(pt *poolTest) func(args []string) ([]byte, int, error)
		reason  string
		created bool
	}{
		{
			name: "front refuses",
			front: func(pt *poolTest) func(slotID string) (int, []byte) {
				return func(slotID string) (int, []byte) {
					return 403, []byte(`{"error":{"code":"vm_signer_disabled"}}`)
				}
			},
			reason:  "slot_key_refused",
			created: false,
		},
		{
			name: "front key for another slot",
			front: func(pt *poolTest) func(slotID string) (int, []byte) {
				return func(slotID string) (int, []byte) {
					k := pt.front.key(slotID)
					b, _ := json.Marshal(map[string]any{
						"public_key": k,
						"slot_key_statement": map[string]any{
							"assignment_public_key": k,
							"slot_id":               "slot-000000000000",
						},
					})
					return 200, b
				}
			},
			reason:  "slot_key_refused",
			created: false,
		},
		{
			name: "front key not hex",
			front: func(pt *poolTest) func(slotID string) (int, []byte) {
				return func(slotID string) (int, []byte) {
					b, _ := json.Marshal(map[string]any{
						"public_key": "XYZ",
						"slot_key_statement": map[string]any{
							"assignment_public_key": "XYZ",
							"slot_id":               slotID,
						},
					})
					return 200, b
				}
			},
			reason:  "slot_key_refused",
			created: false,
		},
		{
			name: "front statement names another key",
			front: func(pt *poolTest) func(slotID string) (int, []byte) {
				return func(slotID string) (int, []byte) {
					k := pt.front.key(slotID)
					b, _ := json.Marshal(map[string]any{
						"public_key": k,
						"slot_key_statement": map[string]any{
							"assignment_public_key": sha("other"),
							"slot_id":               slotID,
						},
					})
					return 200, b
				}
			},
			reason:  "slot_key_refused",
			created: false,
		},
		{
			name: "host refuses create",
			host: func(pt *poolTest) func(args []string) ([]byte, int, error) {
				return func(args []string) ([]byte, int, error) {
					if args[0] == "create" {
						return []byte(`{"error":{"code":"bundle_not_enabled","message":"no"}}` + "\n"), 1, nil
					}
					return poolHost(poolWaiting)(args)
				}
			},
			reason:  "create_failed",
			created: true,
		},
		{
			name: "host refuses start",
			host: func(pt *poolTest) func(args []string) ([]byte, int, error) {
				return func(args []string) ([]byte, int, error) {
					if args[0] == "start" {
						return []byte(`{"error":{"code":"bundle_not_enabled","message":"no"}}` + "\n"), 1, nil
					}
					return poolHost(poolWaiting)(args)
				}
			},
			reason:  "start_refused",
			created: true,
		},
		{
			name: "guest never waiting",
			host: func(pt *poolTest) func(args []string) ([]byte, int, error) {
				return poolHost(func(id string) map[string]any {
					m := poolWaiting(id)
					m["vm_state"] = "booting"
					return m
				})
			},
			reason:  "not_ready",
			created: true,
		},
		{
			name: "banner of no launch",
			host: func(pt *poolTest) func(args []string) ([]byte, int, error) {
				return poolHost(func(id string) map[string]any {
					m := poolWaiting(id)
					m["ssh"] = map[string]any{"banner": false, "launch_id": "launch-1"}
					return m
				})
			},
			reason:  "not_ready",
			created: true,
		},
		{
			name: "another VM's status",
			host: func(pt *poolTest) func(args []string) ([]byte, int, error) {
				return poolHost(func(id string) map[string]any {
					m := poolWaiting(id)
					m["vm_id"] = "vm-000000000000"
					return m
				})
			},
			reason:  "not_ready",
			created: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pt := newPoolTest(t, 1)
			if tc.front != nil {
				pt.front.answer = tc.front(pt)
			}
			if tc.host != nil {
				pt.host.answer = tc.host(pt)
			}

			pt.pass(t)
			id := pt.only(t)
			r := pt.rec(id)
			if r == nil || r.State != "retiring" {
				t.Fatalf("%s: state = %v, want retiring", tc.name, r)
			}
			if r.Reason != tc.reason {
				t.Fatalf("%s: reason = %q, want %q", tc.name, r.Reason, tc.reason)
			}
			dp := diskPool(t, pt.dir)
			if dr, ok := dp[id]; !ok || dr.State != "retiring" || dr.Reason != tc.reason {
				t.Fatalf("%s: disk pool record = %+v, want retiring %q", tc.name, dr, tc.reason)
			}
			if pt.vm(id) == nil {
				t.Fatalf("%s: vm record missing", tc.name)
			}
			want := 0
			if tc.created {
				want = 1
			}
			if got := len(hostCalls(pt.host, "create", id)); got != want {
				t.Fatalf("%s: create calls = %d, want %d", tc.name, got, want)
			}

			pt.pass(t)
			if pt.rec(id) != nil {
				t.Fatalf("%s: pool record still present", tc.name)
			}
			if pt.vm(id) != nil {
				t.Fatalf("%s: vm record still present", tc.name)
			}
			if _, ok := diskPool(t, pt.dir)[id]; ok {
				t.Fatalf("%s: disk pool record still present", tc.name)
			}
			if _, ok := diskVMs(t, pt.dir)[id]; ok {
				t.Fatalf("%s: disk vm record still present", tc.name)
			}
			if got := len(hostCalls(pt.host, "delete", id)); got != 1 {
				t.Fatalf("%s: delete calls = %d, want 1", tc.name, got)
			}
			lines := poolLines(t, pt.dir, id)
			if len(lines) != 2 {
				t.Fatalf("%s: pool lines = %d, want 2", tc.name, len(lines))
			}
			if lines[0]["event"] != "pool_create" {
				t.Fatalf("%s: first event = %v, want pool_create", tc.name, lines[0]["event"])
			}
			if lines[1]["event"] != "pool_retire" {
				t.Fatalf("%s: second event = %v, want pool_retire", tc.name, lines[1]["event"])
			}
			if lines[1]["reason"] != tc.reason {
				t.Fatalf("%s: retire reason = %v, want %q", tc.name, lines[1]["reason"], tc.reason)
			}
		})
	}
}

func TestVMPoolFailedPrepBacksOff(t *testing.T) {
	pt := newPoolTest(t, 1)
	pt.front.answer = func(string) (int, []byte) {
		return 403, []byte(`{"error":{"code":"vm_signer_disabled"}}`)
	}
	pt.pass(t)
	if len(pt.front.asked()) != 1 {
		t.Fatalf("asked = %d, want 1", len(pt.front.asked()))
	}
	id := pt.only(t)
	if pt.rec(id).State != "retiring" {
		t.Fatalf("state = %q, want %q", pt.rec(id).State, "retiring")
	}
	pt.pass(t)
	if pt.rec(id) != nil {
		t.Fatalf("rec(%q) = %v, want nil", id, pt.rec(id))
	}
	if len(pt.front.asked()) != 1 {
		t.Fatalf("asked = %d, want 1", len(pt.front.asked()))
	}
	pt.now = pt.now.Add(299 * time.Second)
	pt.pass(t)
	if len(pt.front.asked()) != 1 {
		t.Fatalf("asked = %d, want 1", len(pt.front.asked()))
	}
	pt.front.answer = nil
	pt.now = pt.now.Add(1 * time.Second)
	pt.pass(t)
	if len(pt.front.asked()) != 2 {
		t.Fatalf("asked = %d, want 2", len(pt.front.asked()))
	}
	if pt.rec(pt.only(t)).State != "ready" {
		t.Fatalf("state = %q, want %q", pt.rec(pt.only(t)).State, "ready")
	}
}
