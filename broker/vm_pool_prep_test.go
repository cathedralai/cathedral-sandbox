package main

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strconv"
	"sync"
	"testing"
)

func TestVMPoolPrepMakesAReadyRunningVM(t *testing.T) {
	pt := newPoolTest(t, 1)
	pt.pass(t)
	id := pt.only(t)
	now := pt.now.Unix()

	r := pt.rec(id)
	if r.State != "ready" {
		t.Fatalf("state: got %q want %q", r.State, "ready")
	}
	if r.LaunchID != "launch-1" {
		t.Fatalf("launch id: got %q want %q", r.LaunchID, "launch-1")
	}
	if r.ReadyAt != now {
		t.Fatalf("ready at: got %d want %d", r.ReadyAt, now)
	}
	if r.Host != "vmh-b" {
		t.Fatalf("host: got %q want %q", r.Host, "vmh-b")
	}
	slotRe := regexp.MustCompile(`^slot-[0-9a-f]{12}$`)
	if !slotRe.MatchString(r.SlotID) {
		t.Fatalf("slot id: got %q", r.SlotID)
	}

	v := pt.vm(id)
	if v.Account != "pool:vmh-b" {
		t.Fatalf("account: got %q want %q", v.Account, "pool:vmh-b")
	}
	if v.Host != "vmh-b" {
		t.Fatalf("host: got %q want %q", v.Host, "vmh-b")
	}
	if v.VCPUs != 2 {
		t.Fatalf("vcpus: got %d want %d", v.VCPUs, 2)
	}
	if v.MemGiB != 4 {
		t.Fatalf("mem gib: got %d want %d", v.MemGiB, 4)
	}
	if v.DiskGiB != 20 {
		t.Fatalf("disk gib: got %d want %d", v.DiskGiB, 20)
	}
	if v.DesiredState != "running" {
		t.Fatalf("desired state: got %q want %q", v.DesiredState, "running")
	}
	if v.Generation != 1 {
		t.Fatalf("generation: got %d want %d", v.Generation, 1)
	}
	if v.AuthorizedGeneration != 1 {
		t.Fatalf("authorized generation: got %d want %d", v.AuthorizedGeneration, 1)
	}
	if v.PaidThrough != now+600 {
		t.Fatalf("paid through: got %d want %d", v.PaidThrough, now+600)
	}

	asked := pt.front.asked()
	if !reflect.DeepEqual(asked, []string{r.SlotID}) {
		t.Fatalf("front asked: got %v want %v", asked, []string{r.SlotID})
	}

	creates := hostCalls(pt.host, "create", id)
	if len(creates) != 1 {
		t.Fatalf("create calls: got %d want 1", len(creates))
	}
	wantCreate := []string{"create", id, "--vcpus", "2", "--mem-gib", "4", "--disk-gib", "20", "--ssh-port", "23000", "--pool", "--assignment-key", pt.front.key(r.SlotID)}
	if !reflect.DeepEqual(creates[0], wantCreate) {
		t.Fatalf("create call: got %v want %v", creates[0], wantCreate)
	}

	pt.host.mu.Lock()
	idx := -1
	for i, c := range pt.host.calls {
		if len(c) >= 3 && c[1] == "create" && c[2] == id {
			idx = i
			break
		}
	}
	var stdin string
	if idx >= 0 {
		stdin = pt.host.stdin[idx]
	}
	pt.host.mu.Unlock()
	if stdin != "" {
		t.Fatalf("create stdin: got %q want empty", stdin)
	}

	auths := hostCalls(pt.host, "authorize", id)
	wantAuth := []string{"authorize", id, strconv.FormatInt(now+600, 10), "1"}
	if !reflect.DeepEqual(auths, [][]string{wantAuth}) {
		t.Fatalf("authorize calls: got %v want %v", auths, [][]string{wantAuth})
	}

	starts := hostCalls(pt.host, "start", id)
	wantStart := []string{"start", id, "--generation", "1"}
	if !reflect.DeepEqual(starts, [][]string{wantStart}) {
		t.Fatalf("start calls: got %v want %v", starts, [][]string{wantStart})
	}

	if len(hostCalls(pt.host, "status", id)) < 1 {
		t.Fatalf("status calls: got none")
	}
	if len(hostCalls(pt.host, "stop", id)) != 0 {
		t.Fatalf("stop calls: got %d want 0", len(hostCalls(pt.host, "stop", id)))
	}
	if len(hostCalls(pt.host, "cancel", id)) != 0 {
		t.Fatalf("cancel calls: got %d want 0", len(hostCalls(pt.host, "cancel", id)))
	}
	if len(hostCalls(pt.host, "delete", id)) != 0 {
		t.Fatalf("delete calls: got %d want 0", len(hostCalls(pt.host, "delete", id)))
	}

	lines := poolLines(t, pt.dir, id)
	if len(lines) != 1 {
		t.Fatalf("pool lines: got %d want 1", len(lines))
	}
	if lines[0]["event"] != "pool_create" {
		t.Fatalf("pool line event: got %v want %q", lines[0]["event"], "pool_create")
	}
	if lines[0]["host"] != "vmh-b" {
		t.Fatalf("pool line host: got %v want %q", lines[0]["host"], "vmh-b")
	}
	if lines[0]["account"] != "pool:vmh-b" {
		t.Fatalf("pool line account: got %v want %q", lines[0]["account"], "pool:vmh-b")
	}

	dp := diskPool(t, pt.dir)
	if dp[id].State != "ready" {
		t.Fatalf("disk pool state: got %q want %q", dp[id].State, "ready")
	}
	if dp[id].LaunchID != "launch-1" {
		t.Fatalf("disk pool launch id: got %q want %q", dp[id].LaunchID, "launch-1")
	}

	pt.pass(t)
	if pt.only(t) != id {
		t.Fatalf("second pass pool: got %q want %q", pt.only(t), id)
	}
	if len(hostCalls(pt.host, "create", id)) != 1 {
		t.Fatalf("second pass create calls for id: got %d want 1", len(hostCalls(pt.host, "create", id)))
	}
	pt.host.mu.Lock()
	createCount := 0
	for _, c := range pt.host.calls {
		if len(c) >= 2 && c[1] == "create" {
			createCount++
		}
	}
	pt.host.mu.Unlock()
	if createCount != 1 {
		t.Fatalf("total create calls: got %d want 1", createCount)
	}
}

func TestVMPoolPrepIsDurableBeforeEachCall(t *testing.T) {
	pt := newPoolTest(t, 1)
	var mu sync.Mutex
	atFront := ""
	atCreate := ""

	pt.front.answer = func(slotID string) (int, []byte) {
		dp := diskPool(t, pt.dir)
		var vid string
		found := false
		for id, rec := range dp {
			if rec.SlotID == slotID {
				vid = id
				found = true
				break
			}
		}
		mu.Lock()
		if !found {
			atFront = "no pool record with slot id"
		} else if dp[vid].State != "prepping" {
			atFront = "pool state not prepping"
		} else {
			dv := diskVMs(t, pt.dir)
			vr, ok := dv[vid]
			if !ok {
				atFront = "vm record missing"
			} else if vr.Account != "pool:vmh-b" {
				atFront = "vm account wrong"
			} else if vr.DesiredState != "creating" {
				atFront = "vm desired state wrong"
			} else {
				lines := poolLines(t, pt.dir, vid)
				if len(lines) != 1 {
					atFront = "pool lines count wrong"
				} else if lines[0]["event"] != "pool_create" {
					atFront = "pool line event wrong"
				} else {
					atFront = "ok"
				}
			}
		}
		mu.Unlock()
		k := pt.front.key(slotID)
		body, _ := json.Marshal(map[string]any{
			"public_key": k,
			"slot_key_statement": map[string]any{
				"assignment_public_key": k,
				"slot_id":               slotID,
			},
		})
		return 200, body
	}

	pt.host.answer = func(args []string) ([]byte, int, error) {
		if len(args) > 0 && args[0] == "create" {
			id := args[1]
			dp := diskPool(t, pt.dir)
			dv := diskVMs(t, pt.dir)
			mu.Lock()
			rec, ok := dp[id]
			if !ok {
				atCreate = "pool record missing"
			} else if rec.State != "prepping" {
				atCreate = "pool state not prepping"
			} else {
				vr, ok := dv[id]
				if !ok {
					atCreate = "vm record missing"
				} else if vr.DesiredState != "creating" {
					atCreate = "vm desired state wrong"
				} else {
					atCreate = "ok"
				}
			}
			mu.Unlock()
		}
		return poolHost(poolWaiting)(args)
	}

	pt.pass(t)
	mu.Lock()
	front := atFront
	create := atCreate
	mu.Unlock()
	if front != "ok" {
		t.Fatalf("at front: %s", front)
	}
	if create != "ok" {
		t.Fatalf("at create: %s", create)
	}
	if pt.rec(pt.only(t)).State != "ready" {
		t.Fatalf("final state: got %q want %q", pt.rec(pt.only(t)).State, "ready")
	}
}
