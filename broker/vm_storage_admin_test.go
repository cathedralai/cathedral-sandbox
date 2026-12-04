package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newStorageAdminTest(t *testing.T) *storageTest {
	t.Helper()
	c := storageConfig(t, t.TempDir(), 50)
	c.OperatorReadKeySHA256 = sha("read-key")
	return loadStorageTest(t, writeConfig(t, c))
}

// Spec 6: operator key for all, the read key for GETs only, 404 without a
// hippius block, 503 while the state is fenced.
func TestVMStorageAdminAuth(t *testing.T) {
	st := newStorageAdminTest(t)
	for _, tc := range []struct {
		key, method, path string
		want              int
	}{
		{"", "GET", "/v1/broker/storage/spaces", 401},
		{"key1", "GET", "/v1/broker/storage/spaces", 401},
		{"read-key", "GET", "/v1/broker/storage/spaces", 200},
		{"read-key", "GET", "/v1/broker/storage/balance", 200},
		{"read-key", "POST", "/v1/broker/storage/fallback", 401},
		{"read-key", "POST", "/v1/broker/storage/topup", 401},
		{"operator-key", "GET", "/v1/broker/storage/nope", 404},
		{"operator-key", "DELETE", "/v1/broker/storage/spaces", 404},
	} {
		if code, doc := st.call(t, tc.key, tc.method, tc.path, map[string]any{"on": true}); code != tc.want {
			t.Errorf("%s %s with %q: %d %v", tc.method, tc.path, tc.key, code, doc)
		}
	}
	plain := newVMTestBroker(t, true)
	if code, doc := plain.call(t, "operator-key", "GET", "/v1/broker/storage/spaces", nil); code != 404 || vmErrCode(doc) != "route_not_found" {
		t.Fatalf("no hippius block: %d %v", code, doc)
	}
}

func TestVMStorageAdminSpacesAndSwitch(t *testing.T) {
	st := newStorageAdminTest(t)
	call := func(body map[string]any) (int, map[string]any) {
		return st.call(t, "operator-key", "POST", "/v1/broker/storage/spaces", body)
	}
	if code, doc := call(map[string]any{"name": "Bad_Name", "action": "create"}); code != 400 || vmErrCode(doc) != "invalid_space" {
		t.Fatalf("bad name: %d %v", code, doc)
	}
	if code, doc := call(map[string]any{"name": "cathedral-vm-pool-2", "action": "open"}); code != 404 || vmErrCode(doc) != "space_not_found" {
		t.Fatalf("open unknown: %d %v", code, doc)
	}
	if code, doc := call(map[string]any{"name": "cathedral-vm-pool-2", "action": "drop"}); code != 400 {
		t.Fatalf("bad action: %d %v", code, doc)
	}
	code, doc := call(map[string]any{"name": "cathedral-vm-pool-2", "action": "create"})
	if code != 200 || doc["open"] != true || len(st.api.bucketsMade) != 1 || st.api.bucketsMade[0] != "cathedral-vm-pool-2" {
		t.Fatalf("create: %d %v %v", code, doc, st.api.bucketsMade)
	}
	if code, doc = call(map[string]any{"name": "cathedral-vm-pool-2", "action": "close"}); code != 200 || doc["open"] != false {
		t.Fatalf("close: %d %v", code, doc)
	}
	if code, doc = st.call(t, "operator-key", "POST", "/v1/broker/storage/fallback", map[string]any{}); code != 400 {
		t.Fatalf("switch without on: %d %v", code, doc)
	}
	if code, doc = st.call(t, "operator-key", "POST", "/v1/broker/storage/fallback", map[string]any{"on": true}); code != 200 || doc["fallback_on"] != true {
		t.Fatalf("switch on: %d %v", code, doc)
	}
	got, err := readHippiusBucketsDoc(filepath.Join(st.b.vms.dir, hippiusBucketsFile))
	if err != nil || !got.FallbackOn || len(got.Buckets) != 1 || got.Buckets[0].Open {
		t.Fatalf("saved %+v %v", got, err)
	}
	code, doc = st.call(t, "read-key", "GET", "/v1/broker/storage/spaces", nil)
	spaces, _ := doc["spaces"].([]any)
	if code != 200 || doc["fallback_on"] != true || len(spaces) != 1 || spaces[0].(map[string]any)["folders"] != float64(0) {
		t.Fatalf("spaces: %d %v", code, doc)
	}
}

func TestVMStorageAdminAssignOnlyBeforeAKey(t *testing.T) {
	st := newStorageAdminTest(t)
	st.open(t)
	s := st.b.vms
	s.mu.Lock()
	s.st.buckets.Buckets = append(s.st.buckets.Buckets, hippiusBucket{Name: "cathedral-vm-pool-2", Open: true}, hippiusBucket{Name: "cathedral-vm-pool-3"})
	s.mu.Unlock()
	id := st.fallbackCreate(t, nil)["id"].(string)
	assign := func(vm, space string) (int, map[string]any) {
		return st.call(t, "operator-key", "POST", "/v1/broker/storage/assign", map[string]any{"vm": vm, "space": space})
	}
	if code, doc := assign("vm-aaaaaaaaaaaa", "cathedral-vm-pool-2"); code != 404 {
		t.Fatalf("unknown vm: %d %v", code, doc)
	}
	if code, doc := assign(id, "cathedral-vm-pool-3"); code != 409 || vmErrCode(doc) != "space_not_open" {
		t.Fatalf("closed space: %d %v", code, doc)
	}
	if code, doc := assign(id, "cathedral-vm-pool-2"); code != 200 || st.entry(id).Bucket != "cathedral-vm-pool-2" {
		t.Fatalf("assign: %d %v", code, doc)
	}
	st.runnable(id, st.now.Unix()+3600, "")
	if err := s.storageEnsure(context.Background(), id, vmStorageByAuthorize); err != nil {
		t.Fatal(err)
	}
	if tok := st.api.token(st.entry(id).TokenID); tok.Bucket != "cathedral-vm-pool-2" {
		t.Fatalf("token bucket %s", tok.Bucket)
	}
	if code, doc := assign(id, hippiusTestBucket); code != 409 || vmErrCode(doc) != "folder_exists" {
		t.Fatalf("after a key: %d %v", code, doc)
	}
}

// POST revoke ends every key and delivers a new one to a running VM; a
// stopped VM gets its next one at its next authorize.
func TestVMStorageAdminRevoke(t *testing.T) {
	st := newStorageAdminTest(t)
	st.open(t)
	s := st.b.vms
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+3600, vmStateRunning)
	if err := s.storageEnsure(context.Background(), id, vmStorageByAuthorize); err != nil {
		t.Fatal(err)
	}
	first := st.entry(id).TokenID
	if code, doc := st.call(t, "operator-key", "POST", "/v1/broker/storage/revoke", map[string]any{"vm": id}); code != 200 || doc["revoked"] != true {
		t.Fatalf("revoke: %d %v", code, doc)
	}
	e := st.entry(id)
	if st.api.token(first).Status != "revoked" || e.TokenID == "" || e.TokenID == first || e.PrevTokenID != "" || e.Seq != 2 {
		t.Fatalf("after revoke of a running VM: %+v", e)
	}
	st.runnable(id, 0, vmStateStopped)
	st.runnable(id, st.now.Unix()+3600, "")
	if code, _ := st.call(t, "operator-key", "POST", "/v1/broker/storage/revoke", map[string]any{"vm": id}); code != 200 {
		t.Fatal("revoke of a stopped VM")
	}
	if e := st.entry(id); e.TokenID != "" || len(st.api.active("cvm-"+id+"-")) != 0 || st.api.minted() != 2 {
		t.Fatalf("after revoke of a stopped VM: %+v, %d mints", e, st.api.minted())
	}
	if code, _ := st.call(t, "operator-key", "POST", "/v1/broker/storage/revoke", map[string]any{"vm": "vm-aaaaaaaaaaaa"}); code != 404 {
		t.Fatal("revoke of an unknown VM")
	}
}

// Spec 6 option (b): a request for Fred with the command to run; the broker
// never spends Gamma. One open request at a time, closed by the balance.
func TestVMStorageAdminTopup(t *testing.T) {
	st := newStorageAdminTest(t)
	st.open(t)
	post := func(body map[string]any) (int, map[string]any) {
		return st.call(t, "operator-key", "POST", "/v1/broker/storage/topup", body)
	}
	for _, tc := range []struct {
		body map[string]any
		code int
		err  string
	}{
		{map[string]any{"usd": 25, "by": "toby"}, 409, "topup_over_limit"},
		{map[string]any{"usd": 0, "by": "toby"}, 400, "invalid_usd"},
		{map[string]any{"usd": 5, "by": "two words"}, 400, "invalid_by"},
	} {
		if code, doc := post(tc.body); code != tc.code || vmErrCode(doc) != tc.err {
			t.Errorf("%v: %d %v", tc.body, code, doc)
		}
	}
	code, doc := post(map[string]any{"usd": 10, "by": "toby"})
	if code != 201 || doc["state"] != "requested" || doc["balance_before"] != float64(5) {
		t.Fatalf("request: %d %v", code, doc)
	}
	// The amounts go to Fred's chat only; Core hears that a request waits.
	want := []string{"fred-chat: Hippius top-up requested by toby: $10 (balance $5.00). To fund it, run on your machine: gamma_topup_plan.py hippius 10 --hotkey-name gamma_pay",
		"core-chat: A Hippius top-up request is waiting for Fred."}
	if p := st.postsNow(); len(p) != 2 || p[0] != want[0] || p[1] != want[1] {
		t.Fatalf("posts %q", p)
	}
	if code, doc = post(map[string]any{"usd": 5, "by": "toby"}); code != 409 || vmErrCode(doc) != "topup_pending" {
		t.Fatalf("second: %d %v", code, doc)
	}
	if signed := st.signer.signed(); len(signed) == 0 || signed[len(signed)-1].method != "GET" {
		t.Fatal("a top-up made a paid call")
	}
	st.api.balance = "15.000000000"
	st.b.vms.storageBalance(context.Background(), true)
	st.b.vms.storageTopupsTick()
	f, err := os.Open(filepath.Join(st.b.vms.dir, hippiusTopupsFile))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var states []string
	for sc := bufio.NewScanner(f); sc.Scan(); {
		var tu hippiusTopup
		_ = json.Unmarshal(sc.Bytes(), &tu)
		states = append(states, tu.State)
	}
	if strings.Join(states, ",") != "requested,done" {
		t.Fatalf("topups file %v", states)
	}
	if code, _ = post(map[string]any{"usd": 5, "by": "toby"}); code != 201 {
		t.Fatalf("after done: %d", code)
	}
}

func TestVMStorageAdminBalance(t *testing.T) {
	st := newStorageAdminTest(t)
	st.open(t)
	s := st.b.vms
	s.mu.Lock()
	s.st.buckets.BalanceDays = []hippiusBalanceDay{{Day: "2027-01-13", USD: 7}, {Day: "2027-01-14", USD: 6}}
	s.st.balanceUSD = 5
	s.mu.Unlock()
	code, doc := st.call(t, "read-key", "GET", "/v1/broker/storage/balance", nil)
	if code != 200 || doc["remaining_usd"] != float64(5) || doc["floor_usd"] != float64(1) || doc["daily_use_usd"] != float64(1) ||
		doc["days_left"] != float64(5) || doc["cap"] != float64(500) {
		t.Fatalf("balance: %d %v", code, doc)
	}
}

func TestVMStorageAdminRevokeEndsAStrayToken(t *testing.T) {
	st := newStorageAdminTest(t)
	st.open(t)
	id := st.fallbackCreate(t, nil)["id"].(string)
	st.runnable(id, st.now.Unix()+3600, vmStateRunning)
	if err := st.b.vms.storageEnsure(context.Background(), id, vmStorageByAuthorize); err != nil {
		t.Fatal(err)
	}
	const stray = "00000000-0000-4000-8000-777777777777"
	st.api.mu.Lock()
	st.api.tokens = append(st.api.tokens, &fakeHippiusToken{ID: stray, Name: "cvm-" + id + "-5", Status: "active"})
	st.api.mu.Unlock()
	if code, _ := st.call(t, "operator-key", "POST", "/v1/broker/storage/revoke", map[string]any{"vm": id}); code != 200 {
		t.Fatal("revoke")
	}
	if st.api.token(stray).Status != "revoked" || len(st.api.active("cvm-"+id+"-")) != 1 {
		t.Fatalf("active after revoke %v", st.api.active("cvm-"+id+"-"))
	}
}

func TestVMStorageAdminSpaceNameEndingInDashRefused(t *testing.T) {
	st := newStorageAdminTest(t)
	if code, doc := st.call(t, "operator-key", "POST", "/v1/broker/storage/spaces", map[string]any{"name": "cathedral-vm-pool-", "action": "create"}); code != 400 || len(st.api.bucketsMade) != 0 {
		t.Fatalf("%d %v", code, doc)
	}
}

func TestVMStorageAdminTopupExpiresAfterADay(t *testing.T) {
	st := newStorageAdminTest(t)
	st.open(t)
	if code, _ := st.call(t, "operator-key", "POST", "/v1/broker/storage/topup", map[string]any{"usd": 5, "by": "toby"}); code != 201 {
		t.Fatal("request")
	}
	st.now = st.now.Add(24*time.Hour + time.Second)
	st.b.vms.storageTopupsTick()
	if got, err := readTopups(filepath.Join(st.b.vms.dir, hippiusTopupsFile)); err != nil || got != nil {
		t.Fatalf("open request after a day: %+v %v", got, err)
	}
	raw, _ := os.ReadFile(filepath.Join(st.b.vms.dir, hippiusTopupsFile))
	if !strings.Contains(string(raw), `"state":"expired"`) {
		t.Fatalf("topups %s", raw)
	}
}

// Spec 7: the first fallback of the New York day posts once, across a restart.
func TestVMStorageCorePostOnceADayAcrossARestart(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, storageConfig(t, dir, 50))
	st := loadStorageTest(t, cfg)
	st.open(t)
	st.fallbackCreate(t, nil)
	st2 := loadStorageTest(t, cfg)
	st2.open(t)
	st2.fallbackCreate(t, nil)
	if len(st.postsNow()) != 1 || len(st2.postsNow()) != 0 {
		t.Fatalf("posts %q then %q", st.postsNow(), st2.postsNow())
	}
	st2.now = st2.now.Add(24 * time.Hour)
	st2.open(t) // a fresh signer status: the gate needs one under 30 min old
	st2.fallbackCreate(t, nil)
	if len(st2.postsNow()) != 1 {
		t.Fatalf("next day: %q", st2.postsNow())
	}
}
