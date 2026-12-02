package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A VM the host already deleted (2 Dec: a trial broker deleted pool VM
// vm-642d96a052fe on its host and threw its state away). The host's cancel
// then answers exit 5 not_found for ever, and the broker's delete stopped at
// it. The host keeps the VM's history after a delete, so its close is there.

const hostGoneStoppedAt = "1900000123"

func hostGoneNotFound(args []string) ([]byte, int, error) {
	return []byte(`{"error": "not_found", "detail": "no VM named ` + args[1] + `"}` + "\n"), 5, nil
}

func hostGoneHistory(args []string) ([]byte, int, error) {
	return []byte(`{"generation":` + args[2] + `,"closed":true,"started_at":"2030-03-17T17:46:39.500000Z","started_at_error_us":1500,"stopped_at":` +
		hostGoneStoppedAt + `,"tracked_from":1,"close_reason":"cancelled","history":"v2"}` + "\n"), 0, nil
}

func hostGoneDeleted(args []string) ([]byte, int, error) {
	return []byte(`{"name":"` + args[1] + `","deleted":true,"existed":false}` + "\n"), 0, nil
}

func countCalls(f *fakeVMHost, cmd string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if len(c) > 1 && c[1] == cmd {
			n++
		}
	}
	return n
}

func runsLines(t *testing.T, dir, id string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, vmRunsFile))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.Contains(l, `"vm":"`+id+`"`) {
			out = append(out, l)
		}
	}
	return out
}

// The incident's own path: vm_pool emptied, the keeper retires the ready pool
// VM, and the host had deleted it already. The retire now finishes: receipt
// at the host's close time, history stored, host delete (existed:false),
// tombstone, pool record gone.
func TestVMPoolRetireFinishesWhenTheHostDeletedTheVM(t *testing.T) {
	dir := t.TempDir()
	c1 := poolConfig(t, dir, 1)
	c1.VMReservationJournal = true
	pt := loadPoolTest(t, writeConfig(t, c1), dir)
	pt.pass(t)
	id := pt.only(t)

	c2 := poolConfig(t, dir, 1)
	c2.VMReservationJournal = true
	c2.VMPool = nil
	pt2 := loadPoolTest(t, writeConfig(t, c2), dir)
	pt2.now = pt.now
	base := pt2.host.answer
	pt2.host.answer = func(args []string) ([]byte, int, error) {
		switch args[0] {
		case "cancel":
			return hostGoneNotFound(args)
		case "history":
			return hostGoneHistory(args)
		case "delete":
			return hostGoneDeleted(args)
		}
		return base(args)
	}
	pt2.pass(t)
	if pt2.rec(id) != nil || pt2.vm(id) != nil {
		t.Fatalf("rec %v vm %v, want both gone", pt2.rec(id), pt2.vm(id))
	}
	if got := countCalls(pt2.host, "delete"); got != 1 {
		t.Fatalf("delete calls = %d, want 1", got)
	}
	receipt := ""
	for _, l := range runsLines(t, dir, id) {
		if strings.Contains(l, `"kind":"cancel"`) {
			receipt = l
		}
	}
	if !strings.Contains(receipt, `"stopped_at":`+hostGoneStoppedAt) || !strings.Contains(receipt, `"generation":1`) {
		t.Fatalf("receipt = %q, want generation 1 closed at the host history's %s", receipt, hostGoneStoppedAt)
	}
	hist, err := os.ReadFile(filepath.Join(dir, vmHistoryFile))
	if err != nil || !strings.Contains(string(hist), id) || !strings.Contains(string(hist), hostGoneStoppedAt) {
		t.Fatalf("history file: %v %q, want the host's close stored", err, hist)
	}
	lines := poolLines(t, dir, id)
	if len(lines) != 2 || lines[1]["event"] != "pool_retire" || lines[1]["reason"] != "no_target" {
		t.Fatalf("pool lines = %v", lines)
	}
}

// startedVM is a running VM of generation 1 on a test broker, by the operator routes.
func startedVM(t *testing.T, tb *vmTestBroker) string {
	t.Helper()
	id := tb.create(t, nil)["id"].(string)
	if st, _ := tb.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/authorize", map[string]any{"paid_through": tb.now.Unix() + 3600, "generation": 1}); st != 200 {
		t.Fatalf("authorize status %d", st)
	}
	if st, _ := tb.call(t, "operator-key", "POST", "/v1/broker/vms/"+id+"/start", map[string]any{}); st != 200 {
		t.Fatalf("start status %d", st)
	}
	return id
}

// not_found with no close in the host history (the VM is gone but its run
// never closed there): the cancel's refusal stands, nothing is recorded.
func TestVMDeleteNotFoundWithOpenHistoryStaysRefused(t *testing.T) {
	tb := newVMTestBroker(t, true)
	id := startedVM(t, tb)
	tb.host.answer = func(args []string) ([]byte, int, error) {
		switch args[0] {
		case "cancel":
			return hostGoneNotFound(args)
		case "history":
			return []byte(`{"error": "history_open", "detail": "generation 1 is not closed"}` + "\n"), 3, nil
		case "delete":
			return hostGoneDeleted(args)
		}
		return []byte(`{"ok":true}` + "\n"), 0, nil
	}
	st, doc := tb.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id})
	if st != 502 || vmPoolErrCode(doc) != "vm_host_refused" {
		t.Fatalf("delete = %d %v, want 502 vm_host_refused", st, doc)
	}
	if got := countCalls(tb.host, "delete"); got != 0 {
		t.Fatalf("delete calls = %d, want 0", got)
	}
	for _, l := range runsLines(t, tb.b.cfg.StateDir, id) {
		if strings.Contains(l, `"kind":"cancel"`) {
			t.Fatalf("receipt written without a host close: %s", l)
		}
	}
	if st, _ := tb.call(t, "operator-key", "GET", "/v1/broker/vms/"+id, nil); st != 200 {
		t.Fatalf("get = %d, want the record kept", st)
	}
}

// Any other exit 5 refusal of cancel is not a deleted VM: the history is not
// read and the delete stays refused, even when the history has a close.
func TestVMDeleteOtherExit5RefusalIsNotTakenAsDeleted(t *testing.T) {
	tb := newVMTestBroker(t, true)
	id := startedVM(t, tb)
	tb.host.answer = func(args []string) ([]byte, int, error) {
		switch args[0] {
		case "cancel":
			return []byte(`{"error": "port_in_use", "detail": "ssh port 22000 is used"}` + "\n"), 5, nil
		case "history":
			return hostGoneHistory(args)
		case "delete":
			return hostGoneDeleted(args)
		}
		return []byte(`{"ok":true}` + "\n"), 0, nil
	}
	st, doc := tb.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id})
	if st != 502 || vmPoolErrCode(doc) != "vm_host_refused" {
		t.Fatalf("delete = %d %v, want 502 vm_host_refused", st, doc)
	}
	if got := countCalls(tb.host, "history"); got != 0 {
		t.Fatalf("history calls = %d, want 0", got)
	}
	if got := countCalls(tb.host, "delete"); got != 0 {
		t.Fatalf("delete calls = %d, want 0", got)
	}
}

// The same not_found on an operator delete of a customer VM: the close comes
// from the host history and the delete finishes.
func TestVMDeleteFinishesWhenTheHostDeletedTheVM(t *testing.T) {
	tb := newVMTestBroker(t, true)
	id := startedVM(t, tb)
	tb.host.answer = func(args []string) ([]byte, int, error) {
		switch args[0] {
		case "cancel":
			return hostGoneNotFound(args)
		case "history":
			return hostGoneHistory(args)
		case "delete":
			return hostGoneDeleted(args)
		}
		return []byte(`{"ok":true}` + "\n"), 0, nil
	}
	st, doc := tb.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id})
	if st != 200 {
		t.Fatalf("delete = %d %v, want 200", st, doc)
	}
	found := false
	for _, l := range runsLines(t, tb.b.cfg.StateDir, id) {
		if strings.Contains(l, `"kind":"cancel"`) && strings.Contains(l, `"stopped_at":`+hostGoneStoppedAt) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no receipt at the host history's close %s", hostGoneStoppedAt)
	}
	if st, _ := tb.call(t, "operator-key", "GET", "/v1/broker/vms/"+id, nil); st != 404 {
		t.Fatalf("get = %d, want 404 after the delete", st)
	}
}

// The history answer must be a whole closed v2 record: a stopped_at alone is
// not evidence of a close, and the delete stays refused.
func TestVMDeleteNotFoundWithUnusableHistoryStaysRefused(t *testing.T) {
	tb := newVMTestBroker(t, true)
	id := startedVM(t, tb)
	tb.host.answer = func(args []string) ([]byte, int, error) {
		switch args[0] {
		case "cancel":
			return hostGoneNotFound(args)
		case "history":
			return []byte(`{"generation":` + args[2] + `,"closed":false,"stopped_at":` + hostGoneStoppedAt + `}` + "\n"), 0, nil
		case "delete":
			return hostGoneDeleted(args)
		}
		return []byte(`{"ok":true}` + "\n"), 0, nil
	}
	st, doc := tb.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id})
	if st != 502 || vmPoolErrCode(doc) != "vm_host_refused" {
		t.Fatalf("delete = %d %v, want 502 vm_host_refused", st, doc)
	}
	if got := countCalls(tb.host, "delete"); got != 0 {
		t.Fatalf("delete calls = %d, want 0", got)
	}
}

// A history call whose outcome is unknown answers unknown, not refused: the
// delete records it as such (LastError) and retries.
func TestVMDeleteNotFoundWithUnreachableHistoryIsUnknown(t *testing.T) {
	tb := newVMTestBroker(t, true)
	id := startedVM(t, tb)
	tb.host.answer = func(args []string) ([]byte, int, error) {
		switch args[0] {
		case "cancel":
			return hostGoneNotFound(args)
		case "history":
			return nil, 255, errors.New("ssh exit 255")
		}
		return []byte(`{"ok":true}` + "\n"), 0, nil
	}
	st, doc := tb.call(t, "operator-key", "DELETE", "/v1/broker/vms/"+id, map[string]any{"confirm": id})
	if st != 502 || vmPoolErrCode(doc) != "vm_host_unreachable" {
		t.Fatalf("delete = %d %v, want 502 vm_host_unreachable", st, doc)
	}
}
