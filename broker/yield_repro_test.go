package main

import (
	"strings"
	"testing"
)

// Reproduction of 7 Dec 2026 (Toby DM 3888): the customer guest's hotels at
// their disk line with our CI's rooms on them. Numbers are the broker's own
// 15:50Z-21:12Z readings: nc-sealed-2 85.7% (line 85), nc-sealed-4 86.4%
// (line 86), nc-sealed-3 at its line in the 11:24-16:17Z bursts.

func sevenDecChain(t *testing.T) *testChain {
	tc := newChain(t)
	setAdmitByUse(tc, "a", 85, pctp(85.7)) // nc-sealed-2
	setAdmitByUse(tc, "b", 86, pctp(86.4)) // nc-sealed-4
	setAdmitByUse(tc, "c", 86, pctp(86.0)) // nc-sealed-3 in the bursts
	return tc
}

func TestRepro7DecCustomer50GiBCreateRefusedWhileCIHoldsTheDisk(t *testing.T) {
	tc := sevenDecChain(t)
	status, hdr, doc := diskCall(t, tc, "key1", "POST", "/v1/sandboxes", diskBody(50, nil), "")
	wantDiskSoldOut(t, status, hdr, doc)
	if msg, _ := doc["error"].(map[string]any)["message"].(string); !strings.Contains(msg, "no hotel has 50 GiB of disk free") {
		t.Fatalf("message %q, want the 7 Dec text", msg)
	}
	t.Logf("BEFORE (no yield rule): customer 50 GiB create -> %d %v", status, doc["error"])
}

// Before the change CI and customers race for the same disk: with hotels at
// 75% every CI create is admitted, and CI keeps writing until the line.
// After: CI stops at its own line (70%), the 15 points up to the hotel line
// stay for customers, and a customer 50 GiB create is admitted.
func TestRepro7DecAfterYieldCustomerAdmittedCICapped(t *testing.T) {
	tc := newChain(t)
	for _, id := range []string{"a", "b", "c"} {
		setAdmitByUse(tc, id, 86, pctp(75))
	}
	ci := diskBody(50, map[string]any{"labels": map[string]any{"purpose": "ci"}})
	if status, doc := tc.call(t, "key1", "POST", "/v1/sandboxes", ci); status != 202 {
		t.Fatalf("BEFORE: CI create at 75%% should be admitted (no rule), got %d %v", status, doc)
	}
	setYield(tc, yieldRule{Labels: map[string]string{"purpose": "ci"}, DiskUsedPct: pctp(70), MinFreeRooms: 4})
	status, hdr, doc := diskCall(t, tc, "key1", "POST", "/v1/sandboxes", ci, "")
	wantDiskSoldOut(t, status, hdr, doc)
	t.Logf("AFTER: CI 50 GiB create -> %d %v", status, doc["error"])
	cust := tc.room(t, "key1", diskBody(50, nil))
	t.Logf("AFTER: customer 50 GiB create -> admitted, room %s", cust)
}
