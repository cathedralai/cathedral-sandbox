package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// G3: a secret value is never sent to a miner hotel, whatever the guest's
// policy says. Rooms may still go there; a DELETE and a list still reach it.

// optSecretGuestIntoMiners gives g1 a policy that admits miner hotels and sealed ones.
func optSecretGuestIntoMiners(sc *secretChain) {
	sc.b.mu.Lock()
	defer sc.b.mu.Unlock()
	sc.b.guests["g1"].limits.Policy = &guestPolicy{
		Prefer: []selector{{Class: classSealed}},
		Allow:  []selector{{Label: map[string]string{"miner": "true"}}},
	}
}

// secretRequests is how many /v1/secrets requests the hotel received.
func secretRequests(h *secretHotel) int {
	h.smu.Lock()
	defer h.smu.Unlock()
	return len(h.headers)
}

func secretOn(h *secretHotel, guest, name string) (string, bool) {
	h.smu.Lock()
	defer h.smu.Unlock()
	v, ok := h.values[guest][name]
	return v, ok
}

func putHotels(t *testing.T, sc *secretChain, key string) (int, map[string]any, string) {
	t.Helper()
	status, out := secretCall(t, sc.srv.URL, key, "PUT", "/v1/secrets/PIP_TOKEN", `{"value":"`+testSecretValue+`"}`, nil)
	if strings.Contains(out, testSecretValue) {
		t.Fatalf("the answer carries the value: %s", out)
	}
	var doc map[string]any
	_ = json.Unmarshal([]byte(out), &doc)
	hotels, _ := doc["hotels"].(map[string]any)
	return status, hotels, out
}

func TestSecretPutIsNeverSentToAMinerHotelTheGuestMayUse(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ids    []string
		miner  string
		mark   func(sc *secretChain)
		policy bool
	}{
		{"hotkey, opted in by policy", []string{"a", "b", "c"}, "b", func(sc *secretChain) { markMiner(sc.testChain, "b", true) }, true},
		{"label only, opted in by policy", []string{"a", "b", "c"}, "b", func(sc *secretChain) { markMiner(sc.testChain, "b", false) }, true},
		{"label only, hotel list without a policy", []string{"a", "b", "c"}, "b", func(sc *secretChain) { markMiner(sc.testChain, "b", false) }, false},
		{"miner- id, no label", []string{"a", "miner-x", "c"}, "miner-x", func(sc *secretChain) {}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := newSecretChainOf(t, nil, tc.ids)
			tc.mark(sc)
			if tc.policy {
				optSecretGuestIntoMiners(sc)
			}
			status, hotels, out := putHotels(t, sc, "key1")
			if status != 200 || hotels["a"] != "done" || hotels["c"] != "done" || hotels[tc.miner] != "withheld" {
				t.Fatalf("put: %d %s", status, out)
			}
			if n := secretRequests(sc.sh[tc.miner]); n != 0 {
				t.Fatalf("the miner hotel received %d secret requests", n)
			}
			if _, ok := secretOn(sc.sh[tc.miner], "g1", "PIP_TOKEN"); ok {
				t.Fatal("the value reached the miner hotel")
			}
			if v, _ := secretOn(sc.sh["a"], "g1", "PIP_TOKEN"); v != testSecretValue {
				t.Fatal("the value did not reach the sealed hotel")
			}
		})
	}
}

func TestSecretDeleteAndListStillReachAMinerHotel(t *testing.T) {
	sc := newSecretChain(t, nil)
	// By label: a hotkey hotel in this fake chain is never admitted (no
	// attestation), so no call of any kind would reach it.
	markMiner(sc.testChain, "b", false)
	optSecretGuestIntoMiners(sc)
	// A copy stored before the rule (or before b became a miner hotel).
	sc.sh["b"].smu.Lock()
	sc.sh["b"].values["g1"] = map[string]string{"OLD_TOKEN": testSecretValue}
	sc.sh["b"].smu.Unlock()
	status, out := secretCall(t, sc.srv.URL, "key1", "GET", "/v1/secrets", "", nil)
	var list struct {
		Secrets []struct {
			Name   string   `json:"name"`
			Hotels []string `json:"hotels"`
		} `json:"secrets"`
	}
	_ = json.Unmarshal([]byte(out), &list)
	if status != 200 || len(list.Secrets) != 1 || list.Secrets[0].Name != "OLD_TOKEN" ||
		strings.Join(list.Secrets[0].Hotels, ",") != "b" || strings.Contains(out, testSecretValue) {
		t.Fatalf("list: %d %s", status, out)
	}
	status, out = secretCall(t, sc.srv.URL, "key1", "DELETE", "/v1/secrets/OLD_TOKEN", "", nil)
	if status != 204 {
		t.Fatalf("delete: %d %s", status, out)
	}
	if _, ok := secretOn(sc.sh["b"], "g1", "OLD_TOKEN"); ok {
		t.Fatal("the delete did not clear the miner hotel's copy")
	}
}

func TestSecretPutWithOnlyMinerHotelsIs409AndSendsNothing(t *testing.T) {
	sc := newSecretChain(t, []string{"b"})
	markMiner(sc.testChain, "b", false)
	status, hotels, out := putHotels(t, sc, "key1")
	if status != 409 || !strings.Contains(out, "secrets_withheld") || hotels["b"] != "withheld" {
		t.Fatalf("put: %d %s", status, out)
	}
	for id, h := range sc.sh {
		if n := secretRequests(h); n != 0 {
			t.Fatalf("hotel %s received %d secret requests", id, n)
		}
	}
}

func TestSecretPutNamesNoMinerHotelOutsideTheGuestReach(t *testing.T) {
	// b is a hotkey miner hotel and g1 has no miner opt-in: b is out of reach,
	// so the answer must not name it, withheld or otherwise.
	sc := newSecretChain(t, nil)
	markMiner(sc.testChain, "b", true)
	status, hotels, out := putHotels(t, sc, "key1")
	if _, named := hotels["b"]; status != 200 || named || hotels["a"] != "done" || hotels["c"] != "done" {
		t.Fatalf("put: %d %s", status, out)
	}
}

func TestSecretPutWithheldMixedWithOtherHotelStates(t *testing.T) {
	for _, tc := range []struct {
		name   string
		set    func(h *secretHotel)
		status int
		code   string
	}{
		// The other hotel has no secret store: not "not found" on a put.
		{"no secret store", func(h *secretHotel) { h.noSecrets = true }, 409, "secrets_withheld"},
		// The other hotel failed: a failure, not a permanent 409.
		{"hotel down", func(h *secretHotel) { h.down = true }, 502, "secrets_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := newSecretChain(t, []string{"a", "b"})
			markMiner(sc.testChain, "b", false)
			sc.sh["a"].smu.Lock()
			tc.set(sc.sh["a"])
			sc.sh["a"].smu.Unlock()
			status, hotels, out := putHotels(t, sc, "key1")
			if status != tc.status || !strings.Contains(out, tc.code) || hotels["b"] != "withheld" {
				t.Fatalf("put: %d %s", status, out)
			}
			if n := secretRequests(sc.sh["b"]); n != 0 {
				t.Fatalf("the miner hotel received %d secret requests", n)
			}
		})
	}
}

func TestSecretPutOfAnOwnHostsOnlyGuestDoesNotNameMinerHotels(t *testing.T) {
	// The policy opts in to miners, but own_hosts_only hides them from every
	// guest view (guestReaches): a put skips them without naming them.
	sc := newSecretChain(t, nil)
	markMiner(sc.testChain, "b", false)
	optSecretGuestIntoMiners(sc)
	sc.b.mu.Lock()
	sc.b.guests["g1"].limits.OwnHostsOnly = true
	sc.b.mu.Unlock()
	status, hotels, out := putHotels(t, sc, "key1")
	if _, named := hotels["b"]; status != 200 || named || hotels["a"] != "done" || hotels["c"] != "done" {
		t.Fatalf("put: %d %s", status, out)
	}
	if n := secretRequests(sc.sh["b"]); n != 0 {
		t.Fatalf("the miner hotel received %d secret requests", n)
	}
}
