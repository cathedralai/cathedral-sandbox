package main

// Tests of the claim's id (AB#894; ready_rooms.go claimSandboxIDOf): a
// native claim of a guest with claim_names_sandbox on names the create's
// cathedral_sandbox_id label when it is a lower-case UUID, and the attempt id
// when the label is missing, malformed or upper-case, for any other guest
// (self-serve guests included), and always on the compat door. The receipt
// must name what the claim sent. run_id stays the attempt id in the answer,
// the journal, the meter and recovery.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const linkedSandbox = "0f1e2d3c-4b5a-4968-8776-655443322110"

// namesSandbox turns claim_names_sandbox on for g1 in the config file.
func namesSandbox(c *config) { c.Guests[0].ClaimNamesSandbox = true }

// nativeLinkedBody is nativeBody("a") with label cathedral_sandbox_id link.
func nativeLinkedBody(link string) []byte {
	return mustMarshal(map[string]any{"template": "node-22", "ttl_seconds": 600,
		"labels": map[string]string{"job": "a", "cathedral_sandbox_id": link}})
}

// compatLinkedBody is claimCreateBody("a") with label cathedral_sandbox_id link.
func compatLinkedBody(link string) []byte {
	return mustMarshal(map[string]any{"template": "node-22", "lifetime_seconds": 600, "network": "deny_all", "sealed": true,
		"labels": map[string]string{"job": "a", "cathedral_sandbox_id": link}})
}

// receiptCathedralID is the cathedral_sandbox_id a signed receipt's
// statement names, "" if none.
func receiptCathedralID(t *testing.T, raw []byte) string {
	t.Helper()
	var rc signedReceipt
	if err := json.Unmarshal(raw, &rc); err != nil {
		t.Fatalf("receipt: %v", err)
	}
	var st struct {
		CathedralID string `json:"cathedral_sandbox_id"`
	}
	if err := json.Unmarshal(rc.Statement, &st); err != nil {
		t.Fatalf("receipt statement: %v", err)
	}
	return st.CathedralID
}

// wonRecords closes the broker's claim journal and reads back its wons.
// Call it last: the broker writes no record after it.
func (cc *claimChain) wonRecords() []claimWonRecord {
	cc.t.Helper()
	cc.b.claimDeletes.Wait()
	cc.b.pool.close()
	j, _, err := openClaimJournal(cc.stateDir)
	if err != nil {
		cc.t.Fatal(err)
	}
	defer j.close()
	var out []claimWonRecord
	if err := j.replay(func(r claimRecord) error {
		if r.Kind == "won" {
			var w claimWonRecord
			if err := json.Unmarshal(r.Body, &w); err != nil {
				return err
			}
			out = append(out, w)
		}
		return nil
	}); err != nil {
		cc.t.Fatal(err)
	}
	return out
}

func TestClaimSandboxIDOf(t *testing.T) {
	cases := []struct {
		name   string
		native bool
		labels map[string]string
		want   string
	}{
		{"native, lower-case UUID", true, map[string]string{"cathedral_sandbox_id": linkedSandbox}, linkedSandbox},
		{"native, no label", true, map[string]string{"job": "a"}, ""},
		{"native, no labels", true, nil, ""},
		{"native, empty", true, map[string]string{"cathedral_sandbox_id": ""}, ""},
		{"native, upper-case", true, map[string]string{"cathedral_sandbox_id": strings.ToUpper(linkedSandbox)}, ""},
		{"native, mixed case", true, map[string]string{"cathedral_sandbox_id": "0F1e2d3c-4b5a-4968-8776-655443322110"}, ""},
		{"native, no dashes", true, map[string]string{"cathedral_sandbox_id": strings.ReplaceAll(linkedSandbox, "-", "")}, ""},
		{"native, braces", true, map[string]string{"cathedral_sandbox_id": "{" + linkedSandbox + "}"}, ""},
		{"native, trailing newline", true, map[string]string{"cathedral_sandbox_id": linkedSandbox + "\n"}, ""},
		{"native, one char more", true, map[string]string{"cathedral_sandbox_id": linkedSandbox + "0"}, ""},
		{"native, not a UUID", true, map[string]string{"cathedral_sandbox_id": "not-a-uuid"}, ""},
		{"compat, lower-case UUID", false, map[string]string{"cathedral_sandbox_id": linkedSandbox}, ""},
	}
	for _, c := range cases {
		if got := claimSandboxIDOf(c.native, true, c.labels); got != c.want {
			t.Errorf("%s, trusted: claimSandboxIDOf = %q, want %q", c.name, got, c.want)
		}
		// A guest without claim_names_sandbox never names a sandbox.
		if got := claimSandboxIDOf(c.native, false, c.labels); got != "" {
			t.Errorf("%s, not trusted: claimSandboxIDOf = %q, want the attempt id", c.name, got)
		}
	}
}

// A native create whose cathedral_sandbox_id label is a lower-case UUID
// claims naming that sandbox: the front's stored claim and the signed
// receipt in X-Room-Receipt name it. run_id is still the attempt id: the
// answer's run_id, the meter's run, the won's run and winner, and the
// mapping recovery rebuilds after a restart.
func TestNativeClaimNamesSandboxID(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, namesSandbox)
	hid := cc.readyHids("a")[0]
	r := cc.native(context.Background(), "key1", "K1", nativeLinkedBody(linkedSandbox))
	doc := docOf(r)
	run, _ := doc["run_id"].(string)
	fc := cc.frontClaimOf("a", hid)
	if r.status != 202 || doc["id"] != "a."+hid || cc.claimsOn("a") != 1 {
		t.Fatalf("native create: %d %s; want 202 with id a.%s from one claim", r.status, r.body, hid)
	}
	if fc.cid != linkedSandbox || receiptCathedralID(t, fc.receipt) != linkedSandbox {
		t.Fatalf("the front claimed %q, receipt names %q; want the label's sandbox %s", fc.cid, receiptCathedralID(t, fc.receipt), linkedSandbox)
	}
	if r.hdr.Get("X-Room-Receipt") != base64.URLEncoding.EncodeToString(fc.receipt) {
		t.Fatalf("X-Room-Receipt is not the claim receipt: %v", r.hdr)
	}
	if run == "" || run == linkedSandbox || !sandboxLinkRE.MatchString(run) {
		t.Fatalf("run_id %q: want a fresh attempt id, not the sandbox id", run)
	}
	if cc.ownerOf("a", hid) != "g1" || cc.runOf(run) != run {
		t.Fatalf("room %s owned by %q, run %q: want g1's under run_id %s", hid, cc.ownerOf("a", hid), cc.runOf(run), run)
	}
	rs := cc.readingsNow()
	if len(readingsOf(rs, run)) == 0 || len(readingsOf(rs, linkedSandbox)) != 0 {
		t.Fatalf("meter: %d readings under run_id, %d under the sandbox id; want the run metered under run_id only",
			len(readingsOf(rs, run)), len(readingsOf(rs, linkedSandbox)))
	}
	cc.restartUp()
	if cc.ownerOf("a", hid) != "g1" || cc.runOf(run) != run {
		t.Fatalf("after a restart: room %s owned by %q, run %q; want g1's under run_id %s", hid, cc.ownerOf("a", hid), cc.runOf(run), run)
	}
	ws := cc.wonRecords()
	if len(ws) != 1 {
		t.Fatalf("%d wons, want 1", len(ws))
	}
	w := ws[0]
	if w.Run.RunID != run || w.Winner.AttemptID != run || len(w.Attempts) != 1 || w.Attempts[0].AttemptID != run ||
		w.CustomerLabels["cathedral_sandbox_id"] != linkedSandbox || receiptCathedralID(t, w.Receipts.Receipt2) != linkedSandbox {
		t.Fatalf("won: run %+v winner %+v attempts %+v labels %v; want run_id %s throughout and receipt 2 naming %s",
			w.Run, w.Winner, w.Attempts, w.CustomerLabels, run, linkedSandbox)
	}
}

// A native create whose label is missing, malformed or upper-case claims
// naming its attempt id, as before: the front's claim is run_id.
func TestNativeClaimFallsBackToAttemptID(t *testing.T) {
	for name, body := range map[string][]byte{
		"missing":    nativeBody("a"),
		"malformed":  nativeLinkedBody("not-a-uuid"),
		"upper-case": nativeLinkedBody(strings.ToUpper(linkedSandbox)),
	} {
		t.Run(name, func(t *testing.T) {
			cc := newClaimChain(t, []string{"a"}, 1, namesSandbox)
			hid := cc.readyHids("a")[0]
			r := cc.native(context.Background(), "key1", "K1", body)
			run, _ := docOf(r)["run_id"].(string)
			fc := cc.frontClaimOf("a", hid)
			if r.status != 202 || run == "" || fc.cid != run || receiptCathedralID(t, fc.receipt) != run {
				t.Fatalf("native create: %d %s; front claimed %q; want 202 with the claim naming run_id", r.status, r.body, fc.cid)
			}
			if cc.runOf(run) != run || len(readingsOf(cc.readingsNow(), run)) == 0 {
				t.Fatalf("run %q not metered under run_id %s", cc.runOf(run), run)
			}
		})
	}
}

// The compat door keeps the attempt id, whatever the label and the flag:
// the claim names the 201's id, never the label's sandbox.
func TestCompatClaimKeepsAttemptID(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 1, namesSandbox)
	hid := cc.readyHids("a")[0]
	r := cc.create(context.Background(), "key1", "K", compatLinkedBody(linkedSandbox))
	id, _ := docOf(r)["id"].(string)
	fc := cc.frontClaimOf("a", hid)
	if r.status != 201 || cc.claimsOn("a") != 1 {
		t.Fatalf("compat create: %d %s; want 201 from one claim", r.status, r.body)
	}
	if id == "" || fc.cid != id || fc.cid == linkedSandbox || cc.runOf(id) != id {
		t.Fatalf("the front claimed %q for the 201's id %q (run %q); want the attempt id, not %s", fc.cid, id, cc.runOf(id), linkedSandbox)
	}
}

// A claim receipt that names anything but what the claim sent is not
// proven: the room is deleted, never handed out, nothing is won, and the
// create goes cold. On the native door the claim sent the label's sandbox
// and the receipt names another; on the compat door the claim sent the
// attempt id and the receipt names the label's sandbox.
func TestClaimReceiptMustNameWhatTheClaimSent(t *testing.T) {
	const other = "11111111-2222-4333-8444-555555555555"
	cases := []struct {
		name   string
		signAs string
		send   func(cc *claimChain) claimReply
		status int
	}{
		{"native, another sandbox", other, func(cc *claimChain) claimReply {
			return cc.native(context.Background(), "key1", "K1", nativeLinkedBody(linkedSandbox))
		}, 202},
		{"compat, the label's sandbox", linkedSandbox, func(cc *claimChain) claimReply {
			return cc.create(context.Background(), "key1", "K1", compatLinkedBody(linkedSandbox))
		}, 201},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cc := newClaimChain(t, []string{"a"}, 1, namesSandbox)
			hid := cc.readyHids("a")[0]
			fr := cc.fronts["a"]
			fr.mu.Lock()
			fr.signAs = c.signAs
			fr.mu.Unlock()
			creates := cc.hotelCreates("a")
			r := c.send(cc)
			if r.status != c.status || docOf(r)["run_id"] != nil || docOf(r)["id"] == "a."+hid {
				t.Fatalf("create: %d %s; want a cold %d, not the claimed room", r.status, r.body, c.status)
			}
			if cc.claimsOn("a") != 1 || cc.hotelCreates("a") != creates+1 || cc.ownerOf("a", hid) == "g1" {
				t.Fatalf("%d claims, %d hotel creates, room %s owned by %q; want one unproven claim, never g1's, then one cold create",
					cc.claimsOn("a"), cc.hotelCreates("a")-creates, hid, cc.ownerOf("a", hid))
			}
			cc.b.claimDeletes.Wait()
			if cc.onHotel("a", hid) {
				t.Fatalf("room %s is still on the hotel; want the unproven claim's room deleted", hid)
			}
			if n := len(cc.wonRecords()); n != 0 {
				t.Fatalf("%d wons, want none", n)
			}
		})
	}
}

// Only a guest with claim_names_sandbox on names a sandbox: any guest may
// send any cathedral_sandbox_id label, and the broker checks it against no
// account. g1 without the flag claims under its attempt id; the operator's
// PATCH turns the flag on (shown in the guest view) and the next claim names
// the label's sandbox; turned off again, the next claim is back on the
// attempt id.
func TestClaimNamesSandboxOnlyForTrustedGuest(t *testing.T) {
	cc := newClaimChain(t, []string{"a"}, 3, nil)
	claim := func(idem string) (frontClaim, string) {
		t.Helper()
		hid := cc.readyHids("a")[0]
		r := cc.native(context.Background(), "key1", idem, nativeLinkedBody(linkedSandbox))
		run, _ := docOf(r)["run_id"].(string)
		if r.status != 202 || run == "" || docOf(r)["id"] != "a."+hid {
			t.Fatalf("native create %s: %d %s; want a claim of a.%s", idem, r.status, r.body, hid)
		}
		return cc.frontClaimOf("a", hid), run
	}
	if fc, run := claim("K1"); fc.cid != run {
		t.Fatalf("flag off: the front claimed %q; want the attempt id %s", fc.cid, run)
	}
	if st, doc := cc.operator("PATCH", "/v1/broker/guests/g1", map[string]any{"claim_names_sandbox": true}); st != 200 || doc["claim_names_sandbox"] != true {
		t.Fatalf("PATCH claim_names_sandbox on: %d %v", st, doc)
	}
	if fc, run := claim("K2"); fc.cid != linkedSandbox || run == linkedSandbox {
		t.Fatalf("flag on: the front claimed %q (run_id %s); want the label's sandbox", fc.cid, run)
	}
	if st, doc := cc.operator("PATCH", "/v1/broker/guests/g1", map[string]any{"claim_names_sandbox": false}); st != 200 || doc["claim_names_sandbox"] != nil {
		t.Fatalf("PATCH claim_names_sandbox off: %d %v", st, doc)
	}
	if fc, run := claim("K3"); fc.cid != run {
		t.Fatalf("flag off again: the front claimed %q; want the attempt id %s", fc.cid, run)
	}
}

// A self-serve guest (a customer's direct broker key) never gets the flag,
// nor ready_rooms: it is built without them (newSelfServeGuest) and the
// operator's PATCH of the flag is refused with 409 self_serve_guest, so its
// creates never reach the claim path and never name a sandbox there.
func TestSelfServeGuestNeverNamesSandbox(t *testing.T) {
	tc := selfServeChain(t, nil)
	tc.putSelfServe(t, ssID, ssBody("ss-key-1", 5), 201)
	if status, doc := tc.call(t, "operator-key", "PATCH", "/v1/broker/guests/"+ssID, map[string]any{"claim_names_sandbox": true}); status != 409 || errCode(doc) != "self_serve_guest" {
		t.Fatalf("PATCH claim_names_sandbox of a self-serve guest: %d %v; want 409 self_serve_guest", status, doc)
	}
	g := tc.b.guestByID(ssID)
	tc.b.mu.Lock()
	lim := g.limits
	tc.b.mu.Unlock()
	if lim.ClaimNamesSandbox || lim.ReadyRooms {
		t.Fatalf("self-serve guest limits %+v: want claim_names_sandbox and ready_rooms off", lim)
	}
}

// A config reload sets claim_names_sandbox when the file changes it, and
// leaves a runtime PATCH alone when the file did not change it.
func TestReloadAppliesClaimNamesSandbox(t *testing.T) {
	g := &guestState{}
	if !applyGuestLimits(g, guestLimits{}, guestLimits{ClaimNamesSandbox: true}) || !g.limits.ClaimNamesSandbox {
		t.Fatalf("the file turned the flag on: limits %+v", g.limits)
	}
	g.limits.ClaimNamesSandbox = false // a PATCH turned it off
	if applyGuestLimits(g, guestLimits{ClaimNamesSandbox: true}, guestLimits{ClaimNamesSandbox: true}) || g.limits.ClaimNamesSandbox {
		t.Fatalf("a reload that did not change the flag undid the PATCH: limits %+v", g.limits)
	}
}
