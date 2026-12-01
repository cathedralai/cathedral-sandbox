package main

import (
	"testing"
	"time"
)

// The bundle check (R6) and the claim's journal birth (piece 15c) on together.
// The allowed set is read before the claim line; the birth is written after it.

func withClaimBirth(c *config) {
	c.VMReservationJournal, c.VMPoolClaimBirth = true, true
}

func TestVMPoolBundleCheckWithClaimBirthConfig(t *testing.T) {
	base := func() config {
		c := poolConfig(t, t.TempDir(), 1)
		c.VMPoolClaims, c.VMPoolBundleCheck, c.VMPoolBundles = true, true, []string{sha("bundle a")}
		c.VMReservationJournal, c.VMPoolClaimBirth, c.VMPoolEvict = true, true, true
		return c
	}
	if _, err := loadBroker(writeConfig(t, base())); err != nil {
		t.Fatalf("load with bundle check, claim birth and evict on: %v", err)
	}
	c := base()
	c.VMPoolClaimBirth = false
	mustNotLoad(t, c, "needs vm_pool_claim_birth")
	c = base()
	c.VMPoolClaims = false
	mustNotLoad(t, c, "vm_pool_claim_birth needs vm_pool_claims")
	c = base()
	c.VMPoolClaims, c.VMPoolClaimBirth = false, false
	mustNotLoad(t, c, "vm_pool_bundle_check needs vm_pool_claims")
}

func TestVMPoolBundleCheckWithClaimBirth(t *testing.T) {
	t.Run("unlisted retired, listed claimed with one birth", func(t *testing.T) {
		bt := newBundleTest(t, 2, true, []string{sha("bundle b")}, withClaimBirth)
		bt.fill(t, 1)
		bt.mu.Lock()
		bt.bundleOf = sha("bundle b")
		bt.mu.Unlock()
		ids := bt.fill(t, 2)
		first, second := ids[0], ids[1]
		st, doc := bt.claim(t, nil)
		if st != 201 || doc["id"] != second {
			t.Fatalf("claim = %d %v, want 201 %s", st, doc["id"], second)
		}
		b := births(t, bt.dir, second)
		if len(b) != 1 || b[0]["source"] != "claim" || b[0]["account"] != "acct-1" {
			t.Fatalf("births of the claimed VM = %v, want one, source claim, account acct-1", b)
		}
		if got := journalOf(t, bt.dir, first); len(got) != 0 {
			t.Fatalf("journal lines of the unlisted VM = %v, want none", got)
		}
		if rec := bt.rec(first); rec.State != vmPoolRetiring || rec.Reason != "bundle_not_listed" {
			t.Fatalf("unlisted record = %+v, want retiring bundle_not_listed", rec)
		}
	})
	t.Run("dropped after the pick: no claim line, no birth", func(t *testing.T) {
		bt := newBundleTest(t, 1, true, []string{sha("bundle a")}, withClaimBirth)
		id := bt.fill(t, 1)[0]
		bt.assign = func(string, int) ([]byte, int, bool) {
			bt.setSource(func() (vmPoolBundleSet, error) {
				return vmPoolBundleSet{IDs: []string{sha("another bundle")}, ValidUntil: bt.now.Unix() + 3600}, nil
			})
			return nil, 0, false
		}
		st, doc := bt.claim(t, nil)
		if st != 409 || vmErrCode(doc) != "pool_empty" {
			t.Fatalf("claim = %d %q, want 409 pool_empty", st, vmErrCode(doc))
		}
		if n := claimLines(t, bt.dir, id); n != 0 {
			t.Fatalf("claim lines = %d, want 0", n)
		}
		if got := journalOf(t, bt.dir, id); len(got) != 0 {
			t.Fatalf("journal lines = %v, want none", got)
		}
		if rec := bt.rec(id); rec.State != vmPoolRetiring || rec.Reason != "bundle_not_listed" {
			t.Fatalf("record = %+v, want retiring bundle_not_listed", rec)
		}
	})
	t.Run("a repeat after a failed birth is not refused by a dropped bundle", func(t *testing.T) {
		bt := newBundleTest(t, 1, true, []string{sha("bundle a")}, withClaimBirth)
		id := bt.fill(t, 1)[0]
		failClaimBirthOnce(bt.claimTest)
		st, doc := bt.claim(t, nil)
		if st != 500 || vmErrCode(doc) != "state_not_saved" {
			t.Fatalf("claim = %d %q, want 500 state_not_saved", st, vmErrCode(doc))
		}
		if n := claimLines(t, bt.dir, id); n != 1 {
			t.Fatalf("claim lines = %d, want 1", n)
		}
		if n := len(births(t, bt.dir, id)); n != 0 {
			t.Fatalf("births = %d, want 0", n)
		}
		// A failed append leaves the journal dirty until a restart (15c), so the repeat runs on a
		// restarted broker whose allowed set no longer lists the bundle. The claim line is on
		// record: the hand-over only finishes, whatever the set says now.
		crash := t.TempDir()
		if err := copyStateDir(bt.dir, crash); err != nil {
			t.Fatal(err)
		}
		c := poolConfig(t, crash, 1)
		c.VMPoolClaims, c.VMPoolBundleCheck, c.VMPoolBundles = true, true, []string{sha("another bundle")}
		withClaimBirth(&c)
		re := loadClaimTest(t, writeConfig(t, c), crash)
		re.now = bt.now.Add(time.Minute)
		st, doc = re.claim(t, nil)
		if st != 201 || doc["id"] != id {
			t.Fatalf("repeat = %d %q %v, want 201 %s", st, vmErrCode(doc), doc["id"], id)
		}
		if n := claimLines(t, crash, id); n != 1 {
			t.Fatalf("claim lines after the repeat = %d, want 1", n)
		}
		if n := len(births(t, crash, id)); n != 1 {
			t.Fatalf("births after the repeat = %d, want 1", n)
		}
		if re.rec(id).State != vmPoolClaimed || re.vm(id).Account != "acct-1" {
			t.Fatalf("after the repeat: state %s account %q, want claimed acct-1", re.rec(id).State, re.vm(id).Account)
		}
	})
}
