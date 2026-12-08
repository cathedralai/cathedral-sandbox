// VM storage on Hippius: tokens, delivery, delete and the storage loop
// (AB#1145; storage spec r5 sections 3.3, 4 and 8).
//
// A Hippius VM gets its folder key through mailbox slot 6: the broker mints
// a sub-token scoped to the VM's folder and hands it to the host's
// `vm-ctl.sh storage <id>`, which writes the canonical record the guest tool
// (#922, vmstorage.ParseRecord) reads every 30 s.
//
// Token rules (4.1, 4.4):
//   - a token lapses at min(paid_through + 1 day, now + 7 days) and is
//     renewed under min(paid_through + 12 h, now + 2 days): at most one mint
//     per 12 h per VM, at least one every 5 days while it runs, none for an
//     unpaid VM;
//   - a minted token is saved as pending (with the next seq) before the host
//     write; TokenID and ExpiresAt change only after the host says written,
//     so a failure or a restart leaves the old token in place and the next
//     try revokes the pending one first;
//   - each delivery revokes the token two deliveries back: at most two
//     delivered tokens are live;
//   - names are the record: every token for a VM is named cvm-<vm>-<unix>,
//     and a sweep by that name revokes what no field names (after a lost
//     mint answer) or everything (delete, POST revoke).
//
// A minted secret lives in memory until the host write returns: files and
// journals hold token ids only.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Callers of storageEnsure (spec 4.1, 11.12).
const (
	vmStorageByAuthorize = "authorize"
	vmStorageByClaim     = "claim"
	vmStorageByLoop      = "loop"
	vmStorageByRevoke    = "revoke"
)

const vmStorageSchema = "cathedral.vm.storage/v1"

var (
	errStorageOff     = errors.New("vm storage: off or not loaded")
	errStorageBusy    = errors.New("vm storage: a delivery for this VM is in flight")
	errStorageRefused = errors.New("vm storage: a mint for a VM that is not starting or running is refused")
)

// The guest's shapes (room-kit/custom-guest/internal/vmstorage/record.go
// 41-48): a body the guest would refuse is never sent.
var (
	vmStorageEndpointRe  = regexp.MustCompile(`^https://[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+(:[0-9]{1,5})?$`)
	vmStorageRegionRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	vmStorageBucketRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	vmStorageAccessKeyRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
	vmStorageSecretRe    = regexp.MustCompile(`^[A-Za-z0-9/+=_.~-]{16,256}$`)
)

// vmStorageRecordBody is the slot 6 body: canonical JSON (sorted keys, no
// whitespace, integers), exactly the ten fields the guest takes. Errors name
// the field, never its value.
func vmStorageRecordBody(vmID string, seq int64, endpoint, region, bucket, prefix, accessKeyID string, secret hippiusSecret, expiresAt int64) ([]byte, error) {
	fail := func(field string) ([]byte, error) { return nil, fmt.Errorf("storage record: %s invalid", field) }
	exp := time.Unix(expiresAt, 0).UTC().Format("2006-01-02T15:04:05Z")
	switch {
	case !vmIDRE.MatchString(vmID):
		return fail("vm_id")
	case seq < 1:
		return fail("seq")
	case !vmStorageEndpointRe.MatchString(endpoint):
		return fail("endpoint")
	case !vmStorageRegionRe.MatchString(region):
		return fail("region")
	case !vmStorageBucketRe.MatchString(bucket):
		return fail("bucket")
	case prefix != "vm/"+vmID+"/":
		return fail("prefix")
	case !vmStorageAccessKeyRe.MatchString(accessKeyID):
		return fail("access_key_id")
	case !vmStorageSecretRe.MatchString(string(secret)):
		return fail("secret_access_key")
	case expiresAt <= 0 || len(exp) != 20:
		return fail("expires_at")
	}
	// marshalCanonical has no int64 case: seq goes as a json.Number. Every
	// value above is plain ASCII that json.Marshal writes as is.
	return marshalCanonical(map[string]any{
		"access_key_id": accessKeyID, "bucket": bucket, "endpoint": endpoint, "expires_at": exp,
		"prefix": prefix, "region": region, "schema": vmStorageSchema,
		"secret_access_key": string(secret), "seq": json.Number(strconv.FormatInt(seq, 10)), "vm_id": vmID,
	})
}

// storageNeedsTokenLocked is spec 4.1's "needs a token", for a VM's
// paid_through or a sandbox's stop time. Caller holds s.mu.
func storageNeedsTokenLocked(e *vmStorage, paidThrough, now int64) bool {
	if e.State == vmStorageDeleting || paidThrough <= now || now < e.RetryAt {
		return false
	}
	renewUnder := min(paidThrough+86400-vmStorageRenewSlack, now+vmStorageRenewAhead)
	return e.TokenID == "" || e.ExpiresAt < renewUnder || e.PendingTokenID != ""
}

// storageUnhandedLocked: a claim's folder before the 201, its VM still a
// pool VM. Caller holds s.mu.
func storageUnhandedLocked(e *vmStorage, rec *vmRecord) bool {
	return e.State == vmStorageAttaching && strings.HasPrefix(rec.Account, "pool:")
}

// storageTokenExpiry is min(paid_through + 1 day, now + 7 days) (spec 4.4).
func storageTokenExpiry(paidThrough, now int64) int64 {
	return min(paidThrough+86400, now+vmStorageTokenMaxLife)
}

// storageLiveLocked: the state is loaded and the client exists. Caller
// holds s.mu.
func (s *vmStore) storageLiveLocked() bool {
	return s.st != nil && s.st.err == nil && s.st.client != nil
}

// noteHippiusErr closes the gate on what an error says about the signer,
// the balance or the master key; the loop opens it again.
func (s *vmStore) noteHippiusErr(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st == nil {
		return
	}
	switch {
	case errors.Is(err, errHippiusSigner):
		s.st.signerOK = false
	case errors.Is(err, errHippiusBalance):
		s.st.balanceOK = false
	case errors.Is(err, errHippiusKeyDead):
		s.st.masterDead = true
	}
}

// storageRetryLater sets RetryAt by the backoff (10 min, doubling, at most
// 6 h), and clears a pending token the caller has revoked. Caller does not
// hold s.mu.
func (s *vmStore) storageRetryLater(id, revokedPending string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.st.entries[id]
	if e == nil {
		return
	}
	if revokedPending != "" && e.PendingTokenID == revokedPending {
		e.PendingTokenID, e.PendingExpiresAt = "", 0
	}
	e.RetryAt = s.st.backoffLocked("deliver/"+id, s.now().Unix())
	if err := s.saveStorageLocked(); err != nil {
		log.Printf("vms: %s not saved after a failed storage delivery for %s: %v", vmStorageFile, id, err)
	}
}

// storageEnsure mints and delivers a token when the VM needs one (spec 4.1).
// It runs outside s.mu with its own busy mark, never s.busy, so no
// lifecycle call answers vm_busy because of it. A failure leaves the old
// token in place and RetryAt set; the loop tries again.
func (s *vmStore) storageEnsure(ctx context.Context, id, caller string) error {
	s.mu.Lock()
	if !s.storageLiveLocked() {
		s.mu.Unlock()
		return errStorageOff
	}
	st := s.st
	if st.busy[id] {
		s.mu.Unlock()
		return errStorageBusy
	}
	e, rec := st.entries[id], s.recs[id]
	if e == nil || rec == nil || e.State == vmStorageDeleting {
		s.mu.Unlock()
		return nil
	}
	now := s.now().Unix()
	if !storageNeedsTokenLocked(e, rec.PaidThrough, now) {
		s.mu.Unlock()
		return nil
	}
	// A claim before its commit (account still pool:): nothing mints for it,
	// not its own authorize, the loop or a revoke, so no Hippius call comes
	// before the 201 (spec 4.1). The claim's ensure after the 201 mints.
	if storageUnhandedLocked(e, rec) {
		s.mu.Unlock()
		return nil
	}
	switch caller {
	case vmStorageByLoop, vmStorageByRevoke:
		if rec.DesiredState != vmStateStarting && rec.DesiredState != vmStateRunning {
			s.mu.Unlock()
			s.opsAlert(fmt.Sprintf("vms: storage mint for %s by %s refused: the VM is %s, not starting or running (storage spec 4.1)", id, caller, rec.DesiredState))
			return errStorageRefused
		}
	}
	h, ok := s.hosts[rec.Host]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("vm storage: %s is on host %q, which is not in vm_hosts", id, rec.Host)
	}
	st.busy[id] = true
	pending := e.PendingTokenID
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(st.busy, id)
		s.mu.Unlock()
	}()

	// 1. A pending token from a failed or interrupted delivery: its secret
	// was memory only, so it can never be delivered. Revoke it first.
	if pending != "" {
		if err := st.client.revokeSubToken(ctx, pending); err != nil {
			s.noteHippiusErr(err)
			s.storageRetryLater(id, "")
			return err
		}
		s.mu.Lock()
		if e := st.entries[id]; e != nil && e.PendingTokenID == pending {
			e.PendingTokenID, e.PendingExpiresAt = "", 0
			if err := s.saveStorageLocked(); err != nil {
				log.Printf("vms: %s not saved after revoking the pending token of %s: %v", vmStorageFile, id, err)
			}
		}
		s.mu.Unlock()
	}

	// 2. Mint.
	s.mu.Lock()
	e, rec = st.entries[id], s.recs[id]
	if e == nil || rec == nil || e.State == vmStorageDeleting {
		s.mu.Unlock()
		return nil
	}
	now = s.now().Unix()
	exp := storageTokenExpiry(rec.PaidThrough, now)
	name := fmt.Sprintf("cvm-%s-%d", id, now)
	bucket, prefix := e.Bucket, e.Prefix
	s.mu.Unlock()
	// ip_allowlist is sent because the API needs one; it is not enforced
	// (step 0 test 5), so it is not a control (spec 3.4).
	tokID, akid, secret, err := st.client.createSubToken(ctx, name, bucket, prefix, []string{h.PublicIP}, time.Unix(exp, 0))
	if err != nil {
		s.noteHippiusErr(err)
		// A lost answer may still have minted: revoke what no field names.
		if serr := s.storageSweep(ctx, id, false); serr != nil {
			log.Printf("vms: storage sweep of %s after a failed mint: %v", id, serr)
		}
		s.storageRetryLater(id, "")
		return err
	}
	// revokeNew answers tokID once it is revoked, else "": a pending token
	// stays on record until a revoke of it succeeds (the next try does it).
	revokeNew := func(why string) string {
		if rerr := st.client.revokeSubToken(context.WithoutCancel(ctx), tokID); rerr != nil {
			log.Printf("vms: storage token %s of %s not revoked after %s: %v; the next try, the teardown sweep or its expiry ends it", tokID, id, why, rerr)
			return ""
		}
		return tokID
	}
	s.mu.Lock()
	e, rec = st.entries[id], s.recs[id]
	if e == nil || rec == nil || e.State == vmStorageDeleting {
		// A delete came first (spec 4.1, delete racing a delivery).
		s.mu.Unlock()
		revokeNew("a delete")
		return nil
	}
	e.PendingTokenID, e.PendingExpiresAt = tokID, exp
	e.Seq++ // never reused, even if the save below fails
	seq := e.Seq
	body, berr := vmStorageRecordBody(id, seq, st.cfg.S3Endpoint, st.cfg.S3Region, e.Bucket, e.Prefix, akid, secret, exp)
	var serr error
	if berr == nil {
		serr = s.saveStorageLocked() // before the host write: a restart finds the token
	}
	s.mu.Unlock()
	if berr != nil || serr != nil {
		s.storageRetryLater(id, revokeNew("a failed save or a key the guest cannot take"))
		if berr != nil {
			s.mu.Lock()
			s.alertOncePerDayLocked("storage-key-shape", fmt.Sprintf("vms: a Hippius key minted for %s does not fit the guest's record (%v); not delivered", id, berr))
			s.mu.Unlock()
			return berr
		}
		return serr
	}

	// 3. Host write: vm-ctl.sh storage <id>, body on stdin, slot 6.
	doc, cerr := s.call(ctx, h, time.Minute, body, "storage", id)
	written := cerr == nil && doc["written"] == true && doc["seq"] == float64(seq)
	if !written {
		// 4. The guest never got it (or not for sure): revoke and retry later.
		// TokenID and ExpiresAt are unchanged, so the old token still works.
		s.storageRetryLater(id, revokeNew("a failed host write"))
		if cerr != nil {
			return fmt.Errorf("vm storage: host write for %s: %s", id, cerr.code)
		}
		return fmt.Errorf("vm storage: host write for %s: answer without written and seq %d", id, seq)
	}
	s.mu.Lock()
	e = st.entries[id]
	if e == nil || e.State == vmStorageDeleting || s.recs[id] == nil {
		s.mu.Unlock()
		revokeNew("a delete") // the teardown sweep would too
		return nil
	}
	oldPrev := e.PrevTokenID
	s.mu.Unlock()
	if oldPrev != "" && oldPrev != tokID {
		// Two deliveries back, long replaced on the guest.
		if err := st.client.revokeSubToken(ctx, oldPrev); err != nil {
			log.Printf("vms: storage token %s of %s not revoked: %v; it lapses at its expiry and the teardown sweep ends it", oldPrev, id, err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e = st.entries[id]
	if e == nil || e.State == vmStorageDeleting {
		return nil
	}
	e.PrevTokenID, e.TokenID, e.ExpiresAt = e.TokenID, tokID, exp
	e.PendingTokenID, e.PendingExpiresAt = "", 0
	e.State, e.RetryAt = vmStorageAttached, 0
	delete(st.retry, "deliver/"+id)
	if err := s.saveStorageLocked(); err != nil {
		log.Printf("vms: %s not saved after delivering seq %d to %s: %v", vmStorageFile, seq, id, err)
	}
	return nil
}

// storageTokenPrefix is the name every token of a folder starts with:
// cvm-<vm>- for a VM, csb-<room>- for a sandbox (room_storage.go). A room id
// never matches vmIDRE, and neither prefix is a prefix of another folder's.
func storageTokenPrefix(id string) string {
	if roomStorageIDRe.MatchString(id) {
		return "csb-" + id + "-"
	}
	return "cvm-" + id + "-"
}

// storageSweep lists the active cvm-<vm>- tokens and revokes each one the
// entry does not name, or every one when all is set (delete, POST revoke).
func (s *vmStore) storageSweep(ctx context.Context, id string, all bool) error {
	s.mu.Lock()
	if !s.storageLiveLocked() {
		s.mu.Unlock()
		return errStorageOff
	}
	client := s.st.client
	s.mu.Unlock()
	toks, err := client.listSubTokens(ctx, storageTokenPrefix(id))
	if err != nil {
		s.noteHippiusErr(err)
		return err
	}
	keep := map[string]bool{}
	s.mu.Lock()
	if e := s.st.entries[id]; e != nil && !all {
		for _, t := range []string{e.TokenID, e.PrevTokenID, e.PendingTokenID} {
			if t != "" {
				keep[t] = true
			}
		}
	}
	s.mu.Unlock()
	var first error
	for _, t := range toks {
		if keep[t.ID] {
			continue
		}
		if err := client.revokeSubToken(ctx, t.ID); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// storageOnDelete is delete step 4b (spec 4.5): after the host delete,
// before the tombstone. The entry goes to deleting (durable), then every
// cvm-<vm>- token is revoked inline under a 30 s deadline. The folder is
// emptied and the entry dropped by the loop. Nothing here fails the delete.
func (s *vmStore) storageOnDelete(id string) {
	s.mu.Lock()
	marked := s.markStorageDeletingLocked(id)
	live := s.storageLiveLocked()
	s.mu.Unlock()
	if !marked || !live {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), vmStorageDeleteDeadline)
	defer cancel()
	if err := s.storageSweep(ctx, id, true); err != nil {
		log.Printf("vms: storage tokens of %s not all revoked at delete: %v; the storage loop finishes it", id, err)
	}
}

// storageTeardown finishes a deleting entry: every token revoked, the folder
// emptied, the entry dropped. Each step is idempotent; a failure waits for
// the backoff (10 min, doubling, at most 6 h), with an OPS-ALERT after 24 h.
// Once the sweep has passed it is not listed again: a deleting entry never
// gets a new token, and the teardown holds the busy mark against a mint.
func (s *vmStore) storageTeardown(ctx context.Context, id string) error {
	s.mu.Lock()
	st := s.st
	e := st.entries[id]
	if e == nil || e.State != vmStorageDeleting || st.busy[id] {
		s.mu.Unlock()
		return nil
	}
	st.busy[id] = true
	bucket, prefix, since := e.Bucket, e.Prefix, e.DeletingSince
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(st.busy, id)
		s.mu.Unlock()
	}()
	fail := func(err error) error {
		s.noteHippiusErr(err)
		s.mu.Lock()
		st.backoffLocked("teardown/"+id, s.now().Unix())
		if since > 0 && s.now().Unix()-since > vmStorageDeleteAlert {
			s.alertOncePerDayLocked("storage-teardown-"+id, fmt.Sprintf("vms: the Hippius folder of deleted VM %s is still not torn down after 24 h: %v", id, err))
		}
		s.mu.Unlock()
		return err
	}
	s.mu.Lock()
	swept := st.swept[id]
	s.mu.Unlock()
	if !swept {
		if err := s.storageSweep(ctx, id, true); err != nil {
			return fail(err)
		}
		s.mu.Lock()
		st.swept[id] = true
		s.mu.Unlock()
	}
	if _, err := st.client.deletePrefix(ctx, bucket, prefix); err != nil {
		return fail(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(st.retry, "teardown/"+id)
	if cur := st.entries[id]; cur == e && cur.State == vmStorageDeleting {
		delete(st.entries, id)
		delete(st.swept, id)
		delete(st.alertedDay, "storage-teardown-"+id)
		delete(st.alertedDay, "storage-low-"+id)
		if err := s.saveStorageLocked(); err != nil {
			st.entries[id] = e // the file still names it; the next tick drops it again
			return err
		}
	}
	return nil
}

// storageRevoke is POST revoke {vm} (spec 6, 11.12): wait for a delivery in
// flight, revoke every cvm-<vm>- token, clear the three ids, then deliver a
// new one if the VM is starting or running (a stopped VM gets one at its
// next authorize).
func (s *vmStore) storageRevoke(ctx context.Context, id string) error {
	for {
		s.mu.Lock()
		if !s.storageLiveLocked() {
			s.mu.Unlock()
			return errStorageOff
		}
		if s.st.entries[id] == nil {
			s.mu.Unlock()
			return errStorageNoEntry
		}
		if !s.st.busy[id] {
			s.st.busy[id] = true
			s.mu.Unlock()
			break
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	err := s.storageSweep(ctx, id, true)
	s.mu.Lock()
	run := false
	if e := s.st.entries[id]; e != nil && err == nil {
		e.TokenID, e.ExpiresAt, e.PrevTokenID, e.PendingTokenID, e.PendingExpiresAt, e.RetryAt = "", 0, "", "", 0, 0
		delete(s.st.retry, "deliver/"+id) // an operator's revoke delivers now, not at the backoff
		if serr := s.saveStorageLocked(); serr != nil {
			err = serr
		}
		if rec := s.recs[id]; rec != nil && e.State != vmStorageDeleting {
			run = rec.DesiredState == vmStateStarting || rec.DesiredState == vmStateRunning
		}
	}
	delete(s.st.busy, id)
	s.mu.Unlock()
	if err != nil {
		return err // ids kept: a token the sweep missed is still named
	}
	if run {
		return s.storageEnsure(ctx, id, vmStorageByRevoke)
	}
	return nil
}

var errStorageNoEntry = errors.New("vm storage: no Hippius folder for this VM")

// fullHostsLocked names the hosts a create could use, for the Core post.
// Caller holds s.mu.
func (s *vmStore) fullHostsLocked(q vmCreateReq) []string {
	var out []string
	for _, id := range s.order {
		if (q.host == "" || id == q.host) && s.hosts[id].takesVMs() {
			out = append(out, id)
		}
	}
	return out
}

// storageFirstPostLocked posts the first Hippius fallback of the New York
// day to Core (spec 7). post_day is saved first, so a restart never repeats
// it; a failed save posts nothing. Caller holds s.mu.
func (s *vmStore) storageFirstPostLocked(id string, ordered int, hosts []string) {
	st := s.st
	day := nyDay(s.now())
	if st.buckets.PostDay == day {
		return
	}
	prev := st.buckets.PostDay
	st.buckets.PostDay = day
	if err := s.saveBucketsLocked(); err != nil {
		st.buckets.PostDay = prev
		log.Printf("vms: %s not saved; first-fallback post for %s skipped: %v", hippiusBucketsFile, id, err)
		return
	}
	if st.post != nil {
		st.post(st.cfg.CoreChatID, fmt.Sprintf("First Hippius fallback today: VM %s, %d GiB, local disk full on %s.", id, ordered, strings.Join(hosts, ", ")))
	}
}

// ---------------------------------------------------------------- loop

// storageLoop runs a tick at start and then every 10 minutes (spec 4.6).
func (s *vmStore) storageLoop(ctx context.Context) {
	if trialSkips("Hippius storage loop") {
		return
	}
	s.mu.Lock()
	every := s.st.loopEvery
	s.mu.Unlock()
	s.storageTick(ctx)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.storageTick(ctx)
		case <-s.st.kick:
			s.storageTick(ctx)
		}
	}
}

// storageTick: signer status, master key, balance, teardowns, renewals,
// sizes and top-ups. Nothing at all while the state is fenced. With the
// switch off (spec 7) it serves the Hippius VMs there are, their renewals,
// teardowns and the master key those need, and nothing else: no balance
// read, no size read and no Core post. With no Hippius VM either, it makes
// no call at all.
func (s *vmStore) storageTick(ctx context.Context) {
	s.mu.Lock()
	live := s.storageLiveLocked()
	// Either switch needs the gate's inputs read: the sandbox switch is its
	// own (room_storage.go), the VM switch may be off.
	on := live && (s.st.buckets.FallbackOn || s.st.roomOn || s.snapshotStoreAnyOnLocked())
	serving := live && len(s.st.entries) > 0
	s.mu.Unlock()
	if !on && !serving {
		return
	}
	s.storageSignerStatus(ctx)
	s.storageMaster(ctx)
	if on {
		s.storageBalance(ctx, false)
	}
	s.mu.Lock()
	now := s.now().Unix()
	var teardown, ensure []string
	for id, e := range s.st.entries {
		if e.State == vmStorageDeleting {
			if now >= s.st.retry["teardown/"+id].at {
				teardown = append(teardown, id)
			}
			continue
		}
		rec := s.recs[id]
		if rec == nil {
			continue
		}
		if rec.PaidThrough > now && e.TokenID != "" && e.ExpiresAt-now < vmStorageLowTokenAlert {
			s.alertOncePerDayLocked("storage-low-"+id, fmt.Sprintf("vms: the Hippius key of paid VM %s lapses in under 6 h and no new one is delivered yet", id))
		}
		if (rec.DesiredState == vmStateStarting || rec.DesiredState == vmStateRunning) && !storageUnhandedLocked(e, rec) && storageNeedsTokenLocked(e, rec.PaidThrough, now) {
			ensure = append(ensure, id)
		}
	}
	s.mu.Unlock()
	for _, id := range teardown {
		if err := s.storageTeardown(ctx, id); err != nil {
			log.Printf("vms: storage teardown of %s: %v", id, err)
		}
	}
	for _, id := range ensure {
		if err := s.storageEnsure(ctx, id, vmStorageByLoop); err != nil && !errors.Is(err, errStorageBusy) {
			log.Printf("vms: storage renewal of %s: %v", id, err)
		}
	}
	if on {
		s.storageSizes(ctx, false)
	}
	s.storageTopupsTick() // local: closes or expires the open request
}

// storageSignerStatus reads the signer's status (free), and alerts at 80%
// of its daily cap and at the cap.
func (s *vmStore) storageSignerStatus(ctx context.Context) {
	s.mu.Lock()
	signer := s.st.client.signer
	s.mu.Unlock()
	if signer == nil {
		return
	}
	stat, err := signer.status(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	if err != nil {
		st.signerOK = false
		s.alertOncePerDayLocked("signer-down", fmt.Sprintf("vms: hippius-signer: %v; the Hippius fallback is shut and renewals wait", err))
		return
	}
	st.signer, st.signerOK, st.signerAt = stat, true, s.now().Unix()
	switch {
	case stat.PaidCallsToday >= stat.Cap:
		s.alertOncePerDayLocked("signer-cap", fmt.Sprintf("vms: hippius-signer is at its daily cap (%d of %d paid calls); the Hippius fallback is shut and renewals wait for the next UTC day", stat.PaidCallsToday, stat.Cap))
	case stat.PaidCallsToday*10 >= stat.Cap*8:
		s.alertOncePerDayLocked("signer-80", fmt.Sprintf("vms: hippius-signer has used %d of its %d paid calls today", stat.PaidCallsToday, stat.Cap))
	}
}

// storageSignerCapNote is the signer's cap news from a signed answer (spec
// 3.1): an OPS-ALERT in the broker's log at 80% and at the cap (once per UTC
// day each, shared with the status poll), and one at most hourly for each
// refused call, so a broker or signer restart on a day already at the cap,
// or a lowered cap, is still heard. At or over the cap the gate shuts now,
// not at the next poll.
func (s *vmStore) storageSignerCapNote(state string, paid, limit int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	if st == nil {
		return
	}
	switch state {
	case "warn":
		s.alertOncePerDayLocked("signer-80", fmt.Sprintf("vms: hippius-signer has used %d of its %d paid calls today", paid, limit))
	case "reached":
		st.signer.PaidCallsToday, st.signer.Cap = paid, limit
		s.alertOncePerDayLocked("signer-cap", fmt.Sprintf("vms: hippius-signer is at its daily cap (%d of %d paid calls); the Hippius fallback is shut and renewals wait for the next UTC day", paid, limit))
	case "refused":
		if st.signer.Cap > 0 && st.signer.PaidCallsToday < st.signer.Cap {
			st.signer.PaidCallsToday = st.signer.Cap
		}
		st.signerOK = st.signerOK && st.signer.Cap > 0 // no cap known: shut until the next status read
		now := s.now().Unix()
		if last, ok := st.alertedAt["signer-cap-refused"]; !ok || now-last >= 3600 {
			st.alertedAt["signer-cap-refused"] = now
			s.opsAlert("vms: hippius-signer refused a paid call: its daily cap is reached; the Hippius fallback is shut and renewals wait for the next UTC day")
		}
	}
}

// storageMaster keeps one live master S3 key (spec 3.3): it revokes the one
// it replaced once 60 s have passed, and rotates under 2 days left or after
// a dead-key answer: mint, check HeadBucket with the new key, save, switch.
// A failed mint keeps the old key; OPS-ALERT under 1 day left.
func (s *vmStore) storageMaster(ctx context.Context) {
	s.mu.Lock()
	st := s.st
	if st.masterErr != nil {
		s.mu.Unlock()
		return
	}
	client := st.client
	dead := st.masterDead
	check := ""
	if len(st.buckets.Buckets) > 0 {
		check = st.buckets.Buckets[0].Name
	}
	now := s.now().Unix()
	s.mu.Unlock()

	mk := client.masterKey()
	if mk != nil && mk.RetireTokenID != "" && now >= mk.RetireAfter {
		if err := client.revokeMasterToken(ctx, mk.RetireTokenID); err != nil {
			s.noteHippiusErr(err)
			log.Printf("vms: old Hippius master key %s not revoked: %v; retried next tick", mk.RetireTokenID, err)
		} else {
			cp := *mk
			cp.RetireTokenID, cp.RetireAfter = "", 0
			if err := saveHippiusCredential(st.masterPath, &cp); err != nil {
				log.Printf("vms: %s not saved after revoking the old master key: %v", hippiusMasterFile, err)
			} else {
				client.setMaster(&cp)
				mk = &cp
			}
		}
	}
	if mk != nil && !dead && mk.ExpiresAt-now >= hippiusMasterRenewUnder {
		return
	}
	s.mu.Lock()
	wait := now < st.retry["master"].at
	s.mu.Unlock()
	if wait {
		return
	}
	// Every way out below that keeps the old key backs off: each try is a
	// paid mint, and a failed one also a paid revoke.
	rotated := false
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if rotated {
			delete(st.retry, "master")
		} else {
			st.backoffLocked("master", s.now().Unix())
		}
	}()
	nc, err := client.mintMasterToken(ctx, fmt.Sprintf("cathedral-broker-%d", now), time.Unix(now+hippiusMasterLife, 0))
	if err != nil {
		s.noteHippiusErr(err)
		if mk != nil && mk.ExpiresAt-now < hippiusMasterAlertUnder {
			s.mu.Lock()
			s.alertOncePerDayLocked("master-expiring", fmt.Sprintf("vms: the Hippius master key lapses in under a day and a new one could not be minted: %v", err))
			s.mu.Unlock()
		}
		return
	}
	if check != "" {
		ok := false
		deadline := time.Now().Add(st.masterCheckFor())
		for !ok && time.Now().Before(deadline) && ctx.Err() == nil {
			if ok, _ = client.bucketExistsWith(ctx, nc, check); !ok {
				select {
				case <-ctx.Done():
				case <-time.After(st.masterPoll()):
				}
			}
		}
		if !ok {
			log.Printf("vms: new Hippius master key %s never reached space %s; old key kept, new key revoked", nc.TokenID, check)
			if err := client.revokeMasterToken(ctx, nc.TokenID); err != nil {
				log.Printf("vms: new master key %s not revoked: %v; it lapses at its expiry", nc.TokenID, err)
			}
			return
		}
	}
	if mk != nil {
		nc.RetireTokenID, nc.RetireAfter = mk.TokenID, s.now().Unix()+hippiusMasterRevokeLag
	}
	if err := saveHippiusCredential(st.masterPath, nc); err != nil {
		log.Printf("vms: %s not saved; new master key revoked, old one kept: %v", hippiusMasterFile, err)
		_ = client.revokeMasterToken(ctx, nc.TokenID)
		return
	}
	client.setMaster(nc)
	s.mu.Lock()
	st.masterDead = false
	s.mu.Unlock()
	rotated = true
	log.Printf("vms: Hippius master key rotated to %s", nc.TokenID)
}

func (st *vmStorageState) masterCheckFor() time.Duration {
	if st.masterCheck > 0 {
		return st.masterCheck
	}
	return hippiusMasterCheckFor
}

func (st *vmStorageState) masterPoll() time.Duration {
	if st.masterPollEvery > 0 {
		return st.masterPollEvery
	}
	return 5 * time.Second
}

// storageBalance samples the signed balance (free) hourly, or now when
// force. Under the floor the gate shuts and Core hears once a day.
func (s *vmStore) storageBalance(ctx context.Context, force bool) {
	s.mu.Lock()
	st := s.st
	due := force || !st.balanceOK || s.now().Unix()-st.balanceAt >= 3600
	client := st.client
	s.mu.Unlock()
	if !due {
		return
	}
	usd, err := client.gammaBalance(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		st.balanceOK = false
		log.Printf("vms: Hippius balance not read: %v", err)
		return
	}
	now := s.now()
	st.balanceUSD, st.balanceOK, st.balanceAt = usd, true, now.Unix()
	day := utcDay(now)
	days := st.buckets.BalanceDays
	if n := len(days); n > 0 && days[n-1].Day == day {
		days[n-1].USD = usd
	} else {
		days = append(days, hippiusBalanceDay{Day: day, USD: usd})
	}
	if len(days) > vmStorageBalanceDays {
		days = days[len(days)-vmStorageBalanceDays:]
	}
	st.buckets.BalanceDays = days
	if err := s.saveBucketsLocked(); err != nil {
		log.Printf("vms: %s not saved after a balance sample: %v", hippiusBucketsFile, err)
	}
	if usd < st.cfg.BalanceFloorUSD {
		day := utcDay(now)
		if st.alertedDay["balance-floor"] != day {
			st.alertedDay["balance-floor"] = day
			// No figures: Core is a group chat. GET balance has them.
			msg := "The Hippius balance is under its floor: new disk-short VMs are sold out until a top-up."
			s.opsAlert(msg)
			if st.post != nil && st.cfg.CoreChatID != "" {
				st.post(st.cfg.CoreChatID, msg)
			}
		}
	}
}

// storageDailyUse is the average daily fall of the balance over the saved
// days, rises (top-ups) left out. 0 when unknown. Caller holds s.mu.
func (s *vmStore) storageDailyUseLocked() float64 {
	days := s.st.buckets.BalanceDays
	fall, n := 0.0, 0
	for i := 1; i < len(days); i++ {
		if d := days[i-1].USD - days[i].USD; d > 0 {
			fall += d
		}
		n++
	}
	if n == 0 {
		return 0
	}
	return fall / float64(n)
}

// storageSizes reads each bucket's folders once a day, or for the panel
// when the cache is over 10 minutes old (force). A folder over 110% of its
// ordered size is an OPS-ALERT (spec 8; v1 alerts only, 11.7).
func (s *vmStore) storageSizes(ctx context.Context, force bool) {
	s.mu.Lock()
	st := s.st
	now := s.now().Unix()
	var due []string
	for _, b := range st.buckets.Buckets {
		age := now - st.sizesAt[b.Name]
		if (force && age >= 600) || age >= 86400 {
			due = append(due, b.Name)
		}
	}
	client := st.client
	s.mu.Unlock()
	for _, b := range due {
		sizes, err := client.bucketFolderBytes(ctx, b)
		if err != nil {
			s.noteHippiusErr(err)
			log.Printf("vms: sizes of space %s not read: %v", b, err)
			continue
		}
		s.mu.Lock()
		st.sizes[b], st.sizesAt[b] = sizes, s.now().Unix()
		for id, e := range st.entries {
			if e.Bucket != b || e.State == vmStorageDeleting {
				continue
			}
			if used := sizes[e.Prefix]; float64(used) > 1.1*float64(e.OrderedDiskGiB)*(1<<30) {
				s.alertOncePerDayLocked("storage-over-"+id, fmt.Sprintf("vms: Hippius folder of %s holds %.1f GiB, over 110%% of its %d GiB", id, float64(used)/(1<<30), e.OrderedDiskGiB))
			}
		}
		s.mu.Unlock()
	}
}

// ---------------------------------------------------------------- top-ups

// hippiusTopup is one line of hippius-topups.jsonl. A request is closed by a
// later line with the same at: done when the balance rose by at least usd
// within 24 h, else expired. The broker never spends Gamma: Fred runs the
// command it posts (spec 6, option b).
type hippiusTopup struct {
	At            int64   `json:"at"`
	By            string  `json:"by,omitempty"`
	USD           float64 `json:"usd"`
	BalanceBefore float64 `json:"balance_before"`
	State         string  `json:"state"` // requested, done, expired
	ClosedAt      int64   `json:"closed_at,omitempty"`
}

// readTopups answers the open request, if any.
func readTopups(path string) (*hippiusTopup, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	open := map[int64]*hippiusTopup{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var t hippiusTopup
		if json.Unmarshal(sc.Bytes(), &t) != nil {
			return nil, errors.New("unreadable line")
		}
		switch t.State {
		case "requested":
			open[t.At] = &t
		case "done", "expired":
			delete(open, t.At)
		default:
			return nil, errors.New("unknown state")
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	var last *hippiusTopup
	for _, t := range open {
		if last == nil || t.At > last.At {
			last = t
		}
	}
	return last, nil
}

func (s *vmStore) appendTopupLocked(t hippiusTopup) error {
	line, err := json.Marshal(t)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(s.dir, hippiusTopupsFile), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// storageTopupsTick closes the open request from the balance samples.
func (s *vmStore) storageTopupsTick() {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st
	t := st.topup
	if t == nil {
		return
	}
	now := s.now().Unix()
	state := ""
	switch {
	case st.balanceOK && st.balanceAt >= t.At && st.balanceUSD >= t.BalanceBefore+t.USD-1e-9:
		state = "done"
	case now-t.At > 86400:
		state = "expired"
	}
	if state == "" {
		return
	}
	closed := *t
	closed.State, closed.ClosedAt = state, now
	if err := s.appendTopupLocked(closed); err != nil {
		log.Printf("vms: %s not written: %v", hippiusTopupsFile, err)
		return
	}
	st.topup = nil
}
