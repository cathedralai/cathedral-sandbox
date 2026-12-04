package main

// Journal replacement (AB#894 phase 2 PR 5, item 6; design 2.1, "Runbook
// rule", and 2.6 step 1). The claims folder is never restored from a copy: a
// copy is consistent in itself, and phase 2 detects no rollback. An operator
// who restored one, or must start over, names the journal in
// ready_rooms.replace_claims_journal. At the next start the broker moves that
// journal aside unread and starts a new one, so every pool room of the old
// journal has no record and goes through recovery as such a room: set aside,
// unless its receipts show only the pool create (pool.go). The id comparison
// here is the only one made at start.
//
// For the runbook: the old journal's claim outcomes go aside with it. A key
// whose create won a claim before the replacement and is retried inside
// stateKeep is a new request (a fresh admission, maybe a new room), as when
// the key itself is gone (design 2.6); the old room is set aside by its claim
// receipt, so it is neither deleted nor billed.

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"syscall"
)

// setAsideClaimJournal retires claim journal id (ready_rooms
// .replace_claims_journal): when state_dir/claims.id names it, claims/ and
// then claims.id move, unread, into state_dir/claims-aside-<id>/, so the open
// that follows starts a new journal. A claims.id that names another journal
// (the move is done, or the setting names another one) changes nothing.
// claims/ moves first: a crash between the two moves leaves claims.id alone,
// and the next start moves it after. A journal another open holds is not
// moved.
func setAsideClaimJournal(stateDir, id string) error {
	if !claimIDRE.MatchString(id) {
		return fmt.Errorf("config: ready_rooms.replace_claims_journal %q is not a claim journal id (32 lower-case hex digits)", id)
	}
	idPath := filepath.Join(stateDir, claimJournalIDName)
	cur, err := readClaimText(idPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		log.Printf("ready rooms: replace_claims_journal names %s, and state_dir has no claims.id: nothing set aside", id)
		return nil
	case err != nil:
		return fmt.Errorf("ready rooms: replace_claims_journal: %w", err)
	case cur != id:
		log.Printf("ready rooms: replace_claims_journal names %s; the claim journal is %s: nothing set aside (remove the setting)", id, cur)
		return nil
	}
	aside := filepath.Join(stateDir, "claims-aside-"+id)
	if err := os.MkdirAll(aside, 0o700); err != nil {
		return err
	}
	dir := filepath.Join(stateDir, claimJournalDirName)
	switch _, err := os.Stat(dir); {
	case err == nil:
		dst := filepath.Join(aside, claimJournalDirName)
		if _, err := os.Stat(dst); err == nil {
			return fmt.Errorf("ready rooms: replace_claims_journal: %s already holds a claims/; move it away first", aside)
		}
		f, err := os.Open(dir)
		if err != nil {
			return err
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			_ = f.Close()
			return fmt.Errorf("ready rooms: replace_claims_journal: claim journal %s is held by another open journal; not set aside: %w", id, err)
		}
		err = os.Rename(dir, dst)
		_ = f.Close()
		if err != nil {
			return err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	if err := claimJournalSyncDir(aside); err != nil {
		return err
	}
	if err := os.Rename(idPath, filepath.Join(aside, claimJournalIDName)); err != nil {
		return err
	}
	for _, d := range []string{aside, stateDir} {
		if err := claimJournalSyncDir(d); err != nil {
			return err
		}
	}
	log.Printf("ready rooms: claim journal %s set aside, unread, in %s; a new journal starts, and every pool room of the old one is set aside unless its receipts prove it never claimed", id, aside)
	return nil
}
