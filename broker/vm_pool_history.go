// Pool VM history (AB 1033, VM GA spec r6 section 8 and R10, piece sbx-12).
//
// A pool VM's generation 1 starts under the pool account. A claim hands that
// same generation to a customer, so the first history lines of the customer's
// generation (its authorize intent and its host start) are the pool's. The
// claim line marks the hand-over; pool_create and pool_retire make the count
// of pool VMs auditable when they are retired unclaimed (R10).
//
//	vm-pool.jsonl  {"event":"pool_create","vm","host","account":"pool:<host>","at"}
//	               {"event":"claim","vm","host","account","from":"pool:<host>","generation","at","assignment_sha256"}
//	               {"event":"pool_retire","vm","host","at","reason"}
//
// A file of its own: an older broker refuses to start on any line kind it does
// not know in vm-runs.jsonl (decodeVMLine), and the host marks its whole history
// corrupt on an unknown event (vm_ctl.py parse_history). This file is never
// opened by either, so a rollback still starts. A VM never in the pool has no
// line here, and nothing about it changes.
//
// An unreadable file never stops the start (const and sandboxes do not depend
// on it). Until it reads again, only what it governs is refused: the pool
// writers, and the run history route for every VM, since any run might be a
// claimed one whose start was the pool's. Each call tries the file again, so a
// fixed file is used without a restart.
package main

import (
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"regexp"
	"strings"
)

const vmPoolFile = "vm-pool.jsonl"

var (
	vmPoolReasonRE = regexp.MustCompile(`^[a-z][a-z_]{0,31}$`)
	vmSHA256HexRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errPoolRefused = errors.New("vm-pool.jsonl refuses this line")
	errPoolUnknown = errors.New("vm-pool.jsonl is not readable")
)

type vmPoolLine struct {
	Event            string `json:"event"`
	VM               string `json:"vm"`
	Host             string `json:"host"`
	Account          string `json:"account,omitempty"`
	From             string `json:"from,omitempty"`
	Generation       uint64 `json:"generation,omitempty"`
	At               int64  `json:"at"`
	AssignmentSHA256 string `json:"assignment_sha256,omitempty"`
	Reason           string `json:"reason,omitempty"`
}

// vmPoolVM is one VM's pool lines, as loaded or appended.
type vmPoolVM struct{ create, claim, retire *vmPoolLine }

func (p vmPoolVM) line(event string) *vmPoolLine {
	switch event {
	case "pool_create":
		return p.create
	case "claim":
		return p.claim
	}
	return p.retire
}

func vmPoolAccount(host string) string { return "pool:" + host }

// nextPoolState checks l against the VM's lines so far. It answers the state
// with l applied, or dup when an equal line is there already (a replay appends
// nothing). The same rules hold at load and at append.
func nextPoolState(cur vmPoolVM, l vmPoolLine) (next vmPoolVM, dup bool, err error) {
	refuse := func(why string) (vmPoolVM, bool, error) { return cur, false, fmt.Errorf("%w: %s", errPoolRefused, why) }
	if !vmIDRE.MatchString(l.VM) || l.Host == "" || l.At <= 0 {
		return refuse("bad vm, host or at")
	}
	if l.Event != "pool_create" && (cur.create == nil || l.Host != cur.create.Host) {
		return refuse("no pool_create on this host before it")
	}
	switch l.Event {
	case "pool_create":
		if l.Account != vmPoolAccount(l.Host) || l.From != "" || l.Generation != 0 || l.AssignmentSHA256 != "" || l.Reason != "" {
			return refuse("bad pool_create")
		}
		if cur.create != nil {
			return cur, cur.create.Host == l.Host, refuseIf(cur.create.Host != l.Host, "pool_create on another host")
		}
		next.create = &l
		return next, false, nil
	case "claim":
		if l.Account == "" || strings.HasPrefix(l.Account, "pool:") || l.From != cur.create.Account || l.Generation < 1 ||
			!vmSHA256HexRE.MatchString(l.AssignmentSHA256) || l.Reason != "" {
			return refuse("bad claim")
		}
		if cur.retire != nil {
			return refuse("claim after pool_retire")
		}
		if c := cur.claim; c != nil {
			// The idempotency key is the assignment: the same claim again is a
			// no-op whatever its time; another one is refused (one claim per VM).
			same := c.AssignmentSHA256 == l.AssignmentSHA256 && c.Account == l.Account && c.Generation == l.Generation
			return cur, same, refuseIf(!same, "a second claim")
		}
		next = cur
		next.claim = &l
		return next, false, nil
	case "pool_retire":
		if l.Account != "" || l.From != "" || l.Generation != 0 || l.AssignmentSHA256 != "" || !vmPoolReasonRE.MatchString(l.Reason) {
			return refuse("bad pool_retire")
		}
		if cur.claim != nil {
			return refuse("a claimed VM never returns to the pool (R11)")
		}
		if cur.retire != nil {
			return cur, true, nil // the first retire stands
		}
		next = cur
		next.retire = &l
		return next, false, nil
	}
	return refuse("unknown event")
}

func refuseIf(bad bool, why string) error {
	if bad {
		return fmt.Errorf("%w: %s", errPoolRefused, why)
	}
	return nil
}

// loadPoolFile reads vm-pool.jsonl, strict as vm-runs.jsonl: a torn tail is
// cut, any other bad line fails the read. On an error memory is left as it was.
func (s *vmStore) loadPoolFile() error {
	pool := map[string]vmPoolVM{}
	err := readJSONL(filepath.Join(s.dir, vmPoolFile), func(line []byte) error {
		var l vmPoolLine
		if err := decodeVMLine(line, &l); err != nil {
			return err
		}
		next, _, err := nextPoolState(pool[l.VM], l)
		pool[l.VM] = next
		return err
	})
	if err != nil {
		return err
	}
	s.pool = pool
	return nil
}

// loadPoolAtStart reads the file once at start; a failure is an alert, not a
// stop.
func (s *vmStore) loadPoolAtStart() {
	s.pool = map[string]vmPoolVM{}
	if err := s.loadPoolFile(); err != nil {
		s.poolErr = err
		msg := fmt.Sprintf("POOL HISTORY NOT LOADED: %s: %v; pool create, claim and retire and every VM run history answer are refused until the file reads again (no restart needed). Sandboxes and other VM routes are not affected.", vmPoolFile, err)
		if s.alert != nil {
			s.alert(msg)
		} else {
			log.Printf("[OPS-ALERT] %s", msg)
		}
	}
}

// poolReadyLocked answers nil once vm-pool.jsonl is known: read, and any
// half-done append settled. Caller holds s.mu.
func (s *vmStore) poolReadyLocked() error {
	if s.poolErr != nil {
		if err := s.loadPoolFile(); err != nil {
			s.poolErr = err
			log.Printf("[OPS-ALERT] vms: %s is still not readable (%v): refused", vmPoolFile, err)
			return fmt.Errorf("%w: %v", errPoolUnknown, err)
		}
		s.poolErr = nil
		log.Printf("vms: %s is readable again", vmPoolFile)
	}
	if err := s.settleLocked(vmPoolFile); err != nil {
		log.Printf("[OPS-ALERT] vms: %s could not be settled (%v): refused", vmPoolFile, err)
		return fmt.Errorf("%w: %v", errPoolUnknown, err)
	}
	return nil
}

// appendPoolLineLocked makes l durable once and answers the line on record.
// Caller holds s.mu. No caller yet: sbx-10a writes pool_create and
// pool_retire, sbx-10b the claim, right after the guest's ack.
func (s *vmStore) appendPoolLineLocked(l vmPoolLine) (vmPoolLine, error) {
	if err := s.poolReadyLocked(); err != nil {
		return vmPoolLine{}, err
	}
	l.At = s.now().Unix()
	next, dup, err := nextPoolState(s.pool[l.VM], l)
	if err != nil {
		return vmPoolLine{}, err
	}
	if !dup {
		if err := s.appendJSONL(vmPoolFile, l); err != nil {
			return vmPoolLine{}, err
		}
		s.pool[l.VM] = next
	}
	return *s.pool[l.VM].line(l.Event), nil
}

// claimOfLocked is the claim that handed generation gen of vm to a customer.
func (s *vmStore) claimOfLocked(vm string, gen uint64) *vmPoolLine {
	if c := s.pool[vm].claim; c != nil && c.Generation == gen {
		return c
	}
	return nil
}
