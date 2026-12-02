package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// crashCopies are two copies of the state dir made at one moment: the state a
// crash then leaves, for two restarts.
type crashCopies struct {
	mu   sync.Mutex
	a, b string // made in the test goroutine; filled by snap
	made bool
	err  error
}

func newCrashCopies(t *testing.T) *crashCopies {
	return &crashCopies{a: t.TempDir(), b: t.TempDir()}
}

// snap copies src into both, the first time only. Safe from any goroutine.
func (c *crashCopies) snap(src string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.made {
		return
	}
	c.made = true
	if err := copyStateDir(src, c.a); err != nil {
		c.err = err
		return
	}
	c.err = copyStateDir(src, c.b)
}

// diskRequests reads vms.json on disk without failing the test (hooks run off
// the test goroutine): the victim's presence and how many records hold rid.
func diskRequests(dir, victim, rid string) (victimThere bool, withRID int, ok bool) {
	raw, err := os.ReadFile(filepath.Join(dir, "vms.json"))
	if err != nil {
		return false, 0, false
	}
	var doc struct {
		VMs []vmRecord `json:"vms"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return false, 0, false
	}
	for _, r := range doc.VMs {
		if r.ID == victim {
			victimThere = true
		}
		if r.RequestID == rid {
			withRID++
		}
	}
	return victimThere, withRID, true
}

// TestVMPoolEvictCrashBetweenWrites: a crash between each pair of durable
// writes of an eviction. The hold and the victims' ready -> retiring are one
// save (W1), so there is no crash point between them. Points: after W1 and the
// victim's pool_retire line (the host stop is next); after the host delete is
// sent; after the victim left vms.json (the holder's record is next); after
// the holder's record is saved (the hold's release is next); after the hold
// is released (the host create is next). From each, two restarts: A, the
// request is never repeated: once the hold expires nothing is held and the
// victim is gone. B, another create comes first, then the repeat: one VM for
// the request id, the held room is not given to the other create, and no
// hold is left.
func TestVMPoolEvictCrashBetweenWrites(t *testing.T) {
	type point struct {
		name     string
		arm      func(et *evictTest, c *crashCopies, victim string)
		holdOpen bool // the restart finds the hold open
		recorded bool // the restart finds the holder's record
	}
	points := []point{
		{"after the hold and its victims are saved", func(et *evictTest, c *crashCopies, victim string) {
			et.setOver(func(args []string) ([]byte, int, bool) {
				if args[0] == "cancel" && args[1] == victim {
					c.snap(et.dir)
				}
				return nil, 0, false
			})
		}, true, false},
		{"after the delete is sent", func(et *evictTest, c *crashCopies, victim string) {
			et.setOver(func(args []string) ([]byte, int, bool) {
				if args[0] == "delete" && args[1] == victim {
					c.snap(et.dir)
				}
				return nil, 0, false
			})
		}, true, false},
		{"after the victim left vms.json", func(et *evictTest, c *crashCopies, victim string) {
			s := et.b.vms
			s.mu.Lock()
			s.saveHook = func() error {
				if there, n, ok := diskRequests(et.dir, victim, "req-1"); ok && !there && n == 0 {
					c.snap(et.dir)
				}
				return nil
			}
			s.mu.Unlock()
		}, true, false},
		{"after the holder's record is saved", func(et *evictTest, c *crashCopies, victim string) {
			s := et.b.vms
			s.mu.Lock()
			s.poolSaveHook = func() error {
				if _, n, ok := diskRequests(et.dir, victim, "req-1"); ok && n == 1 {
					c.snap(et.dir)
				}
				return nil
			}
			s.mu.Unlock()
		}, false, true},
		{"after the hold is released", func(et *evictTest, c *crashCopies, victim string) {
			et.setOver(func(args []string) ([]byte, int, bool) {
				if args[0] == "create" {
					c.snap(et.dir)
				}
				return nil, 0, false
			})
		}, false, true},
	}
	for _, journal := range []bool{false, true} {
		for _, p := range points {
			t.Run(fmt.Sprintf("journal %v/%s", journal, p.name), func(t *testing.T) {
				et := newEvictTestJ(t, 8, true, journal)
				r := et.ready()
				victim := r[0]
				c := newCrashCopies(t)
				p.arm(et, c, victim)
				if st, doc := et.createOn(t, "req-1", 2, 4); st != 201 {
					t.Fatalf("create before the crash: %d %v", st, doc)
				}
				c.mu.Lock()
				made, cerr := c.made, c.err
				c.mu.Unlock()
				if !made || cerr != nil {
					t.Fatalf("no crash copy: made %v err %v", made, cerr)
				}

				// A: a restart; the request is never repeated.
				a := loadEvictTestJ(t, c.a, 8, true, journal)
				a.now = et.now
				if _, open := a.holds()["req-1"]; open != p.holdOpen {
					t.Fatalf("A: hold open after the restart: %v, want %v", open, p.holdOpen)
				}
				if _, onDisk := diskHolds(t, c.a)["req-1"]; onDisk != p.holdOpen {
					t.Fatalf("A: hold on disk after the restart: %v, want %v", onDisk, p.holdOpen)
				}
				wantRecs := 0
				if p.recorded {
					wantRecs = 1
				}
				if n := a.withRequest("req-1"); n != wantRecs {
					t.Fatalf("A: %d records hold req-1 after the restart, want %d", n, wantRecs)
				}
				a.checkCap(t, "A: after the restart")
				a.now = a.now.Add(301 * time.Second)
				a.pass(t)
				a.pass(t)
				if len(a.holds()) != 0 || len(diskHolds(t, c.a)) != 0 {
					t.Fatalf("A: a hold is left after it expired: memory %v disk %v", a.holds(), diskHolds(t, c.a))
				}
				if a.vm(victim) != nil {
					t.Fatalf("A: the victim %s is still in vms.json", victim)
				}
				if n := a.withRequest("req-1"); n != wantRecs {
					t.Fatalf("A: %d records hold req-1, want %d", n, wantRecs)
				}
				a.checkCap(t, "A: after expiry")

				// B: a restart; another create first, then the repeat.
				b := loadEvictTestJ(t, c.b, 8, true, journal)
				b.now = et.now
				b.createOn(t, "req-2", 2, 4)
				b.checkCap(t, "B: after req-2")
				if p.holdOpen {
					if _, open := b.holds()["req-1"]; !open {
						t.Fatalf("B: req-2 took or dropped the hold of req-1")
					}
					evicted := 0
					for _, id := range r[1:] {
						evicted += b.calls("delete", id)
					}
					if evicted == 0 {
						t.Fatalf("B: req-2 took the held room without evicting")
					}
				}
				// Journal on, a record saved before the crash: main's journal holds a
				// creating record nobody works on as unresolved (vms.go, createVM
				// replay), with or without eviction. Its replay is refused; the
				// record still holds the request id and still counts.
				st, doc := b.createOn(t, "req-1", 2, 4)
				if journal && p.recorded {
					if st != 409 || vmErrCode(doc) != "vm_create_unresolved" {
						t.Fatalf("B: repeat of req-1: %d %v, want 409 vm_create_unresolved", st, doc)
					}
				} else if st != 200 && st != 201 {
					t.Fatalf("B: repeat of req-1: %d %v", st, doc)
				}
				if n := b.withRequest("req-1"); n != 1 {
					t.Fatalf("B: %d records hold req-1, want 1", n)
				}
				if len(b.holds()) != 0 {
					t.Fatalf("B: holds left after the repeat: %v", b.holds())
				}
				b.checkCap(t, "B: after the repeat")
				b.checkOneVMPerRequest(t, "B: after the repeat")
				b.now = b.now.Add(301 * time.Second)
				b.pass(t)
				if len(diskHolds(t, c.b)) != 0 {
					t.Fatalf("B: a hold is left on disk: %v", diskHolds(t, c.b))
				}
				b.checkCap(t, "B: at the end")
			})
		}
	}
}
