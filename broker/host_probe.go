// host_probe.go: sweeper spec PR 3 (docs/specs/sweeper.md). The broker reads
// every VM host's ledger (vm-ctl.sh capacity) on a timer and shows the last
// read in the operator capacity view, so the operator page can see a host
// about to run out of memory. Nothing in admission or placement reads it.
package main

import (
	"context"
	"sort"
	"sync"
	"time"
)

const hostProbeAsk = 20 * time.Second // timeout of one host's ledger read

// hostProbe is the last read of one host. doc is the last good answer's
// subset (hostProbeSubset); it stays after a failed read, flagged stale.
type hostProbe struct {
	okAt  time.Time
	doc   map[string]any
	errAt time.Time
	err   string
	guard string // last host_guard state alerted: "", "open", "closed" or "blind"
	held  bool   // host_guard: the last good read closed the host (hysteresis)
}

type hostProbes struct {
	mu   sync.Mutex
	last map[string]*hostProbe // by vm_hosts id
}

func (b *broker) hostProbeEvery() time.Duration {
	return time.Duration(b.cfg.HostProbeSeconds) * time.Second
}

func (b *broker) runHostProbes(ctx context.Context) {
	if trialSkips("host probes") {
		return
	}
	b.probeHostsOnce(ctx)
	t := time.NewTicker(b.hostProbeEvery())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.probeHostsOnce(ctx)
		}
	}
}

func (b *broker) probeHostsOnce(ctx context.Context) {
	if b.vms == nil {
		return
	}
	// In order, so one slow host delays the others by at most hostProbeAsk;
	// there are few.
	for _, id := range b.vms.order {
		if ctx.Err() != nil {
			return
		}
		doc, cerr := b.vms.call(ctx, b.vms.hosts[id], hostProbeAsk, nil, "capacity")
		now := b.vms.now()
		b.hostProbes.mu.Lock()
		if b.hostProbes.last == nil {
			b.hostProbes.last = make(map[string]*hostProbe)
		}
		p := b.hostProbes.last[id]
		if p == nil {
			p = &hostProbe{}
			b.hostProbes.last[id] = p
		}
		if cerr == nil {
			p.okAt = now
			p.doc = hostProbeSubset(doc)
			p.err = ""
			b.latchHostGuard(id, p, now)
		} else {
			p.errAt = now
			p.err = cerr.code // never the host's text
		}
		b.hostProbes.mu.Unlock()
	}
	b.hostGuardAlerts()
}

func hostProbeSubset(doc map[string]any) map[string]any {
	out := make(map[string]any)
	if h, ok := doc["host"].(map[string]any); ok {
		out["host"] = pickKeys(h, "mem_total_mib", "mem_available_mib", "threads", "asid_capacity", "asid_current")
	}
	if s, ok := doc["vm_share"].(map[string]any); ok {
		out["vm_share"] = pickKeys(s, "mem_gib", "vcpus", "asids", "disk_gib")
	}
	if c, ok := doc["commit"].(map[string]any); ok {
		out["commit"] = pickKeys(c, "mem_mib", "vcpus", "asids")
	}
	kits := []map[string]any{}
	if ks, ok := doc["kits"].([]any); ok {
		for _, k := range ks {
			if km, ok := k.(map[string]any); ok {
				kits = append(kits, pickKeys(km, "name", "mem_gib", "vcpus", "active"))
			}
		}
	}
	out["kits"] = kits
	vms := []map[string]any{}
	if vs, ok := doc["vms"].([]any); ok {
		for _, v := range vs {
			if vm, ok := v.(map[string]any); ok {
				vms = append(vms, pickKeys(vm, "name", "mem_gib", "vcpus", "active"))
			}
		}
	}
	out["vms"] = vms
	if w, ok := doc["watch"].(map[string]any); ok {
		out["watch"] = w
	} else {
		out["watch"] = nil
	}
	return out
}

func pickKeys(m map[string]any, keys ...string) map[string]any {
	out := make(map[string]any)
	for _, k := range keys {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	return out
}

func (b *broker) addHostBlock(doc map[string]any, hotels []map[string]any) {
	if b.vms == nil || b.cfg.HostProbeSeconds <= 0 {
		return // no "hosts" key at all when off
	}
	now := b.vms.now()
	every := b.hostProbeEvery()
	hosts := []map[string]any{}
	hostOf := make(map[string]string)
	// Only b.hostProbes.mu is taken here; probeHostsOnce never holds b.mu.
	b.hostProbes.mu.Lock()
	for _, id := range b.vms.order {
		p := b.hostProbes.last[id]
		entry := map[string]any{"id": id}
		entry["room_guard"] = "off"
		if b.cfg.HostRoomGuard {
			entry["room_guard"] = "blind"
			if p != nil {
				entry["room_guard"] = b.hostGuardState(id, p, now)
			}
		}
		if p == nil {
			entry["observed_at"] = nil
			entry["age_seconds"] = nil
			entry["stale"] = true
			entry["error"] = nil
			entry["error_at"] = nil
			entry["ledger"] = nil
			entry["watch"] = nil
			entry["watch_age_seconds"] = nil
			entry["watch_stale"] = true
			entry["hotels"] = []string{}
		} else {
			if p.okAt.IsZero() {
				entry["observed_at"] = nil
				entry["age_seconds"] = nil
			} else {
				entry["observed_at"] = p.okAt.UTC().Format(time.RFC3339)
				entry["age_seconds"] = int(now.Sub(p.okAt).Seconds())
			}
			entry["stale"] = p.okAt.IsZero() || now.Sub(p.okAt) > 3*every
			if p.err == "" {
				entry["error"] = nil
				entry["error_at"] = nil
			} else {
				entry["error"] = p.err
				entry["error_at"] = p.errAt.UTC().Format(time.RFC3339)
			}
			if p.doc == nil {
				entry["ledger"] = nil
				entry["watch"] = nil
				entry["watch_age_seconds"] = nil
				entry["watch_stale"] = true
				entry["hotels"] = []string{}
			} else {
				ledger := make(map[string]any, len(p.doc))
				for k, v := range p.doc {
					if k != "watch" {
						ledger[k] = v
					}
				}
				entry["ledger"] = ledger
				w, _ := p.doc["watch"].(map[string]any)
				entry["watch"] = w
				var watchAge *int
				if at, ok := w["at"].(float64); ok {
					age := int(now.Sub(time.Unix(int64(at), 0)).Seconds())
					watchAge = &age
				}
				if watchAge == nil {
					entry["watch_age_seconds"] = nil
				} else {
					entry["watch_age_seconds"] = *watchAge
				}
				// The watch writes every 30 s; 180 s is its own STALE line.
				// No "at" means no age to judge: stale too.
				entry["watch_stale"] = w == nil || watchAge == nil || *watchAge > 180
				kitNames := []string{}
				if ks, ok := p.doc["kits"].([]map[string]any); ok {
					for _, k := range ks {
						if name, ok := k["name"].(string); ok {
							kitNames = append(kitNames, name)
							if _, seen := hostOf[name]; !seen {
								hostOf[name] = id
							}
						}
					}
				}
				sort.Strings(kitNames)
				entry["hotels"] = kitNames
			}
		}
		hosts = append(hosts, entry)
	}
	b.hostProbes.mu.Unlock()
	for _, d := range hotels {
		if id, ok := d["id"].(string); ok {
			if h, found := hostOf[id]; found {
				d["host"] = h
			} else {
				d["host"] = nil
			}
		}
	}
	doc["hosts"] = hosts
}
