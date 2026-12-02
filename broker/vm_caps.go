// vm_caps.go: sweeper spec PR 11 (docs/specs/sweeper.md). With
// vm_caps_from_ledger on, a VM host's memory cap is the smaller of its
// static max_mem_gib and the host ledger's own VM share, read by the host
// probe (host_probe.go). A stale or missing read keeps the static cap: the
// cap never blocks on a missing reading.
package main

import (
	"math"
	"time"
)

// vmCapStale: a probe every 60 s must not make every read stale just
// before the next one.
func (b *broker) vmCapStale() time.Duration {
	return max(60*time.Second, 2*b.hostProbeEvery())
}

func (b *broker) ledgerVMMemGiB(host string) (int, bool) {
	b.hostProbes.mu.Lock()
	defer b.hostProbes.mu.Unlock()
	p := b.hostProbes.last[host]
	if p == nil || p.okAt.IsZero() {
		return 0, false
	}
	if b.vms.now().Sub(p.okAt) > b.vmCapStale() {
		return 0, false
	}
	share, ok := p.doc["vm_share"].(map[string]any)
	if !ok {
		return 0, false
	}
	v, ok := share["mem_gib"].(float64)
	if !ok {
		return 0, false
	}
	if v < 0 {
		// The kits already take more than the host has: no VM fits.
		v = 0
	}
	return int(math.Floor(v)), true
}

// memCapLocked: caller holds s.mu.
func (s *vmStore) memCapLocked(host string, h vmHostConfig) int {
	if s.ledgerMemCap == nil {
		return h.MaxMemGiB
	}
	share, ok := s.ledgerMemCap(host)
	if !ok || share >= h.MaxMemGiB {
		return h.MaxMemGiB
	}
	return share
}
