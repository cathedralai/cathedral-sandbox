package main

// Premade VM claim, the bundle check (AB 1033, VM GA spec r6 rule R6). Off
// unless vm_pool_bundle_check is set. A VM has its own launch measurement, so
// the listable unit is the bundle id. The bundle id is the host's word
// (vm-ctl status), so this check stops a pool VM of an old bundle from being
// handed over, it does not stop a lying host. The customer's verify_vm is the
// real check.

import (
	"errors"
	"fmt"
	"math"
)

var errPoolBundleNotListed = errors.New("the pool VM's bundle is not on the allowed list")
var errPoolBundleListUnreadable = errors.New("the allowed bundle list is unreadable, expired or empty")

// vmPoolBundleSet is one read of the allowed bundle ids; ValidUntil is unix
// seconds, the set is refused at and after it.
type vmPoolBundleSet struct {
	IDs        []string
	ValidUntil int64
}

// vmPoolConfigBundles is the stand-in source, the vm_pool_bundles config list,
// read at start; a config list has no expiry. The signed source replaces this
// function only.
func vmPoolConfigBundles(ids []string) func() (vmPoolBundleSet, error) {
	cp := make([]string, len(ids))
	copy(cp, ids)
	return func() (vmPoolBundleSet, error) {
		return vmPoolBundleSet{IDs: cp, ValidUntil: math.MaxInt64}, nil
	}
}

// vmPoolStatusBundle returns doc["bundle"] as string if it matches
// vmBundleIDRE, else "".
func vmPoolStatusBundle(doc map[string]any) string {
	b, _ := doc["bundle"].(string)
	if !vmBundleIDRE.MatchString(b) {
		return ""
	}
	return b
}

// poolAllowedBundlesLocked is the ONE function the claim reads the allowed set
// through. Caller holds s.mu.
func (s *vmStore) poolAllowedBundlesLocked() (map[string]bool, error) {
	if s.poolBundles == nil {
		return nil, fmt.Errorf("%w: no source", errPoolBundleListUnreadable)
	}
	set, err := s.poolBundles()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errPoolBundleListUnreadable, err)
	}
	if set.ValidUntil <= s.now().Unix() {
		return nil, fmt.Errorf("%w: expired", errPoolBundleListUnreadable)
	}
	if len(set.IDs) == 0 {
		return nil, fmt.Errorf("%w: empty", errPoolBundleListUnreadable)
	}
	for _, id := range set.IDs {
		if !vmBundleIDRE.MatchString(id) {
			return nil, fmt.Errorf("%w: bad bundle id", errPoolBundleListUnreadable)
		}
	}
	m := make(map[string]bool, len(set.IDs))
	for _, id := range set.IDs {
		m[id] = true
	}
	return m, nil
}
