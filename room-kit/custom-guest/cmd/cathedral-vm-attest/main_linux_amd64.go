// Command cathedral-vm-attest is packed into the VM initrd and bind-mounted at
// /run/cathedral/bin/cathedral-attest. verify_vm.py runs it over SSH with a challenge:
// sudo -n /run/cathedral/bin/cathedral-attest CHALLENGE_HEX. It hashes the persistent
// /etc/ssh/ssh_host_ed25519_key.pub, so REPORT_DATA binds the key OpenSSH verified on that
// same connection. The customer is root in the VM and could replace this tool; that only affects
// their own VM (spec r3 6.4). On a v2 VM (the init wrote /run/cathedral/vm-identity.json) the
// report is live attest v2, which also names the installed assignment (vmattest.RunV2).
package main

import (
	"encoding/json"
	"os"

	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/snp"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmattest"
	"github.com/cathedralai/cathedral-sandbox/custom-guest/internal/vmclaim"
)

func main() {
	var answer vmattest.Answer
	var err error
	if _, statErr := os.Lstat("/" + vmclaim.IdentityPath); statErr == nil {
		claimed := func() (string, []byte, error) { return vmclaim.InstalledThisLaunch("/", 0) }
		answer, err = vmattest.RunV2(os.Args[1:], os.Geteuid(), vmattest.ReadHostKey, snp.Collect, claimed)
	} else {
		answer, err = vmattest.Run(os.Args[1:], os.Geteuid(), vmattest.ReadHostKey, snp.Collect)
	}
	if err != nil {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{"error": "vm_report_failed", "reason": err.Error()})
		os.Exit(1)
	}
	out, err := vmattest.Encode(answer)
	if err != nil {
		os.Exit(1)
	}
	_, _ = os.Stdout.Write(out)
}
