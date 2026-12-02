package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// newVMSlotID is a fresh slot id in the front's format (vmSlotIDRE).
func newVMSlotID() string {
	var buf [6]byte
	_, _ = rand.Read(buf[:])
	return "slot-" + hex.EncodeToString(buf[:])
}

// vmPoolSlotKey asks the vm_pool_front hotel's front for the key of slotID (POST /room/vm-slot-key, piece 5).
// The same slot id gets the same key while the front runs. Only the shape is checked here:
// the front signs the slot key statement and checks it again at assign, and the customer's
// verify_vm checks the signature.
func (b *broker) vmPoolSlotKey(ctx context.Context, slotID string) (string, error) {
	h := b.hotelByID(b.vms.poolFront)
	if h == nil {
		return "", fmt.Errorf("vm_pool_front %q is not a hotel of this broker", b.vms.poolFront)
	}
	body, _ := json.Marshal(map[string]string{"slot_id": slotID})
	status, _, raw, err := h.doBase(ctx, h.cfg.Health, "POST", "/room/vm-slot-key", nil, body, 30*time.Second)
	if err != nil {
		return "", fmt.Errorf("slot key: %w", err)
	}
	if status != 200 {
		return "", fmt.Errorf("slot key: the front answered %d", status)
	}
	var doc struct {
		PublicKey string `json:"public_key"`
		Statement struct {
			AssignmentPublicKey string `json:"assignment_public_key"`
			SlotID              string `json:"slot_id"`
		} `json:"slot_key_statement"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", fmt.Errorf("slot key: bad answer: %w", err)
	}
	if !vmSHA256HexRE.MatchString(doc.PublicKey) || doc.Statement.AssignmentPublicKey != doc.PublicKey || doc.Statement.SlotID != slotID {
		return "", errors.New("slot key: the answer is not a key for this slot")
	}
	return doc.PublicKey, nil
}

// vmPoolAnswer collects one handler answer in process.
type vmPoolAnswer struct {
	hdr  http.Header
	code int
	body bytes.Buffer
}

func (a *vmPoolAnswer) Header() http.Header {
	if a.hdr == nil {
		a.hdr = make(http.Header)
	}
	return a.hdr
}

func (a *vmPoolAnswer) WriteHeader(code int) {
	if a.code == 0 {
		a.code = code
	}
}

func (a *vmPoolAnswer) Write(p []byte) (int, error) {
	if a.code == 0 {
		a.code = 200
	}
	return a.body.Write(p)
}

// vmPoolCall runs one operator VM handler for the keeper in process, with no HTTP and no operator key:
// the same checks, intents, receipts and busy fence as an operator call. The pool fence in
// handleVMs is not on this path.
func (b *broker) vmPoolCall(ctx context.Context, handler func(http.ResponseWriter, *http.Request, string), method, id string, body any) (int, map[string]any) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil
	}
	r, err := http.NewRequestWithContext(ctx, method, "/v1/broker/vms/"+id, bytes.NewReader(raw))
	if err != nil {
		return 0, nil
	}
	a := &vmPoolAnswer{}
	handler(a, r, id)
	var doc map[string]any
	_ = json.Unmarshal(a.body.Bytes(), &doc)
	return a.code, doc
}

// vmPoolErrCode is the error code of a handler answer, or "".
func vmPoolErrCode(doc map[string]any) string {
	if doc == nil {
		return ""
	}
	m, ok := doc["error"].(map[string]any)
	if !ok {
		return ""
	}
	s, ok := m["code"].(string)
	if !ok {
		return ""
	}
	return s
}

// vmPoolReadyLaunch answers the launch id when a host status says the pool VM is ready (r6 2.1 step 3):
// running generation 1 of this VM, a live SSH banner for that launch (sbx-6 probe), and
// the guest waiting for its assignment (slot 0 state waiting, piece 6).
func vmPoolReadyLaunch(doc map[string]any, id string) (string, bool) {
	if doc == nil {
		return "", false
	}
	if doc["state"] != "running" || doc["vm_id"] != id || doc["vm_state"] != "waiting" {
		return "", false
	}
	gen, ok := doc["generation"].(float64)
	if !ok || gen != 1 {
		return "", false
	}
	ssh, ok := doc["ssh"].(map[string]any)
	if !ok {
		return "", false
	}
	banner, ok := ssh["banner"].(bool)
	if !ok || !banner {
		return "", false
	}
	launchID, ok := ssh["launch_id"].(string)
	if !ok || len(launchID) < 1 || len(launchID) > 128 {
		return "", false
	}
	return launchID, true
}
