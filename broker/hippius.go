// Hippius client for the VM storage fallback (AB#1145; storage spec r5,
// docs/VM_HIPPIUS_STORAGE_SPEC.md, section 3).
//
// When every VM host is short of disk and of nothing else, the broker gives
// the VM a 20 GiB boot disk and a Hippius folder for /storage, with a
// sub-token scoped to that folder (vm_storage*.go). This file is the client.
//
// Two Hippius surfaces:
//
//	API (https://api.hippius.com, btauth/1: each call signed by the
//	hippius-signer service, hippius_signer_client.go; no Authorization):
//	  POST   /api/objectstore/sub-tokens/                 createSubToken
//	  GET    /api/objectstore/sub-tokens/?status=active   listSubTokens
//	  POST   /api/objectstore/sub-tokens/{id}/revoke/     revokeSubToken
//	  POST   /api/objectstore/buckets/                    createBucket
//	  POST   /api/objectstore/master-tokens/              mintMasterToken
//	  POST   /api/objectstore/master-tokens/{id}/revoke/  revokeMasterToken
//	  GET    /api/billing/gamma/balance?hotkey=<ss58>     gammaBalance (free)
//	S3 (https://s3.hippius.com, region "decentralized", path-style, SigV4 with
//	the account's S3 master key):
//	  HEAD   /{bucket}                                 bucketExists, createBucket
//	  GET    /{bucket}?list-type=2&prefix=...          prefixSize, deletePrefix
//	  POST   /{bucket}?delete                          deletePrefix (DeleteObjects)
//
// The master key file, state_dir/hippius-master.json, is written by the
// broker itself (a signed master-token mint, spec 3.3), owned by the
// broker's uid, mode 0600:
//
//	{"version": 1, "token_id": "<uuid>", "s3_access_key_id": "...", "s3_secret_key": "...",
//	 "expires_at": <unix>, "created": <unix>, "retire_token_id": "<uuid>", "retire_after": <unix>}
//
// Secrets: the master key and every minted secret are hippiusSecret, which
// prints and marshals as [redacted]. The signing key never reaches the
// broker. No token, secret, signature or Authorization header goes into a
// log line or an error. Errors name the
// operation, the status and at most the provider's error code, matched
// against a strict pattern. A provider body is never echoed: S3's
// SignatureDoesNotMatch body carries the string to sign and the signature.
//
// Retries: at most hippiusMaxAttempts tries in all, with backoff of 1 s then
// 4 s, or Retry-After up to 10 s, and only for a call that is harmless to
// repeat. Every try of an API call is signed afresh (a new nonce), and each
// signature counts against the signer's daily cap. A signer that is down,
// refuses or is over its cap stops the call before anything is sent, as a
// typed error (errors.Is errHippiusSigner). Such a call is retried on a 5xx (503 SlowDown included; 501
// NotImplemented is not, no retry fixes it) or on no answer. A sub-token
// create is never retried: a 5xx or a lost answer may still have minted a
// token, which the caller finds with listSubTokens and revokes. A 4xx is
// returned at once.
//
// Keys a tenant wrote: a VM's key can put any key under its folder,
// including XML-illegal characters such as U+0001. Lists ask for
// encoding-type=url and decode keys only when the answer says it encoded
// them. A key that is not XML-safe never goes into a DeleteObjects body
// (encoding/xml would write U+FFFD, a different key); it is deleted with its
// own DELETE. deletePrefix ends by listing the folder again and fails if
// anything is left, so a delete the gateway took for another key never
// passes as done.
//
// Settled by step 0 (STEP0-RESULTS.md, 2 Dec):
//   - actions ["read", "write"] give put, get, head, list and delete in the
//     folder, and nothing outside it (29 of 29 refused).
//   - ip_allowlist is stored, as an IP or a /32, but NOT enforced by
//     s3.hippius.com. It is still sent, in case Hippius starts enforcing it.
//   - DeleteObjects works, and answers 200 even when every key is refused:
//     the per-key Errors are what count.
//   - Revoke answers 200 {"status": "revoked"}; a revoked token is refused at
//     once.
//   - A dead key answers 403 InvalidAccessKeyId or 400 ExpiredToken, both
//     (step 0): errHippiusKeyDead.
//   - The master key's revoke takes about 42 s to bite (step 0).
//
// [U] still unverified:
//   - Revoking a token twice: undocumented. 404 and 409 are taken as done
//     (rotate answers 409 for a revoked token).
//   - Buckets are made through the API, as step 0 made them; that needs an
//     active master token on the account.
//   - encoding-type=url: boto3 sends it on every list, and step 0's lists
//     worked, but no key needing it was tried. If Hippius ignored it, a key
//     with U+0001 makes the list unreadable: an error, never a silent pass.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	hippiusAPIBase      = "https://api.hippius.com"
	hippiusS3Base       = "https://s3.hippius.com"
	hippiusRegion       = "decentralized"
	hippiusDialTimeout  = 5 * time.Second
	hippiusAPITimeout   = 15 * time.Second // per try
	hippiusS3Timeout    = 30 * time.Second // per try, one page
	hippiusMaxAttempts  = 3
	hippiusBackoffBase  = time.Second
	hippiusBackoffCap   = 10 * time.Second
	hippiusMaxAnswer    = 16 << 20
	hippiusDeleteBatch  = 1000 // DeleteObjects takes at most 1,000 keys
	hippiusRedacted     = "[redacted]"
	hippiusNotBuiltText = "request not built"
)

// Actions for a read+write sub-token: docs.hippius.com/llms-full.txt,
// "Sub-tokens" (actions: ["read"] or ["read", "write"]); step 0 test 3.
var hippiusReadWrite = []string{"read", "write"}
var hippiusReadOnly = []string{"read"}

// errHippiusBalance marks a 402: the account's balance cannot cover the call.
var errHippiusBalance = errors.New("hippius: insufficient balance")

// errHippiusKeyDead marks an S3 answer for a key that no longer works:
// 403 InvalidAccessKeyId or 400 ExpiredToken (step 0 saw both for one key).
var errHippiusKeyDead = errors.New("hippius: S3 key dead")

// errHippiusNoMaster: no master key is loaded, so no S3 call can be signed.
var errHippiusNoMaster = errors.New("hippius: no master key")

var (
	// S3 bucket naming rules, without the dotted forms: 3 to 63 lowercase
	// letters, digits and hyphens, starting and ending with a letter or digit.
	hippiusBucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
	// A folder: safe characters only, ending in "/". "vm/a" would also match
	// "vm/ab/", and "" would match the whole bucket.
	hippiusPrefixRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/(?:[A-Za-z0-9][A-Za-z0-9._-]*/)*$`)
	hippiusNameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	hippiusTokenIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// A provider error code we may repeat: short, no spaces. A 64-hex
	// signature does not fit.
	hippiusCodeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,47}$`)
)

// hippiusSecret holds a credential or a minted secret. It prints and
// marshals as [redacted]; string(s) is the only way to the value.
type hippiusSecret string

func (hippiusSecret) String() string                  { return hippiusRedacted }
func (hippiusSecret) GoString() string                { return hippiusRedacted }
func (hippiusSecret) Format(f fmt.State, _ rune)      { io.WriteString(f, hippiusRedacted) }
func (hippiusSecret) MarshalJSON() ([]byte, error)    { return []byte(`"` + hippiusRedacted + `"`), nil }
func (hippiusSecret) MarshalText() ([]byte, error)    { return []byte(hippiusRedacted), nil }
func (s *hippiusSecret) UnmarshalText(b []byte) error { *s = hippiusSecret(b); return nil }

// hippiusCredential is the master S3 key and its lifecycle (spec 3.3).
// RetireTokenID is the key it replaced, revoked at RetireAfter, at least
// 60 s after the switch (the master revoke lags about 42 s).
type hippiusCredential struct {
	TokenID       string        `json:"token_id"`
	S3AccessKeyID hippiusSecret `json:"s3_access_key_id"`
	S3SecretKey   hippiusSecret `json:"s3_secret_key"`
	ExpiresAt     int64         `json:"expires_at"`
	Created       int64         `json:"created"`
	RetireTokenID string        `json:"retire_token_id,omitempty"`
	RetireAfter   int64         `json:"retire_after,omitempty"`
}

// hippiusMasterBox holds the live master key; rotation swaps it. A pointer
// in the client, so printing or copying a client never reaches it.
type hippiusMasterBox struct {
	mu   sync.Mutex
	cred *hippiusCredential
}

type hippiusClient struct {
	apiBase string
	s3Base  string
	region  string
	hotkey  string // the signer's public ss58, for the balance query
	signer  hippiusSigner
	master  *hippiusMasterBox
	client  *http.Client

	now         func() time.Time
	maxAttempts int
	backoffBase time.Duration
	backoffCap  time.Duration
	apiTimeout  time.Duration
	s3Timeout   time.Duration
}

// Format prints the endpoints only. fmt does not reach the methods of an
// unexported field, so the client redacts for its credential. A value
// receiver covers both the client and a pointer to it.
func (c hippiusClient) Format(f fmt.State, _ rune) {
	fmt.Fprintf(f, "hippiusClient{api: %s, s3: %s, region: %s}", c.apiBase, c.s3Base, c.region)
}

// checkHippiusBase: a base URL is https://host and nothing more.
func checkHippiusBase(b string) error {
	u, err := url.Parse(b)
	if err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.User != nil {
		return fmt.Errorf("hippius: base URL %q must be https://host", b)
	}
	return nil
}

// newHippiusClient checks both bases are https://host. The master key comes
// later (setMaster), from hippius-master.json or a mint.
func newHippiusClient(apiBase, s3Base, region, hotkey string, signer hippiusSigner) (*hippiusClient, error) {
	for _, b := range []string{apiBase, s3Base} {
		if err := checkHippiusBase(b); err != nil {
			return nil, err
		}
	}
	if region == "" {
		return nil, errors.New("hippius: region is empty")
	}
	return newHippiusClientWith(apiBase, s3Base, region, hotkey, signer, nil), nil
}

func newHippiusClientWith(apiBase, s3Base, region, hotkey string, signer hippiusSigner, cred *hippiusCredential) *hippiusClient {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = (&net.Dialer{Timeout: hippiusDialTimeout, KeepAlive: 30 * time.Second}).DialContext
	tr.TLSHandshakeTimeout = hippiusDialTimeout
	return &hippiusClient{
		apiBase: strings.TrimRight(apiBase, "/"),
		s3Base:  strings.TrimRight(s3Base, "/"),
		region:  region,
		hotkey:  hotkey,
		signer:  signer,
		master:  &hippiusMasterBox{cred: cred},
		client: &http.Client{
			Transport: tr,
			// A redirect is an unexpected status, never followed with a
			// signed request.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now:         time.Now,
		maxAttempts: hippiusMaxAttempts,
		backoffBase: hippiusBackoffBase,
		backoffCap:  hippiusBackoffCap,
		apiTimeout:  hippiusAPITimeout,
		s3Timeout:   hippiusS3Timeout,
	}
}

// masterKey is the live master key, or nil.
func (c *hippiusClient) masterKey() *hippiusCredential {
	c.master.mu.Lock()
	defer c.master.mu.Unlock()
	return c.master.cred
}

// setMaster switches every later S3 call to cred.
func (c *hippiusClient) setMaster(cred *hippiusCredential) {
	c.master.mu.Lock()
	defer c.master.mu.Unlock()
	c.master.cred = cred
}

// hippiusMasterDisk is hippius-master.json as written: the secrets as plain
// strings, which hippiusSecret would redact.
type hippiusMasterDisk struct {
	Version       int    `json:"version"`
	TokenID       string `json:"token_id"`
	S3AccessKeyID string `json:"s3_access_key_id"`
	S3SecretKey   string `json:"s3_secret_key"`
	ExpiresAt     int64  `json:"expires_at"`
	Created       int64  `json:"created"`
	RetireTokenID string `json:"retire_token_id,omitempty"`
	RetireAfter   int64  `json:"retire_after,omitempty"`
}

// saveHippiusCredential writes hippius-master.json, 0600, durably.
func saveHippiusCredential(path string, cred *hippiusCredential) error {
	raw, err := json.MarshalIndent(hippiusMasterDisk{Version: 1, TokenID: cred.TokenID,
		S3AccessKeyID: string(cred.S3AccessKeyID), S3SecretKey: string(cred.S3SecretKey),
		ExpiresAt: cred.ExpiresAt, Created: cred.Created, RetireTokenID: cred.RetireTokenID, RetireAfter: cred.RetireAfter}, "", "  ")
	if err != nil {
		return errors.New("hippius master key: not encodable")
	}
	return writeFileDurable(path, raw)
}

// loadHippiusCredential reads hippius-master.json. The master key reaches
// every bucket on the account, so the file must be the broker's alone (the
// check of vm_channel.go ensureVMChannelDir).
func loadHippiusCredential(path string) (hippiusCredential, error) {
	f, err := os.Open(path)
	if err != nil {
		return hippiusCredential{}, fmt.Errorf("hippius credential file: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return hippiusCredential{}, fmt.Errorf("hippius credential file: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || int(st.Uid) != os.Getuid() || fi.Mode().Perm()&0o077 != 0 {
		return hippiusCredential{}, fmt.Errorf("hippius credential file %s: must be a regular file owned by the broker, mode 0600 (is %04o)", path, fi.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return hippiusCredential{}, fmt.Errorf("hippius credential file %s: unreadable", path)
	}
	var disk hippiusMasterDisk
	// The decode error is not wrapped: it can quote the file.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&disk) != nil || disk.Version != 1 {
		return hippiusCredential{}, fmt.Errorf("hippius credential file %s: not a version 1 master key file", path)
	}
	cred := hippiusCredential{TokenID: disk.TokenID, S3AccessKeyID: hippiusSecret(strings.TrimSpace(disk.S3AccessKeyID)),
		S3SecretKey: hippiusSecret(strings.TrimSpace(disk.S3SecretKey)), ExpiresAt: disk.ExpiresAt, Created: disk.Created,
		RetireTokenID: disk.RetireTokenID, RetireAfter: disk.RetireAfter}
	if !hippiusTokenIDRe.MatchString(cred.TokenID) || cred.S3AccessKeyID == "" || cred.S3SecretKey == "" || cred.ExpiresAt <= 0 {
		return hippiusCredential{}, fmt.Errorf("hippius credential file %s: needs token_id, s3_access_key_id, s3_secret_key and expires_at", path)
	}
	if cred.RetireTokenID != "" && !hippiusTokenIDRe.MatchString(cred.RetireTokenID) {
		return hippiusCredential{}, fmt.Errorf("hippius credential file %s: retire_token_id is not a UUID", path)
	}
	return cred, nil
}

// ---- Sub-tokens ----

type hippiusSubTokenCreate struct {
	Name            string   `json:"name"`
	ScopeType       string   `json:"scope_type"`
	BucketNames     []string `json:"bucket_names"`
	Actions         []string `json:"actions"`
	AllowedPrefixes []string `json:"allowed_prefixes"`
	IPAllowlist     []string `json:"ip_allowlist"`
	ExpiresAt       string   `json:"expires_at"`
}

// createSubToken mints a read+write key for one folder of one bucket, until
// expiresAt. A create whose answer was lost is not repeated here: the caller
// lists by name and revokes what it did not record.
func (c *hippiusClient) createSubToken(ctx context.Context, name, bucket, prefix string, ipAllowlist []string, expiresAt time.Time) (tokenID, accessKeyID string, secret hippiusSecret, err error) {
	return c.createSubTokenWithActions(ctx, name, bucket, prefix, ipAllowlist, expiresAt, hippiusReadWrite)
}

func (c *hippiusClient) createSubTokenWithActions(ctx context.Context, name, bucket, prefix string, ipAllowlist []string, expiresAt time.Time, actions []string) (tokenID, accessKeyID string, secret hippiusSecret, err error) {
	const op = "API sub-token create"
	if !hippiusNameRe.MatchString(name) {
		return "", "", "", fmt.Errorf("hippius %s: bad name %q", op, name)
	}
	if err := checkHippiusFolder(bucket, prefix); err != nil {
		return "", "", "", fmt.Errorf("hippius %s: %w", op, err)
	}
	if len(actions) == 0 {
		return "", "", "", fmt.Errorf("hippius %s: actions is empty", op)
	}
	if len(ipAllowlist) == 0 {
		return "", "", "", fmt.Errorf("hippius %s: ip_allowlist is empty; a VM key names its host's IP", op)
	}
	ips := make([]string, 0, len(ipAllowlist))
	for _, ip := range ipAllowlist {
		ip = strings.TrimSpace(ip)
		if net.ParseIP(ip) == nil {
			_, n, err := net.ParseCIDR(ip)
			if err != nil {
				return "", "", "", fmt.Errorf("hippius %s: ip_allowlist entry %q is not an IP or CIDR", op, ip)
			}
			if ones, _ := n.Mask.Size(); ones == 0 {
				return "", "", "", fmt.Errorf("hippius %s: ip_allowlist entry %q is open to every address", op, ip)
			}
		}
		ips = append(ips, ip)
	}
	if !expiresAt.After(c.now()) {
		return "", "", "", fmt.Errorf("hippius %s: expires_at is not in the future", op)
	}
	body := hippiusSubTokenCreate{
		Name:            name,
		ScopeType:       "single_bucket",
		BucketNames:     []string{bucket},
		Actions:         actions,
		AllowedPrefixes: []string{prefix},
		IPAllowlist:     ips,
		ExpiresAt:       expiresAt.UTC().Truncate(time.Second).Format(time.RFC3339),
	}
	ans, err := c.apiCall(ctx, op, http.MethodPost, "/api/objectstore/sub-tokens/", body, false)
	if err != nil {
		return "", "", "", err
	}
	if ans.status != http.StatusCreated && ans.status != http.StatusOK {
		return "", "", "", c.statusErr(op, ans.status, apiErrorCode(ans.body))
	}
	var out struct {
		ID          string `json:"id"`
		AccessKeyID string `json:"accessKeyId"`
		Secret      string `json:"secret"`
	}
	if json.Unmarshal(ans.body, &out) != nil || !hippiusTokenIDRe.MatchString(out.ID) || out.AccessKeyID == "" || out.Secret == "" {
		return "", "", "", fmt.Errorf("hippius %s: status %d without id, accessKeyId and secret; a token may exist and lapses at expires_at", op, ans.status)
	}
	return out.ID, out.AccessKeyID, hippiusSecret(out.Secret), nil
}

type hippiusSubToken struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	ExpiresAt string `json:"expires_at"`
}

// listSubTokens answers the active sub-tokens whose name starts with
// namePrefix: the way to find a token minted by a create whose answer was
// lost. namePrefix must end in "-", so "cvm-vm-1-" never matches the tokens
// of "cvm-vm-10-" (VM ids are fixed-length hex, vms.go vmIDRE).
func (c *hippiusClient) listSubTokens(ctx context.Context, namePrefix string) ([]hippiusSubToken, error) {
	const op = "API sub-token list"
	if !strings.HasSuffix(namePrefix, "-") || !hippiusNameRe.MatchString(namePrefix) {
		return nil, fmt.Errorf("hippius %s: name prefix %q must end in '-'", op, namePrefix)
	}
	ans, err := c.apiCall(ctx, op, http.MethodGet, "/api/objectstore/sub-tokens/?status=active", nil, true)
	if err != nil {
		return nil, err
	}
	if ans.status != http.StatusOK {
		return nil, c.statusErr(op, ans.status, apiErrorCode(ans.body))
	}
	// Without page parameters the answer is the full array (OpenAPI).
	var all []hippiusSubToken
	if json.Unmarshal(ans.body, &all) != nil {
		return nil, fmt.Errorf("hippius %s: unreadable answer", op)
	}
	var out []hippiusSubToken
	for _, t := range all {
		if strings.HasPrefix(t.Name, namePrefix) {
			out = append(out, t)
		}
	}
	return out, nil
}

// revokeSubToken revokes at once. A token already revoked, or unknown, is
// done.
func (c *hippiusClient) revokeSubToken(ctx context.Context, tokenID string) error {
	const op = "API sub-token revoke"
	if !hippiusTokenIDRe.MatchString(tokenID) {
		return fmt.Errorf("hippius %s: token id is not a UUID", op)
	}
	ans, err := c.apiCall(ctx, op, http.MethodPost, "/api/objectstore/sub-tokens/"+tokenID+"/revoke/", nil, true)
	if err != nil {
		return err
	}
	switch ans.status {
	case http.StatusOK:
		var out struct {
			GatewayScope string `json:"gateway_scope"`
		}
		if json.Unmarshal(ans.body, &out) == nil && out.GatewayScope == "pending" {
			// The token is refused now; Hippius removes its gateway scope
			// in the background (OpenAPI, revoke).
			log.Printf("hippius %s: token %s revoked; gateway scope removal pending at Hippius", op, tokenID)
		}
		return nil
	case http.StatusNotFound, http.StatusConflict:
		return nil
	}
	return c.statusErr(op, ans.status, apiErrorCode(ans.body))
}

// ---- Buckets ----

// createBucket makes a bucket through the API, as step 0 did. A bucket that
// already exists and that our S3 key reaches is done.
func (c *hippiusClient) createBucket(ctx context.Context, name string) error {
	const op = "API bucket create"
	if !hippiusBucketRe.MatchString(name) {
		return fmt.Errorf("hippius %s: bad bucket name %q", op, name)
	}
	ans, err := c.apiCall(ctx, op, http.MethodPost, "/api/objectstore/buckets/", map[string]string{"name": name, "region": "auto"}, true)
	if err != nil {
		return err
	}
	switch ans.status {
	case http.StatusCreated, http.StatusOK:
		return nil
	case http.StatusBadRequest, http.StatusConflict:
		// 400 is "invalid or duplicate". A duplicate we own answers HEAD
		// 200 to our key; someone else's answers 403.
		if ok, herr := c.bucketExists(ctx, name); herr == nil && ok {
			return nil
		}
	}
	return c.statusErr(op, ans.status, apiErrorCode(ans.body))
}

// bucketExists answers true for a bucket our S3 key reaches, false for no
// such bucket. 403 (someone else's bucket, or a bad key) is an error.
func (c *hippiusClient) bucketExists(ctx context.Context, name string) (bool, error) {
	return c.bucketExistsWith(ctx, nil, name)
}

// bucketExistsWith is bucketExists signed with cred, or the live master key
// when cred is nil: a new master key is checked this way before the switch.
func (c *hippiusClient) bucketExistsWith(ctx context.Context, cred *hippiusCredential, name string) (bool, error) {
	const op = "S3 HeadBucket"
	if !hippiusBucketRe.MatchString(name) {
		return false, fmt.Errorf("hippius %s: bad bucket name %q", op, name)
	}
	ans, err := c.s3CallWith(ctx, cred, op, http.MethodHead, name, "", nil, nil, nil)
	if err != nil {
		return false, err
	}
	switch ans.status {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	}
	return false, c.statusErr(op, ans.status, "")
}

// ---- Master key and balance (spec 3.3, 3.4) ----

// mintMasterToken makes a new master S3 key that lapses at expiresAt. Like a
// sub-token create it is never retried: a lost answer may still have made a
// key, which lapses at expiresAt.
func (c *hippiusClient) mintMasterToken(ctx context.Context, name string, expiresAt time.Time) (*hippiusCredential, error) {
	const op = "API master-token create"
	if !hippiusNameRe.MatchString(name) {
		return nil, fmt.Errorf("hippius %s: bad name %q", op, name)
	}
	if !expiresAt.After(c.now()) {
		return nil, fmt.Errorf("hippius %s: expires_at is not in the future", op)
	}
	exp := expiresAt.UTC().Truncate(time.Second)
	ans, err := c.apiCall(ctx, op, http.MethodPost, "/api/objectstore/master-tokens/",
		map[string]string{"name": name, "expires_at": exp.Format(time.RFC3339)}, false)
	if err != nil {
		return nil, err
	}
	if ans.status != http.StatusCreated && ans.status != http.StatusOK {
		return nil, c.statusErr(op, ans.status, apiErrorCode(ans.body))
	}
	var out struct {
		ID          string `json:"id"`
		AccessKeyID string `json:"accessKeyId"`
		Secret      string `json:"secret"`
	}
	if json.Unmarshal(ans.body, &out) != nil || !hippiusTokenIDRe.MatchString(out.ID) || out.AccessKeyID == "" || out.Secret == "" {
		return nil, fmt.Errorf("hippius %s: status %d without id, accessKeyId and secret; a key may exist and lapses at expires_at", op, ans.status)
	}
	return &hippiusCredential{TokenID: out.ID, S3AccessKeyID: hippiusSecret(out.AccessKeyID), S3SecretKey: hippiusSecret(out.Secret),
		ExpiresAt: exp.Unix(), Created: c.now().Unix()}, nil
}

// revokeMasterToken revokes a master key. It bites about 42 s later (step
// 0), so a rotation revokes the old key only after that. Already revoked or
// unknown is done.
func (c *hippiusClient) revokeMasterToken(ctx context.Context, tokenID string) error {
	const op = "API master-token revoke"
	if !hippiusTokenIDRe.MatchString(tokenID) {
		return fmt.Errorf("hippius %s: token id is not a UUID", op)
	}
	ans, err := c.apiCall(ctx, op, http.MethodPost, "/api/objectstore/master-tokens/"+tokenID+"/revoke/", nil, true)
	if err != nil {
		return err
	}
	switch ans.status {
	case http.StatusOK, http.StatusNotFound, http.StatusConflict:
		return nil
	}
	return c.statusErr(op, ans.status, apiErrorCode(ans.body))
}

// gammaBalance reads the account's spendable balance in USD: signed, free.
// credits/balance did not move after real charges (step 0); this one did.
func (c *hippiusClient) gammaBalance(ctx context.Context) (float64, error) {
	const op = "API gamma balance"
	if !ss58RE.MatchString(c.hotkey) {
		return 0, fmt.Errorf("hippius %s: no hotkey configured", op)
	}
	ans, err := c.apiCall(ctx, op, http.MethodGet, "/api/billing/gamma/balance?hotkey="+c.hotkey, nil, true)
	if err != nil {
		return 0, err
	}
	if ans.status != http.StatusOK {
		return 0, c.statusErr(op, ans.status, apiErrorCode(ans.body))
	}
	var out struct {
		Hotkey       string `json:"hotkey"`
		RemainingUSD string `json:"remaining_usd"`
	}
	if json.Unmarshal(ans.body, &out) != nil || out.Hotkey != c.hotkey {
		return 0, fmt.Errorf("hippius %s: unreadable answer", op)
	}
	usd, err := strconv.ParseFloat(out.RemainingUSD, 64)
	if err != nil || usd < 0 || usd > 1e9 {
		return 0, fmt.Errorf("hippius %s: unreadable answer", op)
	}
	return usd, nil
}

// ---- Folders ----

// bucketFolderBytes lists a whole bucket once and sums bytes per folder, VM
// ("vm/<id>/") and sandbox ("sbx/<room id>/", room_storage.go), for the
// daily size pass (spec 8). Keys outside any folder are summed under "".
func (c *hippiusClient) bucketFolderBytes(ctx context.Context, bucket string) (map[string]int64, error) {
	if !hippiusBucketRe.MatchString(bucket) {
		return nil, fmt.Errorf("hippius S3 ListObjectsV2: bad bucket name %q", bucket)
	}
	out := map[string]int64{}
	err := c.listPrefix(ctx, bucket, "", func(objs []hippiusObject) error {
		for _, o := range objs {
			folder := ""
			if rest, ok := strings.CutPrefix(o.Key, "vm/"); ok {
				if id, _, ok := strings.Cut(rest, "/"); ok && vmIDRE.MatchString(id) {
					folder = "vm/" + id + "/"
				}
			} else if rest, ok := strings.CutPrefix(o.Key, "sbx/"); ok {
				if id, _, ok := strings.Cut(rest, "/"); ok && roomStorageIDRe.MatchString(id) {
					folder = "sbx/" + id + "/"
				}
			}
			out[folder] += o.Size
		}
		return nil
	})
	return out, err
}

type hippiusObject struct {
	Key  string `xml:"Key"`
	Size int64  `xml:"Size"`
}

// prefixSize counts the bytes and objects under prefix, a folder, or the
// whole bucket when prefix is "" (the spaces panel).
func (c *hippiusClient) prefixSize(ctx context.Context, bucket, prefix string) (totalBytes int64, objects int, err error) {
	if prefix != "" || !hippiusBucketRe.MatchString(bucket) {
		if err := checkHippiusFolder(bucket, prefix); err != nil {
			return 0, 0, fmt.Errorf("hippius S3 ListObjectsV2: %w", err)
		}
	}
	err = c.listPrefix(ctx, bucket, prefix, func(objs []hippiusObject) error {
		for _, o := range objs {
			totalBytes += o.Size
		}
		objects += len(objs)
		return nil
	})
	return totalBytes, objects, err
}

// deletePrefix deletes every object under prefix, one listed page at a time
// in DeleteObjects batches of up to 1,000 keys. Run again after a failure, it
// deletes what is left; on an empty folder it answers 0. It never takes "".
// It answers success only once the folder lists empty.
func (c *hippiusClient) deletePrefix(ctx context.Context, bucket, prefix string) (objectsDeleted int, err error) {
	const op = "S3 delete prefix"
	if err := checkHippiusFolder(bucket, prefix); err != nil {
		return 0, fmt.Errorf("hippius %s: %w", op, err)
	}
	err = c.listPrefix(ctx, bucket, prefix, func(objs []hippiusObject) error {
		for start := 0; start < len(objs); start += hippiusDeleteBatch {
			batch := objs[start:min(start+hippiusDeleteBatch, len(objs))]
			keys := make([]string, len(batch))
			for i, o := range batch {
				keys[i] = o.Key
			}
			n, err := c.deleteKeys(ctx, bucket, keys)
			objectsDeleted += n
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return objectsDeleted, err
	}
	// A delete answered as done but not done (a key the gateway read as
	// another key) shows here, not as a silent success.
	left := 0
	if err := c.listPrefix(ctx, bucket, prefix, func(objs []hippiusObject) error {
		left += len(objs)
		return nil
	}); err != nil {
		return objectsDeleted, err
	}
	if left > 0 {
		return objectsDeleted, fmt.Errorf("hippius %s: %d objects still listed after the delete", op, left)
	}
	return objectsDeleted, nil
}

// listPrefix walks ListObjectsV2 pages and hands each page to each.
func (c *hippiusClient) listPrefix(ctx context.Context, bucket, prefix string, each func([]hippiusObject) error) error {
	const op = "S3 ListObjectsV2"
	token := ""
	for {
		// encoding-type=url: a key with an XML-illegal character (a tenant
		// can write one) would make the raw answer unreadable.
		q := url.Values{"list-type": {"2"}, "prefix": {prefix}, "max-keys": {strconv.Itoa(hippiusDeleteBatch)}, "encoding-type": {"url"}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		ans, err := c.s3Call(ctx, op, http.MethodGet, bucket, "", q, nil, nil)
		if err != nil {
			return err
		}
		if ans.status != http.StatusOK {
			return c.statusErr(op, ans.status, s3ErrorCode(ans.body))
		}
		var page struct {
			EncodingType          string          `xml:"EncodingType"`
			Prefix                *string         `xml:"Prefix"`
			IsTruncated           bool            `xml:"IsTruncated"`
			NextContinuationToken string          `xml:"NextContinuationToken"`
			Contents              []hippiusObject `xml:"Contents"`
		}
		if xml.Unmarshal(ans.body, &page) != nil {
			return fmt.Errorf("hippius %s: unreadable answer", op)
		}
		// Decode only when the answer says it encoded (as botocore does):
		// decoding a raw "a+b" gives "a b", another key. Same rules as
		// botocore's unquote_plus. The continuation token is never encoded.
		switch page.EncodingType {
		case "url":
			for i := range page.Contents {
				k, err := url.QueryUnescape(page.Contents[i].Key)
				if err != nil {
					return fmt.Errorf("hippius %s: undecodable key in the answer", op)
				}
				page.Contents[i].Key = k
			}
			if page.Prefix != nil {
				p, err := url.QueryUnescape(*page.Prefix)
				if err != nil {
					return fmt.Errorf("hippius %s: undecodable prefix in the answer", op)
				}
				page.Prefix = &p
			}
		case "":
		default:
			return fmt.Errorf("hippius %s: unknown encoding in the answer", op)
		}
		// A gateway that ignored the prefix would hand back other VMs'
		// folders, and deletePrefix would delete them.
		if page.Prefix != nil && *page.Prefix != prefix {
			return fmt.Errorf("hippius %s: the answer is for another prefix; stopped", op)
		}
		for _, o := range page.Contents {
			if !strings.HasPrefix(o.Key, prefix) {
				return fmt.Errorf("hippius %s: the answer holds a key outside the prefix; stopped", op)
			}
		}
		if err := each(page.Contents); err != nil {
			return err
		}
		if !page.IsTruncated {
			return nil
		}
		if page.NextContinuationToken == "" || page.NextContinuationToken == token {
			return fmt.Errorf("hippius %s: truncated page without a new continuation token", op)
		}
		token = page.NextContinuationToken
	}
}

type hippiusDeleteRequest struct {
	XMLName xml.Name           `xml:"http://s3.amazonaws.com/doc/2006-03-01/ Delete"`
	Quiet   bool               `xml:"Quiet"`
	Objects []hippiusDeleteKey `xml:"Object"`
}

type hippiusDeleteKey struct {
	Key string `xml:"Key"`
}

// deleteKeys deletes up to 1,000 keys and answers how many went. XML-safe
// keys go in one DeleteObjects call; any other key gets its own DELETE.
func (c *hippiusClient) deleteKeys(ctx context.Context, bucket string, keys []string) (int, error) {
	var batch, single []string
	for _, k := range keys {
		if hippiusXMLSafe(k) {
			batch = append(batch, k)
		} else {
			single = append(single, k)
		}
	}
	n, err := c.deleteBatch(ctx, bucket, batch)
	if err != nil {
		return n, err
	}
	for _, k := range single {
		gone, err := c.deleteOne(ctx, bucket, k)
		if err != nil {
			return n, err
		}
		if gone {
			n++
		}
	}
	return n, nil
}

// hippiusXMLSafe says encoding/xml writes s as itself: valid UTF-8 and only
// XML 1.0 characters. Anything else it writes as U+FFFD, a different key.
func hippiusXMLSafe(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		ok := r == 0x09 || r == 0x0A || r == 0x0D ||
			(r >= 0x20 && r <= 0xD7FF) || (r >= 0xE000 && r <= 0xFFFD) || (r >= 0x10000 && r <= 0x10FFFF)
		if !ok {
			return false
		}
	}
	return true
}

// deleteOne deletes one key with DELETE /bucket/key (path-escaped in
// s3Call). It answers true when the key was deleted, false when it was
// already gone.
func (c *hippiusClient) deleteOne(ctx context.Context, bucket, key string) (bool, error) {
	const op = "S3 DeleteObject"
	ans, err := c.s3Call(ctx, op, http.MethodDelete, bucket, key, nil, nil, nil)
	if err != nil {
		return false, err
	}
	switch ans.status {
	case http.StatusNoContent, http.StatusOK:
		return true, nil
	case http.StatusNotFound: // this exact key, already gone
		return false, nil
	}
	return false, c.statusErr(op, ans.status, s3ErrorCode(ans.body))
}

// deleteBatch sends DeleteObjects for XML-safe keys. Hippius answers 200
// even when it refuses every key (step 0): the per-key Errors decide, and
// NoSuchKey means gone only for a key we asked for.
func (c *hippiusClient) deleteBatch(ctx context.Context, bucket string, keys []string) (int, error) {
	const op = "S3 DeleteObjects"
	if len(keys) == 0 {
		return 0, nil
	}
	req := hippiusDeleteRequest{Quiet: true, Objects: make([]hippiusDeleteKey, len(keys))}
	for i, k := range keys {
		req.Objects[i].Key = k
	}
	body, err := xml.Marshal(req)
	if err != nil {
		return 0, fmt.Errorf("hippius %s: %w", op, err)
	}
	sum := md5.Sum(body)
	h := http.Header{}
	// S3 needs Content-MD5 (or a checksum header) on DeleteObjects.
	h.Set("Content-MD5", base64.StdEncoding.EncodeToString(sum[:]))
	h.Set("Content-Type", "application/xml")
	ans, err := c.s3Call(ctx, op, http.MethodPost, bucket, "", url.Values{"delete": {""}}, body, h)
	if err != nil {
		return 0, err
	}
	if ans.status != http.StatusOK {
		return 0, c.statusErr(op, ans.status, s3ErrorCode(ans.body))
	}
	var res struct {
		Errors []struct {
			Key  string `xml:"Key"`
			Code string `xml:"Code"`
		} `xml:"Error"`
	}
	if xml.Unmarshal(ans.body, &res) != nil {
		return 0, fmt.Errorf("hippius %s: unreadable answer", op)
	}
	asked := make(map[string]bool, len(keys))
	for _, k := range keys {
		asked[k] = true
	}
	failed, gone, firstCode := 0, 0, ""
	for _, e := range res.Errors {
		if e.Code == "NoSuchKey" && asked[e.Key] {
			gone++
			continue
		}
		if failed == 0 {
			firstCode = c.safeCode(e.Code)
		}
		failed++
	}
	deleted := max(len(keys)-failed-gone, 0)
	if failed > 0 {
		msg := fmt.Sprintf("hippius %s: %d of %d keys not deleted", op, failed, len(keys))
		if firstCode != "" {
			msg += " (" + firstCode + ")"
		}
		return deleted, errors.New(msg)
	}
	return deleted, nil
}

func checkHippiusFolder(bucket, prefix string) error {
	if !hippiusBucketRe.MatchString(bucket) {
		return fmt.Errorf("bad bucket name %q", bucket)
	}
	if len(prefix) > 512 || !hippiusPrefixRe.MatchString(prefix) {
		return fmt.Errorf("bad prefix %q: want a folder like vm/<id>/", prefix)
	}
	return nil
}

// ---- Transport ----

type hippiusAnswer struct {
	status int
	body   []byte
}

var errHippiusNotBuilt = errors.New(hippiusNotBuiltText)

// apiCall sends one API call. idempotent says a call that got no answer may
// be sent again.
func (c *hippiusClient) apiCall(ctx context.Context, op, method, path string, body any, idempotent bool) (hippiusAnswer, error) {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return hippiusAnswer{}, fmt.Errorf("hippius %s: %w", op, err)
		}
	}
	sum := sha256.Sum256(raw)
	bodySHA := hex.EncodeToString(sum[:])
	return c.do(ctx, op, c.apiTimeout, idempotent, func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, method, c.apiBase+path, bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		if c.signer == nil {
			return nil, errHippiusSignerDown
		}
		// Signed on every try, so a retry carries a fresh nonce. The target
		// is the path and query exactly as sent.
		signed, err := c.signer.sign(ctx, method, req.URL.RequestURI(), bodySHA)
		if err != nil {
			return nil, err
		}
		for k, v := range signed {
			req.Header[k] = v
		}
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, nil
	})
}

// s3Call sends one path-style call on a bucket, or on one key when key is
// set, signed afresh on every try. Every S3 call here is safe to repeat.
func (c *hippiusClient) s3Call(ctx context.Context, op, method, bucket, key string, query url.Values, body []byte, header http.Header) (hippiusAnswer, error) {
	return c.s3CallWith(ctx, nil, op, method, bucket, key, query, body, header)
}

// s3CallWith is s3Call signed with cred, or the live master key when nil.
func (c *hippiusClient) s3CallWith(ctx context.Context, cred *hippiusCredential, op, method, bucket, key string, query url.Values, body []byte, header http.Header) (hippiusAnswer, error) {
	if cred == nil {
		cred = c.masterKey()
	}
	if cred == nil {
		return hippiusAnswer{}, fmt.Errorf("hippius %s: %w", op, errHippiusNoMaster)
	}
	return c.do(ctx, op, c.s3Timeout, true, func(ctx context.Context) (*http.Request, error) {
		u, err := url.Parse(c.s3Base)
		if err != nil {
			return nil, err
		}
		u.Path = "/" + bucket
		if key != "" {
			u.Path += "/" + key
		}
		// The wire path and query are the canonical ones, so what S3
		// verifies is what was signed: every byte of the key but
		// A-Z a-z 0-9 - _ . ~ / is percent-escaped.
		u.RawPath = s3URIEncode(u.Path, false)
		u.RawQuery = s3CanonicalQuery(query)
		req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		for k, v := range header {
			req.Header[k] = v
		}
		signS3(req, string(cred.S3AccessKeyID), string(cred.S3SecretKey), c.region, body, c.now())
		return req, nil
	})
}

// do runs one call with retries (see the top of the file). build makes a
// fresh request for every try, under that try's timeout.
func (c *hippiusClient) do(ctx context.Context, op string, timeout time.Duration, idempotent bool, build func(context.Context) (*http.Request, error)) (hippiusAnswer, error) {
	for attempt := 1; ; attempt++ {
		ans, retryAfter, err := c.try(ctx, timeout, build)
		if errors.Is(err, errHippiusNotBuilt) {
			// Never sent, never retried. A signer refusal or cap stays
			// typed (errors.Is) for the gate and the loop.
			return hippiusAnswer{}, fmt.Errorf("hippius %s: %w", op, err)
		}
		if ctx.Err() != nil {
			return hippiusAnswer{}, fmt.Errorf("hippius %s: %w", op, ctx.Err())
		}
		var why string
		switch {
		case err != nil:
			why = "no answer"
			if errors.Is(err, context.DeadlineExceeded) {
				why = "no answer (timeout)"
			}
			if !idempotent || attempt >= c.maxAttempts {
				return hippiusAnswer{}, fmt.Errorf("hippius %s: %s", op, why)
			}
		case idempotent && ans.status >= 500 && ans.status != http.StatusNotImplemented && attempt < c.maxAttempts:
			code := s3ErrorCode(ans.body)
			if code == "" {
				code = apiErrorCode(ans.body)
			}
			why = "status " + strconv.Itoa(ans.status)
			if code = c.safeCode(code); code != "" {
				why += " (" + code + ")"
			}
		default:
			return ans, nil
		}
		wait := hippiusBackoff(c.backoffBase, c.backoffCap, attempt, retryAfter)
		log.Printf("hippius %s: %s on try %d of %d; retrying in %s", op, why, attempt, c.maxAttempts, wait)
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return hippiusAnswer{}, fmt.Errorf("hippius %s: %w", op, ctx.Err())
		case <-t.C:
		}
	}
}

// try sends one request and reads the whole answer within timeout.
func (c *hippiusClient) try(ctx context.Context, timeout time.Duration, build func(context.Context) (*http.Request, error)) (hippiusAnswer, string, error) {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := build(tctx)
	if err != nil {
		// A request error can quote the URL; the signer's errors are fixed
		// text, so only they are kept.
		if errors.Is(err, errHippiusSigner) {
			return hippiusAnswer{}, "", fmt.Errorf("%w: %w", errHippiusNotBuilt, err)
		}
		return hippiusAnswer{}, "", errHippiusNotBuilt
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return hippiusAnswer{}, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, hippiusMaxAnswer))
	if err != nil {
		return hippiusAnswer{}, "", err
	}
	return hippiusAnswer{status: resp.StatusCode, body: body}, resp.Header.Get("Retry-After"), nil
}

// hippiusBackoff waits base, then 4 times more each try, at least
// Retry-After (in seconds) when given, and never more than limit.
func hippiusBackoff(base, limit time.Duration, attempt int, retryAfter string) time.Duration {
	d := base
	for i := 1; i < attempt && d < limit; i++ {
		d *= 4
	}
	if s, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil && s > 0 {
		if ra := time.Duration(s) * time.Second; ra > d {
			d = ra
		}
	}
	return min(d, limit)
}

func (c *hippiusClient) statusErr(op string, status int, code string) error {
	msg := fmt.Sprintf("hippius %s: status %d", op, status)
	if code = c.safeCode(code); code != "" {
		msg += " (" + code + ")"
	}
	if status == http.StatusPaymentRequired {
		return fmt.Errorf("%s: %w", msg, errHippiusBalance)
	}
	if (status == http.StatusForbidden && code == "InvalidAccessKeyId") || (status == http.StatusBadRequest && code == "ExpiredToken") {
		return fmt.Errorf("%s: %w", msg, errHippiusKeyDead)
	}
	return errors.New(msg)
}

// safeCode passes a provider error code only if it is short, plain and
// holds no part of our credential.
func (c *hippiusClient) safeCode(code string) string {
	if !hippiusCodeRe.MatchString(code) {
		return ""
	}
	if cred := c.masterKey(); cred != nil {
		for _, s := range []hippiusSecret{cred.S3AccessKeyID, cred.S3SecretKey} {
			if v := string(s); v != "" && (strings.Contains(code, v) || strings.Contains(v, code)) {
				return ""
			}
		}
	}
	return code
}

// s3ErrorCode reads <Code> from an S3 error body, and nothing else.
func s3ErrorCode(body []byte) string {
	var e struct {
		Code string `xml:"Code"`
	}
	if xml.Unmarshal(body, &e) != nil {
		return ""
	}
	return e.Code
}

// apiErrorCode reads "code" or "error" from an API error body, never
// "detail".
func apiErrorCode(body []byte) string {
	var e struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil {
		return ""
	}
	if e.Code != "" {
		return e.Code
	}
	return e.Error
}

// ---- SigV4 ----
//
// AWS Signature Version 4, header auth, payload signed in one chunk:
// https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html

// signS3 sets x-amz-date, x-amz-content-sha256 and Authorization. It signs
// host and every header already on req.
func signS3(req *http.Request, accessKeyID, secretKey, region string, payload []byte, t time.Time) {
	t = t.UTC()
	amzDate := t.Format("20060102T150405Z")
	day := t.Format("20060102")
	sum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(sum[:])
	req.Header.Del("Authorization")
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	signed := []string{"host"}
	for k := range req.Header {
		if lk := strings.ToLower(k); lk != "host" {
			signed = append(signed, lk)
		}
	}
	sort.Strings(signed)
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	canonical := s3CanonicalRequest(req.Method, s3URIEncode(req.URL.Path, false), s3CanonicalQuery(req.URL.Query()), host, req.Header, signed, payloadHash)
	scope := day + "/" + region + "/s3/aws4_request"
	sig := s3Signature(secretKey, day, region, s3StringToSign(amzDate, scope, canonical))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKeyID+"/"+scope+
		",SignedHeaders="+strings.Join(signed, ";")+",Signature="+sig)
}

// s3CanonicalRequest builds the canonical request over the signed headers
// (lowercase, sorted). uri and query are already encoded.
func s3CanonicalRequest(method, uri, query, host string, header http.Header, signed []string, payloadHash string) string {
	if uri == "" {
		uri = "/"
	}
	var b strings.Builder
	b.WriteString(method + "\n" + uri + "\n" + query + "\n")
	for _, h := range signed {
		v := host
		if h != "host" {
			// Values returns the header's own slice: trim a copy.
			vals := append([]string(nil), header.Values(h)...)
			for i := range vals {
				vals[i] = strings.Join(strings.Fields(vals[i]), " ")
			}
			v = strings.Join(vals, ",")
		}
		b.WriteString(h + ":" + v + "\n")
	}
	b.WriteString("\n" + strings.Join(signed, ";") + "\n" + payloadHash)
	return b.String()
}

func s3StringToSign(amzDate, scope, canonical string) string {
	sum := sha256.Sum256([]byte(canonical))
	return "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
}

func s3Signature(secretKey, day, region, stringToSign string) string {
	k := hmacSHA256([]byte("AWS4"+secretKey), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, "s3")
	k = hmacSHA256(k, "aws4_request")
	return hex.EncodeToString(hmacSHA256(k, stringToSign))
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// s3CanonicalQuery encodes the query and sorts it by key, then value; a bare
// key gets "=". Sorting the joined "k=v" strings would put "a-b=" before "a=".
func s3CanonicalQuery(q url.Values) string {
	type pair struct{ k, v string }
	pairs := make([]pair, 0, len(q))
	for k, vs := range q {
		for _, v := range vs {
			pairs = append(pairs, pair{s3URIEncode(k, true), s3URIEncode(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

// s3URIEncode encodes every byte but A-Z a-z 0-9 - _ . ~ (and / unless
// encodeSlash), as SigV4 requires.
func s3URIEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if 'A' <= ch && ch <= 'Z' || 'a' <= ch && ch <= 'z' || '0' <= ch && ch <= '9' ||
			ch == '-' || ch == '_' || ch == '.' || ch == '~' || (ch == '/' && !encodeSlash) {
			b.WriteByte(ch)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", ch)
	}
	return b.String()
}
