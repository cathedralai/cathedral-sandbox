package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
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
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	hippiusTestHotkey   = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY" // a public dev key
	hippiusTestMasterID = "7d1e2f3a-4b5c-4d6e-8f70-8192a3b4c5d6"
	hippiusTestAKID     = "hip_AKIDtest0123456789"
	hippiusTestSecret   = "s3secret/abcDEF0123456789+xyzXYZ987654321"
	hippiusTestTokenID  = "3f2c1b4a-5d6e-4f70-8a9b-0c1d2e3f4a5b"
	hippiusTestBucket   = "cathedral-vm-pool-1"
)

func hippiusTestCred() *hippiusCredential {
	return &hippiusCredential{TokenID: hippiusTestMasterID, S3AccessKeyID: hippiusTestAKID, S3SecretKey: hippiusTestSecret,
		ExpiresAt: 1_900_000_000, Created: 1_800_000_000}
}

// newHippiusTestClient points a client at test servers, with millisecond
// backoff and a fake signer (c.signer.(*fakeHippiusSigner)).
func newHippiusTestClient(apiURL, s3URL string) *hippiusClient {
	c := newHippiusClientWith(apiURL, s3URL, hippiusRegion, hippiusTestHotkey, &fakeHippiusSigner{}, hippiusTestCred())
	c.backoffBase, c.backoffCap = time.Millisecond, 2*time.Millisecond
	return c
}

// fakeHippiusSigner stands in for hippius-signer: a deterministic 64-byte
// signature over what it was asked, a fresh nonce per call.
type fakeHippiusSigner struct {
	mu          sync.Mutex
	calls       []hippiusSignCall
	err         error // every sign answers this
	statusErr   error
	stat        hippiusSignerStatus
	statusCalls int
}

type hippiusSignCall struct{ method, target, bodySHA, nonce, sig string }

func (f *fakeHippiusSigner) sign(_ context.Context, method, target, bodySHA string) (http.Header, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	n := len(f.calls) + 1
	sum := sha512.Sum512([]byte(fmt.Sprintf("%s\n%s\n%s\n%d", method, target, bodySHA, n)))
	call := hippiusSignCall{method, target, bodySHA, strconv.Itoa(1_764_672_000_000_000_000 + n), "0x" + hex.EncodeToString(sum[:])}
	f.calls = append(f.calls, call)
	return checkHippiusSignedHeaders(map[string]string{"X-Bittensor-Version": "1", "X-Bittensor-Hotkey": hippiusTestHotkey,
		"X-Bittensor-Receiver": hippiusReceiver, "X-Bittensor-Nonce": call.nonce, "X-Bittensor-Signature": call.sig}, hippiusTestHotkey)
}

func (f *fakeHippiusSigner) status(context.Context) (hippiusSignerStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statusCalls++
	if f.statusErr != nil {
		return hippiusSignerStatus{}, f.statusErr
	}
	st := f.stat
	if st.Cap == 0 {
		st = hippiusSignerStatus{Hotkey: hippiusTestHotkey, Receiver: hippiusReceiver, Day: "2027-01-15", PaidCallsToday: len(f.calls), Cap: 500}
	}
	return st, nil
}

func (f *fakeHippiusSigner) signed() []hippiusSignCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]hippiusSignCall(nil), f.calls...)
}

// hippiusSignedHeader: a btauth/1 request as the signer answers it, with no
// Authorization header.
func hippiusSignedHeader(h http.Header) bool {
	_, err := checkHippiusSignedHeaders(map[string]string{"X-Bittensor-Version": h.Get("X-Bittensor-Version"),
		"X-Bittensor-Hotkey": h.Get("X-Bittensor-Hotkey"), "X-Bittensor-Receiver": h.Get("X-Bittensor-Receiver"),
		"X-Bittensor-Nonce": h.Get("X-Bittensor-Nonce"), "X-Bittensor-Signature": h.Get("X-Bittensor-Signature")}, hippiusTestHotkey)
	return err == nil && h.Get("Authorization") == ""
}

// hippiusDropConn closes the connection without an answer.
func hippiusDropConn(t *testing.T, w http.ResponseWriter) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Errorf("hijack: %v", err)
		return
	}
	conn.Close()
}

// ---- fake S3: verifies SigV4 on every request against the wire form ----

type fakeHippiusS3 struct {
	t        *testing.T
	mu       sync.Mutex
	buckets  map[string]map[string]int64
	pageSize int
	// requireEncoding refuses a list without encoding-type=url;
	// ignoreEncoding answers raw keys and no EncodingType, as a gateway that
	// ignores the parameter would.
	requireEncoding bool
	ignoreEncoding  bool
	// inject answers instead of the fake when it returns true.
	inject func(w http.ResponseWriter, r *http.Request, n int) bool

	calls      int
	listTokens []string
	multiCalls int
	batches    []int
	singles    []string
	bodies     []string
}

func newFakeHippiusS3(t *testing.T) (*fakeHippiusS3, *httptest.Server) {
	f := &fakeHippiusS3{t: t, buckets: map[string]map[string]int64{hippiusTestBucket: {}}, pageSize: 1000}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeHippiusS3) put(bucket, key string, size int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.buckets[bucket] == nil {
		f.buckets[bucket] = map[string]int64{}
	}
	f.buckets[bucket][key] = size
}

func (f *fakeHippiusS3) keys(bucket string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for k := range f.buckets[bucket] {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func fakeS3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>m</Message></Error>`, code)
}

func (f *fakeHippiusS3) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.inject != nil && f.inject(w, r, f.calls) {
		return
	}
	if why := verifyHippiusSigV4(r, body, hippiusTestAKID, hippiusTestSecret, hippiusRegion); why != "" {
		f.t.Errorf("SigV4 on %s %s: %s", r.Method, r.RequestURI, why)
		fakeS3Error(w, http.StatusForbidden, "SignatureDoesNotMatch")
		return
	}
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	objs, ok := f.buckets[bucket]
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodHead && key == "":
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	case !ok:
		fakeS3Error(w, http.StatusNotFound, "NoSuchBucket")
	case r.Method == http.MethodGet && key == "" && q.Get("list-type") == "2":
		f.list(w, bucket, objs, q)
	case r.Method == http.MethodPost && key == "" && q.Has("delete"):
		f.multiDelete(w, r, objs, body)
	case r.Method == http.MethodDelete && key != "":
		f.singles = append(f.singles, key)
		delete(objs, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		fakeS3Error(w, http.StatusBadRequest, "InvalidRequest")
	}
}

type fakeHippiusListResult struct {
	XMLName               xml.Name        `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult"`
	Name                  string          `xml:"Name"`
	Prefix                string          `xml:"Prefix"`
	EncodingType          string          `xml:"EncodingType,omitempty"`
	KeyCount              int             `xml:"KeyCount"`
	MaxKeys               int             `xml:"MaxKeys"`
	IsTruncated           bool            `xml:"IsTruncated"`
	ContinuationToken     string          `xml:"ContinuationToken,omitempty"`
	NextContinuationToken string          `xml:"NextContinuationToken,omitempty"`
	Contents              []hippiusObject `xml:"Contents"`
}

// list pages by key; the token is the last key in standard base64, so it
// carries '+', '/' and '=' through the query encoding.
func (f *fakeHippiusS3) list(w http.ResponseWriter, bucket string, objs map[string]int64, q map[string][]string) {
	get := func(k string) string {
		if v := q[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	prefix, token := get("prefix"), get("continuation-token")
	f.listTokens = append(f.listTokens, token)
	if f.requireEncoding && get("encoding-type") != "url" {
		f.t.Errorf("ListObjectsV2 without encoding-type=url")
		fakeS3Error(w, http.StatusBadRequest, "InvalidArgument")
		return
	}
	encode := get("encoding-type") == "url" && !f.ignoreEncoding
	after := ""
	if token != "" {
		raw, err := base64.StdEncoding.DecodeString(token)
		if err != nil {
			fakeS3Error(w, http.StatusBadRequest, "InvalidArgument")
			return
		}
		after = string(raw)
	}
	maxKeys := f.pageSize
	if n, err := strconv.Atoi(get("max-keys")); err == nil && n > 0 && n < maxKeys && f.pageSize <= 1000 {
		maxKeys = n
	}
	var keys []string
	for k := range objs {
		if strings.HasPrefix(k, prefix) && k > after {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	res := fakeHippiusListResult{Name: bucket, Prefix: prefix, MaxKeys: maxKeys, ContinuationToken: token}
	if len(keys) > maxKeys {
		keys = keys[:maxKeys]
		res.IsTruncated = true
		res.NextContinuationToken = base64.StdEncoding.EncodeToString([]byte(keys[len(keys)-1]))
	}
	for _, k := range keys {
		res.Contents = append(res.Contents, hippiusObject{Key: k, Size: objs[k]})
	}
	res.KeyCount = len(res.Contents)
	if encode { // as S3 does: Key and Prefix, form-encoded
		res.EncodingType = "url"
		res.Prefix = url.QueryEscape(prefix)
		for i := range res.Contents {
			res.Contents[i].Key = url.QueryEscape(res.Contents[i].Key)
		}
	}
	out, _ := xml.Marshal(res)
	w.Header().Set("Content-Type", "application/xml")
	w.Write(out)
}

func (f *fakeHippiusS3) multiDelete(w http.ResponseWriter, r *http.Request, objs map[string]int64, body []byte) {
	f.multiCalls++
	sum := md5.Sum(body)
	if r.Header.Get("Content-MD5") != base64.StdEncoding.EncodeToString(sum[:]) {
		f.t.Errorf("DeleteObjects: Content-MD5 does not match the body")
		fakeS3Error(w, http.StatusBadRequest, "InvalidDigest")
		return
	}
	var req struct {
		Quiet   bool `xml:"Quiet"`
		Objects []struct {
			Key string `xml:"Key"`
		} `xml:"Object"`
	}
	if err := xml.Unmarshal(body, &req); err != nil {
		f.t.Errorf("DeleteObjects body: %v", err)
		fakeS3Error(w, http.StatusBadRequest, "MalformedXML")
		return
	}
	if len(req.Objects) == 0 || len(req.Objects) > 1000 {
		f.t.Errorf("DeleteObjects batch of %d keys, want 1 to 1000", len(req.Objects))
	}
	if !req.Quiet {
		f.t.Errorf("DeleteObjects without Quiet")
	}
	f.batches = append(f.batches, len(req.Objects))
	f.bodies = append(f.bodies, string(body))
	for _, o := range req.Objects {
		delete(objs, o.Key)
	}
	w.Header().Set("Content-Type", "application/xml")
	fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></DeleteResult>`)
}

// verifyHippiusSigV4 checks a request the way S3 does, from what arrived:
// the wire path, the parsed query, the SignedHeaders it names, and the body.
// It answers "" when the signature holds.
func verifyHippiusSigV4(r *http.Request, body []byte, akid, secret, region string) string {
	const pfx = "AWS4-HMAC-SHA256 "
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, pfx) {
		return "no AWS4-HMAC-SHA256 Authorization header"
	}
	fields := map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(auth, pfx), ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		fields[k] = v
	}
	amzDate := r.Header.Get("X-Amz-Date")
	if _, err := time.Parse("20060102T150405Z", amzDate); err != nil {
		return "bad x-amz-date"
	}
	scope := amzDate[:8] + "/" + region + "/s3/aws4_request"
	if fields["Credential"] != akid+"/"+scope {
		return "credential is not <akid>/" + scope
	}
	sum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(sum[:])
	if r.Header.Get("X-Amz-Content-Sha256") != payloadHash {
		return "x-amz-content-sha256 does not match the body"
	}
	signed := strings.Split(fields["SignedHeaders"], ";")
	for _, need := range []string{"host", "x-amz-content-sha256", "x-amz-date"} {
		found := false
		for _, s := range signed {
			found = found || s == need
		}
		if !found {
			return need + " not signed"
		}
	}
	uri, rawQuery, _ := strings.Cut(r.RequestURI, "?")
	query := s3CanonicalQuery(r.URL.Query())
	if rawQuery != query {
		return fmt.Sprintf("wire query %q is not the canonical %q", rawQuery, query)
	}
	canonical := s3CanonicalRequest(r.Method, uri, query, r.Host, r.Header, signed, payloadHash)
	if fields["Signature"] != s3Signature(secret, amzDate[:8], region, s3StringToSign(amzDate, scope, canonical)) {
		return "signature does not match"
	}
	return ""
}

// ---- tests ----

func TestHippiusCreateSubTokenRequestShape(t *testing.T) {
	var (
		calls int
		got   map[string]any
		hdr   http.Header
	)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost || r.URL.Path != "/api/objectstore/sub-tokens/" {
			t.Errorf("got %s %s", r.Method, r.URL.Path)
		}
		hdr = r.Header.Clone()
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("body: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, `{"accessKeyId":"hip_sub123","secret":"sub-secret-xyz","id":%q,"name":"cathedral-vm-1","status":"active","createdAt":"2026-12-02T10:00:00Z","expiresAt":"2026-12-04T00:00:00Z"}`, hippiusTestTokenID)
	}))
	defer api.Close()
	c := newHippiusTestClient(api.URL, "http://s3.invalid")
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	exp := time.Date(2026, 12, 4, 0, 0, 0, 999, time.UTC) // sub-second part dropped
	ips := []string{"203.0.113.7"}

	id, akid, secret, err := c.createSubToken(context.Background(), "cathedral-vm-1", hippiusTestBucket, "vm/1/", ips, exp)
	if err != nil {
		t.Fatalf("createSubToken: %v", err)
	}
	if id != hippiusTestTokenID || akid != "hip_sub123" || secret != "sub-secret-xyz" {
		t.Fatalf("got id=%q akid=%q secret set=%v", id, akid, secret != "")
	}
	want := map[string]any{
		"name":             "cathedral-vm-1",
		"scope_type":       "single_bucket",
		"bucket_names":     []any{hippiusTestBucket},
		"actions":          []any{"read", "write"},
		"allowed_prefixes": []any{"vm/1/"},
		"ip_allowlist":     []any{"203.0.113.7"},
		"expires_at":       "2026-12-04T00:00:00Z",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("body\n got %v\nwant %v", got, want)
	}
	if !hippiusSignedHeader(hdr) || hdr.Get("Content-Type") != "application/json" {
		t.Fatalf("headers: content-type %q, signed %v", hdr.Get("Content-Type"), hippiusSignedHeader(hdr))
	}

	// Refused before any request.
	for _, tc := range []struct {
		why, name, bucket, prefix string
		ips                       []string
		exp                       time.Time
	}{
		{"prefix without a trailing slash matches vm/10/", "n", hippiusTestBucket, "vm/1", ips, exp},
		{"empty prefix is the whole bucket", "n", hippiusTestBucket, "", ips, exp},
		{"leading slash", "n", hippiusTestBucket, "/vm/1/", ips, exp},
		{"dot-dot segment", "n", hippiusTestBucket, "vm/../", ips, exp},
		{"empty segment", "n", hippiusTestBucket, "vm//", ips, exp},
		{"no IP", "n", hippiusTestBucket, "vm/1/", nil, exp},
		{"not an IP", "n", hippiusTestBucket, "vm/1/", []string{"host.example"}, exp},
		{"expiry in the past", "n", hippiusTestBucket, "vm/1/", ips, now.Add(-time.Minute)},
		{"empty name", "", hippiusTestBucket, "vm/1/", ips, exp},
		{"bad bucket", "n", "Bad_Bucket", "vm/1/", ips, exp},
	} {
		if _, _, _, err := c.createSubToken(context.Background(), tc.name, tc.bucket, tc.prefix, tc.ips, tc.exp); err == nil {
			t.Errorf("%s: accepted", tc.why)
		}
	}
	if calls != 1 {
		t.Fatalf("refused inputs reached Hippius: %d calls", calls)
	}
}

// AWS's published examples, "Examples: Signature Calculations" in
// https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
// (the page's example secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY,
// us-east-1, 20130524T000000Z). The access key id is a placeholder: SigV4
// never signs it (it only names the key in Credential=), so the signatures
// are the page's, and the page's AWS-shaped key id stays out of this public
// repository (docs/LEAK_GUARD.md).
func TestHippiusSigV4AWSTestVectors(t *testing.T) {
	const (
		akid   = "EXAMPLE-ACCESS-KEY-ID"
		secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
		empty  = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	)
	at := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, method, url, body string
		header                  map[string]string
		payloadHash, signed     string
		signature               string
	}{
		{"GET Object", "GET", "https://examplebucket.s3.amazonaws.com/test.txt", "",
			map[string]string{"Range": "bytes=0-9"}, empty,
			"host;range;x-amz-content-sha256;x-amz-date", "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"},
		{"PUT Object", "PUT", "https://examplebucket.s3.amazonaws.com/test$file.text", "Welcome to Amazon S3.",
			map[string]string{"Date": "Fri, 24 May 2013 00:00:00 GMT", "x-amz-storage-class": "REDUCED_REDUNDANCY"},
			"44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072",
			"date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class", "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"},
		{"GET Bucket Lifecycle", "GET", "https://examplebucket.s3.amazonaws.com/?lifecycle", "", nil, empty,
			"host;x-amz-content-sha256;x-amz-date", "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"},
		{"Get Bucket (List Objects)", "GET", "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", "", nil, empty,
			"host;x-amz-content-sha256;x-amz-date", "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"},
	} {
		req, err := http.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range tc.header {
			req.Header.Set(k, v)
		}
		signS3(req, akid, secret, "us-east-1", []byte(tc.body), at)
		want := "AWS4-HMAC-SHA256 Credential=" + akid + "/20130524/us-east-1/s3/aws4_request,SignedHeaders=" + tc.signed + ",Signature=" + tc.signature
		if got := req.Header.Get("Authorization"); got != want {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, got, want)
		}
		if req.Header.Get("X-Amz-Date") != "20130524T000000Z" || req.Header.Get("X-Amz-Content-Sha256") != tc.payloadHash {
			t.Errorf("%s: x-amz-date %q, x-amz-content-sha256 %q", tc.name, req.Header.Get("X-Amz-Date"), req.Header.Get("X-Amz-Content-Sha256"))
		}
	}

	// The GET Object example also publishes its canonical request and the
	// hash in its string to sign.
	req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	req.Header.Set("X-Amz-Date", "20130524T000000Z")
	req.Header.Set("X-Amz-Content-Sha256", empty)
	signed := []string{"host", "range", "x-amz-content-sha256", "x-amz-date"}
	canonical := s3CanonicalRequest("GET", "/test.txt", "", req.URL.Host, req.Header, signed, empty)
	wantCanonical := "GET\n/test.txt\n\nhost:examplebucket.s3.amazonaws.com\nrange:bytes=0-9\n" +
		"x-amz-content-sha256:" + empty + "\nx-amz-date:20130524T000000Z\n\n" +
		"host;range;x-amz-content-sha256;x-amz-date\n" + empty
	if canonical != wantCanonical {
		t.Errorf("canonical request:\n%s\nwant:\n%s", canonical, wantCanonical)
	}
	wantSTS := "AWS4-HMAC-SHA256\n20130524T000000Z\n20130524/us-east-1/s3/aws4_request\n7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972"
	if sts := s3StringToSign("20130524T000000Z", "20130524/us-east-1/s3/aws4_request", canonical); sts != wantSTS {
		t.Errorf("string to sign:\n%s\nwant:\n%s", sts, wantSTS)
	}
}

func TestHippiusS3RequestsCarrySigV4(t *testing.T) {
	f, s3 := newFakeHippiusS3(t)
	var auth, sha, date string
	f.inject = func(w http.ResponseWriter, r *http.Request, _ int) bool {
		auth, sha, date = r.Header.Get("Authorization"), r.Header.Get("X-Amz-Content-Sha256"), r.Header.Get("X-Amz-Date")
		return false // the fake verifies the signature itself
	}
	c := newHippiusTestClient("http://api.invalid", s3.URL)
	if ok, err := c.bucketExists(context.Background(), hippiusTestBucket); err != nil || !ok {
		t.Fatalf("bucketExists: %v %v", ok, err)
	}
	day := date[:8]
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential="+hippiusTestAKID+"/"+day+"/decentralized/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=") {
		t.Fatalf("Authorization shape wrong (scope or signed headers)")
	}
	if sha != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("x-amz-content-sha256 %q, want the empty-body hash", sha)
	}
}

func hippiusFillFolders(f *fakeHippiusS3) (inside int, insideBytes int64) {
	for i := 1; i <= 2500; i++ {
		f.put(hippiusTestBucket, fmt.Sprintf("vm/1/obj-%05d", i), int64(i))
		insideBytes += int64(i)
	}
	// Neighbours that a prefix without its slash, or a gateway ignoring
	// the prefix, would reach.
	f.put(hippiusTestBucket, "vm/10/keep", 7)
	f.put(hippiusTestBucket, "vm/2/keep", 7)
	f.put(hippiusTestBucket, "vm/1", 7)
	return 2500, insideBytes
}

func TestHippiusListPagination(t *testing.T) {
	f, s3 := newFakeHippiusS3(t)
	n, size := hippiusFillFolders(f)
	c := newHippiusTestClient("http://api.invalid", s3.URL)
	gotBytes, gotObjs, err := c.prefixSize(context.Background(), hippiusTestBucket, "vm/1/")
	if err != nil {
		t.Fatalf("prefixSize: %v", err)
	}
	if gotObjs != n || gotBytes != size {
		t.Fatalf("prefixSize = %d bytes, %d objects; want %d, %d", gotBytes, gotObjs, size, n)
	}
	if len(f.listTokens) != 3 || f.listTokens[0] != "" || f.listTokens[1] == "" || f.listTokens[2] == f.listTokens[1] {
		t.Fatalf("list pages: %d, tokens %q", len(f.listTokens), f.listTokens)
	}
	// "" is the whole bucket (the spaces panel).
	if b, o, err := c.prefixSize(context.Background(), hippiusTestBucket, ""); err != nil || o != n+3 || b != size+21 {
		t.Fatalf("whole bucket: %d bytes, %d objects, %v", b, o, err)
	}
	// An empty folder is 0, 0.
	if b, o, err := c.prefixSize(context.Background(), hippiusTestBucket, "vm/none/"); err != nil || b != 0 || o != 0 {
		t.Fatalf("empty folder: %d %d %v", b, o, err)
	}
}

func TestHippiusListStopsOnKeyOutsidePrefix(t *testing.T) {
	f, s3 := newFakeHippiusS3(t)
	f.put(hippiusTestBucket, "vm/2/other-vm", 1)
	f.inject = func(w http.ResponseWriter, r *http.Request, _ int) bool {
		if r.Method == http.MethodGet {
			// A gateway that ignores prefix=.
			w.Write([]byte(`<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>vm/2/other-vm</Key><Size>1</Size></Contents></ListBucketResult>`))
			return true
		}
		return false
	}
	c := newHippiusTestClient("http://api.invalid", s3.URL)
	if _, err := c.deletePrefix(context.Background(), hippiusTestBucket, "vm/1/"); err == nil {
		t.Fatal("deletePrefix went on with a key outside its prefix")
	}
	if f.multiCalls != 0 || len(f.keys(hippiusTestBucket)) != 1 {
		t.Fatalf("something was deleted: %d DeleteObjects calls", f.multiCalls)
	}
}

func TestHippiusDeletePrefixBatchesAndIsIdempotent(t *testing.T) {
	for _, pageSize := range []int{1000, 2500} { // 2500: a gateway ignoring max-keys
		t.Run(strconv.Itoa(pageSize), func(t *testing.T) {
			f, s3 := newFakeHippiusS3(t)
			f.pageSize = pageSize
			n, _ := hippiusFillFolders(f)
			c := newHippiusTestClient("http://api.invalid", s3.URL)
			got, err := c.deletePrefix(context.Background(), hippiusTestBucket, "vm/1/")
			if err != nil || got != n {
				t.Fatalf("deletePrefix = %d, %v; want %d", got, err, n)
			}
			if !reflect.DeepEqual(f.batches, []int{1000, 1000, 500}) {
				t.Fatalf("batches %v, want [1000 1000 500]", f.batches)
			}
			if left := f.keys(hippiusTestBucket); !reflect.DeepEqual(left, []string{"vm/1", "vm/10/keep", "vm/2/keep"}) {
				t.Fatalf("left %v", left)
			}
			// Again: nothing to do, no delete call.
			got, err = c.deletePrefix(context.Background(), hippiusTestBucket, "vm/1/")
			if err != nil || got != 0 || f.multiCalls != 3 {
				t.Fatalf("second deletePrefix = %d, %v, %d DeleteObjects calls", got, err, f.multiCalls)
			}
		})
	}
}

// Hippius answers DeleteObjects 200 even when it refuses keys (step 0): the
// per-key Errors decide.
func TestHippiusDeletePrefixReadsPerKeyErrors(t *testing.T) {
	f, s3 := newFakeHippiusS3(t)
	for i := 0; i < 5; i++ {
		f.put(hippiusTestBucket, fmt.Sprintf("vm/1/k%d", i), 1)
	}
	f.inject = func(w http.ResponseWriter, r *http.Request, _ int) bool {
		if r.Method != http.MethodPost {
			return false
		}
		w.Header().Set("Content-Type", "application/xml")
		io.WriteString(w, `<DeleteResult><Error><Key>vm/1/k0</Key><Code>AccessDenied</Code></Error>`+
			`<Error><Key>vm/1/k1</Key><Code>AccessDenied</Code></Error><Error><Key>vm/1/k2</Key><Code>NoSuchKey</Code></Error>`+
			`<Error><Key>vm/1/k3`+"\uFFFD"+`</Key><Code>NoSuchKey</Code></Error></DeleteResult>`)
		return true
	}
	c := newHippiusTestClient("http://api.invalid", s3.URL)
	n, err := c.deletePrefix(context.Background(), hippiusTestBucket, "vm/1/")
	// k2 is gone (asked for). NoSuchKey on a key we did not send (the
	// gateway read k3 as another key) is a failure, not a success.
	if err == nil || n != 1 || !strings.Contains(err.Error(), "3 of 5 keys not deleted (AccessDenied)") {
		t.Fatalf("deletePrefix = %d, %v; want 1 and a refusal of 3", n, err)
	}
}

// A tenant's VM key can write a key with U+0001 into its folder. It must
// still be counted and deleted, and never sent in a DeleteObjects body.
func TestHippiusControlCharacterKey(t *testing.T) {
	ctx := context.Background()
	f, s3 := newFakeHippiusS3(t)
	f.requireEncoding = true
	evil := "vm/1/a\x01b"
	f.put(hippiusTestBucket, evil, 3)
	f.put(hippiusTestBucket, "vm/1/plain", 4)
	f.put(hippiusTestBucket, "vm/1/sp ace+plus%25", 5) // form-decoding rules
	f.put(hippiusTestBucket, "vm/2/keep", 7)
	c := newHippiusTestClient("http://api.invalid", s3.URL)

	if b, o, err := c.prefixSize(ctx, hippiusTestBucket, "vm/1/"); err != nil || b != 12 || o != 3 {
		t.Fatalf("prefixSize = %d bytes, %d objects, %v; want 12, 3", b, o, err)
	}
	n, err := c.deletePrefix(ctx, hippiusTestBucket, "vm/1/")
	if err != nil || n != 3 {
		t.Fatalf("deletePrefix = %d, %v; want 3", n, err)
	}
	if !reflect.DeepEqual(f.singles, []string{evil}) {
		t.Fatalf("single deletes %q, want only the U+0001 key", f.singles)
	}
	if len(f.bodies) != 1 || !strings.Contains(f.bodies[0], "<Key>vm/1/plain</Key>") || !strings.Contains(f.bodies[0], "<Key>vm/1/sp ace+plus%25</Key>") {
		t.Fatalf("DeleteObjects bodies %q", f.bodies)
	}
	for _, b := range f.bodies {
		if strings.ContainsAny(b, "\x01\uFFFD") || strings.Contains(b, "&#x1;") || strings.Contains(b, "<Key>vm/1/a") {
			t.Fatalf("an XML-unsafe key reached a DeleteObjects body: %q", b)
		}
	}
	if left := f.keys(hippiusTestBucket); !reflect.DeepEqual(left, []string{"vm/2/keep"}) {
		t.Fatalf("left %q", left)
	}
	if n, err := c.deletePrefix(ctx, hippiusTestBucket, "vm/1/"); err != nil || n != 0 {
		t.Fatalf("second deletePrefix = %d, %v", n, err)
	}
}

// A gateway that ignores encoding-type answers raw keys and no EncodingType.
// Decoding them anyway would turn "a+b" into "a b" and delete nothing.
func TestHippiusListKeepsRawKeysWithoutEncodingEcho(t *testing.T) {
	f, s3 := newFakeHippiusS3(t)
	f.ignoreEncoding = true
	f.put(hippiusTestBucket, "vm/1/a+b", 1)
	f.put(hippiusTestBucket, "vm/1/x%41y", 2)
	c := newHippiusTestClient("http://api.invalid", s3.URL)
	if b, o, err := c.prefixSize(context.Background(), hippiusTestBucket, "vm/1/"); err != nil || b != 3 || o != 2 {
		t.Fatalf("prefixSize = %d, %d, %v", b, o, err)
	}
	if n, err := c.deletePrefix(context.Background(), hippiusTestBucket, "vm/1/"); err != nil || n != 2 || len(f.keys(hippiusTestBucket)) != 0 {
		t.Fatalf("deletePrefix = %d, %v; left %q", n, err, f.keys(hippiusTestBucket))
	}
}

// S3 answers DeleteObjects for a key it does not have as deleted. A delete
// that went to another key must not pass as done.
func TestHippiusDeletePrefixFailsWhenObjectsRemain(t *testing.T) {
	f, s3 := newFakeHippiusS3(t)
	f.put(hippiusTestBucket, "vm/1/stays", 1)
	f.inject = func(w http.ResponseWriter, r *http.Request, _ int) bool {
		if r.Method == http.MethodPost {
			io.WriteString(w, `<DeleteResult></DeleteResult>`) // "done", nothing deleted
			return true
		}
		return false
	}
	c := newHippiusTestClient("http://api.invalid", s3.URL)
	if _, err := c.deletePrefix(context.Background(), hippiusTestBucket, "vm/1/"); err == nil || !strings.Contains(err.Error(), "1 objects still listed") {
		t.Fatalf("deletePrefix: %v, want objects still listed", err)
	}
}

func TestHippiusFolderCallsRefuseBadInput(t *testing.T) {
	f, s3 := newFakeHippiusS3(t)
	c := newHippiusTestClient("http://api.invalid", s3.URL)
	for _, tc := range []struct{ bucket, prefix string }{
		{hippiusTestBucket, ""}, {hippiusTestBucket, "vm/1"}, {hippiusTestBucket, "/vm/1/"},
		{hippiusTestBucket, "vm//"}, {hippiusTestBucket, "../"}, {"UPPER", "vm/1/"}, {"a", "vm/1/"},
	} {
		if _, err := c.deletePrefix(context.Background(), tc.bucket, tc.prefix); err == nil {
			t.Errorf("deletePrefix(%q, %q) accepted", tc.bucket, tc.prefix)
		}
		if tc.prefix == "" {
			continue // prefixSize takes "" as the whole bucket
		}
		if _, _, err := c.prefixSize(context.Background(), tc.bucket, tc.prefix); err == nil {
			t.Errorf("prefixSize(%q, %q) accepted", tc.bucket, tc.prefix)
		}
	}
	if f.calls != 0 {
		t.Fatalf("bad input reached S3: %d calls", f.calls)
	}
}

func TestHippiusRevokeIsIdempotent(t *testing.T) {
	var (
		status int
		body   string
		calls  int
	)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost || r.URL.Path != "/api/objectstore/sub-tokens/"+hippiusTestTokenID+"/revoke/" {
			t.Errorf("got %s %s", r.Method, r.URL.Path)
		}
		if !hippiusSignedHeader(r.Header) {
			t.Errorf("revoke not signed")
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	defer api.Close()
	c := newHippiusTestClient(api.URL, "http://s3.invalid")
	for _, tc := range []struct {
		status int
		body   string
		ok     bool
	}{
		{200, `{"status":"revoked"}`, true},
		{200, `{"status":"revoked","gateway_scope":"pending"}`, true},
		{404, `{"detail":"Not found."}`, true}, // gone, or past the 30-day retention
		{409, `{"detail":"The token is revoked"}`, true},
		{403, `{"detail":"no"}`, false},
		{402, `{"error":"insufficient_balance","detail":"top up"}`, false},
	} {
		status, body = tc.status, tc.body
		err := c.revokeSubToken(context.Background(), hippiusTestTokenID)
		if (err == nil) != tc.ok {
			t.Errorf("status %d: err %v, want ok=%v", tc.status, err, tc.ok)
		}
	}
	before := calls
	if err := c.revokeSubToken(context.Background(), "../../master-tokens/x"); err == nil || calls != before {
		t.Fatalf("a non-UUID id was sent: err %v", err)
	}
}

func TestHippiusListSubTokens(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/objectstore/sub-tokens/" || r.URL.RawQuery != "status=active" {
			t.Errorf("got %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
		}
		if !hippiusSignedHeader(r.Header) {
			t.Errorf("list not signed")
		}
		io.WriteString(w, `[{"id":"a","name":"cvm-v1-100","access_key_id":"hip_a","status":"active","expires_at":"2026-12-04T00:00:00Z","buckets":[],"created_at":"x","last4":"1234"},`+
			`{"id":"b","name":"cvm-v2-100","status":"active","buckets":[],"created_at":"x","last4":"1"},`+
			`{"id":"c","name":"cvm-v1-200","status":"active","buckets":[],"created_at":"x","last4":"1"},`+
			`{"id":"d","name":"cvm-v10-300","status":"active","buckets":[],"created_at":"x","last4":"1"}]`)
	}))
	defer api.Close()
	c := newHippiusTestClient(api.URL, "http://s3.invalid")
	got, err := c.listSubTokens(context.Background(), "cvm-v1-")
	want := []hippiusSubToken{{ID: "a", Name: "cvm-v1-100", Status: "active", ExpiresAt: "2026-12-04T00:00:00Z"}, {ID: "c", Name: "cvm-v1-200", Status: "active"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("listSubTokens = %+v, %v", got, err)
	}
	for _, bad := range []string{"", "cvm-v1", "cvm v1-"} {
		if _, err := c.listSubTokens(context.Background(), bad); err == nil {
			t.Errorf("listSubTokens(%q) accepted", bad)
		}
	}
}

func TestHippiusBucketCreateAndExists(t *testing.T) {
	f, s3 := newFakeHippiusS3(t)
	var calls int
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var req map[string]string
		json.NewDecoder(r.Body).Decode(&req)
		if r.URL.Path != "/api/objectstore/buckets/" || len(req) != 2 || req["region"] != "auto" {
			t.Errorf("got %s %v", r.URL.Path, req)
		}
		f.mu.Lock()
		_, dup := f.buckets[req["name"]]
		f.mu.Unlock()
		if dup || req["name"] == "someone-elses" {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"detail":"Invalid or duplicate bucket name"}`)
			return
		}
		f.put(req["name"], ".keep", 0)
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"name":"x"}`)
	}))
	defer api.Close()
	f.inject = func(w http.ResponseWriter, r *http.Request, _ int) bool {
		if r.Method == http.MethodHead && r.URL.Path == "/someone-elses" {
			w.WriteHeader(http.StatusForbidden)
			return true
		}
		return false
	}
	c := newHippiusTestClient(api.URL, s3.URL)
	ctx := context.Background()

	if ok, err := c.bucketExists(ctx, "cathedral-vm-pool-2"); err != nil || ok {
		t.Fatalf("bucketExists before create: %v %v", ok, err)
	}
	if err := c.createBucket(ctx, "cathedral-vm-pool-2"); err != nil {
		t.Fatalf("createBucket: %v", err)
	}
	if ok, err := c.bucketExists(ctx, "cathedral-vm-pool-2"); err != nil || !ok {
		t.Fatalf("bucketExists after create: %v %v", ok, err)
	}
	if err := c.createBucket(ctx, "cathedral-vm-pool-2"); err != nil {
		t.Fatalf("createBucket again (ours): %v", err)
	}
	if err := c.createBucket(ctx, "someone-elses"); err == nil {
		t.Fatal("createBucket took someone else's bucket as done")
	}
	if _, err := c.bucketExists(ctx, "someone-elses"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("bucketExists on a 403: %v", err)
	}
	before := calls
	if err := c.createBucket(ctx, "Bad_Name"); err == nil || calls != before {
		t.Fatal("a bad bucket name was sent")
	}
}

func TestHippiusRetries(t *testing.T) {
	ctx := context.Background()

	t.Run("API 503 then 200 on a list", func(t *testing.T) {
		calls := 0
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			if calls <= 2 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusServiceUnavailable)
				io.WriteString(w, `{"code":"s3-gateway-unavailable","detail":"slow"}`)
				return
			}
			io.WriteString(w, `[]`)
		}))
		defer api.Close()
		c := newHippiusTestClient(api.URL, "http://s3.invalid")
		if _, err := c.listSubTokens(ctx, "cvm-"); err != nil || calls != 3 {
			t.Fatalf("err %v after %d calls, want success after 3", err, calls)
		}
	})

	t.Run("sub-token create 5xx not retried", func(t *testing.T) {
		// A 502 may come after Hippius minted the token: a second create
		// would leave the first one live and unrecorded.
		calls := 0
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusBadGateway)
			io.WriteString(w, `{"code":"s3-scope-sync-failed"}`)
		}))
		defer api.Close()
		c := newHippiusTestClient(api.URL, "http://s3.invalid")
		_, _, _, err := c.createSubToken(ctx, "n", hippiusTestBucket, "vm/1/", []string{"203.0.113.7"}, time.Now().Add(time.Hour))
		if err == nil || calls != 1 || !strings.Contains(err.Error(), "status 502 (s3-scope-sync-failed)") {
			t.Fatalf("err %v after %d calls, want status 502 after 1", err, calls)
		}
	})

	t.Run("API 403 is not retried", func(t *testing.T) {
		calls := 0
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusForbidden)
		}))
		defer api.Close()
		c := newHippiusTestClient(api.URL, "http://s3.invalid")
		if err := c.revokeSubToken(ctx, hippiusTestTokenID); err == nil || calls != 1 {
			t.Fatalf("err %v after %d calls, want an error after 1", err, calls)
		}
	})

	t.Run("S3 503 SlowDown then 200", func(t *testing.T) {
		f, s3 := newFakeHippiusS3(t)
		f.put(hippiusTestBucket, "vm/1/a", 5)
		f.inject = func(w http.ResponseWriter, r *http.Request, n int) bool {
			if n <= 2 {
				fakeS3Error(w, http.StatusServiceUnavailable, "SlowDown")
				return true
			}
			return false
		}
		c := newHippiusTestClient("http://api.invalid", s3.URL)
		if b, o, err := c.prefixSize(ctx, hippiusTestBucket, "vm/1/"); err != nil || b != 5 || o != 1 || f.calls != 3 {
			t.Fatalf("prefixSize = %d, %d, %v after %d calls", b, o, err, f.calls)
		}
	})

	t.Run("S3 403 is not retried", func(t *testing.T) {
		f, s3 := newFakeHippiusS3(t)
		f.inject = func(w http.ResponseWriter, r *http.Request, _ int) bool {
			fakeS3Error(w, http.StatusForbidden, "AccessDenied")
			return true
		}
		c := newHippiusTestClient("http://api.invalid", s3.URL)
		_, err := c.deletePrefix(ctx, hippiusTestBucket, "vm/1/")
		if err == nil || f.calls != 1 || !strings.Contains(err.Error(), "status 403 (AccessDenied)") {
			t.Fatalf("err %v after %d calls", err, f.calls)
		}
	})

	t.Run("S3 500 gives up after the last try", func(t *testing.T) {
		f, s3 := newFakeHippiusS3(t)
		f.inject = func(w http.ResponseWriter, r *http.Request, _ int) bool {
			fakeS3Error(w, http.StatusInternalServerError, "InternalError")
			return true
		}
		c := newHippiusTestClient("http://api.invalid", s3.URL)
		_, err := c.bucketExists(ctx, hippiusTestBucket)
		if err == nil || f.calls != hippiusMaxAttempts || !strings.Contains(err.Error(), "status 500") {
			t.Fatalf("err %v after %d calls, want %d", err, f.calls, hippiusMaxAttempts)
		}
	})

	t.Run("S3 501 is not retried", func(t *testing.T) {
		f, s3 := newFakeHippiusS3(t)
		f.inject = func(w http.ResponseWriter, r *http.Request, _ int) bool {
			fakeS3Error(w, http.StatusNotImplemented, "NotImplemented")
			return true
		}
		c := newHippiusTestClient("http://api.invalid", s3.URL)
		if _, _, err := c.prefixSize(ctx, hippiusTestBucket, "vm/1/"); err == nil || f.calls != 1 {
			t.Fatalf("err %v after %d calls, want an error after 1", err, f.calls)
		}
	})

	t.Run("no answer: S3 list retried", func(t *testing.T) {
		f, s3 := newFakeHippiusS3(t)
		f.put(hippiusTestBucket, "vm/1/a", 5)
		f.inject = func(w http.ResponseWriter, r *http.Request, n int) bool {
			if n == 1 {
				hippiusDropConn(t, w)
				return true
			}
			return false
		}
		c := newHippiusTestClient("http://api.invalid", s3.URL)
		if b, _, err := c.prefixSize(ctx, hippiusTestBucket, "vm/1/"); err != nil || b != 5 || f.calls < 2 {
			t.Fatalf("prefixSize = %d, %v after %d calls", b, err, f.calls)
		}
	})

	t.Run("no answer: sub-token create not retried", func(t *testing.T) {
		// Atomic: a dropped connection writes nothing, so no response orders
		// the handler's count before the test reads it.
		var calls atomic.Int32
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			hippiusDropConn(t, w)
		}))
		defer api.Close()
		c := newHippiusTestClient(api.URL, "http://s3.invalid")
		_, _, _, err := c.createSubToken(ctx, "n", hippiusTestBucket, "vm/1/", []string{"203.0.113.7"}, time.Now().Add(time.Hour))
		if err == nil || calls.Load() != 1 || !strings.Contains(err.Error(), "no answer") {
			t.Fatalf("err %v after %d calls, want no answer after 1", err, calls.Load())
		}
	})

	t.Run("402 is errHippiusBalance", func(t *testing.T) {
		api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusPaymentRequired)
			io.WriteString(w, `{"error":"insufficient_balance","detail":"spend gamma"}`)
		}))
		defer api.Close()
		c := newHippiusTestClient(api.URL, "http://s3.invalid")
		_, _, _, err := c.createSubToken(ctx, "n", hippiusTestBucket, "vm/1/", []string{"203.0.113.7"}, time.Now().Add(time.Hour))
		if !errors.Is(err, errHippiusBalance) || !strings.Contains(err.Error(), "status 402 (insufficient_balance)") {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("cancel during backoff", func(t *testing.T) {
		f, s3 := newFakeHippiusS3(t)
		f.inject = func(w http.ResponseWriter, r *http.Request, _ int) bool {
			fakeS3Error(w, http.StatusServiceUnavailable, "SlowDown")
			return true
		}
		c := newHippiusTestClient("http://api.invalid", s3.URL)
		c.backoffBase, c.backoffCap = time.Hour, time.Hour
		cctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := c.bucketExists(cctx, hippiusTestBucket); err == nil || time.Since(start) > 5*time.Second {
			t.Fatalf("err %v after %s", err, time.Since(start))
		}
	})

	t.Run("backoff", func(t *testing.T) {
		base, limit := hippiusBackoffBase, hippiusBackoffCap
		for _, tc := range []struct {
			attempt int
			ra      string
			want    time.Duration
		}{
			{1, "", time.Second}, {2, "", 4 * time.Second}, {3, "", limit}, {10, "", limit},
			{1, "2", 2 * time.Second}, {1, "60", limit}, {2, "junk", 4 * time.Second},
		} {
			if got := hippiusBackoff(base, limit, tc.attempt, tc.ra); got != tc.want {
				t.Errorf("hippiusBackoff(try %d, Retry-After %q) = %s, want %s", tc.attempt, tc.ra, got, tc.want)
			}
		}
	})
}

func TestHippiusCredentialFileModes(t *testing.T) {
	dir := t.TempDir()
	// Plain strings: json.Marshal of a hippiusCredential writes [redacted].
	raw, _ := json.Marshal(map[string]any{"version": 1, "token_id": hippiusTestMasterID, "s3_access_key_id": hippiusTestAKID,
		"s3_secret_key": " " + hippiusTestSecret + "\n", "expires_at": 1_900_000_000, "created": 1_800_000_000})
	if red, _ := json.Marshal(hippiusTestCred()); strings.Contains(string(red), hippiusTestSecret) {
		t.Fatal("a marshalled credential holds the secret")
	}
	write := func(name string, data []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // exact mode, whatever the umask
			t.Fatal(err)
		}
		return p
	}
	noSecret := func(err error) {
		t.Helper()
		for _, s := range []string{hippiusTestAKID, hippiusTestSecret} {
			if strings.Contains(err.Error(), s) {
				t.Fatalf("error quotes the credential file")
			}
		}
	}
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o666, 0o620} {
		p := write(fmt.Sprintf("cred-%o.json", mode), raw, mode)
		_, err := loadHippiusCredential(p)
		if err == nil || !strings.Contains(err.Error(), "mode 0600") {
			t.Errorf("mode %04o: err %v, want a refusal", mode, err)
			continue
		}
		noSecret(err)
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		cred, err := loadHippiusCredential(write(fmt.Sprintf("ok-%o.json", mode), raw, mode))
		if err != nil || cred != *hippiusTestCred() {
			t.Errorf("mode %04o: %v", mode, err)
		}
	}
	if _, err := loadHippiusCredential(dir); err == nil {
		t.Error("a directory was accepted")
	}
	// A broken file never comes back quoted in the error.
	broken := []byte(`{"version":1,"s3_access_key_id": "` + hippiusTestAKID + `", "s3_secret_key": "` + hippiusTestSecret + `" oops`)
	_, err := loadHippiusCredential(write("broken.json", broken, 0o600))
	if err == nil {
		t.Fatal("broken JSON accepted")
	}
	noSecret(err)
	for name, doc := range map[string]string{
		"partial":       `{"version":1,"token_id":"` + hippiusTestMasterID + `"}`,
		"no version":    `{"token_id":"` + hippiusTestMasterID + `","s3_access_key_id":"a","s3_secret_key":"b","expires_at":1}`,
		"old api_token": `{"version":1,"api_token":"x","token_id":"` + hippiusTestMasterID + `","s3_access_key_id":"a","s3_secret_key":"b","expires_at":1}`,
		"bad token id":  `{"version":1,"token_id":"x","s3_access_key_id":"a","s3_secret_key":"b","expires_at":1}`,
	} {
		if _, err := loadHippiusCredential(write(strings.ReplaceAll(name, " ", "-")+".json", []byte(doc), 0o600)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// The broker's own write: 0600, the secret in the file (it must be usable),
	// and the same credential back.
	p := filepath.Join(dir, hippiusMasterFile)
	if err := saveHippiusCredential(p, hippiusTestCred()); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("saved mode %04o", fi.Mode().Perm())
	}
	if cred, err := loadHippiusCredential(p); err != nil || cred != *hippiusTestCred() {
		t.Fatalf("round trip: %v", err)
	}

	if _, err := newHippiusClient("http://api.hippius.com", hippiusS3Base, hippiusRegion, hippiusTestHotkey, &fakeHippiusSigner{}); err == nil {
		t.Error("an http:// base was accepted")
	}
	c, err := newHippiusClient(hippiusAPIBase, hippiusS3Base+"/", hippiusRegion, hippiusTestHotkey, &fakeHippiusSigner{})
	if err != nil || c.s3Base != hippiusS3Base || c.masterKey() != nil || c.apiTimeout != hippiusAPITimeout || c.s3Timeout != hippiusS3Timeout {
		t.Fatalf("newHippiusClient: %v", err)
	}
	if _, err := c.bucketExists(context.Background(), hippiusTestBucket); !errors.Is(err, errHippiusNoMaster) {
		t.Fatalf("an S3 call without a master key: %v", err)
	}
}

// Every call against servers that echo our Authorization header, signature,
// nonce and secrets back in error bodies and error codes. Nothing of it may
// reach a log line, an error, or a printed client.
func TestHippiusNoSecretsInLogsOrErrors(t *testing.T) {
	var logBuf bytes.Buffer
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevOut); log.SetFlags(prevFlags) })

	const subSecret = "sub-secret-must-not-leak-9a8b7c6d"
	var (
		mu       sync.Mutex
		seenAuth []string
		perPath  = map[string]int{}
	)
	seen := func(r *http.Request) (string, int) {
		mu.Lock()
		defer mu.Unlock()
		a := r.Header.Get("Authorization")
		if a == "" {
			a = r.Header.Get("X-Bittensor-Signature")
		}
		seenAuth = append(seenAuth, a)
		perPath[r.Method+" "+r.URL.Path]++
		return a, perPath[r.Method+" "+r.URL.Path]
	}
	echoJSON := func(w http.ResponseWriter, status int, auth string) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"code":%q,"error":%q,"detail":%q}`, auth, auth, "you sent "+auth+" and "+hippiusTestSecret)
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, n := seen(r)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/objectstore/sub-tokens/" && n == 1:
			echoJSON(w, http.StatusServiceUnavailable, auth) // not retried: an error
		case r.Method == http.MethodPost && r.URL.Path == "/api/objectstore/sub-tokens/" && n == 2:
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"accessKeyId":"hip_sub","secret":%q,"id":%q}`, subSecret, hippiusTestTokenID)
		case strings.HasSuffix(r.URL.Path, "/revoke/"):
			echoJSON(w, http.StatusInternalServerError, auth)
		default:
			echoJSON(w, http.StatusBadRequest, auth)
		}
	}))
	defer api.Close()
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, n := seen(r)
		sig := auth[strings.LastIndex(auth, "=")+1:]
		status, code := http.StatusForbidden, "SignatureDoesNotMatch"
		if n == 1 {
			status, code = http.StatusServiceUnavailable, hippiusTestSecret[9:25] // a code made of the secret
		}
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		fmt.Fprintf(w, `<Error><Code>%s</Code><Message>%s</Message><AWSAccessKeyId>%s</AWSAccessKeyId><StringToSign>%s</StringToSign><SignatureProvided>%s</SignatureProvided><CanonicalRequest>%s</CanonicalRequest></Error>`,
			code, auth, hippiusTestAKID, auth, sig, hippiusTestSecret)
	}))
	defer s3.Close()

	c := newHippiusTestClient(api.URL, s3.URL)
	ctx := context.Background()
	var errs []error
	collect := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	ips := []string{"203.0.113.7"}
	exp := time.Now().Add(time.Hour)
	_, _, _, err := c.createSubToken(ctx, "n", hippiusTestBucket, "vm/1/", ips, exp) // 503
	collect(err)
	_, _, gotSecret, err := c.createSubToken(ctx, "n", hippiusTestBucket, "vm/1/", ips, exp) // 201
	if err != nil || gotSecret != subSecret {
		t.Fatalf("createSubToken: %v", err)
	}
	_, _, _, err = c.createSubToken(ctx, "n", hippiusTestBucket, "vm/1/", ips, exp) // 400
	collect(err)
	collect(c.revokeSubToken(ctx, hippiusTestTokenID))
	collect(c.createBucket(ctx, "cathedral-vm-pool-9"))
	_, err = c.bucketExists(ctx, hippiusTestBucket)
	collect(err)
	_, _, err = c.prefixSize(ctx, hippiusTestBucket, "vm/1/")
	collect(err)
	_, err = c.deletePrefix(ctx, hippiusTestBucket, "vm/1/")
	collect(err)
	_, err = c.listSubTokens(ctx, "cvm-")
	collect(err)
	_, err = c.mintMasterToken(ctx, "cathedral-broker-1", exp)
	collect(err)
	collect(c.revokeMasterToken(ctx, hippiusTestMasterID))
	_, err = c.gammaBalance(ctx)
	collect(err)

	// Positive controls: the calls failed, retries logged, and the servers
	// really did see (and echo) signed requests.
	if len(errs) != 11 {
		t.Fatalf("want 11 errors, got %d: %v", len(errs), errs)
	}
	if !strings.Contains(logBuf.String(), "retrying") {
		t.Fatalf("no retry was logged; the test proves nothing")
	}
	forbidden := []string{hippiusTestAKID, hippiusTestSecret, subSecret, hippiusTestSecret[9:25]}
	mu.Lock()
	for _, a := range seenAuth {
		if a == "" {
			continue
		}
		forbidden = append(forbidden, a)
		if i := strings.LastIndex(a, "Signature="); i >= 0 {
			forbidden = append(forbidden, a[i+len("Signature="):])
		}
	}
	mu.Unlock()
	for _, call := range c.signer.(*fakeHippiusSigner).signed() {
		forbidden = append(forbidden, call.sig, call.sig[2:])
	}
	if len(forbidden) < 20 {
		t.Fatalf("servers saw too few requests: %d", len(forbidden))
	}

	surfaces := map[string]string{"log": logBuf.String()}
	for i, e := range errs {
		surfaces[fmt.Sprintf("error %d", i)] = e.Error()
	}
	mk := c.masterKey()
	surfaces["printed client"] = fmt.Sprintf("%v %+v %#v %s %v %+v %#v", c, c, c, c, *c, *c, *c)
	surfaces["printed credential"] = fmt.Sprintf("%v %+v %#v %v", *mk, *mk, *mk, mk)
	surfaces["printed minted secret"] = fmt.Sprintf("%v %+v %#v %s %q %x %d", gotSecret, gotSecret, gotSecret, gotSecret, gotSecret, gotSecret, gotSecret)
	credJSON, _ := json.Marshal(mk)
	secretJSON, _ := json.Marshal(map[string]any{"s": gotSecret})
	surfaces["credential JSON"] = string(credJSON) + string(secretJSON)
	for where, text := range surfaces {
		for _, s := range forbidden {
			if strings.Contains(text, s) {
				t.Errorf("%s holds a secret (%d chars): %q", where, len(s), text)
			}
		}
	}
}

// Spec 10, hippius_test.go row: apiCall carries the signer's headers for
// exactly what is sent and no Authorization, and every try is signed afresh.
func TestHippiusAPICallsAreSignedEachTry(t *testing.T) {
	var lists atomic.Int32
	var gotTargets []string
	var mu sync.Mutex
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hippiusSignedHeader(r.Header) {
			t.Errorf("%s %s not signed, or carries Authorization", r.Method, r.URL)
		}
		mu.Lock()
		gotTargets = append(gotTargets, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("X-Bittensor-Nonce"))
		mu.Unlock()
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/objectstore/sub-tokens/") && lists.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/api/billing/gamma/balance" {
			fmt.Fprintf(w, `{"hotkey":%q,"credited_usd":"5","used_usd":"0.1","remaining_usd":"4.885366375"}`, hippiusTestHotkey)
			return
		}
		io.WriteString(w, `[]`)
	}))
	defer api.Close()
	c := newHippiusTestClient(api.URL, "https://s3.invalid")
	f := c.signer.(*fakeHippiusSigner)
	if _, err := c.listSubTokens(context.Background(), "cvm-"); err != nil {
		t.Fatal(err)
	}
	usd, err := c.gammaBalance(context.Background())
	if err != nil || usd != 4.885366375 {
		t.Fatalf("balance %v %v", usd, err)
	}
	calls := f.signed()
	if len(calls) != 3 {
		t.Fatalf("signed %d times, want 3 (two tries of the list, one balance)", len(calls))
	}
	empty := sha256.Sum256(nil)
	for i, want := range []string{"/api/objectstore/sub-tokens/?status=active", "/api/objectstore/sub-tokens/?status=active", "/api/billing/gamma/balance?hotkey=" + hippiusTestHotkey} {
		if calls[i].method != http.MethodGet || calls[i].target != want || calls[i].bodySHA != hex.EncodeToString(empty[:]) {
			t.Errorf("sign %d: %+v, want GET %s with the empty body's hash", i, calls[i], want)
		}
	}
	if calls[0].nonce == calls[1].nonce || calls[0].sig == calls[1].sig {
		t.Error("the retry reused the first signature")
	}
	mu.Lock()
	defer mu.Unlock()
	for i, got := range gotTargets {
		if want := calls[i].method + " " + calls[i].target + " " + calls[i].nonce; got != want {
			t.Errorf("request %d on the wire %q, signed %q", i, got, want)
		}
	}
}

// A signer refusal, outage or cap is a typed error and nothing is sent.
func TestHippiusSignerRefusalSendsNothing(t *testing.T) {
	var hits atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer api.Close()
	for _, signErr := range []error{errHippiusSignerCap, errHippiusSignerDown, fmt.Errorf("%w (target_refused)", errHippiusSignerRefused)} {
		c := newHippiusTestClient(api.URL, "https://s3.invalid")
		c.signer.(*fakeHippiusSigner).err = signErr
		_, _, _, err := c.createSubToken(context.Background(), "cvm-vm-0123456789ab-1", hippiusTestBucket, "vm/vm-0123456789ab/", []string{"192.0.2.10"}, time.Now().Add(time.Hour))
		if !errors.Is(err, signErr) || !errors.Is(err, errHippiusSigner) {
			t.Errorf("create with signer %v: %v", signErr, err)
		}
		if err := c.revokeSubToken(context.Background(), hippiusTestTokenID); !errors.Is(err, signErr) {
			t.Errorf("revoke (idempotent, retried on 5xx) with signer %v: %v", signErr, err)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d requests reached Hippius without a signature", n)
	}
}

// Both answers step 0 saw for a dead key are errHippiusKeyDead; other 403s
// are not.
func TestHippiusDeadKeyAnswers(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
		dead   bool
	}{{403, "InvalidAccessKeyId", true}, {400, "ExpiredToken", true}, {403, "AccessDenied", false}, {400, "InvalidArgument", false}} {
		s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fakeS3Error(w, tc.status, tc.code) }))
		c := newHippiusTestClient("https://api.invalid", s3.URL)
		_, _, err := c.prefixSize(context.Background(), hippiusTestBucket, "vm/1/")
		s3.Close()
		if err == nil || errors.Is(err, errHippiusKeyDead) != tc.dead {
			t.Errorf("%d %s: %v, dead want %v", tc.status, tc.code, err, tc.dead)
		}
	}
}

// Master key mint and revoke: request shapes, no retry of a mint, revoke
// idempotent.
func TestHippiusMasterTokenCalls(t *testing.T) {
	var mints atomic.Int32
	var body map[string]any
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hippiusSignedHeader(r.Header) {
			t.Errorf("not signed")
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/objectstore/master-tokens/":
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			if mints.Add(1) == 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"id":%q,"accessKeyId":"hip_master2","secret":"master-secret-2","name":"x","status":"active","createdAt":"x","expiresAt":"x"}`, hippiusTestMasterID)
		case r.Method == http.MethodPost && r.URL.Path == "/api/objectstore/master-tokens/"+hippiusTestMasterID+"/revoke/":
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
		}
	}))
	defer api.Close()
	c := newHippiusTestClient(api.URL, "https://s3.invalid")
	exp := time.Unix(1_900_000_000, 0)
	if _, err := c.mintMasterToken(context.Background(), "cathedral-broker-1", exp); err == nil || mints.Load() != 1 {
		t.Fatalf("a 502 mint was retried or passed: %v, %d calls", err, mints.Load())
	}
	nc, err := c.mintMasterToken(context.Background(), "cathedral-broker-2", exp)
	if err != nil || nc.TokenID != hippiusTestMasterID || string(nc.S3AccessKeyID) != "hip_master2" || nc.ExpiresAt != exp.Unix() {
		t.Fatalf("mint: %+v %v", nc, err)
	}
	if body["name"] != "cathedral-broker-2" || body["expires_at"] != "2030-03-17T17:46:40Z" {
		t.Fatalf("mint body %v", body)
	}
	if err := c.revokeMasterToken(context.Background(), hippiusTestMasterID); err != nil {
		t.Fatalf("revoke of an unknown master key is done: %v", err)
	}
}

// The unix socket client checks what the signer answers.
func TestHippiusUnixSignerClient(t *testing.T) {
	dir, err := os.MkdirTemp("", "hs")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	var answer atomic.Value
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var lastReq atomic.Value
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(conn).ReadBytes('\n')
			lastReq.Store(string(line))
			io.WriteString(conn, answer.Load().(string)+"\n")
			conn.Close()
		}
	}()
	u := unixHippiusSigner{path: sock, hotkey: hippiusTestHotkey}
	sig := "0x" + strings.Repeat("ab", 64)
	good := fmt.Sprintf(`{"ok":true,"headers":{"X-Bittensor-Version":"1","X-Bittensor-Hotkey":%q,"X-Bittensor-Receiver":%q,"X-Bittensor-Nonce":"1764672000000000001","X-Bittensor-Signature":%q}}`, hippiusTestHotkey, hippiusReceiver, sig)
	answer.Store(good)
	h, err := u.sign(context.Background(), "POST", "/api/objectstore/sub-tokens/", strings.Repeat("0", 64))
	if err != nil || h.Get("X-Bittensor-Signature") != sig {
		t.Fatalf("sign: %v", err)
	}
	if got := lastReq.Load().(string); got != `{"body_sha256":"`+strings.Repeat("0", 64)+`","method":"POST","op":"sign","target":"/api/objectstore/sub-tokens/"}`+"\n" {
		t.Fatalf("request line %q", got)
	}
	for name, ans := range map[string]string{
		"other hotkey":   strings.Replace(good, hippiusTestHotkey, "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty", 1),
		"other receiver": strings.Replace(good, hippiusReceiver, "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty", 1),
		"short sig":      strings.Replace(good, sig, "0xabcd", 1),
		"refused":        `{"ok":false,"error":"target_refused"}`,
		"garbage":        `not json`,
	} {
		answer.Store(ans)
		if _, err := u.sign(context.Background(), "POST", "/api/objectstore/sub-tokens/", strings.Repeat("0", 64)); !errors.Is(err, errHippiusSignerRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	answer.Store(`{"ok":false,"error":"cap_reached"}`)
	if _, err := u.sign(context.Background(), "GET", "/api/objectstore/sub-tokens/", strings.Repeat("0", 64)); !errors.Is(err, errHippiusSignerCap) {
		t.Errorf("cap: %v", err)
	}
	answer.Store(fmt.Sprintf(`{"ok":true,"hotkey":%q,"receiver":%q,"day":"2027-01-15","paid_calls_today":400,"cap":500}`, hippiusTestHotkey, hippiusReceiver))
	if st, err := u.status(context.Background()); err != nil || st.PaidCallsToday != 400 || st.Cap != 500 {
		t.Fatalf("status %+v %v", st, err)
	}
	// cap_state: warn and reached reach onCap with the counts, ok does not,
	// and a cap refusal reaches it as "refused".
	var capNotes []string
	u.onCap = func(state string, paid, limit int) {
		capNotes = append(capNotes, fmt.Sprintf("%s %d/%d", state, paid, limit))
	}
	for _, cs := range []string{"ok", "warn", "reached"} {
		answer.Store(strings.TrimSuffix(good, "}") + fmt.Sprintf(`,"cap_state":%q,"paid_calls_today":400,"cap":500}`, cs))
		if _, err := u.sign(context.Background(), "POST", "/api/objectstore/sub-tokens/", strings.Repeat("0", 64)); err != nil {
			t.Fatalf("sign with cap_state %s: %v", cs, err)
		}
	}
	answer.Store(`{"ok":false,"error":"cap_reached"}`)
	if _, err := u.sign(context.Background(), "POST", "/api/objectstore/sub-tokens/", strings.Repeat("0", 64)); !errors.Is(err, errHippiusSignerCap) {
		t.Fatalf("cap: %v", err)
	}
	if strings.Join(capNotes, ",") != "warn 400/500,reached 400/500,refused 0/0" {
		t.Fatalf("cap notes %q", capNotes)
	}
	gone := unixHippiusSigner{path: filepath.Join(dir, "none"), hotkey: hippiusTestHotkey}
	if _, err := gone.status(context.Background()); !errors.Is(err, errHippiusSignerDown) {
		t.Fatalf("no socket: %v", err)
	}
}
