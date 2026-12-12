package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Strict admission (strict_admission.go). Every rule has a case that passes
// and a case that breaks it and must be refused (the positive control).

func TestStrictModeConfigValues(t *testing.T) {
	for raw, want := range map[string]string{`false`: strictOff, `true`: strictEnforce, `"off"`: strictOff,
		`"warn"`: strictWarn, `"enforce"`: strictEnforce, `""`: strictOff} {
		var m strictMode
		if err := json.Unmarshal([]byte(raw), &m); err != nil || m.mode() != want {
			t.Fatalf("%s: got %q %v, want %q", raw, m.mode(), err, want)
		}
	}
	for _, raw := range []string{`"on"`, `"WARN"`, `1`, `{}`} {
		var m strictMode
		if err := json.Unmarshal([]byte(raw), &m); err == nil {
			t.Fatalf("%s loaded as %q", raw, m)
		}
	}
	var c config
	if c.StrictSignedMeasurements.mode() != strictOff {
		t.Fatal("the default is not off")
	}
	// A config file without the field parses to off, and every rule stays off.
	if err := json.Unmarshal([]byte(`{"strict_signed_measurements": "warn"}`), &c); err != nil || strictSettingsOf(c).mode != strictWarn {
		t.Fatalf("config field: %v %+v", err, c)
	}
	if strictSettingsOf(config{}).maxAge != 24*time.Hour {
		t.Fatal("default max age is not 24 h")
	}
}

func TestStrictMinTCBConfigValidation(t *testing.T) {
	good := map[string]map[string]int{
		"genoa": {"bl": 9, "tee": 0, "snp": 27, "ucode": 88},
		"turin": {"fmc": 1, "bl": 3, "tee": 3, "snp": 8, "ucode": 118},
	}
	if err := validateStrictConfig(config{MinTCB: good}); err != nil {
		t.Fatal(err)
	}
	for name, floors := range map[string]map[string]map[string]int{
		"unknown generation": {"milan": {"bl": 1, "tee": 1, "snp": 1, "ucode": 1}},
		"missing component":  {"turin": {"bl": 1, "tee": 1, "snp": 1, "ucode": 1}}, // no fmc
		"foreign component":  {"genoa": {"fmc": 1, "bl": 1, "tee": 1, "snp": 1, "ucode": 1}},
		"over 255":           {"genoa": {"bl": 256, "tee": 1, "snp": 1, "ucode": 1}},
		"negative":           {"genoa": {"bl": -1, "tee": 1, "snp": 1, "ucode": 1}},
	} {
		if err := validateStrictConfig(config{MinTCB: floors}); err == nil {
			t.Fatalf("%s: loaded", name)
		}
	}
	if err := validateStrictConfig(config{SignedMeasurementsMaxAgeSeconds: -1}); err == nil {
		t.Fatal("negative max age loaded")
	}
}

// strictReport is a version 3 VMPL 0 report with the given CPUID and every
// TCB byte set to tcb.
func strictReport(family, model byte, tcb byte) []byte {
	r := make([]byte, snpReportMinLen)
	binary.LittleEndian.PutUint32(r[0:4], 3)
	binary.LittleEndian.PutUint64(r[0x08:0x10], 0x30000)
	r[snpReportCPUIDFamily], r[snpReportCPUIDModel] = family, model
	for _, f := range tcbFields {
		for i := 0; i < 8; i++ {
			r[f.offset+i] = tcb
		}
	}
	return r
}

func TestStrictReportVersionVMPLAndMigrationAgent(t *testing.T) {
	ok := strictReport(0x19, 0x11, 0x10)
	if err := strictReportProblem(ok, nil, nil); err != nil {
		t.Fatalf("good report refused: %v", err)
	}
	cases := map[string]func(r []byte){
		"version 2":      func(r []byte) { binary.LittleEndian.PutUint32(r[0:4], 2) },
		"VMPL 1":         func(r []byte) { binary.LittleEndian.PutUint32(r[0x30:0x34], 1) },
		"VMPL 3":         func(r []byte) { binary.LittleEndian.PutUint32(r[0x30:0x34], 3) },
		"MIGRATE_MA":     func(r []byte) { binary.LittleEndian.PutUint64(r[0x08:0x10], 0x30000|1<<18) },
		"short report":   nil,
		"version 2 + VM": func(r []byte) { binary.LittleEndian.PutUint32(r[0:4], 2); r[0x30] = 1 },
	}
	for name, breakIt := range cases {
		r := append([]byte(nil), ok...)
		if breakIt == nil {
			r = r[:100]
		} else {
			breakIt(r)
		}
		if err := strictReportProblem(r, nil, nil); err == nil {
			t.Fatalf("%s passed", name)
		}
	}
}

func TestStrictTCBFloorGenoaAndTurinEveryComponent(t *testing.T) {
	floors := map[string]map[string]int{
		"genoa": {"bl": 9, "tee": 9, "snp": 9, "ucode": 9},
		"turin": {"fmc": 9, "bl": 9, "tee": 9, "snp": 9, "ucode": 9},
	}
	for _, gen := range []struct {
		name          string
		family, model byte
		product       string
	}{{"genoa", 0x19, 0x11, "Genoa"}, {"turin", 0x1A, 0x02, "Turin"}} {
		r := strictReport(gen.family, gen.model, 9)
		amd := map[string]any{"product": gen.product}
		if err := strictReportProblem(r, amd, floors); err != nil {
			t.Fatalf("%s at the floor refused: %v", gen.name, err)
		}
		for _, f := range tcbFields {
			for comp, idx := range tcbComponents[gen.name] {
				r[f.offset+idx] = 8
				err := strictReportProblem(r, amd, floors)
				if err == nil || !strings.Contains(err.Error(), f.name+" TCB "+comp) {
					t.Fatalf("%s %s TCB %s below the floor: %v", gen.name, f.name, comp, err)
				}
				r[f.offset+idx] = 9
			}
		}
		// A byte outside the generation's components does not count.
		r[0x38+5] = 0
		if err := strictReportProblem(r, amd, floors); err != nil {
			t.Fatalf("%s: reserved byte counted: %v", gen.name, err)
		}
		// The verifier's product must agree with the report's CPUID.
		if err := strictReportProblem(r, map[string]any{"product": "Milan"}, floors); err == nil {
			t.Fatalf("%s with a Milan verifier verdict passed", gen.name)
		}
	}
	// A generation the floor does not name is refused, never skipped.
	if err := strictReportProblem(strictReport(0x19, 0x01, 0xff), nil, floors); err == nil {
		t.Fatal("Milan passed a Genoa and Turin floor")
	}
	onlyGenoa := map[string]map[string]int{"genoa": floors["genoa"]}
	if err := strictReportProblem(strictReport(0x1A, 0x02, 0xff), nil, onlyGenoa); err == nil {
		t.Fatal("Turin passed a Genoa-only floor")
	}
	if err := strictReportProblem(strictReport(0x1A, 0x02, 0), nil, nil); err != nil {
		t.Fatalf("no floor set, but the floor was applied: %v", err)
	}
}

// The real reports in the repository (Genoa nc-sealed, Turin chi-ur-2) pass a
// floor at their own values and fail one above it.
func TestStrictTCBFloorOnRealReports(t *testing.T) {
	for _, fx := range []struct {
		path, gen string
	}{
		{"../cmd/cathedral-snp-verifier/snpverify/testdata/attestation-library.json", "genoa"},
		{"../cmd/cathedral-snp-verifier/snpverify/testdata/amd-turin/attestation-chi-ur-2.json", "turin"},
	} {
		raw, err := os.ReadFile(fx.path)
		if err != nil {
			t.Fatal(err)
		}
		var a struct {
			Report string `json:"report_b64"`
		}
		if err := json.Unmarshal(raw, &a); err != nil {
			t.Fatal(err)
		}
		r, _ := base64.StdEncoding.DecodeString(a.Report)
		floor := map[string]int{}
		for comp, idx := range tcbComponents[fx.gen] {
			low := 255
			for _, f := range tcbFields {
				low = min(low, int(r[f.offset+idx]))
			}
			floor[comp] = low
		}
		floors := map[string]map[string]int{fx.gen: floor}
		if err := strictReportProblem(r, nil, floors); err != nil {
			t.Fatalf("%s at its own floor %v: %v", fx.path, floor, err)
		}
		floor["ucode"]++
		if err := strictReportProblem(r, nil, floors); err == nil || !strings.Contains(err.Error(), "ucode") {
			t.Fatalf("%s above its microcode passed: %v", fx.path, err)
		}
	}
}

// ------------------------------------------------------------ signed list

type strictListRig struct {
	t    *testing.T
	priv ed25519.PrivateKey
	pins map[string]signedMeasurementPin
}

func newStrictListRig(t *testing.T) *strictListRig {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &strictListRig{t: t, priv: priv, pins: map[string]signedMeasurementPin{"k1": {
		PublicKeyHex: hex.EncodeToString(pub), NotBefore: "2020-01-01T00:00:00Z", NotAfter: "2099-01-01T00:00:00Z"}}}
}

// list is a signed release generated at gen, valid gen..gen+24h, listing
// hotels: id -> {chip, measurement...}.
func (rg *strictListRig) list(release int, gen time.Time, hotels map[string][]string) []byte {
	hs := map[string]any{}
	for id, v := range hotels {
		ms := []any{}
		for _, m := range v[1:] {
			ms = append(ms, m)
		}
		hs[id] = map[string]any{"chip_id": v[0], "measurements": ms}
	}
	return signSealedHotelsDoc(rg.t, rg.priv, map[string]any{
		"schema": signedMeasurementsSchema, "release": json.Number(strconv.Itoa(release)), "key_id": "k1",
		"generated_at": gen.UTC().Format(time.RFC3339), "valid_from": gen.UTC().Format(time.RFC3339),
		"valid_until": gen.Add(24 * time.Hour).UTC().Format(time.RFC3339), "hotels": hs})
}

var (
	chipA = strings.Repeat("aa", 64)
	chipB = strings.Repeat("bb", 64)
	measA = strings.Repeat("11", 48)
	measB = strings.Repeat("22", 48)
)

func TestStrictSignedListHotelMeasurementAndChip(t *testing.T) {
	rg := newStrictListRig(t)
	gen := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	now := gen.Add(time.Hour)
	raw := rg.list(5, gen, map[string][]string{"h1": {chipA, measA}, "h2": {chipB, measB}})
	c := &strictSignedCache{}
	if err := c.check("h1", measA, chipA, 24*time.Hour, now); err == nil {
		t.Fatal("a list never loaded passed")
	}
	if err := c.loadStrict(raw, "u", rg.pins, 24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if err := c.check("h1", measA, chipA, 24*time.Hour, now); err != nil {
		t.Fatalf("listed hotel refused: %v", err)
	}
	for name, a := range map[string][3]string{
		"hotel not in list (no cross-hotel fallback)": {"h3", measA, chipA},
		"another hotel's measurement":                 {"h1", measB, chipA},
		"another hotel's chip":                        {"h1", measA, chipB},
	} {
		if err := c.check(a[0], a[1], a[2], 24*time.Hour, now); err == nil {
			t.Fatalf("%s passed", name)
		}
	}
	// Wave 3A (SEC-07): the older path has no cross-hotel fallback either.
	old := &signedMeasurementsCache{}
	if err := old.load(raw, "u"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := old.allow("h3", measA); ok {
		t.Fatal("default path must not take another hotel's measurement")
	}
}

func TestStrictSignedListWindowAgeAndStaleCache(t *testing.T) {
	rg := newStrictListRig(t)
	gen := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	raw := rg.list(5, gen, map[string][]string{"h1": {chipA, measA}})
	day := 24 * time.Hour
	if err := (&strictSignedCache{}).loadStrict(raw, "u", rg.pins, day, gen.Add(-time.Hour)); err == nil {
		t.Fatal("a list before valid_from loaded")
	}
	if err := (&strictSignedCache{}).loadStrict(raw, "u", rg.pins, day, gen.Add(25*time.Hour)); err == nil {
		t.Fatal("an expired list loaded")
	}
	if err := (&strictSignedCache{}).loadStrict(raw, "u", rg.pins, 6*time.Hour, gen.Add(7*time.Hour)); err == nil {
		t.Fatal("a list over the max age loaded")
	}
	c := &strictSignedCache{}
	if err := c.loadStrict(raw, "u", rg.pins, day, gen.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// The cache is checked against its own window at every check: when the
	// refresh fails, the hotel is refused once the list runs out, with why.
	c.lastErr = "GET answered 503"
	if err := c.check("h1", measA, chipA, day, gen.Add(23*time.Hour)); err != nil {
		t.Fatalf("a cached list inside its window refused: %v", err)
	}
	err := c.check("h1", measA, chipA, day, gen.Add(25*time.Hour))
	if err == nil || !strings.Contains(err.Error(), "expired") || !strings.Contains(err.Error(), "503") {
		t.Fatalf("a stale cache passed or hid the fetch error: %v", err)
	}
	if err := c.check("h1", measA, chipA, 6*time.Hour, gen.Add(7*time.Hour)); err == nil {
		t.Fatal("a cached list over the max age passed")
	}
	// Missing window fields refuse the list.
	bare := signSealedHotelsDoc(t, rg.priv, map[string]any{"schema": signedMeasurementsSchema, "release": json.Number("6"),
		"key_id": "k1", "hotels": map[string]any{"h1": map[string]any{"chip_id": chipA, "measurements": []any{measA}}}})
	if err := (&strictSignedCache{}).loadStrict(bare, "u", rg.pins, day, gen); err == nil {
		t.Fatal("a list without generated_at / valid_from / valid_until loaded")
	}
	// A bad signature never loads.
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	doc["release"] = json.Number("99")
	bad, _ := marshalCanonical(doc)
	if err := (&strictSignedCache{}).loadStrict(bad, "u", rg.pins, day, gen.Add(time.Hour)); err == nil {
		t.Fatal("a tampered list loaded")
	}
}

func TestStrictSignedListRollbackAndEquivocation(t *testing.T) {
	rg := newStrictListRig(t)
	gen := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	now := gen.Add(2 * time.Hour)
	c := &strictSignedCache{}
	r7 := rg.list(7, gen, map[string][]string{"h1": {chipA, measA}})
	if err := c.loadStrict(r7, "u", rg.pins, 24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if err := c.loadStrict(r7, "u", rg.pins, 24*time.Hour, now); err != nil {
		t.Fatalf("the same release again refused: %v", err)
	}
	r6 := rg.list(6, gen.Add(time.Hour), map[string][]string{"h1": {chipA, measA, measB}})
	if err := c.loadStrict(r6, "u", rg.pins, 24*time.Hour, now); err == nil || !strings.Contains(err.Error(), "rollback") {
		t.Fatalf("rollback loaded: %v", err)
	}
	r7b := rg.list(7, gen.Add(time.Hour), map[string][]string{"h1": {chipA, measA, measB}})
	if err := c.loadStrict(r7b, "u", rg.pins, 24*time.Hour, now); err == nil || !strings.Contains(err.Error(), "equivocation") {
		t.Fatalf("equivocation loaded: %v", err)
	}
	if err := c.check("h1", measB, chipA, 24*time.Hour, now); err == nil {
		t.Fatal("a refused release changed the cache")
	}
	r8 := rg.list(8, gen.Add(time.Hour), map[string][]string{"h1": {chipA, measA, measB}})
	if err := c.loadStrict(r8, "u", rg.pins, 24*time.Hour, now); err != nil {
		t.Fatalf("a newer release refused: %v", err)
	}
	if err := c.check("h1", measB, chipA, 24*time.Hour, now); err != nil {
		t.Fatalf("the newer release not used: %v", err)
	}
}

// ------------------------------------------------------------ broker

// strictChain is newChain with a gated operator hotel "s1" joined, the signed
// list served from a file, and the list's key pinned.
func strictChain(t *testing.T) (*testChain, *strictListRig, string, string) {
	t.Helper()
	strictSigned = &strictSignedCache{}
	t.Cleanup(func() { strictSigned = &strictSignedCache{} })
	tc := newChainState(t, t.TempDir())
	rg := newStrictListRig(t)
	listPath := filepath.Join(t.TempDir(), "list.json")
	tc.b.cfg.SignedMeasurementsURL = listPath
	tc.b.cfg.SignedMeasurementsPins = rg.pins
	att := snpAttestation(t, attestOpts{chip: chipOf("s1")})
	var a struct {
		Report string `json:"report_b64"`
	}
	_ = json.Unmarshal(att, &a)
	r, _ := base64.StdEncoding.DecodeString(a.Report)
	return tc, rg, listPath, hex.EncodeToString(r[0x1A0:0x1E0])
}

func writeList(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	strictSigned.mu.Lock()
	strictSigned.lastTry = time.Time{} // refresh at the next check
	strictSigned.mu.Unlock()
}

func setStrict(tc *testChain, mode string) {
	s := strictSettingsOf(tc.b.cfg)
	s.mode = mode
	tc.b.strictCfg.Store(s)
}

// checkNow runs the attestation step for id and returns whether it is
// admitted and its admission document.
func checkNow(t *testing.T, tc *testChain, id string) (bool, map[string]any) {
	t.Helper()
	h := tc.b.hotelByID(id)
	tc.b.mu.Lock()
	h.adm.checkedAt = time.Time{}
	tc.b.mu.Unlock()
	tc.b.syncAdmission(context.Background(), h, true)
	tc.b.mu.Lock()
	ok := tc.b.admitted(h, time.Now())
	tc.b.mu.Unlock()
	return ok, admissionOf(t, tc, id)
}

func TestStrictAdmissionOffWarnEnforce(t *testing.T) {
	tc, rg, listPath, chip := strictChain(t)
	meas := strings.Repeat("ab", 48)
	now := time.Now().Add(-time.Minute)
	// The list does not name s1: today's admission takes it anyway.
	writeList(t, listPath, rg.list(3, now, map[string][]string{"other": {chip, meas}}))
	joinOperatorSealed(t, tc, "s1", 2)
	ok, doc := checkNow(t, tc, "s1")
	if !ok || doc["strict"] != nil {
		t.Fatalf("off: admitted %v, doc %v", ok, doc)
	}

	// warn: still admitted, and the document says what enforce would refuse.
	setStrict(tc, strictWarn)
	ok, doc = checkNow(t, tc, "s1")
	sd, _ := doc["strict"].(map[string]any)
	if !ok || sd["mode"] != strictWarn || !strings.Contains(sd["would_refuse"].(string), "s1 is not in signed list") {
		t.Fatalf("warn: admitted %v, strict %v", ok, sd)
	}

	// enforce: refused for the same reason.
	setStrict(tc, strictEnforce)
	ok, doc = checkNow(t, tc, "s1")
	if ok || !strings.Contains(doc["reason"].(string), "s1 is not in signed list") {
		t.Fatalf("enforce: admitted %v, doc %v", ok, doc)
	}

	// A list that names s1 with its chip and measurement: admitted again.
	writeList(t, listPath, rg.list(4, now, map[string][]string{"s1": {chip, meas}}))
	ok, doc = checkNow(t, tc, "s1")
	sd, _ = doc["strict"].(map[string]any)
	if !ok || sd["would_refuse"] != nil {
		t.Fatalf("enforce with s1 listed: admitted %v, doc %v", ok, doc)
	}

	// The wrong chip for s1: refused.
	writeList(t, listPath, rg.list(5, now, map[string][]string{"s1": {chipB, meas}}))
	if ok, doc = checkNow(t, tc, "s1"); ok || !strings.Contains(doc["reason"].(string), "chip") {
		t.Fatalf("enforce with another chip: admitted %v, doc %v", ok, doc)
	}

	// A rolled-back list (release 2) does not load; the cached release 5 stands.
	writeList(t, listPath, rg.list(2, now, map[string][]string{"s1": {chip, meas}}))
	if ok, doc = checkNow(t, tc, "s1"); ok || !strings.Contains(doc["reason"].(string), "chip") {
		t.Fatalf("enforce after a rollback: admitted %v, doc %v", ok, doc)
	}

	// A list that cannot be fetched: the cached release is still in its
	// window, so it still decides; nothing falls back to the local pins.
	writeList(t, listPath, rg.list(6, now, map[string][]string{"s1": {chip, meas}}))
	if ok, _ = checkNow(t, tc, "s1"); !ok {
		t.Fatal("release 6 not admitted")
	}
	_ = os.Remove(listPath)
	strictSigned.mu.Lock()
	strictSigned.lastTry = time.Time{}
	strictSigned.mu.Unlock()
	if ok, _ = checkNow(t, tc, "s1"); !ok {
		t.Fatal("a cached release inside its window was dropped on a fetch failure")
	}

	// Off again: today's behaviour, no strict document.
	setStrict(tc, strictOff)
	if ok, doc = checkNow(t, tc, "s1"); !ok || doc["strict"] != nil {
		t.Fatalf("off again: admitted %v, doc %v", ok, doc)
	}
}

func TestStrictAdmissionReportRulesWithoutList(t *testing.T) {
	strictSigned = &strictSignedCache{}
	tc := newChainState(t, t.TempDir())
	joinOperatorSealed(t, tc, "s1", 2)
	h := tc.b.hotelByID("s1")
	// The fake report has CPUID 0/0: a floor refuses it in enforce mode ...
	s := strictSettingsOf(tc.b.cfg)
	s.mode, s.minTCB = strictEnforce, map[string]map[string]int{"genoa": {"bl": 0, "tee": 0, "snp": 0, "ucode": 0}}
	tc.b.strictCfg.Store(s)
	ok, doc := checkNow(t, tc, "s1")
	if ok || !strings.Contains(doc["reason"].(string), "not a generation min_tcb names") {
		t.Fatalf("enforce floor: admitted %v, doc %v", ok, doc)
	}
	// ... and the enforce floor runs the AMD chain on every check.
	before := len(amdCalls(tc.amdDir))
	checkNow(t, tc, "s1")
	if len(amdCalls(tc.amdDir)) == before {
		t.Fatal("enforce floor did not re-run the AMD chain")
	}
	// warn: admitted, logged, no extra verifier run for a known binding.
	s2 := *s
	s2.mode = strictWarn
	tc.b.strictCfg.Store(&s2)
	if ok, _ = checkNow(t, tc, "s1"); !ok {
		t.Fatalf("warn floor refused: %s", h.adm.reason)
	}
	before = len(amdCalls(tc.amdDir))
	ok, doc = checkNow(t, tc, "s1")
	sd, _ := doc["strict"].(map[string]any)
	if !ok || len(amdCalls(tc.amdDir)) != before || !strings.Contains(sd["would_refuse"].(string), "min_tcb") {
		t.Fatalf("warn floor: admitted %v, verifier runs %d -> %d, strict %v", ok, before, len(amdCalls(tc.amdDir)), sd)
	}
	// No floor, no list: a good report passes enforce.
	tc.b.strictCfg.Store(&strictSettings{mode: strictEnforce, maxAge: 24 * time.Hour})
	if ok, doc = checkNow(t, tc, "s1"); !ok {
		t.Fatalf("enforce without floor or list refused a good report: %v", doc)
	}
}

func TestStrictSettingsChangeWithAReload(t *testing.T) {
	c := reloadBase(t, t.TempDir())
	rg := newReloadRig(t, c)
	if rg.b.strict().mode != strictOff {
		t.Fatal("default not off")
	}
	c.StrictSignedMeasurements = strictWarn
	c.MinTCB = map[string]map[string]int{"turin": {"fmc": 1, "bl": 1, "tee": 1, "snp": 1, "ucode": 1}}
	c.SignedMeasurementsMaxAgeSeconds = 3600
	code, doc := rg.reload(c, "operator-key")
	if code != 200 || doc["strict_changed"] != true {
		t.Fatalf("reload %d %v", code, doc)
	}
	st := rg.b.strict()
	if st.mode != strictWarn || st.maxAge != time.Hour || st.minTCB["turin"]["fmc"] != 1 {
		t.Fatalf("after reload: %+v", st)
	}
	c.StrictSignedMeasurements = strictEnforce
	if code, doc = rg.reload(c, "operator-key"); code != 200 || rg.b.strict().mode != strictEnforce {
		t.Fatalf("reload to enforce %d %v", code, doc)
	}
	if code, doc = rg.reload(c, "operator-key"); code != 200 || doc["strict_changed"] == true {
		t.Fatalf("no-change reload %d %v", code, doc)
	}
	c.StrictSignedMeasurements = "bogus"
	raw, _ := json.Marshal(c)
	_ = os.WriteFile(rg.path, raw, 0o600)
	if code, _ = rg.post(sha(string(raw)), "operator-key"); code != 400 || rg.b.strict().mode != strictEnforce {
		t.Fatalf("a bad mode reloaded: %d, mode %s", code, rg.b.strict().mode)
	}
}

// ------------------------------------------------------------ Bolt review fixes

// Review 1: a miner hotel is never in the operator list; it takes the report
// rules but not the list rules. An operator hotel with the same report and
// the same list is refused (the control).
func TestStrictListRulesSkipMinerHotels(t *testing.T) {
	tc, rg, listPath, chip := strictChain(t)
	writeList(t, listPath, rg.list(3, time.Now().Add(-time.Minute), map[string][]string{"other": {chip, strings.Repeat("ab", 48)}}))
	st := &strictSettings{mode: strictEnforce, maxAge: 24 * time.Hour}
	att := snpAttestation(t, attestOpts{chip: chipOf("s1")})
	var a struct {
		Report string `json:"report_b64"`
	}
	_ = json.Unmarshal(att, &a)
	res := admission{measurement: strings.Repeat("ab", 48), chipFull: chip}
	miner := &hotel{cfg: hotelConfig{ID: "m1", Sealed: true, MinerHotkey: minerHotkey}}
	operator := &hotel{cfg: hotelConfig{ID: "s1", Sealed: true}}
	if err := tc.b.strictCheck(miner, st, a.Report, nil, res, time.Now()); err != nil {
		t.Fatalf("miner hotel refused by the operator list: %v", err)
	}
	if err := tc.b.strictCheck(operator, st, a.Report, nil, res, time.Now()); err == nil {
		t.Fatal("operator hotel not in the list passed")
	}
	if got := tc.b.strictListState(miner); got != "skipped (miner hotel)" {
		t.Fatalf("miner list state %v", got)
	}
	// The report rules still apply to the miner.
	st.minTCB = map[string]map[string]int{"genoa": {"bl": 0, "tee": 0, "snp": 0, "ucode": 0}}
	if err := tc.b.strictCheck(miner, st, a.Report, nil, res, time.Now()); err == nil {
		t.Fatal("miner hotel skipped the report rules")
	}
	// Warn shows every finding: report and list together for the operator.
	err := tc.b.strictCheck(operator, st, a.Report, nil, res, time.Now())
	if err == nil || !strings.Contains(err.Error(), "min_tcb") || !strings.Contains(err.Error(), "not in signed list") {
		t.Fatalf("findings not joined: %v", err)
	}
}

// Review 2: the keyless bootstrap (miner join, guest TLS re-pin) runs the
// report rules before any key is pinned or installed.
func TestStrictReportRulesRunAtBootstrap(t *testing.T) {
	strictSigned = &strictSignedCache{}
	tc := newChainState(t, t.TempDir())
	s := strictSettingsOf(tc.b.cfg)
	s.mode, s.minTCB = strictEnforce, map[string]map[string]int{"genoa": {"bl": 0, "tee": 0, "snp": 0, "ucode": 0}}
	tc.b.strictCfg.Store(s)
	m, url := newMinerHotel(t, 2, snpAttestation(t, attestOpts{chip: chipOf("m1")}))
	tc.hotels["m1"] = m.fakeHotel
	status, doc := tc.call(t, "operator-key", "POST", "/v1/broker/hotels",
		map[string]any{"id": "m1", "api": url, "key": joinKey, "sealed": true, "miner_hotkey": minerHotkey})
	if status != 422 || !strings.Contains(fmt.Sprint(doc), "min_tcb") {
		t.Fatalf("enforce: a report below the floor joined: %d %v", status, doc)
	}
	if tc.b.hotelByID("m1") != nil {
		t.Fatal("refused miner is in the hotel set")
	}
	// verifyMinerBootstrap itself refuses (the join's later admission check
	// would refuse too, so this isolates the bootstrap).
	spki := sha256.Sum256(m.cert.RawSubjectPublicKeyInfo)
	if err := tc.b.verifyMinerBootstrap(context.Background(), m.attestation, hex.EncodeToString(spki[:])); err == nil || !strings.Contains(err.Error(), "min_tcb") {
		t.Fatalf("bootstrap passed a report below the floor: %v", err)
	}
	tc.b.strictCfg.Store(&strictSettings{mode: strictOff, maxAge: time.Hour})
	if err := tc.b.verifyMinerBootstrap(context.Background(), m.attestation, hex.EncodeToString(spki[:])); err != nil {
		t.Fatalf("bootstrap with strict off: %v", err)
	}
	// warn: the join goes through (and logs).
	s2 := *s
	s2.mode = strictWarn
	tc.b.strictCfg.Store(&s2)
	joinMiner(t, tc, "m2", 2, nil)
	// Unit: off never refuses, enforce does, warn does not.
	bad := strictReport(0x19, 0x11, 0)
	binary.LittleEndian.PutUint32(bad[0x30:0x34], 1)
	b64 := base64.StdEncoding.EncodeToString(bad)
	for mode, wantErr := range map[string]bool{strictOff: false, strictWarn: false, strictEnforce: true} {
		tc.b.strictCfg.Store(&strictSettings{mode: mode, maxAge: time.Hour})
		if err := tc.b.strictBootstrap("m3", b64, nil); (err != nil) != wantErr {
			t.Fatalf("%s: %v", mode, err)
		}
	}
}

// Review 3: a first fetch that fails still holds the 30 s throttle.
func TestStrictRefreshThrottleHoldsAfterAFailedFirstFetch(t *testing.T) {
	strictSigned = &strictSignedCache{}
	t.Cleanup(func() { strictSigned = &strictSignedCache{} })
	tc := newChainState(t, t.TempDir())
	missing := filepath.Join(t.TempDir(), "none.json")
	st := &strictSettings{mode: strictWarn, maxAge: time.Hour}
	now := time.Now()
	tc.b.refreshStrictSigned(missing, st, now)
	first := strictSigned.lastTry
	if strictSigned.loaded || strictSigned.lastErr == "" || first.IsZero() {
		t.Fatalf("first fetch: %+v", strictSigned)
	}
	tc.b.refreshStrictSigned(missing, st, now.Add(5*time.Second))
	if !strictSigned.lastTry.Equal(first) {
		t.Fatal("a failed first fetch did not throttle the next one")
	}
	tc.b.refreshStrictSigned(missing, st, now.Add(31*time.Second))
	if strictSigned.lastTry.Equal(first) {
		t.Fatal("no retry after the throttle window")
	}
}

// Review 7: the list must carry the schema, its key a closed pin window, and
// fit in 64 KiB.
func TestStrictListSchemaPinWindowAndSize(t *testing.T) {
	rg := newStrictListRig(t)
	gen := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	now := gen.Add(time.Hour)
	ok := rg.list(1, gen, map[string][]string{"h1": {chipA, measA}})
	if err := (&strictSignedCache{}).loadStrict(ok, "u", rg.pins, 24*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	open := map[string]signedMeasurementPin{"k1": {PublicKeyHex: rg.pins["k1"].PublicKeyHex}}
	if err := (&strictSignedCache{}).loadStrict(ok, "u", open, 24*time.Hour, now); err == nil {
		t.Fatal("a pin with no window loaded")
	}
	noSchema := signSealedHotelsDoc(t, rg.priv, map[string]any{"release": json.Number("2"), "key_id": "k1",
		"generated_at": gen.Format(time.RFC3339), "valid_from": gen.Format(time.RFC3339),
		"valid_until": gen.Add(24 * time.Hour).Format(time.RFC3339),
		"hotels":      map[string]any{"h1": map[string]any{"chip_id": chipA, "measurements": []any{measA}}}})
	if err := (&strictSignedCache{}).loadStrict(noSchema, "u", rg.pins, 24*time.Hour, now); err == nil {
		t.Fatal("a list without schema loaded")
	}
	big := append(append([]byte{}, ok...), make([]byte, 64<<10)...)
	if err := (&strictSignedCache{}).loadStrict(big, "u", rg.pins, 24*time.Hour, now); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("an oversized list: %v", err)
	}
}

// Review 8: the admission document says when no list is configured.
func TestStrictDocSaysWhenNoListIsConfigured(t *testing.T) {
	strictSigned = &strictSignedCache{}
	tc := newChainState(t, t.TempDir())
	joinOperatorSealed(t, tc, "s1", 2)
	setStrict(tc, strictWarn)
	_, doc := checkNow(t, tc, "s1")
	sd, _ := doc["strict"].(map[string]any)
	if s, _ := sd["signed_list"].(string); !strings.HasPrefix(s, "not configured") {
		t.Fatalf("strict doc %v", sd)
	}
}
