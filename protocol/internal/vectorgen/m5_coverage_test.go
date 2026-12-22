// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/request"
	"github.com/wardedhq/warded/protocol/verifier"
)

// TestRequestCoverage checks the parts of the README "Required coverage
// for M5" list on request/ vectors that can be checked mechanically: one
// named vector per item, every code of RFC-0007 §10 at each step listed
// there, the §9.2 population rules of every expected result, the
// permutation twins and the agreement summaries against the standalone
// result of the embedded bundle.
func TestRequestCoverage(t *testing.T) {
	g := newGen()
	vs := g.requestVectors()
	byName := map[string]reqVector{}
	cats := map[string]bool{}
	for _, v := range vs {
		if _, dup := byName[v.name]; dup {
			t.Errorf("duplicate name %s", v.name)
		}
		byName[v.name] = v
		cats[v.category] = true
		if v.at == "" || v.desc == "" || v.category == "" {
			t.Errorf("%s: no verification time, description or category", v.name)
		}
		if !v.usageError { // TestSnapshotCoverage checks these
			checkRequestShape(t, v)
		}
	}
	for _, c := range []string{"valid", "invalid", "indeterminate", "adversarial"} {
		if !cats[c] {
			t.Errorf("no request vector in category %s", c)
		}
	}

	// The checklist, both ways: every item names a vector with this
	// verdict and code, and every vector but the twins is an item.
	for name, want := range requestChecklist {
		v, ok := byName[name]
		if !ok {
			t.Errorf("request checklist: no vector %s", name)
			continue
		}
		if got := verdictCode(v.exp.Verdict, v.exp.Error); got != want {
			t.Errorf("request checklist: %s expects %q, checklist says %q", name, got, want)
		}
	}
	// The continuity vectors (cont-*) are TestContinuityCoverage's, the
	// witness vectors (witness-*) TestWitnessCoverage's, those of a supplied
	// key history (kel-history-*, history-usage-*) TestSnapshotCoverage's,
	// the integration vectors (x-*) TestIntegrationCoverage's.
	for _, v := range vs {
		if _, ok := requestChecklist[v.name]; !ok && !strings.HasPrefix(v.name, "twin-") && !strings.HasPrefix(v.name, "cont-") &&
			!strings.HasPrefix(v.name, "witness-") && !strings.HasPrefix(v.name, "kel-history-") && !strings.HasPrefix(v.name, "x-") && !v.usageError {
			t.Errorf("request vector %s is not in the request checklist", v.name)
		}
	}

	// Every code of RFC-0007 §10 at each step listed there.
	seen := map[string]bool{}
	for _, cs := range requestCodeSteps {
		seen[cs.code] = true
		v, ok := byName[cs.vector]
		if !ok {
			t.Errorf("%s at %s: no vector %s", cs.code, cs.step, cs.vector)
			continue
		}
		if v.exp.Error == nil || *v.exp.Error != cs.code {
			t.Errorf("%s at %s: vector %s expects %v", cs.code, cs.step, cs.vector, v.exp.Error)
		}
	}
	for _, v := range vs {
		if v.exp.Error != nil && !seen[*v.exp.Error] {
			t.Errorf("%s: code %s is not in the RFC-0007 §10 table of this test", v.name, *v.exp.Error)
		}
	}

	// Permutation twins: same expected result and category as the
	// original, other bytes; at least four, among them a two-link chain,
	// a did:warded owner and a bound request.
	twins := map[string]bool{}
	for _, v := range vs {
		of, ok := strings.CutPrefix(v.name, "twin-")
		if !ok {
			continue
		}
		twins[of] = true
		o, ok := byName[of]
		if !ok {
			t.Errorf("%s: no original %s", v.name, of)
			continue
		}
		vj, _ := json.Marshal(v.exp)
		oj, _ := json.Marshal(o.exp)
		if !bytes.Equal(vj, oj) || v.at != o.at || v.category != o.category {
			t.Errorf("%s: expected result, time or category differs from %s", v.name, of)
		}
		if bytes.Equal(v.bundle, o.bundle) || len(v.bundle) != len(o.bundle) {
			t.Errorf("%s: not a permutation of %s", v.name, of)
		}
	}
	for _, of := range []string{"valid-two-link", "warded-owner-soft-rotation", "bound-independence-request-only"} {
		if !twins[of] {
			t.Errorf("no permutation twin of %s", of)
		}
	}
	if len(twins) < 4 {
		t.Errorf("%d permutation twins, want at least 4", len(twins))
	}

	// Pairs whose results the README ties together.
	same := func(a, b string) {
		x, y := byName[a], byName[b]
		xj, _ := json.Marshal(x.exp)
		yj, _ := json.Marshal(y.exp)
		if !bytes.Equal(xj, yj) {
			t.Errorf("%s and %s: results differ", a, b)
		}
	}
	same("valid-send", "valid-unused-elements")
	same("valid-send", "revoked-by-bob-no-effect")
	same("valid-send", "q5-args-reordered")
	same("valid-send", "limit-depth-6-key-events")
	same("valid-send", "fixed-request-id")
	same("time-invalid-within", "time-invalid-after")
	if !bytes.Equal(byName["time-invalid-within"].bundle, byName["time-invalid-after"].bundle) ||
		byName["time-invalid-within"].at == byName["time-invalid-after"].at {
		t.Error("time-invalid-within and time-invalid-after: not the same bundle at two times")
	}
	same("revoked-leaf-revoking-first", "revoked-leaf-revoking-last")
	if !bytes.Equal(byName["fixed-request-id"].bundle, byName["valid-send"].bundle) {
		t.Error("fixed-request-id: not the bundle of valid-send")
	}
	// The fixed identifiers, quoted in the description.
	fixed := byName["fixed-request-id"]
	for _, s := range []string{fixedRequestID, fixedArgsDigest, `"type":"warded.request"`, `"text":"Hello Bob"`} {
		if !strings.Contains(fixed.desc, s) {
			t.Errorf("fixed-request-id: description does not quote %s", s)
		}
	}
	if fixed.exp.RequestID == nil || *fixed.exp.RequestID != fixedRequestID {
		t.Error("fixed-request-id: request_id is not the fixed identifier")
	}

	// Every agreement summary of a run that reached QA step 2 equals the
	// corresponding fields of the standalone RFC-0004 result of the
	// embedded bundle, verified at the same time with the same supplied key
	// history; QA step 1 (no embedded bundle) gives five nulls.
	summaries := 0
	for _, v := range vs {
		a := v.exp.Agreement
		if a == nil {
			continue
		}
		b, err := canonical.Parse(v.bundle)
		if err != nil {
			t.Errorf("%s: %v", v.name, err)
			continue
		}
		emb, ok := b.Get("agreement")
		if !ok {
			if a.Verdict != nil || a.Error != nil || a.VersionID != nil || a.Window != nil || a.KeySnapshots != nil {
				t.Errorf("%s: no embedded bundle, but the summary is not five nulls", v.name)
			}
			continue
		}
		summaries++
		res, err := verifier.VerifyWithHistory(canonical.Encode(emb), v.at, v.history.input())
		if err != nil {
			t.Fatalf("%s: %v", v.name, err)
		}
		want, _ := json.Marshal(agrSummary{Verdict: &res.Verdict, Error: res.Error, VersionID: res.VersionID, Window: res.Window, KeySnapshots: res.KeySnapshots})
		got, _ := json.Marshal(a)
		if !bytes.Equal(got, want) {
			t.Errorf("%s: summary %s, standalone result %s", v.name, got, want)
		}
	}
	if summaries < 8 {
		t.Errorf("%d vectors with an embedded bundle summarized, want at least 8", summaries)
	}
	// The E_AGREEMENT vectors decided at QA step 5 carry no summary
	// (INVALID): check their embedded bundle alone instead. None is
	// INVALID (step 3 does not decide them) and each has a version_id
	// (step 4 does not end QA), INDETERMINATE runs and a run halted at
	// RFC-0004 A7.1 included.
	for name, want := range qaStep5Embedded {
		v, ok := byName[name]
		if !ok {
			t.Errorf("QA step 5: no vector %s", name)
			continue
		}
		if verdictCode(v.exp.Verdict, v.exp.Error) != "INVALID E_AGREEMENT" {
			t.Errorf("%s: not INVALID E_AGREEMENT", name)
		}
		b, err := canonical.Parse(v.bundle)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		emb, ok := b.Get("agreement")
		if !ok {
			t.Errorf("%s: no embedded bundle", name)
			continue
		}
		res, err := verifier.Verify(canonical.Encode(emb), v.at)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := verdictCode(res.Verdict, res.Error); got != want || res.VersionID == nil {
			t.Errorf("%s: the embedded bundle alone is %s (version_id %v), want %s with a version_id", name, got, res.VersionID, want)
		}
	}
	// The deepest embedded element (RFC-0007 §5.3): its bytes are in the
	// request bundle, which is E_DEPTH, while the same element verified
	// alone is INDETERMINATE E_UNSUPPORTED_SPEC.
	deep := byName["limit-agreement-depth-32"]
	elem := []byte(`{"spec":"warded/0.9","future":` + strings.Repeat("[", 31) + strings.Repeat("]", 31) + `}`)
	if !bytes.Contains(bytes.Join(bytes.Fields(deep.bundle), nil), elem) {
		t.Error("limit-agreement-depth-32: the element is not in the bundle")
	}
	if r, err := verifier.Verify(elem, deep.at); err != nil || r.Error == nil || *r.Error != "E_UNSUPPORTED_SPEC" {
		t.Errorf("limit-agreement-depth-32: the element alone gives %v", r.Error)
	}
}

// checkRequestShape checks the population rules of RFC-0007 §9.2 on an
// expected result.
func checkRequestShape(t *testing.T, v reqVector) {
	t.Helper()
	e := v.exp
	fail := func(what string) { t.Errorf("%s: %s", v.name, what) }
	halt := e.Verdict == "INDETERMINATE" && e.Error != nil && *e.Error == "E_UNSUPPORTED_SPEC"
	if e.Verdict == "INVALID" || halt {
		j, _ := json.Marshal(e)
		want, _ := json.Marshal(reqExpected{Verdict: e.Verdict, Error: e.Error, KeyRevocation: "unsupported"})
		if !bytes.Equal(j, want) {
			fail("INVALID or halted, but a field other than verdict and error is set")
		}
		if e.Error == nil {
			fail("INVALID without a code")
		}
		return
	}
	if (e.Verdict == "VALID") != (e.Error == nil) {
		fail("verdict and error disagree")
	}
	if e.RequestID == nil || e.Agent == nil || e.Server == nil || e.Action == nil || e.Args == nil ||
		e.Identities == nil || e.KeyBasis == nil {
		fail("a request field, identities or key_basis is null")
	}
	if e.Owner == nil {
		if e.Resources != nil || e.Authority != nil || e.DelegationRevocation != nil || e.Agreement != nil {
			fail("chain not resolved, but resources, authority, delegation_revocation or agreement set")
		}
	} else if e.Resources == nil {
		fail("chain resolved, but resources null")
	}
	if (e.Authority == nil) != (e.DelegationRevocation == nil) {
		fail("authority and delegation_revocation disagree")
	}
	if e.Verdict == "VALID" && (e.Owner == nil || e.Authority == nil) {
		fail("VALID without owner or authority")
	}
	if e.Authority != nil && len(e.Authority.Chain) != len(e.Authority.StatusTimes) {
		fail("chain and status_times differ in length")
	}
	if e.Authority != nil {
		unchecked := false
		for _, st := range e.Authority.StatusTimes {
			unchecked = unchecked || st == nil
		}
		if (*e.DelegationRevocation == "unchecked") != unchecked {
			fail("delegation_revocation does not follow status_times")
		}
	}
	// key_revocation relies on the owner of a counted chain: "fresh" for
	// a witnessed owner (it has a key_freshness entry, which QT2 found
	// fresh), "unchecked" for another did:warded.
	warded := e.Owner != nil && strings.HasPrefix(*e.Owner, "did:warded:")
	want := map[bool]string{true: "unchecked", false: "unsupported"}[e.Authority != nil && warded]
	for _, f := range e.KeyFreshness {
		if want == "unchecked" && f.Identity == *e.Owner {
			want = "fresh"
			if f.Freshness != "fresh" {
				fail("counted chain of a witnessed owner that is not fresh")
			}
		}
	}
	if e.KeyRevocation != want {
		fail("key_revocation is " + e.KeyRevocation + ", want " + want)
	}
	if (e.KeyFreshness == nil) != (e.Identities == nil) {
		fail("key_freshness and identities disagree on null")
	}
	checkSnapshotIDs(t, v.name, e.Identities, e.KeySnapshots)
	// The request names an agreement exactly when QA can run; a VALID
	// result of a bound request carries the summary.
	b, err := canonical.Parse(v.bundle)
	if err != nil {
		fail(err.Error())
		return
	}
	env, _ := b.Get("request")
	p, _ := env.Get("payload")
	_, bound := p.Get("agreement")
	if e.Agreement != nil && !bound {
		fail("agreement summary for a request that names no agreement")
	}
	if e.Verdict == "VALID" && bound && e.Agreement == nil {
		fail("VALID bound request without agreement summary")
	}
	if *e.RequestID != request.RequestID(p) {
		fail("request_id is not the identifier of the payload")
	}
}

func verdictCode(verdict string, code *string) string {
	if code == nil {
		return verdict
	}
	return verdict + " " + *code
}

// TestM5AgreementCoverage checks the README "Required coverage for M5"
// items on agreement/ vectors (kinds in agreement bundles, the single
// revoke) and the M5 negotiation vector.
func TestM5AgreementCoverage(t *testing.T) {
	g := newGen()
	byName := map[string]agrVector{}
	for _, v := range g.agreementVectors() {
		byName[v.name] = v
	}
	for name, code := range m5AgreementChecklist {
		v, ok := byName[name]
		if !ok {
			t.Errorf("M5 checklist: no vector %s", name)
			continue
		}
		got := ""
		if v.exp.Error != nil {
			got = *v.exp.Error
		}
		if got != code {
			t.Errorf("M5 checklist: %s expects %q, checklist says %q", name, got, code)
		}
	}
	for _, v := range g.m5AgreementVectors() {
		if _, ok := m5AgreementChecklist[v.name]; !ok {
			t.Errorf("M5 agreement vector %s is not in the M5 checklist", v.name)
		}
	}
	// The unused resource delegation leaves the result of the M2
	// baseline unchanged.
	unused, base := byName["kind-unused-resource-delegation"], byName["dlg-valid-one-link-status"]
	uj, _ := json.Marshal(unused.exp)
	bj, _ := json.Marshal(base.exp)
	if !bytes.Equal(uj, bj) || unused.at != base.at {
		t.Errorf("kind-unused-resource-delegation: result differs from dlg-valid-one-link-status:\n%s\n%s", uj, bj)
	}
	// The single revoke: the same status in both bundles, named in both
	// descriptions.
	sh := g.shared()
	for _, name := range []string{"kind-single-revoke", "single-revoke"} {
		var desc string
		var bundle []byte
		if v, ok := byName[name]; ok {
			desc, bundle = v.desc, v.bundle
		}
		for _, v := range g.requestVectors() {
			if v.name == name {
				desc, bundle = v.desc, v.bundle
			}
		}
		if !strings.Contains(desc, sh.revokeBothAt) || !bytes.Contains(bundle, []byte(sigValue(sh.revokeBoth))) {
			t.Errorf("%s: does not hold or name the shared status", name)
		}
	}
}

// TestRequestCodeSteps checks requestCodeSteps against the table of RFC-0007
// §10 that it copies: the same codes at the same steps, both ways, and each
// vector with the verdict of the code's class. A step that a milestone adds
// to the RFC therefore needs a request/ vector.
func TestRequestCodeSteps(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "spec", "RFC-0007-resource-requests.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(raw), "\n## 10. Error codes\n")
	table, _, end := strings.Cut(rest, "\n## 11.")
	if !ok || !end {
		t.Fatal("RFC-0007 has no section 10 before a section 11")
	}
	// class maps "code step" to the class of the code.
	class := map[string]string{}
	aside := regexp.MustCompile(`\([^)]*\)`)
	for _, line := range strings.Split(table, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) != 5 || !strings.Contains(cells[1], "`E_") {
			continue
		}
		steps := strings.FieldsFunc(aside.ReplaceAllString(cells[3], ""), func(r rune) bool { return strings.ContainsRune(",; ", r) })
		for _, code := range strings.Split(cells[1], ",") {
			for _, step := range steps {
				class[strings.Trim(code, " `")+" "+step] = strings.TrimSpace(aside.ReplaceAllString(cells[2], ""))
			}
		}
	}
	verdicts := map[string]string{}
	for _, v := range newGen().requestVectors() {
		verdicts[v.name] = v.exp.Verdict
	}
	for _, cs := range requestCodeSteps {
		at := cs.code + " " + cs.step
		want, ok := class[at]
		if !ok {
			t.Errorf("%s: twice in requestCodeSteps, or not in the table of RFC-0007 §10", at)
			continue
		}
		if verdicts[cs.vector] != want {
			t.Errorf("%s: %s is %q, RFC-0007 §10 says %q", at, cs.vector, verdicts[cs.vector], want)
		}
		delete(class, at)
	}
	for at := range class {
		t.Errorf("%s: in the table of RFC-0007 §10, without a request/ vector", at)
	}
}

// requestCodeSteps lists, for each code of RFC-0007 §10 and each step the
// table names for it, a request/ vector whose expected error is that code
// raised at that step (TestRequestCodeSteps).
var requestCodeSteps = []struct{ code, step, vector string }{
	{"E_SIZE", "P1", "p1-size"},
	{"E_UTF8", "P1", "p1-utf8"},
	{"E_JSON", "P1", "p1-json"},
	{"E_STRING", "P1", "p1-string"},
	{"E_NUMBER", "P1", "p1-before-spec"},
	{"E_DUPLICATE_KEY", "P1", "p1-duplicate-key"},
	{"E_DEPTH", "P1", "limit-args-depth-32"},
	{"E_SCHEMA", "QB1", "bundle-spec-not-string"},
	{"E_SCHEMA", "QB2", "bundle-delegations-9"},
	{"E_SCHEMA", "Q1", "schema-unknown-member"},
	{"E_SCHEMA", "Q5", "q5-args-not-named"},
	{"E_SCHEMA", "K1", "code-k1-schema"},
	{"E_SCHEMA", "CP1", "witness-request-cp-schema"},
	{"E_SCHEMA", "D1", "code-d1-schema"},
	{"E_SCHEMA", "S1", "code-s1-schema"},
	{"E_KEY", "Q2", "q2-issuer-key-rejected"},
	{"E_KEY", "K2", "code-k2-key"},
	{"E_KEY", "CP2", "witness-request-cp-key"},
	{"E_KEY", "D2", "code-d2-key"},
	{"E_KEY", "D5", "code-d5-key"},
	{"E_KEY", "S2", "code-s2-key"},
	{"E_KEY", "S4", "code-s4-key"},
	{"E_SIGNER_MISMATCH", "Q2", "q2-signer-mismatch"},
	{"E_SIGNER_MISMATCH", "CP4", "witness-request-cp-signer-mismatch"},
	{"E_SIGNER_MISMATCH", "D5", "code-d5-signer-mismatch"},
	{"E_SIGNER_MISMATCH", "S4", "code-s4-signer-mismatch"},
	{"E_VALIDITY", "D3", "code-d3-validity"},
	{"E_DUPLICATE_KEY_EVENT", "K3", "code-k3-duplicate"},
	{"E_KEL", "K7", "code-k7-kel"},
	{"E_KEL", "K9", "code-k9-kel"},
	{"E_KEL_AUTHORITY", "K7", "code-k7-kel-authority"},
	{"E_KEL_AUTHORITY", "K9", "warded-owner-unauthorized-rotation"},
	{"E_DUPLICATE_CHECKPOINT", "CP3", "x-request-duplicate-checkpoint"},
	{"E_DUPLICATE_DELEGATION", "D4", "code-d4-duplicate"},
	{"E_DUPLICATE_REVOCATION", "S3", "code-s3-duplicate"},
	{"E_SIGNATURE_ENCODING", "Q4", "q4-sig-s-equals-l"},
	{"E_SIGNATURE_ENCODING", "K5", "code-k5-encoding"},
	{"E_SIGNATURE_ENCODING", "CP6", "witness-request-cp-signature-encoding"},
	{"E_SIGNATURE_ENCODING", "D7", "code-d7-encoding"},
	{"E_SIGNATURE_ENCODING", "S6", "code-s6-encoding"},
	{"E_SIGNATURE", "Q4", "q4-modified-after-signing"},
	{"E_SIGNATURE", "K6", "code-k6-signature"},
	{"E_SIGNATURE", "CP7", "witness-request-cp-signature"},
	{"E_SIGNATURE", "D8", "code-d8-signature"},
	{"E_SIGNATURE", "S7", "code-s7-signature"},
	{"E_REQUEST_ARGS", "Q5", "q5-args-text-differs"},
	{"E_AUTHORITY_CHAIN", "C10", "chain-8-links-parent"},
	{"E_AUTHORITY_CHAIN", "C11", "shape-link-issuer-not-parent-audience"},
	{"E_AMPLIFICATION", "C12", "amp-servers-not-subset"},
	{"E_SCOPE", "QS", "scope-server-h"},
	{"E_REVOKED", "C14", "revoked-leaf-revoking-first"},
	{"E_AGREEMENT", "QA", "bound-embedded-invalid"},
	{"E_UNSUPPORTED_SPEC", "QB1", "bundle-spec-0-9"},
	{"E_UNSUPPORTED_KEY_EVENT", "K1", "code-k1-reserved-type"},
	{"E_UNSUPPORTED_ALG", "Q3", "q3-alg-x"},
	{"E_UNSUPPORTED_ALG", "K4", "code-k4-alg"},
	{"E_UNSUPPORTED_ALG", "CP5", "witness-request-cp-alg-unsupported"},
	{"E_UNSUPPORTED_ALG", "D6", "code-d6-link-alg-x"},
	{"E_UNSUPPORTED_ALG", "S5", "code-s5-alg"},
	{"E_KEL_MISSING", "S8", "code-s8-kel-missing"},
	{"E_KEL_MISSING", "C10", "code-c10-kel-missing"},
	{"E_KEY_UNKNOWN", "S8", "code-s8-key-unknown"},
	{"E_KEY_UNKNOWN", "C10", "code-c10-key-unknown"},
	{"E_KEY_COMPROMISED", "C10", "warded-owner-compromised"},
	{"E_KEL_DUPLICITY", "C10", "code-c10-kel-duplicity"},
	{"E_KEY_SNAPSHOT_CONFLICT", "S8", "kel-history-status-conflict"},
	{"E_KEY_SNAPSHOT_CONFLICT", "C10", "kel-history-owner-conflict"},
	{"E_AUTHORITY_MISSING", "C10", "chain-leaf-absent"},
	{"E_AGREEMENT_UNCONFIRMED", "QA", "bound-no-embedded"},
	{"E_REQUEST_NOT_YET_VALID", "QT", "time-issued-minus-61"},
	{"E_REQUEST_EXPIRED", "QT", "time-at-expires"},
	{"E_AUTHORITY_NOT_YET_VALID", "QT", "time-leaf-not-yet-valid"},
	{"E_AUTHORITY_EXPIRED", "QT", "time-leaf-expired"},
	{"E_REVOCATION_STALE", "QT", "time-leaf-stale"},
	{"E_KEY_STATE_STALE", "QT", "witness-owner-stale"},
	{"E_KEY_STATE_CONFLICT", "QT", "witness-owner-conflict"},
}

// qaStep5Embedded maps each request/ vector that fails at RFC-0007 QA
// step 5 to the standalone verdict and code of its embedded bundle.
var qaStep5Embedded = map[string]string{
	"bound-other-version":                              "VALID",
	"bound-owner-not-participant":                      "VALID",
	"bound-counterparty-not-participant":               "VALID",
	"bound-order-version-before-window":                "VALID",
	"bound-indeterminate-other-version":                "INDETERMINATE E_CONSENT_MISSING",
	"bound-indeterminate-counterparty-not-participant": "INDETERMINATE E_CONSENT_MISSING",
	"bound-lineage-missing-other-version":              "INDETERMINATE E_LINEAGE_MISSING",
}

// requestChecklist maps each item of the README "Required coverage for
// M5" list on request/ vectors to its vector and expected verdict and
// code.
var requestChecklist = map[string]string{
	// Valid baselines.
	"valid-send":              "VALID",
	"valid-read-set":          "VALID",
	"valid-read-set-order":    "VALID",
	"valid-args-none":         "VALID",
	"valid-args-undisclosed":  "VALID",
	"valid-check-none":        "VALID",
	"valid-two-link":          "VALID",
	"valid-unused-elements":   "VALID",
	"valid-shared-status":     "VALID",
	"valid-server-did-warded": "VALID",
	"valid-resource-bounds":   "VALID",
	"fixed-request-id":        "VALID",
	// Request (Q1–Q5).
	"schema-unknown-member":            "INVALID E_SCHEMA",
	"schema-missing-type":              "INVALID E_SCHEMA",
	"schema-missing-spec":              "INVALID E_SCHEMA",
	"schema-missing-issuer":            "INVALID E_SCHEMA",
	"schema-missing-server":            "INVALID E_SCHEMA",
	"schema-missing-action":            "INVALID E_SCHEMA",
	"schema-missing-authority":         "INVALID E_SCHEMA",
	"schema-missing-nonce":             "INVALID E_SCHEMA",
	"schema-missing-issued-at":         "INVALID E_SCHEMA",
	"schema-missing-expires-at":        "INVALID E_SCHEMA",
	"schema-type-wrong":                "INVALID E_SCHEMA",
	"schema-spec-0-6":                  "INVALID E_SCHEMA",
	"schema-spec-0-9":                  "INVALID E_SCHEMA",
	"schema-issuer-did-warded":         "INVALID E_SCHEMA",
	"schema-signature-key-did-warded":  "INVALID E_SCHEMA",
	"schema-action-agreement":          "INVALID E_SCHEMA",
	"schema-action-agreement-consent":  "INVALID E_SCHEMA",
	"schema-action-agreement-x":        "INVALID E_SCHEMA",
	"schema-action-trailing-newline":   "INVALID E_SCHEMA",
	"schema-action-uppercase":          "INVALID E_SCHEMA",
	"schema-resource-uppercase-scheme": "INVALID E_SCHEMA",
	"schema-resource-scheme-17":        "INVALID E_SCHEMA",
	"schema-resource-empty-value":      "INVALID E_SCHEMA",
	"schema-resource-space":            "INVALID E_SCHEMA",
	"schema-resource-value-257":        "INVALID E_SCHEMA",
	"schema-resource-non-ascii":        "INVALID E_SCHEMA",
	"schema-resource-no-colon":         "INVALID E_SCHEMA",
	"schema-args-not-hashref":          "INVALID E_SCHEMA",
	"schema-authority-not-hashref":     "INVALID E_SCHEMA",
	"schema-agreement-not-hashref":     "INVALID E_SCHEMA",
	"schema-nonce-15":                  "INVALID E_SCHEMA",
	"schema-nonce-65":                  "INVALID E_SCHEMA",
	"schema-lifetime-0":                "INVALID E_SCHEMA",
	"schema-lifetime-minus-1":          "INVALID E_SCHEMA",
	"schema-lifetime-301":              "INVALID E_SCHEMA",
	"schema-signed-at":                 "INVALID E_SCHEMA",
	"schema-null-value":                "INVALID E_SCHEMA",
	"bound-nonce-16":                   "VALID",
	"bound-nonce-64":                   "VALID",
	"bound-lifetime-1":                 "VALID",
	"bound-lifetime-300":               "VALID",
	"q2-issuer-key-rejected":           "INVALID E_KEY",
	"q2-signer-mismatch":               "INVALID E_SIGNER_MISMATCH",
	"q3-alg-x":                         "INDETERMINATE E_UNSUPPORTED_ALG",
	"q3-alg-x-scope":                   "INVALID E_SCOPE",
	"q4-sig-s-equals-l":                "INVALID E_SIGNATURE_ENCODING",
	"q4-sig-85-characters":             "INVALID E_SIGNATURE_ENCODING",
	"q4-wrong-tag-delegation":          "INVALID E_SIGNATURE",
	"q4-wrong-tag-consent":             "INVALID E_SIGNATURE",
	"q4-modified-after-signing":        "INVALID E_SIGNATURE",
	"q5-args-text-differs":             "INVALID E_REQUEST_ARGS",
	"q5-args-other-tag":                "INVALID E_REQUEST_ARGS",
	"q5-args-reordered":                "VALID",
	"q5-args-not-named":                "INVALID E_SCHEMA",
	"q5-agreement-not-named":           "INVALID E_SCHEMA",
	"args-null-member":                 "VALID",
	"args-empty-object":                "VALID",
	"args-nested-repeated":             "VALID",
	// Bundle (QB1, QB2).
	"bundle-spec-0-9":            "INDETERMINATE E_UNSUPPORTED_SPEC",
	"bundle-spec-0-6":            "INDETERMINATE E_UNSUPPORTED_SPEC",
	"bundle-spec-0-7":            "INDETERMINATE E_UNSUPPORTED_SPEC",
	"bundle-spec-not-string":     "INVALID E_SCHEMA",
	"bundle-top-level-array":     "INVALID E_SCHEMA",
	"bundle-type-wrong":          "INVALID E_SCHEMA",
	"bundle-type-missing":        "INVALID E_SCHEMA",
	"bundle-unknown-member":      "INVALID E_SCHEMA",
	"bundle-request-missing":     "INVALID E_SCHEMA",
	"bundle-request-array":       "INVALID E_SCHEMA",
	"bundle-delegations-missing": "INVALID E_SCHEMA",
	"bundle-delegations-9":       "INVALID E_SCHEMA",
	"bundle-delegations-object":  "INVALID E_SCHEMA",
	"bundle-delegations-null":    "INVALID E_SCHEMA",
	"bundle-revocations-33":      "INVALID E_SCHEMA",
	"bundle-revocations-object":  "INVALID E_SCHEMA",
	"bundle-key-events-257":      "INVALID E_SCHEMA",
	"bundle-key-events-null":     "INVALID E_SCHEMA",
	"bundle-args-array":          "INVALID E_SCHEMA",
	"bundle-agreement-string":    "INVALID E_SCHEMA",
	"bundle-delegations-empty":   "INDETERMINATE E_AUTHORITY_MISSING",
	// Kinds, chain and scope (C10–C12, QS).
	"chain-leaf-absent":                     "INDETERMINATE E_AUTHORITY_MISSING",
	"chain-parent-absent":                   "INDETERMINATE E_AUTHORITY_MISSING",
	"chain-8-links":                         "VALID",
	"chain-8-links-parent":                  "INVALID E_AUTHORITY_CHAIN",
	"scope-consent-leaf":                    "INVALID E_SCOPE",
	"amp-resource-root-consent-child":       "INVALID E_AMPLIFICATION",
	"amp-consent-root-resource-child":       "INVALID E_AMPLIFICATION",
	"amp-servers-not-subset":                "INVALID E_AMPLIFICATION",
	"amp-resources-not-subset":              "INVALID E_AMPLIFICATION",
	"amp-actions-not-subset":                "INVALID E_AMPLIFICATION",
	"amp-agreements-dropped":                "INVALID E_AMPLIFICATION",
	"amp-counterparties-not-subset":         "INVALID E_AMPLIFICATION",
	"amp-delegate-not-smaller":              "INVALID E_AMPLIFICATION",
	"amp-window-later":                      "INVALID E_AMPLIFICATION",
	"shape-request-by-agent-b":              "INVALID E_AUTHORITY_CHAIN",
	"shape-link-issuer-not-parent-audience": "INVALID E_AUTHORITY_CHAIN",
	"owner-mallory":                         "VALID",
	"valid-each-action-each-resource":       "VALID",
	"scope-server-h":                        "INVALID E_SCOPE",
	"scope-action-delete":                   "INVALID E_SCOPE",
	"scope-resource-r3":                     "INVALID E_SCOPE",
	"scope-resource-case":                   "INVALID E_SCOPE",
	"scope-alias-r2":                        "INVALID E_SCOPE",
	"scope-agreement-unbound-leaf":          "INVALID E_SCOPE",
	"scope-no-agreement-bound-leaf":         "INVALID E_SCOPE",
	"scope-agreement-not-listed":            "INVALID E_SCOPE",
	// Revocation and the single revoke (C14).
	"revoked-leaf-revoking-first": "INVALID E_REVOKED",
	"revoked-leaf-revoking-last":  "INVALID E_REVOKED",
	"revoked-by-bob-no-effect":    "VALID",
	"revoked-root-two-link":       "INVALID E_REVOKED",
	"revoked-leaf-by-agent-b":     "INVALID E_REVOKED",
	"revoked-retroactive":         "INVALID E_REVOKED",
	"revocation-omission-attack":  "INDETERMINATE E_REVOCATION_STALE",
	"single-revoke":               "INVALID E_REVOKED",
	// Time (QT).
	"time-issued-minus-60":          "VALID",
	"time-issued-minus-61":          "INDETERMINATE E_REQUEST_NOT_YET_VALID",
	"time-expires-minus-1":          "VALID",
	"time-at-expires":               "INDETERMINATE E_REQUEST_EXPIRED",
	"time-request-and-leaf-expired": "INDETERMINATE E_REQUEST_EXPIRED",
	"time-leaf-not-yet-valid":       "INDETERMINATE E_AUTHORITY_NOT_YET_VALID",
	"time-leaf-expired":             "INDETERMINATE E_AUTHORITY_EXPIRED",
	"time-leaf-stale":               "INDETERMINATE E_REVOCATION_STALE",
	"time-max-age-60-fresh":         "VALID",
	"time-max-age-60-stale":         "INDETERMINATE E_REVOCATION_STALE",
	"time-invalid-within":           "INVALID E_SCOPE",
	"time-invalid-after":            "INVALID E_SCOPE",
	// Agreement binding (QA).
	"bound-valid":                                      "VALID",
	"bound-no-embedded":                                "INDETERMINATE E_AGREEMENT_UNCONFIRMED",
	"bound-embedded-invalid":                           "INVALID E_AGREEMENT",
	"bound-other-version":                              "INVALID E_AGREEMENT",
	"bound-owner-not-participant":                      "INVALID E_AGREEMENT",
	"bound-counterparty-not-participant":               "INVALID E_AGREEMENT",
	"bound-embedded-indeterminate":                     "INDETERMINATE E_AGREEMENT_UNCONFIRMED",
	"bound-before-validity":                            "INDETERMINATE E_AGREEMENT_UNCONFIRMED",
	"bound-after-validity":                             "INDETERMINATE E_AGREEMENT_UNCONFIRMED",
	"bound-embedded-stale":                             "INDETERMINATE E_AGREEMENT_UNCONFIRMED",
	"bound-embedded-spec-0-9":                          "INDETERMINATE E_AGREEMENT_UNCONFIRMED",
	"bound-order-version-before-window":                "INVALID E_AGREEMENT",
	"bound-indeterminate-other-version":                "INVALID E_AGREEMENT",
	"bound-indeterminate-counterparty-not-participant": "INVALID E_AGREEMENT",
	"bound-embedded-lineage-missing":                   "INDETERMINATE E_AGREEMENT_UNCONFIRMED",
	"bound-lineage-missing-other-version":              "INVALID E_AGREEMENT",
	"bound-independence-request-only":                  "VALID",
	"bound-independence-both":                          "INVALID E_AGREEMENT",
	"bound-scope-r3":                                   "INVALID E_SCOPE",
	// did:warded owners (K1–K9, D9, S8).
	"warded-owner":                         "VALID",
	"warded-owner-soft-rotation":           "VALID",
	"warded-owner-retired-key-mints":       "VALID",
	"warded-owner-compromised":             "INDETERMINATE E_KEY_COMPROMISED",
	"warded-owner-compromised-sealed":      "VALID",
	"warded-owner-kel-missing":             "INDETERMINATE E_KEL_MISSING",
	"warded-owner-unauthorized-rotation":   "INVALID E_KEL_AUTHORITY",
	"warded-owner-leaf-expired":            "INDETERMINATE E_AUTHORITY_EXPIRED",
	"warded-bound-counterparty-key-events": "INDETERMINATE E_AGREEMENT_UNCONFIRMED",
	// did:warded owners held by a gateway (M5.1).
	"warded-owner-keep-key-rotation":        "VALID",
	"warded-owner-revoking-status-sealed":   "INVALID E_REVOKED",
	"warded-owner-revoking-status-unsealed": "VALID",
	"warded-owner-declared-status-own-leaf": "INVALID E_REVOKED",
	// Every code.
	"code-k1-schema":          "INVALID E_SCHEMA",
	"code-k1-reserved-type":   "INDETERMINATE E_UNSUPPORTED_KEY_EVENT",
	"code-k2-key":             "INVALID E_KEY",
	"code-k3-duplicate":       "INVALID E_DUPLICATE_KEY_EVENT",
	"code-k4-alg":             "INDETERMINATE E_UNSUPPORTED_ALG",
	"code-k5-encoding":        "INVALID E_SIGNATURE_ENCODING",
	"code-k6-signature":       "INVALID E_SIGNATURE",
	"code-k7-kel":             "INVALID E_KEL",
	"code-k7-kel-authority":   "INVALID E_KEL_AUTHORITY",
	"code-k9-kel":             "INVALID E_KEL",
	"code-d1-schema":          "INVALID E_SCHEMA",
	"code-d2-key":             "INVALID E_KEY",
	"code-d3-validity":        "INVALID E_VALIDITY",
	"code-d4-duplicate":       "INVALID E_DUPLICATE_DELEGATION",
	"code-d5-signer-mismatch": "INVALID E_SIGNER_MISMATCH",
	"code-d5-key":             "INVALID E_KEY",
	"code-d6-link-alg-x":      "INDETERMINATE E_UNSUPPORTED_ALG",
	"code-d7-encoding":        "INVALID E_SIGNATURE_ENCODING",
	"code-d8-signature":       "INVALID E_SIGNATURE",
	"code-s1-schema":          "INVALID E_SCHEMA",
	"code-s2-key":             "INVALID E_KEY",
	"code-s3-duplicate":       "INVALID E_DUPLICATE_REVOCATION",
	"code-s4-signer-mismatch": "INVALID E_SIGNER_MISMATCH",
	"code-s4-key":             "INVALID E_KEY",
	"code-s5-alg":             "INDETERMINATE E_UNSUPPORTED_ALG",
	"code-s6-encoding":        "INVALID E_SIGNATURE_ENCODING",
	"code-s7-signature":       "INVALID E_SIGNATURE",
	"code-s8-kel-missing":     "INDETERMINATE E_KEL_MISSING",
	"code-s8-key-unknown":     "INDETERMINATE E_KEY_UNKNOWN",
	"code-c10-key-unknown":    "INDETERMINATE E_KEY_UNKNOWN",
	"code-c10-kel-missing":    "INDETERMINATE E_KEL_MISSING",
	"code-c10-kel-duplicity":  "INDETERMINATE E_KEL_DUPLICITY",
	"code-q1-server-syntax":   "INVALID E_SCHEMA",
	// Order of codes.
	"order-args-before-scope":                "INVALID E_REQUEST_ARGS",
	"order-q5-schema-before-args":            "INVALID E_SCHEMA",
	"order-d8-before-scope":                  "INVALID E_SIGNATURE",
	"order-request-signature-before-missing": "INVALID E_SIGNATURE",
	"order-amplification-before-scope":       "INVALID E_AMPLIFICATION",
	"order-scope-before-revoked":             "INVALID E_SCOPE",
	"order-revoked-before-agreement":         "INVALID E_REVOKED",
	"order-q3-before-c10":                    "INDETERMINATE E_UNSUPPORTED_ALG",
	"order-qt1-before-qt2":                   "INDETERMINATE E_REQUEST_EXPIRED",
	"order-delegations-schema-first":         "INVALID E_SCHEMA",
	"order-delegations-signature-first":      "INVALID E_SIGNATURE",
	// Limits and P1.
	"limit-8-32-256":           "VALID",
	"limit-depth-6-key-events": "VALID",
	"limit-args-depth-31":      "VALID",
	"limit-args-depth-32":      "INVALID E_DEPTH",
	"limit-agreement-depth-32": "INVALID E_DEPTH",
	"limit-agreement-deepest":  "VALID",
	"p1-before-spec":           "INVALID E_NUMBER",
	"p1-size":                  "INVALID E_SIZE",
	"p1-utf8":                  "INVALID E_UTF8",
	"p1-json":                  "INVALID E_JSON",
	"p1-string":                "INVALID E_STRING",
	"p1-duplicate-key":         "INVALID E_DUPLICATE_KEY",
	"p1-duplicate-key-in-args": "INVALID E_DUPLICATE_KEY",
}

// m5AgreementChecklist maps each item of the README "Required coverage for
// M5" list on agreement/ vectors to its vector and expected first code
// ("" for VALID).
var m5AgreementChecklist = map[string]string{
	"kind-unused-resource-delegation":               "",
	"kind-schema-servers-without-resources":         "E_SCHEMA",
	"kind-schema-resources-without-servers":         "E_SCHEMA",
	"kind-schema-resource-with-roles":               "E_SCHEMA",
	"kind-schema-resource-with-commitments":         "E_SCHEMA",
	"kind-schema-resource-action-agreement-consent": "E_SCHEMA",
	"kind-schema-resource-action-agreement":         "E_SCHEMA",
	"kind-schema-agreements-without-counterparties": "E_SCHEMA",
	"kind-schema-counterparties-without-agreements": "E_SCHEMA",
	"kind-schema-two-counterparties":                "E_SCHEMA",
	"kind-schema-consent-without-roles":             "E_SCHEMA",
	"kind-schema-servers-empty":                     "E_SCHEMA",
	"kind-schema-resources-empty":                   "E_SCHEMA",
	"kind-schema-servers-9":                         "E_SCHEMA",
	"kind-schema-resources-65":                      "E_SCHEMA",
	"kind-schema-server-duplicate":                  "E_SCHEMA",
	"kind-schema-resource-duplicate":                "E_SCHEMA",
	"kind-schema-resource-uppercase-scheme":         "E_SCHEMA",
	"kind-schema-resource-scheme-17":                "E_SCHEMA",
	"kind-schema-resource-empty-value":              "E_SCHEMA",
	"kind-schema-resource-space":                    "E_SCHEMA",
	"kind-schema-resource-value-257":                "E_SCHEMA",
	"kind-schema-resource-non-ascii":                "E_SCHEMA",
	"kind-schema-resource-no-colon":                 "E_SCHEMA",
	"kind-schema-server-syntax":                     "E_SCHEMA",
	"kind-servers-8-resources-64":                   "",
	"kind-server-did-warded":                        "",
	"kind-server-key-rejected":                      "",
	"kind-validity-86401":                           "E_VALIDITY",
	"kind-c13-resource-leaf":                        "E_SCOPE",
	"kind-c12-consent-leaf-under-resource-root":     "E_AMPLIFICATION",
	"kind-c12-resource-leaf-under-consent-root":     "E_AMPLIFICATION",
	"kind-single-revoke-without":                    "",
	"kind-single-revoke":                            "E_REVOKED",
}

func TestCheckAgainstVerifierDetectsRequestMismatch(t *testing.T) {
	v := newGen().requestVectors()[0]
	if err := checkAgainstVerifier(nil, nil, nil, v); err != nil {
		t.Fatalf("correct expectation rejected: %v", err)
	}
	bad := v
	bad.exp.Verdict = "INVALID"
	if err := checkAgainstVerifier(nil, nil, nil, bad); err == nil || !strings.Contains(err.Error(), "request "+v.name) {
		t.Fatalf("mismatch not detected: %v", err)
	}
	bad = v
	bad.at = "2026-12-10T09:07:00Z"
	if err := checkAgainstVerifier(nil, nil, nil, bad); err == nil {
		t.Fatal("mismatch at another time not detected")
	}
}
