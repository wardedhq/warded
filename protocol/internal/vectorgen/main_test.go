// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const committed = "../../../testvectors"

// TestMain points the generator at the committed continuity fixtures,
// which it reads and never writes (RFC-0004 §4.1.1 S5): the regenerated
// vectors of every test use them.
func TestMain(m *testing.M) {
	continuityDir = filepath.Join(committed, "continuity", "warded-0.7")
	os.Exit(m.Run())
}

// TestRegenerationIsByteIdentical regenerates every vector into a
// temporary directory and requires byte-identical output to the committed
// files (and no extra or missing files).
func TestRegenerationIsByteIdentical(t *testing.T) {
	tmp := t.TempDir()
	if err := generate(tmp); err != nil {
		t.Fatal(err)
	}
	gen := listFiles(t, tmp)
	com := listFiles(t, committed)
	for p, b := range gen {
		c, ok := com[p]
		if !ok {
			t.Errorf("missing from committed vectors: %s", p)
			continue
		}
		if !bytes.Equal(b, c) {
			t.Errorf("differs from committed vectors: %s", p)
		}
	}
	for p := range com {
		if _, ok := gen[p]; !ok {
			t.Errorf("stale committed file: %s", p)
		}
	}
}

// listFiles returns index.json, keys.json and everything under
// canonical/, agreement/, negotiation/, keys/, request/ and snapshots/
// (not continuity/, which the generator never writes).
func listFiles(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, f := range []string{"index.json", "keys.json"} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		out[f] = b
	}
	for _, sub := range categories {
		err := filepath.WalkDir(filepath.Join(root, sub), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			out[filepath.ToSlash(rel)] = b
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// TestCoverage checks the parts of the README coverage lists that can be
// checked mechanically: every RFC-0004 §11 error code, every category,
// the shape of every expected result, and one named vector per item of
// the M2, M4 and M2b checklists.
func TestCoverage(t *testing.T) {
	g := newGen()
	codes := map[string]bool{}
	cats := map[string]bool{}
	for _, v := range g.agreementVectors() {
		cats[v.category] = true
		if v.exp.Error != nil {
			codes[*v.exp.Error] = true
		}
		if v.at == "" {
			t.Errorf("%s: no verification time", v.name)
		}
	}
	for _, c := range []string{"E_SIZE", "E_UTF8", "E_JSON", "E_STRING", "E_NUMBER", "E_DUPLICATE_KEY", "E_DEPTH",
		"E_SCHEMA", "E_DUPLICATE_PARTICIPANT", "E_KEY", "E_UNKNOWN_PARTICIPANT", "E_VALIDITY", "E_WRONG_AGREEMENT",
		"E_NOT_PARTICIPANT", "E_ROLE_MISMATCH", "E_DUPLICATE_CONSENT", "E_SIGNER_MISMATCH", "E_SIGNATURE_ENCODING",
		"E_SIGNATURE", "E_UNSUPPORTED_SPEC", "E_UNSUPPORTED_CONSENT_RULE", "E_UNSUPPORTED_ALG",
		"E_CONSENT_MISSING",
		// M4 (RFC-0004 §11; E_UNSUPPORTED_VERSION is retired).
		"E_LINEAGE", "E_PARTICIPANT_DROPPED", "E_DEPENDENCY", "E_LINEAGE_MISSING",
		// M2 (RFC-0004 §11).
		"E_DUPLICATE_DELEGATION", "E_DUPLICATE_REVOCATION", "E_AUTHORITY_CHAIN", "E_AMPLIFICATION", "E_SCOPE",
		"E_REVOKED", "E_AUTHORITY_MISSING", "E_AUTHORITY_NOT_YET_VALID", "E_AUTHORITY_EXPIRED", "E_REVOCATION_STALE",
		// M2b (RFC-0004 §11, RFC-0002 §6–§7).
		"E_DUPLICATE_KEY_EVENT", "E_KEL", "E_KEL_AUTHORITY", "E_UNSUPPORTED_KEY_EVENT", "E_KEL_MISSING",
		"E_KEY_UNKNOWN", "E_KEY_COMPROMISED", "E_KEL_DUPLICITY", "E_PARTY_KEY",
		// M6 witnesses (RFC-0004 §11, RFC-0002 §6.5, §7.6).
		"E_DUPLICATE_CHECKPOINT", "E_KEY_STATE_STALE", "E_KEY_STATE_CONFLICT",
		// M6 key snapshots (RFC-0004 §11, RFC-0002 §7.1 KS0).
		"E_KEY_SNAPSHOT_CONFLICT"} {
		if !codes[c] {
			t.Errorf("no agreement vector for %s", c)
		}
	}
	for _, c := range []string{"valid", "invalid", "indeterminate", "adversarial", categoryUsage} {
		if !cats[c] {
			t.Errorf("no agreement vector in category %s", c)
		}
	}
	byName := map[string]agrVector{}
	for _, v := range g.agreementVectors() {
		byName[v.name] = v
		if !v.usageError { // TestSnapshotCoverage checks these
			checkExpectedShape(t, v)
		}
	}
	// testvectors/README.md "Required coverage for M2": vector name →
	// expected first code ("" for VALID).
	for name, code := range m2Checklist {
		v, ok := byName[name]
		if !ok {
			t.Errorf("M2 checklist: no vector %s", name)
			continue
		}
		got := ""
		if v.exp.Error != nil {
			got = *v.exp.Error
		}
		if got != code {
			t.Errorf("M2 checklist: %s expects %q, checklist says %q", name, got, code)
		}
	}
	// testvectors/README.md "Required coverage for M4" (agreement/).
	for name, code := range m4Checklist {
		v, ok := byName[name]
		if !ok {
			t.Errorf("M4 checklist: no vector %s", name)
			continue
		}
		got := ""
		if v.exp.Error != nil {
			got = *v.exp.Error
		}
		if got != code {
			t.Errorf("M4 checklist: %s expects %q, checklist says %q", name, got, code)
		}
	}
	m4, m4v05, m4v06 := g.m4Vectors()
	for _, v := range append(append(m4, m4v05...), m4v06...) {
		if _, ok := m4Checklist[v.name]; !ok {
			t.Errorf("M4 vector %s is not in the M4 checklist", v.name)
		}
	}
	// testvectors/README.md "Required coverage for M2b" (agreement/).
	for name, code := range m2bChecklist {
		v, ok := byName[name]
		if !ok {
			t.Errorf("M2b checklist: no vector %s", name)
			continue
		}
		got := ""
		if v.exp.Error != nil {
			got = *v.exp.Error
		}
		if got != code {
			t.Errorf("M2b checklist: %s expects %q, checklist says %q", name, got, code)
		}
	}
	for _, v := range g.kelVectors() {
		if _, ok := m2bChecklist[v.name]; !ok {
			t.Errorf("M2b vector %s is not in the M2b checklist", v.name)
		}
	}
	// Spec version: every VALID or INDETERMINATE vector, except the
	// deliberate unsupported-spec ones, declares warded/0.8 and never an
	// earlier version, but for warded/0.7 in the lineage elements of the
	// continuity vectors (cont-*, checked by TestContinuityCoverage).
	for _, v := range g.agreementVectors() {
		if v.exp.Verdict == "INVALID" || v.usageError || (v.exp.Error != nil && *v.exp.Error == "E_UNSUPPORTED_SPEC") {
			continue
		}
		bad := !bytes.Contains(v.bundle, []byte(`"warded/0.8"`))
		for _, old := range []string{"0.1", "0.2", "0.3", "0.4", "0.5", "0.6", "0.7"} {
			if old == "0.7" && strings.HasPrefix(v.name, "cont-") {
				continue
			}
			bad = bad || bytes.Contains(v.bundle, []byte(`"warded/`+old+`"`))
		}
		if bad {
			t.Errorf("%s: bundle is not a warded/0.8 bundle", v.name)
		}
	}
	ccodes := map[string]bool{}
	for _, v := range canonicalVectors() {
		ccodes[v.err] = true
		if (v.err == "") != (v.output != nil) {
			t.Errorf("%s: output must be present exactly when valid", v.name)
		}
	}
	for _, c := range []string{"", "E_SIZE", "E_UTF8", "E_JSON", "E_STRING", "E_NUMBER", "E_DUPLICATE_KEY", "E_DEPTH"} {
		if !ccodes[c] {
			t.Errorf("no canonical vector for %q", c)
		}
	}
	names := map[string]bool{}
	for _, v := range canonicalVectors() {
		if names["c/"+v.name] {
			t.Errorf("duplicate name %s", v.name)
		}
		names["c/"+v.name] = true
	}
	for _, v := range g.agreementVectors() {
		if names["a/"+v.name] {
			t.Errorf("duplicate name %s", v.name)
		}
		names["a/"+v.name] = true
	}
}

// checkExpectedShape enforces the RFC-0004 §9.3 table on a hand-written
// expected result.
func checkExpectedShape(t *testing.T, v agrVector) {
	t.Helper()
	e := v.exp
	if e.DependencyCheck != "unsupported" || e.Supersession != "unchecked" {
		t.Errorf("%s: fixed members %q %q", v.name, e.DependencyCheck, e.Supersession)
	}
	// key_revocation is computed, "unchecked" or "fresh" only on a run
	// that did not halt; identities, key_basis, key_freshness and
	// key_snapshots are null exactly when agreement_id is (INVALID or
	// halted, RFC-0004 §9.3), each sorted. "fresh" needs a witnessed
	// identity, so at least one key_freshness entry.
	if e.KeyRevocation != "unsupported" && ((e.KeyRevocation != "unchecked" && e.KeyRevocation != "fresh") || e.AgreementID == nil) {
		t.Errorf("%s: key_revocation %q", v.name, e.KeyRevocation)
	}
	if e.KeyRevocation == "fresh" && len(e.KeyFreshness) == 0 {
		t.Errorf("%s: key_revocation fresh without a key_freshness entry", v.name)
	}
	if (e.Identities == nil) != (e.AgreementID == nil) || (e.KeyBasis == nil) != (e.AgreementID == nil) ||
		(e.KeyFreshness == nil) != (e.AgreementID == nil) {
		t.Errorf("%s: identities, key_basis and key_freshness must be null exactly when agreement_id is", v.name)
	}
	checkKeyReports(t, v.name, e.Identities, e.KeyBasis)
	checkSnapshotIDs(t, v.name, e.Identities, e.KeySnapshots)
	if (e.DelegationRevocation == nil) != (e.Authority == nil) {
		t.Errorf("%s: delegation_revocation and authority must be null together", v.name)
	}
	// agreement_id, lineage, depends_on, delegation_revocation and
	// authority are null together: on INVALID and on halted runs
	// (RFC-0004 §9.3).
	if (e.AgreementID == nil) != (e.Lineage == nil) || (e.AgreementID == nil) != (e.DependsOn == nil) || (e.AgreementID == nil) != (e.Authority == nil) {
		t.Errorf("%s: agreement_id, lineage, depends_on and authority must be null together", v.name)
	}
	if e.AgreementID != nil {
		if e.VersionID == nil {
			t.Errorf("%s: agreement_id without version_id", v.name)
		} else if len(e.Lineage) == 0 && *e.AgreementID != *e.VersionID {
			t.Errorf("%s: a version 1 has agreement_id = version_id", v.name)
		} else if len(e.Lineage) > 0 && *e.AgreementID != e.Lineage[0] {
			t.Errorf("%s: agreement_id must be lineage[0]", v.name)
		}
	}
	if e.Error != nil && *e.Error == "E_LINEAGE_MISSING" && (e.VersionID == nil || e.AgreementID != nil || e.State != nil) {
		t.Errorf("%s: E_LINEAGE_MISSING halts with only version_id set", v.name)
	}
	switch e.Verdict {
	case "INVALID":
		if e.AgreementID != nil || e.State != nil || e.MissingConsents != nil || e.Window != nil || e.Authority != nil {
			t.Errorf("%s: INVALID with non-null fields", v.name)
		}
	case "VALID":
		if e.Error != nil || e.Window == nil || e.Authority == nil || e.State == nil || *e.State != "ACCEPTED" {
			t.Errorf("%s: VALID shape", v.name)
		}
	case "INDETERMINATE":
		if e.Error == nil || e.Window != nil {
			t.Errorf("%s: INDETERMINATE shape", v.name)
		}
	default:
		t.Errorf("%s: verdict %q", v.name, e.Verdict)
	}
	if e.Authority != nil {
		dr := *e.DelegationRevocation
		if (len(e.Authority) == 0) != (dr == "none") {
			t.Errorf("%s: delegation_revocation %q with %d entries", v.name, dr, len(e.Authority))
		}
		unchecked := false
		for _, a := range e.Authority {
			if len(a.Chain) == 0 || len(a.Chain) != len(a.StatusTimes) {
				t.Errorf("%s: chain and status_times lengths", v.name)
			}
			for _, st := range a.StatusTimes {
				if st == nil {
					unchecked = true
				}
			}
		}
		if len(e.Authority) > 0 && unchecked != (dr == "unchecked") {
			t.Errorf("%s: delegation_revocation %q inconsistent with status_times", v.name, dr)
		}
	}
}

// m2Checklist maps each item of the README M2 coverage list to the vector
// that covers it and its expected first code ("" for VALID).
var m2Checklist = map[string]string{
	// Valid baselines.
	"dlg-valid-one-link-status":             "",
	"dlg-valid-one-link-check-none":         "",
	"dlg-valid-two-link-mixed":              "",
	"dlg-valid-two-delegated-reverse-order": "",
	"dlg-valid-unused-objects":              "",
	"dlg-valid-empty-members":               "",
	"dlg-valid-absent-members":              "",
	"dlg-status-times-greatest":             "",
	"dlg-fixed-delegation-id":               "",
	// Integer time arithmetic.
	"dlg-fresh-at-max-age-bound":        "",
	"dlg-stale-one-second-before-bound": "E_REVOCATION_STALE",
	"dlg-fresh-issued-at-equals-at":     "",
	"dlg-stale-issued-after-at":         "E_REVOCATION_STALE",
	"dlg-fresh-year-0001":               "",
	"dlg-fresh-year-9999":               "",
	"dlg-fresh-max-age-60-bound":        "",
	"dlg-fresh-max-age-31536000-bound":  "",
	"dlg-schema-max-age-59":             "E_SCHEMA",
	"dlg-schema-max-age-31536001":       "E_SCHEMA",
	"dlg-check-none-leap-day-86400":     "",
	"dlg-check-none-leap-day-86401":     "E_VALIDITY",
	"dlg-check-none-2100-86400":         "",
	"dlg-check-none-2100-86401":         "E_VALIDITY",
	// Validity bounds.
	"dlg-at-equals-not-before":  "",
	"dlg-not-yet-valid":         "E_AUTHORITY_NOT_YET_VALID",
	"dlg-expired-at-not-after":  "E_AUTHORITY_EXPIRED",
	"dlg-check-none-86401":      "E_VALIDITY",
	"dlg-validity-equal-bounds": "E_VALIDITY",
	// Chain length.
	"dlg-chain-8-links":                         "",
	"dlg-chain-9-links":                         "E_AUTHORITY_CHAIN",
	"dlg-chain-9-links-root-missing":            "E_AUTHORITY_CHAIN",
	"dlg-chain-9-links-root-missing-truncation": "E_AUTHORITY_CHAIN",
	// Ordering conflicts.
	"dlg-order-missing-link-bad-signature":   "E_SIGNATURE",
	"dlg-order-missing-before-amplification": "E_AUTHORITY_MISSING",
	"dlg-order-revoked-and-expired":          "E_REVOKED",
	"dlg-order-stale-and-revoked":            "E_REVOKED",
	"dlg-order-scope-then-amplification":     "E_SCOPE",
	"dlg-order-amplification-then-scope":     "E_AMPLIFICATION",
	"dlg-revoked-root-other-time":            "E_REVOKED",
	// Revocation and freshness.
	"dlg-revoked-root":                 "E_REVOKED",
	"dlg-revoked-root-revoking-first":  "E_REVOKED",
	"dlg-revoked-root-revoking-last":   "E_REVOKED",
	"dlg-revoked-intermediate":         "E_REVOKED",
	"dlg-revoked-by-other-issuer":      "",
	"dlg-r1-attack-omitted-revocation": "E_REVOCATION_STALE",
	"dlg-status-active-and-revoked":    "E_SCHEMA",
	"dlg-duplicate-status":             "E_DUPLICATE_REVOCATION",
	"dlg-duplicate-delegation":         "E_DUPLICATE_DELEGATION",
	"dlg-unused-status-alg-x":          "E_UNSUPPORTED_ALG",
	"dlg-used-delegation-alg-x":        "E_UNSUPPORTED_ALG",
	"dlg-revoking-status-alg-x":        "E_UNSUPPORTED_ALG",
	"dlg-status-256-ids":               "",
	"dlg-status-257-active":            "E_SCHEMA",
	"dlg-status-257-revoked":           "E_SCHEMA",
	"dlg-active-by-delegate":           "E_REVOCATION_STALE",
	"dlg-active-by-third-party":        "E_REVOCATION_STALE",
	"dlg-active-leaf-by-root-issuer":   "E_REVOCATION_STALE",
	"dlg-stale-root-check-none-leaf":   "E_REVOCATION_STALE",
	"dlg-stale-root-fresh-leaf":        "E_REVOCATION_STALE",
	"dlg-stale-intermediate":           "E_REVOCATION_STALE",
	"dlg-revoked-check-none-root":      "E_REVOKED",
	"dlg-revoked-check-none-leaf":      "E_REVOKED",
	// Signers and keys.
	"dlg-consent-small-order-signer":    "E_KEY",
	"dlg-consent-signer-is-participant": "E_SIGNER_MISMATCH",
	"dlg-issuer-equals-audience":        "E_SCHEMA",
	"dlg-issuer-key-rejected":           "E_KEY",
	"dlg-audience-key-rejected":         "E_KEY",
	"dlg-status-issuer-key-rejected":    "E_KEY",
	"dlg-delegation-signer-mismatch":    "E_SIGNER_MISMATCH",
	"dlg-status-signer-mismatch":        "E_SIGNER_MISMATCH",
	"dlg-delegation-sig-s-equals-l":     "E_SIGNATURE_ENCODING",
	"dlg-delegation-wrong-tag-consent":  "E_SIGNATURE",
	"dlg-status-sig-s-equals-l":         "E_SIGNATURE_ENCODING",
	"dlg-status-wrong-tag-delegation":   "E_SIGNATURE",
	// Shape and attenuation.
	"dlg-root-issuer-not-participant":     "E_AUTHORITY_CHAIN",
	"dlg-link-issuer-not-parent-audience": "E_AUTHORITY_CHAIN",
	"dlg-leaf-audience-not-signer":        "E_AUTHORITY_CHAIN",
	"dlg-amp-action":                      "E_AMPLIFICATION",
	"dlg-amp-role":                        "E_AMPLIFICATION",
	"dlg-amp-agreements-dropped":          "E_AMPLIFICATION",
	"dlg-amp-agreements-not-subset":       "E_AMPLIFICATION",
	"dlg-amp-counterparties-dropped":      "E_AMPLIFICATION",
	"dlg-amp-counterparties-not-subset":   "E_AMPLIFICATION",
	"dlg-amp-commitments-dropped":         "E_AMPLIFICATION",
	"dlg-amp-delegate-zero-parent":        "E_AMPLIFICATION",
	"dlg-amp-delegate-not-smaller":        "E_AMPLIFICATION",
	"dlg-amp-not-before-earlier":          "E_AMPLIFICATION",
	"dlg-amp-not-after-later":             "E_AMPLIFICATION",
	// Caveats and scope.
	"dlg-scope-action-missing":               "E_SCOPE",
	"dlg-scope-role":                         "E_SCOPE",
	"dlg-scope-agreements":                   "E_SCOPE",
	"dlg-scope-counterparties":               "E_SCOPE",
	"dlg-scope-commitments-none":             "E_SCOPE",
	"dlg-self-dealing-leaf-audience":         "E_SCOPE",
	"dlg-self-dealing-intermediate-audience": "E_SCOPE",
	"dlg-dual-agency":                        "",
	"dlg-schema-empty-roles":                 "E_SCHEMA",
	"dlg-schema-empty-actions":               "E_SCHEMA",
	"dlg-schema-empty-agreements":            "E_SCHEMA",
	"dlg-schema-empty-counterparties":        "E_SCHEMA",
	"dlg-schema-action-trailing-newline":     "E_SCHEMA",
	"dlg-schema-action-uppercase":            "E_SCHEMA",
	"dlg-schema-action-wildcard":             "E_SCHEMA",
	// Schema.
	"dlg-schema-issued-at":                     "E_SCHEMA",
	"dlg-schema-unknown-member":                "E_SCHEMA",
	"dlg-schema-no-not-before":                 "E_SCHEMA",
	"dlg-schema-none-with-max-age":             "E_SCHEMA",
	"dlg-schema-status-without-max-age":        "E_SCHEMA",
	"dlg-schema-check-crl":                     "E_SCHEMA",
	"dlg-schema-delegate-8":                    "E_SCHEMA",
	"dlg-schema-commitments-all":               "E_SCHEMA",
	"dlg-schema-status-unknown-member":         "E_SCHEMA",
	"dlg-schema-status-non-hashref":            "E_SCHEMA",
	"dlg-schema-delegations-33":                "E_SCHEMA",
	"dlg-schema-delegations-object":            "E_SCHEMA",
	"dlg-schema-delegations-null":              "E_SCHEMA",
	"dlg-schema-revocations-33":                "E_SCHEMA",
	"dlg-schema-revocations-object":            "E_SCHEMA",
	"dlg-schema-revocations-null":              "E_SCHEMA",
	"dlg-schema-delegation-not-object":         "E_SCHEMA",
	"dlg-schema-status-not-object":             "E_SCHEMA",
	"dlg-schema-consent-authority-not-hashref": "E_SCHEMA",
	// Spec and identifiers.
	"dlg-warded-0-1-bundle":      "E_UNSUPPORTED_SPEC",
	"dlg-warded-0-2-bundle":      "E_UNSUPPORTED_SPEC",
	"dlg-schema-spec-0-1":        "E_SCHEMA",
	"dlg-schema-spec-0-2":        "E_SCHEMA",
	"dlg-schema-status-spec-0-1": "E_SCHEMA",
	"dlg-schema-status-spec-0-2": "E_SCHEMA",
	// warded/0.4 (RFC-0004 §14.5).
	"dlg-warded-0-3-bundle":      "E_UNSUPPORTED_SPEC",
	"dlg-schema-spec-0-3":        "E_SCHEMA",
	"dlg-schema-status-spec-0-3": "E_SCHEMA",
	"agr-001-negotiation-origin": "",
	// warded/0.5 (RFC-0004 §14.4).
	"dlg-warded-0-4-bundle":      "E_UNSUPPORTED_SPEC",
	"dlg-schema-spec-0-4":        "E_SCHEMA",
	"dlg-schema-status-spec-0-4": "E_SCHEMA",
	// warded/0.6 (RFC-0004 §14.3).
	"dlg-warded-0-5-bundle":      "E_UNSUPPORTED_SPEC",
	"dlg-schema-spec-0-5":        "E_SCHEMA",
	"dlg-schema-status-spec-0-5": "E_SCHEMA",
	// warded/0.7 (RFC-0004 §14.2).
	"dlg-warded-0-6-bundle":      "E_UNSUPPORTED_SPEC",
	"dlg-schema-spec-0-6":        "E_SCHEMA",
	"dlg-schema-status-spec-0-6": "E_SCHEMA",
	// warded/0.8 (RFC-0004 §14.1).
	"dlg-warded-0-7-bundle":      "E_UNSUPPORTED_SPEC",
	"dlg-schema-spec-0-7":        "E_SCHEMA",
	"dlg-schema-status-spec-0-7": "E_SCHEMA",
	// Root caveat rule (D1, warded/0.3).
	"dlg-root-no-caveats":          "E_SCHEMA",
	"dlg-root-no-caveats-unused":   "E_SCHEMA",
	"dlg-root-agreements-only":     "",
	"dlg-root-counterparties-only": "",
	"dlg-nonroot-no-caveats":       "E_AMPLIFICATION",
}

// m4Checklist maps each item of the README M4 coverage list for
// agreement/ (and the M1 items changed by warded/0.5) to the vector that
// covers it and its expected first code ("" for VALID).
var m4Checklist = map[string]string{
	// Changed M1 items (README "Required coverage", indeterminate).
	"lineage-missing":                "E_LINEAGE_MISSING",
	"lineage-missing-bad-validity":   "E_VALIDITY",
	"lineage-missing-unknown-member": "E_SCHEMA",
	// Amendments.
	"amend-v1-own-bundle":                      "",
	"amend-version-2":                          "",
	"amend-version-3":                          "",
	"amend-roles-commitments-changed":          "",
	"amend-participant-added":                  "",
	"amend-consent-agreement-id-is-version-id": "E_WRONG_AGREEMENT",
	"amend-consent-to-v1-in-v1b-bundle":        "E_WRONG_AGREEMENT",
	// Lineage errors.
	"lineage-on-version-1":                         "E_LINEAGE",
	"lineage-one-element-too-many":                 "E_LINEAGE",
	"lineage-one-element-missing":                  "E_LINEAGE_MISSING",
	"lineage-wrong-base":                           "E_LINEAGE",
	"lineage-wrong-order":                          "E_LINEAGE",
	"lineage-element-wrong-version":                "E_LINEAGE",
	"lineage-broken-link":                          "E_LINEAGE",
	"lineage-element-unknown-member":               "E_SCHEMA",
	"lineage-element-spec-0-4":                     "E_SCHEMA",
	"lineage-element-spec-0-5":                     "E_SCHEMA",
	"lineage-element-spec-0-6":                     "E_SCHEMA",
	"lineage-element-key-rejected":                 "E_KEY",
	"lineage-element-duplicate-participant":        "E_DUPLICATE_PARTICIPANT",
	"lineage-element-unknown-commitment-author":    "E_UNKNOWN_PARTICIPANT",
	"lineage-element-validity":                     "E_VALIDITY",
	"lineage-participant-dropped":                  "E_PARTICIPANT_DROPPED",
	"lineage-participant-dropped-between-elements": "E_PARTICIPANT_DROPPED",
	"schema-base-on-version-1":                     "E_SCHEMA",
	"schema-version-2-without-base":                "E_SCHEMA",
	"schema-version-33":                            "E_SCHEMA",
	"schema-lineage-32-elements":                   "E_SCHEMA",
	"schema-lineage-not-array":                     "E_SCHEMA",
	"order-validity-before-lineage":                "E_VALIDITY",
	"order-lineage-schema-before-link":             "E_SCHEMA",
	"order-dropped-before-dependency":              "E_PARTICIPANT_DROPPED",
	"order-lineage-element-before-next":            "E_LINEAGE",
	"order-lineage-count-before-elements":          "E_LINEAGE_MISSING",
	"order-link-before-dropped":                    "E_LINEAGE",
	"lineage-element-consent-rule-majority":        "",
	"lineage-element-self-dependency":              "",
	"lineage-element-resolves":                     "",
	"schema-base-not-hashref":                      "E_SCHEMA",
	// New members.
	"depends-on-unpinned":                   "",
	"depends-on-pinned":                     "",
	"depends-on-16-entries":                 "",
	"schema-depends-on-17-entries":          "E_SCHEMA",
	"schema-depends-on-unsorted":            "E_SCHEMA",
	"schema-depends-on-duplicate":           "E_SCHEMA",
	"schema-depends-on-unknown-member":      "E_SCHEMA",
	"schema-depends-on-empty":               "E_SCHEMA",
	"schema-depends-on-version-not-hashref": "E_SCHEMA",
	"dependency-on-own-agreement":           "E_DEPENDENCY",
	"dependency-pins-own-lineage":           "E_DEPENDENCY",
	"resolves-without-instruments":          "",
	"resolves-with-instruments":             "",
	"schema-resolves-outcome-unknown":       "E_SCHEMA",
	"schema-resolves-versions-unsorted":     "E_SCHEMA",
	"schema-resolves-single-version":        "E_SCHEMA",
	"schema-resolves-17-versions":           "E_SCHEMA",
	"schema-resolves-instruments-unsorted":  "E_SCHEMA",
	"schema-resolves-unknown-member":        "E_SCHEMA",
	"resolves-16-versions":                  "",
	"resolves-16-instruments":               "",
	"schema-resolves-17-instruments":        "E_SCHEMA",
	"schema-resolves-instruments-empty":     "E_SCHEMA",
	"schema-resolves-versions-duplicate":    "E_SCHEMA",
	"schema-resolves-instruments-duplicate": "E_SCHEMA",
	"resolves-outcome-exception":            "",
	"resolves-outcome-amendment":            "",
	"resolves-outcome-replacement":          "",
	"resolves-outcome-suspension":           "",
	"resolves-outcome-termination":          "",
	"origin-version-id":                     "",
	"lineage-longest-version-32":            "",
	"lineage-deepest-bundle":                "",
	// Delegated consent (C13, RFC-0003 §7.3).
	"dlg-amendment-scoped-v1":                         "E_SCOPE",
	"dlg-amendment-scoped-v1b":                        "",
	"dlg-amendment-counterparties-only":               "E_SCOPE",
	"dlg-resolution-counterparties-only":              "E_SCOPE",
	"dlg-resolution-scoped-vres":                      "",
	"dlg-amendment-redelegation-counterparties-root":  "E_SCOPE",
	"dlg-resolution-redelegation-counterparties-root": "E_SCOPE",
	"dlg-resolution-redelegation-scoped-root":         "",
}

// TestM4Structure checks the M4 agreement vectors whose point is a
// structural property: the version 1 of every amendment vector has the
// bundle of valid-two-party (README: "the generator builds V1 once"), the
// longest lineage fits in 1 MiB, and every VALID amendment reports its
// lineage.
func TestM4Structure(t *testing.T) {
	g := newGen()
	byName := map[string]agrVector{}
	for _, v := range g.agreementVectors() {
		byName[v.name] = v
	}
	if !bytes.Equal(byName["amend-v1-own-bundle"].bundle, byName["valid-two-party"].bundle) {
		t.Error("amend-v1-own-bundle differs from valid-two-party")
	}
	if l := len(byName["lineage-longest-version-32"].bundle); l > 1<<20 {
		t.Errorf("lineage-longest-version-32: %d bytes", l)
	}
	for name, n := range map[string]int{"amend-version-2": 1, "amend-version-3": 2, "lineage-longest-version-32": 31, "lineage-deepest-bundle": 1} {
		if got := len(byName[name].exp.Lineage); got != n {
			t.Errorf("%s: lineage of %d ids, want %d", name, got, n)
		}
	}
}
