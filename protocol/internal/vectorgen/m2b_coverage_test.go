// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// checkKeyReports enforces RFC-0002 §7.5 on hand-written identities and
// key_basis members: reports sorted by identifier without duplicates,
// tip, sequence and terminal null together, fork at least 1, compromised
// sorted; key_basis sorted by actor, key and basis without duplicates,
// each entry's actor reported in identities.
func checkKeyReports(t *testing.T, name string, ids []idReport, basis []basisEntry) {
	t.Helper()
	reported := map[string]bool{}
	for i, r := range ids {
		if !identity.IsDIDWarded(r.Identity) {
			t.Errorf("%s: report of %q, not a did:warded", name, r.Identity)
		}
		if i > 0 && ids[i-1].Identity >= r.Identity {
			t.Errorf("%s: identities not sorted by identifier", name)
		}
		reported[r.Identity] = true
		if (r.Tip == nil) != (r.Sequence == nil) || (r.Tip == nil) != (r.Terminal == nil) {
			t.Errorf("%s: tip, sequence and terminal must be null together", name)
		}
		if r.Tip == nil && (r.Fork != nil || len(r.Compromised) != 0) {
			t.Errorf("%s: a report without inception has fork null and compromised []", name)
		}
		if r.Fork != nil && *r.Fork < 1 {
			t.Errorf("%s: fork %d", name, *r.Fork)
		}
		if r.Compromised == nil || !sort.StringsAreSorted(r.Compromised) {
			t.Errorf("%s: compromised must be a sorted array", name)
		}
	}
	for i, b := range basis {
		if b.Basis != "superseded" && b.Basis != "sealed" {
			t.Errorf("%s: basis %q", name, b.Basis)
		}
		if !reported[b.Actor] {
			t.Errorf("%s: key_basis actor %s not in identities", name, b.Actor)
		}
		if i > 0 {
			p := basis[i-1]
			if p.Actor > b.Actor || (p.Actor == b.Actor && (p.Key > b.Key || (p.Key == b.Key && p.Basis >= b.Basis))) {
				t.Errorf("%s: key_basis not sorted or has a duplicate", name)
			}
		}
	}
}

// TestKeysCoverage checks the parts of the README "Required coverage for
// M2b" list for keys/ that can be checked mechanically: every code, the
// shape of every expected result, the permutation twins, and one named
// vector per item.
func TestKeysCoverage(t *testing.T) {
	g := newGen()
	byName := map[string]keyVector{}
	codes, cats := map[string]bool{}, map[string]bool{}
	for _, v := range g.keyVectors() {
		if _, dup := byName[v.name]; dup {
			t.Errorf("duplicate name %s", v.name)
		}
		byName[v.name] = v
		cats[v.category] = true
		if v.desc == "" {
			t.Errorf("%s: no description", v.name)
		}
		e := v.exp
		switch e.Verdict {
		case "VALID":
			if e.Error != nil || e.Identities == nil {
				t.Errorf("%s: VALID shape", v.name)
			}
		case "INDETERMINATE":
			if e.Error == nil || e.Identities == nil {
				t.Errorf("%s: INDETERMINATE shape", v.name)
			}
		case "INVALID":
			if e.Error == nil || e.Identities != nil {
				t.Errorf("%s: INVALID shape", v.name)
			}
		default:
			t.Errorf("%s: verdict %q", v.name, e.Verdict)
		}
		if e.Error != nil {
			codes[*e.Error] = true
		}
		checkKeyReports(t, v.name, e.Identities, nil)
	}
	for _, c := range []string{"E_JSON", "E_DUPLICATE_KEY", "E_SCHEMA", "E_UNSUPPORTED_KEY_EVENT", "E_KEY", "E_DUPLICATE_KEY_EVENT",
		"E_UNSUPPORTED_ALG", "E_SIGNATURE_ENCODING", "E_SIGNATURE", "E_KEL_AUTHORITY", "E_KEL", "E_KEL_MISSING", "E_KEL_DUPLICITY"} {
		if !codes[c] {
			t.Errorf("no keys vector for %s", c)
		}
	}
	for _, c := range []string{"valid", "invalid", "indeterminate"} {
		if !cats[c] {
			t.Errorf("no keys vector in category %s", c)
		}
	}
	for name, code := range keysChecklist {
		v, ok := byName[name]
		if !ok {
			t.Errorf("keys checklist: no vector %s", name)
			continue
		}
		got := v.exp.Verdict
		if v.exp.Error != nil {
			got += " " + *v.exp.Error
		}
		if got != code {
			t.Errorf("keys checklist: %s expects %q, checklist says %q", name, got, code)
		}
	}
	// The witnessed key event vectors of M6 (witnessed-*) are
	// TestWitnessCoverage's.
	for name := range byName {
		if _, ok := keysChecklist[name]; !ok && !strings.HasPrefix(name, "witnessed-") {
			t.Errorf("keys vector %s is not in the keys checklist", name)
		}
	}
	// Permutation twins (K8 does not depend on order): same result,
	// different bytes.
	for _, set := range [][]string{
		{"twins-several-identities-1", "twins-several-identities-2", "twins-several-identities-3"},
		{"twins-fork-1", "twins-fork-2", "twins-fork-3"},
		{"reserved-type-before-alg", "reserved-type-after-alg"},
		{"twins-two-forks-1", "twins-two-forks-2"},
	} {
		first := byName[set[0]]
		fj, _ := json.Marshal(first.exp)
		for _, n := range set[1:] {
			v := byName[n]
			vj, _ := json.Marshal(v.exp)
			if !bytes.Equal(fj, vj) || bytes.Equal(first.log, v.log) {
				t.Errorf("%s and %s are not permutation twins", set[0], n)
			}
		}
	}
}

// TestM2bStructure checks the M2b vectors whose point is a structural
// property: the vectors kept as named duplicates of another vector, the
// candidate result of an embedded bundle equal to its standalone result,
// and the descriptions of the fixed constructions.
func TestM2bStructure(t *testing.T) {
	g := newGen()
	agr := map[string]agrVector{}
	for _, v := range g.agreementVectors() {
		agr[v.name] = v
	}
	neg := map[string]negVector{}
	for _, v := range g.negotiationVectors() {
		neg[v.name] = v
	}
	for a, b := range map[string]string{
		"kel-declaration-withheld":             "kel-soft-rotation",
		"kel-resigned-delegation-out-of-reach": "kel-revoking-status-own-key",
	} {
		if !bytes.Equal(agr[a].bundle, agr[b].bundle) {
			t.Errorf("%s differs from %s", a, b)
		}
	}
	if !bytes.Equal(neg["kel-unestablished-join-resigned"].bundle, neg["kel-outer-declaration"].bundle) {
		t.Error("kel-unestablished-join-resigned differs from kel-outer-declaration")
	}
	// The deepest embedded bundle is the bundle of an agreement vector;
	// its candidate result equals that vector's expected result.
	standalone := agr["kel-limit-deepest-bundle"]
	var nb struct {
		Agreements []json.RawMessage `json:"agreements"`
	}
	if err := json.Unmarshal(neg["kel-limit-deepest-embedded-key-events"].bundle, &nb); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range nb.Agreements {
		if canonicalEqual(t, a, standalone.bundle) {
			found = true
		}
	}
	if !found {
		t.Error("kel-limit-deepest-embedded-key-events does not embed the bundle of kel-limit-deepest-bundle")
	}
	sj, _ := json.Marshal(standalone.exp)
	matched := false
	for _, c := range neg["kel-limit-deepest-embedded-key-events"].exp.Candidates {
		if c.VersionID == *standalone.exp.VersionID {
			cj, _ := json.Marshal(c.Result)
			matched = bytes.Equal(cj, sj)
		}
	}
	if !matched {
		t.Error("the embedded candidate result differs from the standalone result")
	}
	// The fixed constructions quote their values.
	for name, needles := range map[string][]string{
		"kel-fixed-seal-consent":            {"warded/v1/statement-seal", "warded/v1/consent"},
		"kel-fixed-seals-delegation-status": {"warded/v1/delegation", "warded/v1/revocation-status"},
	} {
		for _, n := range needles {
			if !strings.Contains(agr[name].desc, n) {
				t.Errorf("%s: description does not quote %s", name, n)
			}
		}
	}
	if !strings.Contains(neg["kel-fixed-seal-event"].desc, "warded/v1/negotiation-event") {
		t.Error("kel-fixed-seal-event: description does not quote its tag")
	}
}

// canonicalEqual reports whether two JSON texts have the same canonical
// form.
func canonicalEqual(t *testing.T, a, b []byte) bool {
	t.Helper()
	va, err := canonical.Parse(a)
	if err != nil {
		t.Fatal(err)
	}
	vb, err := canonical.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(canonical.Encode(va), canonical.Encode(vb))
}

// keysChecklist maps each item of the README M2b coverage list for keys/
// to the vector that covers it: "VERDICT CODE", or "VALID".
var keysChecklist = map[string]string{
	// Constructions.
	"fixed-identity":     "VALID",
	"fixed-commitment":   "VALID",
	"salted-commitments": "VALID",
	// Valid logs.
	"inception-alone":            "VALID",
	"life-cycle":                 "VALID",
	"rotation-keeps-op-key":      "VALID",
	"rotation-all-rotation-keys": "VALID",
	"threshold-one":              "VALID",
	"nine-signatures":            "VALID",
	"two-identities":             "VALID",
	"empty-log":                  "VALID",
	"rotation-before-parent":     "VALID",
	"twins-several-identities-1": "VALID",
	"twins-several-identities-2": "VALID",
	"twins-several-identities-3": "VALID",
	"twins-fork-1":               "INDETERMINATE E_KEL_DUPLICITY",
	"twins-fork-2":               "INDETERMINATE E_KEL_DUPLICITY",
	"twins-fork-3":               "INDETERMINATE E_KEL_DUPLICITY",
	// P1 and L1.
	"json-malformed":           "INVALID E_JSON",
	"json-duplicate-member":    "INVALID E_DUPLICATE_KEY",
	"log-extra-member":         "INVALID E_SCHEMA",
	"log-spec-member":          "INVALID E_SCHEMA",
	"log-wrong-type":           "INVALID E_SCHEMA",
	"log-without-key-events":   "INVALID E_SCHEMA",
	"log-key-events-not-array": "INVALID E_SCHEMA",
	"log-256-key-events":       "VALID",
	"log-257-key-events":       "INVALID E_SCHEMA",
	// K1, E_SCHEMA.
	"element-not-object":         "INVALID E_SCHEMA",
	"event-spec-member":          "INVALID E_SCHEMA",
	"event-unknown-member":       "INVALID E_SCHEMA",
	"inception-with-identity":    "INVALID E_SCHEMA",
	"inception-with-prev":        "INVALID E_SCHEMA",
	"inception-with-compromised": "INVALID E_SCHEMA",
	"inception-with-seals":       "INVALID E_SCHEMA",
	"rotation-key-without-next":  "INVALID E_SCHEMA",
	"rotation-next-without-key":  "INVALID E_SCHEMA",
	"inception-sequence-1":       "INVALID E_SCHEMA",
	"rotation-sequence-0":        "INVALID E_SCHEMA",
	"rotation-sequence-65536":    "INVALID E_SCHEMA",
	"threshold-0":                "INVALID E_SCHEMA",
	"threshold-above-digests":    "INVALID E_SCHEMA",
	"digests-0":                  "INVALID E_SCHEMA",
	"digests-9":                  "INVALID E_SCHEMA",
	"digests-unsorted":           "INVALID E_SCHEMA",
	"digests-duplicate":          "INVALID E_SCHEMA",
	"compromised-empty":          "INVALID E_SCHEMA",
	"compromised-unsorted":       "INVALID E_SCHEMA",
	"compromised-17":             "INVALID E_SCHEMA",
	"seals-empty":                "INVALID E_SCHEMA",
	"seals-unsorted":             "INVALID E_SCHEMA",
	"seals-257":                  "INVALID E_SCHEMA",
	"seals-256":                  "VALID",
	"nonce-64-bytes":             "VALID",
	"compromised-16":             "VALID",
	"rotation-sequence-65535":    "INDETERMINATE E_KEL_MISSING",
	"nonce-15-bytes":             "INVALID E_SCHEMA",
	"nonce-65-bytes":             "INVALID E_SCHEMA",
	"identity-uppercase":         "INVALID E_SCHEMA",
	"identity-63-digits":         "INVALID E_SCHEMA",
	"identity-did-key":           "INVALID E_SCHEMA",
	"signatures-not-ascending":   "INVALID E_SCHEMA",
	"signatures-same-key":        "INVALID E_SCHEMA",
	"signatures-0":               "INVALID E_SCHEMA",
	"signatures-10":              "INVALID E_SCHEMA",
	"signature-key-warded":       "INVALID E_SCHEMA",
	"type-empty-suffix":          "INVALID E_SCHEMA",
	"type-uppercase-suffix":      "INVALID E_SCHEMA",
	"type-33-character-suffix":   "INVALID E_SCHEMA",
	"type-key-event-log":         "INVALID E_SCHEMA",
	// K1, reserved types.
	"reserved-type":             "INDETERMINATE E_UNSUPPORTED_KEY_EVENT",
	"reserved-type-before-alg":  "INDETERMINATE E_UNSUPPORTED_KEY_EVENT",
	"reserved-type-after-alg":   "INDETERMINATE E_UNSUPPORTED_KEY_EVENT",
	"reserved-type-then-schema": "INVALID E_SCHEMA",
	"type-32-character-suffix":  "INDETERMINATE E_UNSUPPORTED_KEY_EVENT",
	// K2–K7.
	"key-op-rejected":                "INVALID E_KEY",
	"key-compromised-rejected":       "INVALID E_KEY",
	"key-signature-rejected":         "INVALID E_KEY",
	"duplicate-event-identical":      "INVALID E_DUPLICATE_KEY_EVENT",
	"duplicate-event-other-signers":  "INVALID E_DUPLICATE_KEY_EVENT",
	"alg-unsupported":                "INDETERMINATE E_UNSUPPORTED_ALG",
	"alg-unsupported-with-child":     "INDETERMINATE E_UNSUPPORTED_ALG",
	"alg-unsupported-then-invalid":   "INVALID E_SIGNATURE",
	"signature-encoding":             "INVALID E_SIGNATURE_ENCODING",
	"signature-forged":               "INVALID E_SIGNATURE",
	"signature-consent-tag":          "INVALID E_SIGNATURE",
	"signature-forged-then-encoding": "INVALID E_SIGNATURE_ENCODING",
	"inception-two-signers":          "INVALID E_KEL_AUTHORITY",
	"inception-other-signer":         "INVALID E_KEL_AUTHORITY",
	"inception-self-commitment":      "INVALID E_KEL",
	// K9, one vector per clause.
	"k9-identity-not-parent":            "INVALID E_KEL",
	"k9-sequence-not-parent-plus-one":   "INVALID E_KEL",
	"k9-after-terminal":                 "INVALID E_KEL",
	"k9-threshold-not-met":              "INVALID E_KEL_AUTHORITY",
	"k9-extra-signer":                   "INVALID E_KEL_AUTHORITY",
	"k9-op-key-not-signing":             "INVALID E_KEL_AUTHORITY",
	"k9-op-key-revealed":                "INVALID E_KEL_AUTHORITY",
	"k9-revealed-ancestor-op-key":       "INVALID E_KEL_AUTHORITY",
	"k9-compromised-not-ancestor-key":   "INVALID E_KEL",
	"k9-op-key-declared-by-itself":      "INVALID E_KEL",
	"k9-op-key-declared-by-ancestor":    "INVALID E_KEL",
	"k9-rotation-self-commitment":       "INVALID E_KEL",
	"k9-terminal-extra-signer":          "INVALID E_KEL_AUTHORITY",
	"k9-op-key-declared-by-grandparent": "INVALID E_KEL",
	// Order of checks.
	"order-k1-before-k9":   "INVALID E_SCHEMA",
	"order-k9-array-order": "INVALID E_KEL_AUTHORITY",
	// Missing events and forks.
	"missing-parent":    "INDETERMINATE E_KEL_MISSING",
	"missing-inception": "INDETERMINATE E_KEL_MISSING",
	"fork":              "INDETERMINATE E_KEL_DUPLICITY",
	"gap-and-fork":      "INDETERMINATE E_KEL_MISSING",
	"twins-two-forks-1": "INDETERMINATE E_KEL_DUPLICITY",
	"twins-two-forks-2": "INDETERMINATE E_KEL_DUPLICITY",
	// No promotion of a rotation key (K9 clause 3; ADR-0009,
	// confirmation 11).
	"promotion":                        "INVALID E_KEL",
	"promotion-thief-fork":             "INVALID E_KEL",
	"k9-promotion-non-parent-ancestor": "INVALID E_KEL",
	"k9-promotion-never-revealed":      "INVALID E_KEL",
	"k9-promotion-other-branch":        "INDETERMINATE E_KEL_DUPLICITY",
	"k9-promotion-terminal-ancestor":   "INVALID E_KEL",
}

// m2bChecklist maps each item of the README M2b coverage list for
// agreement/ to the vector that covers it and its expected first code
// ("" for VALID).
var m2bChecklist = map[string]string{
	// Judgements.
	"kel-baseline":                   "",
	"kel-all-warded":                 "",
	"kel-all-warded-consent-missing": "E_CONSENT_MISSING",
	"kel-all-warded-delegated":       "",
	"kel-soft-rotation":              "",
	"kel-rotation-keeps-op-key":      "",
	"kel-soft-rotation-delegated":    "",
	"kel-hard-rotation":              "E_KEY_COMPROMISED",
	"kel-fixed-seal-consent":         "",
	"kel-declaration-in-rotation-2":  "E_KEY_COMPROMISED",
	"kel-declaration-withheld":       "",
	"kel-hard-rotation-resigned":     "",
	"kel-hard-rotation-both-copies":  "E_DUPLICATE_CONSENT",
	"kel-terminal-superseded":        "",
	"kel-terminal-key-unknown":       "E_KEY_UNKNOWN",
	// Missing and conflicting key state.
	"kel-no-key-events":                   "E_KEL_MISSING",
	"kel-gap":                             "E_KEL_MISSING",
	"kel-key-unknown":                     "E_KEY_UNKNOWN",
	"kel-fork-superseded":                 "",
	"kel-fork-duplicity":                  "E_KEL_DUPLICITY",
	"kel-fork-declaration":                "E_KEY_COMPROMISED",
	"kel-fork-declaration-sealed":         "E_KEY_COMPROMISED",
	"kel-forgery":                         "E_KEY_UNKNOWN",
	"kel-forgery-with-key-events":         "E_KEY_UNKNOWN",
	"kel-overlap-gap-before-unknown-key":  "E_KEL_MISSING",
	"kel-overlap-gap-before-compromised":  "E_KEL_MISSING",
	"kel-overlap-unknown-key-before-fork": "E_KEY_UNKNOWN",
	"kel-overlap-fork-before-compromised": "E_KEL_DUPLICITY",
	"kel-overlap-fork-before-sealed":      "E_KEL_DUPLICITY",
	"kel-fork-op-key-kept":                "",
	// Delegations and statuses.
	"kel-delegation":                           "",
	"kel-delegation-compromised":               "E_KEY_COMPROMISED",
	"kel-delegation-compromised-root-of-two":   "E_KEY_COMPROMISED",
	"kel-revoking-status-own-key":              "",
	"kel-revoking-status-sealed":               "E_REVOKED",
	"kel-declared-key-revokes-own":             "E_REVOKED",
	"kel-resigned-delegation-out-of-reach":     "",
	"kel-stale-own-key-status":                 "E_REVOCATION_STALE",
	"kel-stale-own-key-status-fresh-added":     "",
	"kel-fixed-seals-delegation-status":        "",
	"kel-fork-status-own-key":                  "",
	"kel-fork-branch-withheld-revokes":         "E_REVOKED",
	"kel-key-basis-order":                      "",
	"kel-unused-delegation-key-events-missing": "",
	"kel-unused-delegation-alg-x":              "E_UNSUPPORTED_ALG",
	"kel-status-forged":                        "E_KEY_UNKNOWN",
	"kel-status-issuer-key-events-missing":     "E_KEL_MISSING",
	"kel-party-key-counterparty-delegate":      "E_PARTY_KEY",
	"kel-party-key-own-op-key":                 "E_PARTY_KEY",
	"kel-party-key-promotion":                  "E_PARTY_KEY",
	"kel-party-key-collusion":                  "E_PARTY_KEY",
	"kel-party-key-middle-link":                "E_PARTY_KEY",
	"kel-scope-counterparty-op-key":            "E_SCOPE",
	"kel-nonroot-link-issued-by-warded":        "E_AUTHORITY_CHAIN",
	// Forms and keys.
	"kel-schema-consent-signature-key-warded":    "E_SCHEMA",
	"kel-schema-delegation-signature-key-warded": "E_SCHEMA",
	"kel-schema-status-signature-key-warded":     "E_SCHEMA",
	"kel-schema-delegation-audience-warded":      "E_SCHEMA",
	"kel-schema-participant-w1":                  "E_SCHEMA",
	"kel-schema-delegation-issuer-w1":            "E_SCHEMA",
	"kel-schema-status-issuer-w1":                "E_SCHEMA",
	"kel-key-consent-rejected":                   "E_KEY",
	"kel-key-delegation-rejected":                "E_KEY",
	"kel-key-status-rejected":                    "E_KEY",
	// Amendments.
	"kel-amend-warded-added":        "",
	"kel-amend-warded-replaces-key": "E_PARTICIPANT_DROPPED",
	// Key event defects in a bundle.
	"kel-defect-schema-unrelated":              "E_SCHEMA",
	"kel-defect-key-unrelated":                 "E_KEY",
	"kel-defect-duplicate-unrelated":           "E_DUPLICATE_KEY_EVENT",
	"kel-defect-encoding-unrelated":            "E_SIGNATURE_ENCODING",
	"kel-defect-forged":                        "E_SIGNATURE",
	"kel-defect-inception-authority-unrelated": "E_KEL_AUTHORITY",
	"kel-defect-self-commitment-unrelated":     "E_KEL",
	"kel-defect-sequence":                      "E_KEL",
	"kel-defect-threshold-unrelated":           "E_KEL_AUTHORITY",
	"kel-defect-order-k1-before-k9":            "E_SCHEMA",
	"kel-defect-order-k9-array-order":          "E_KEL_AUTHORITY",
	// Poisoning (K4 and the reserved type are also defects of K4 and K1).
	"kel-poison-unauthorized-rotation": "E_KEL_AUTHORITY",
	"kel-poison-dangling-unjudged":     "",
	"kel-poison-dangling-judged":       "E_KEL_MISSING",
	"kel-poison-alg-x":                 "E_UNSUPPORTED_ALG",
	"kel-poison-reserved-type":         "E_UNSUPPORTED_KEY_EVENT",
	"kel-poison-unrelated-identity":    "",
	// Order of notes.
	"kel-notes-order-k4-s8-c10":    "E_UNSUPPORTED_ALG",
	"kel-notes-order-s8-c10":       "E_KEY_UNKNOWN",
	"kel-notes-order-c10":          "E_KEL_MISSING",
	"kel-notes-order-k1-k4-s8-c10": "E_UNSUPPORTED_KEY_EVENT",
	// Limits.
	"kel-limit-256-key-events":       "",
	"kel-limit-257-key-events":       "E_SCHEMA",
	"kel-limit-key-events-not-array": "E_SCHEMA",
	"kel-limit-key-events-null":      "E_SCHEMA",
	"kel-limit-deepest-bundle":       "",
	// No promotion of a rotation key (K9 clause 3; ADR-0009,
	// confirmation 11).
	"kel-promotion":            "E_KEL",
	"kel-promotion-thief-fork": "E_KEL",
	// Adding a key event changes what a status revokes (ADR-0009,
	// confirmation 12).
	"kel-added-rotation-revokes": "E_REVOKED",
}

// m2bNegChecklist maps each item of the README M2b coverage list for
// negotiation/ to the vector that covers it: "VERDICT CODE", or "VALID".
var m2bNegChecklist = map[string]string{
	"kel-mvp":                         "VALID",
	"kel-all-warded":                  "VALID",
	"kel-superseded-events":           "VALID",
	"kel-fixed-seal-event":            "VALID",
	"kel-unestablished-invite":        "INDETERMINATE E_KEY_COMPROMISED",
	"kel-unestablished-join":          "INDETERMINATE E_KEY_COMPROMISED",
	"kel-unestablished-join-resigned": "VALID",
	"kel-unestablished-outsider":      "INDETERMINATE E_KEL_MISSING",
	"kel-v9-kel-missing":              "INDETERMINATE E_KEL_MISSING",
	"kel-v9-key-unknown":              "INDETERMINATE E_KEY_UNKNOWN",
	"kel-v9-key-compromised":          "INDETERMINATE E_KEY_COMPROMISED",
	"kel-v9-kel-duplicity":            "INDETERMINATE E_KEL_DUPLICITY",
	// The code of the event with the smaller event_id: with these bytes,
	// e1 (E_KEY_COMPROMISED) sorts before e4 (E_KEY_UNKNOWN).
	"kel-v9-two-codes":                      "INDETERMINATE E_KEY_COMPROMISED",
	"kel-v9-before-g1":                      "INDETERMINATE E_KEY_UNKNOWN",
	"kel-v6-before-v9":                      "INDETERMINATE E_UNSUPPORTED_ALG",
	"kel-k4-before-v9":                      "INDETERMINATE E_UNSUPPORTED_ALG",
	"kel-k1-before-k4-v9":                   "INDETERMINATE E_UNSUPPORTED_KEY_EVENT",
	"kel-warded-invitee":                    "VALID",
	"kel-embedded-key-events-missing":       "VALID",
	"kel-embedded-own-key-events":           "VALID",
	"kel-embedded-declaration":              "VALID",
	"kel-outer-declaration":                 "VALID",
	"kel-outer-unauthorized-rotation":       "INVALID E_KEL_AUTHORITY",
	"kel-schema-founder-w1":                 "INVALID E_SCHEMA",
	"kel-schema-actor-w1":                   "INVALID E_SCHEMA",
	"kel-schema-event-signature-key-warded": "INVALID E_SCHEMA",
	"kel-key-event-rejected":                "INVALID E_KEY",
	"kel-halt-with-key-events":              "INDETERMINATE E_UNSUPPORTED_SPEC",
	"kel-limit-256-key-events":              "VALID",
	"kel-limit-257-key-events":              "INVALID E_SCHEMA",
	"kel-limit-deepest-embedded-key-events": "VALID",
	"kel-unresolved-relied-on":              "INDETERMINATE E_EVENT_MISSING",
	"kel-unresolved-judged":                 "INDETERMINATE E_EVENT_MISSING",
}
