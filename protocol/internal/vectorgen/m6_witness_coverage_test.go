// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/verifier"
)

// TestWitnessCoverage checks the README "Required coverage for M6
// witnesses" list: one named vector per item, both ways, with its verdict
// and first code; and key_freshness, which the generator never defaults
// for a bundle with a witnessed key event, is set exactly when identities
// is.
func TestWitnessCoverage(t *testing.T) {
	g := newGen()
	check := func(kind, prefix string, list map[string]string, got map[string]string) {
		t.Helper()
		for name, want := range list {
			code, ok := got[name]
			if !ok {
				t.Errorf("%s witness checklist: no vector %s", kind, name)
				continue
			}
			if code != want {
				t.Errorf("%s witness checklist: %s expects %q, checklist says %q", kind, name, code, want)
			}
		}
		for name := range got {
			if _, ok := list[name]; !ok && strings.HasPrefix(name, prefix) {
				t.Errorf("%s vector %s is not in the witness checklist", kind, name)
			}
		}
	}

	keys := map[string]string{}
	for _, v := range g.keyVectors() {
		keys[v.name] = verdictCode(v.exp.Verdict, v.exp.Error)
	}
	check("keys", "witnessed-", witnessKeysChecklist, keys)

	agr := map[string]string{}
	for _, v := range g.agreementVectors() {
		agr[v.name] = verdictCode(v.exp.Verdict, v.exp.Error)
		if strings.HasPrefix(v.name, "witness-") && (v.exp.KeyFreshness == nil) != (v.exp.Identities == nil) {
			t.Errorf("%s: key_freshness and identities disagree on null", v.name)
		}
	}
	check("agreement", "witness-", witnessAgreementChecklist, agr)

	req := map[string]string{}
	for _, v := range g.requestVectors() {
		req[v.name] = verdictCode(v.exp.Verdict, v.exp.Error)
	}
	check("request", "witness-", witnessRequestChecklist, req)

	neg := map[string]string{}
	for _, v := range g.negotiationVectors() {
		neg[v.name] = verdictCode(v.exp.Verdict, v.exp.Error)
		// The outer record never reads checkpoints: its key_revocation is
		// never "fresh" (RFC-0002 §9.4, RFC-0005 §11.3).
		if v.exp.KeyRevocation == "fresh" {
			t.Errorf("%s: outer key_revocation fresh", v.name)
		}
	}
	check("negotiation", "witness-", witnessNegChecklist, neg)

	// The witnessed identities are witnessed from their inceptions, by
	// witness-1 to witness-3 with threshold 2 and max_age 86400 (stdW).
	for _, name := range []string{"alice-x", "bob-x"} {
		w := g.incs[name].ev.Witnesses
		if w == nil || w.Threshold != 2 || w.MaxAge != 86400 || len(w.Keys) != 3 {
			t.Errorf("%s: inception witnesses %+v", name, w)
		}
	}
}

// TestWitnessPermutations checks the permutation property of
// witness_checkpoints (RFC-0002 §6.5, §7.6): reordering the elements of
// the member changes at most the error of a result, never another member.
// Every agreement and request vector with two or more checkpoints is
// verified under every order of at most five elements, and under a few
// orders of a longer list (orders).
func TestWitnessPermutations(t *testing.T) {
	g := newGen()
	verify := func(bundle []byte, at string, h vecHistory) []byte {
		r, err := verifier.VerifyWithHistory(bundle, at, h.input())
		if err != nil {
			t.Fatal(err)
		}
		r.Error = nil
		j, _ := json.Marshal(r)
		return j
	}
	verifyRequest := func(bundle []byte, at string, h vecHistory) []byte {
		r, err := verifier.VerifyRequestWithHistory(bundle, at, h.input())
		if err != nil {
			t.Fatal(err)
		}
		r.Error = nil
		j, _ := json.Marshal(r)
		return j
	}
	// check reports whether bundle has two or more checkpoints, after
	// verifying the other orders.
	check := func(name string, bundle []byte, at string, h vecHistory, run func([]byte, string, vecHistory) []byte) bool {
		b, err := canonical.Parse(bundle)
		if err != nil || b.Kind != canonical.KindObject {
			return false
		}
		cps, ok := b.Get("witness_checkpoints")
		if !ok || cps.Kind != canonical.KindArray || len(cps.Elems) < 2 {
			return false
		}
		base := run(bundle, at, h)
		for _, order := range orders(len(cps.Elems)) {
			p := make([]canonical.Value, len(order))
			for i, j := range order {
				p[i] = cps.Elems[j]
			}
			if got := run(pretty(set(b, "witness_checkpoints", canonical.Array(p...))), at, h); !bytes.Equal(got, base) {
				t.Errorf("%s: order %v changes more than the error:\n  %s\n  %s", name, order, base, got)
			}
		}
		return true
	}
	agr, req := 0, 0
	for _, v := range g.agreementVectors() {
		if !v.usageError && check(v.name, v.bundle, v.at, v.history, verify) {
			agr++
		}
	}
	for _, v := range g.requestVectors() {
		if !v.usageError && check(v.name, v.bundle, v.at, v.history, verifyRequest) {
			req++
		}
	}
	if agr < 50 || req < 8 {
		t.Errorf("%d agreement and %d request vectors with two or more checkpoints, want at least 50 and 8", agr, req)
	}
}

// orders returns every order of n elements for n <= 5, otherwise the
// reversed order and three rotations: by one element, by half the list,
// and by all elements but one.
func orders(n int) [][]int {
	if n <= 5 {
		var out [][]int
		var perm func(prefix []int, rest []int)
		perm = func(prefix, rest []int) {
			if len(rest) == 0 {
				out = append(out, append([]int{}, prefix...))
				return
			}
			for i := range rest {
				next := append(append([]int{}, rest[:i]...), rest[i+1:]...)
				perm(append(prefix, rest[i]), next)
			}
		}
		all := make([]int, n)
		for i := range all {
			all[i] = i
		}
		perm(nil, all)
		return out
	}
	var out [][]int
	rev := make([]int, n)
	for i := range rev {
		rev[i] = n - 1 - i
	}
	out = append(out, rev)
	for _, k := range []int{1, n / 2, n - 1} {
		r := make([]int, n)
		for i := range r {
			r[i] = (i + k) % n
		}
		out = append(out, r)
	}
	return out
}

// witnessKeysChecklist maps each keys/ item of the README "Required
// coverage for M6 witnesses" list to its verdict and error code.
var witnessKeysChecklist = map[string]string{
	"witnessed-inception":                   "VALID",
	"witnessed-adoption":                    "VALID",
	"witnessed-drop":                        "VALID",
	"witnessed-terminal":                    "VALID",
	"witnessed-hard-rotation":               "VALID",
	"witnessed-schema-no-witnesses":         "INVALID E_SCHEMA",
	"witnessed-schema-plain-type":           "INVALID E_SCHEMA",
	"witnessed-schema-extra-member":         "INVALID E_SCHEMA",
	"witnessed-schema-max-age-missing":      "INVALID E_SCHEMA",
	"witnessed-keys-empty":                  "INVALID E_SCHEMA",
	"witnessed-keys-9":                      "INVALID E_SCHEMA",
	"witnessed-keys-not-ascending":          "INVALID E_SCHEMA",
	"witnessed-keys-duplicate":              "INVALID E_SCHEMA",
	"witnessed-keys-warded":                 "INVALID E_SCHEMA",
	"witnessed-keys-8":                      "VALID",
	"witnessed-threshold-0":                 "INVALID E_SCHEMA",
	"witnessed-threshold-above-keys":        "INVALID E_SCHEMA",
	"witnessed-max-age-59":                  "INVALID E_SCHEMA",
	"witnessed-max-age-31536001":            "INVALID E_SCHEMA",
	"witnessed-max-age-60":                  "VALID",
	"witnessed-max-age-31536000":            "VALID",
	"witnessed-key-rejected":                "INVALID E_KEY",
	"witnessed-k7-op-key":                   "INVALID E_KEL",
	"witnessed-k7-committed":                "INVALID E_KEL",
	"witnessed-k9-new-op-key":               "INVALID E_KEL",
	"witnessed-k9-ancestor-op-key":          "INVALID E_KEL",
	"witnessed-k9-own-next":                 "INVALID E_KEL",
	"witnessed-k9-terminal-ancestor-op-key": "INVALID E_KEL",
	"witnessed-k9-former-witness-plain":     "VALID",
	"witnessed-k9-former-witness":           "INVALID E_KEL",
	"witnessed-below-threshold":             "INVALID E_KEL_AUTHORITY",
	"witnessed-reserved-type-beside":        "INDETERMINATE E_UNSUPPORTED_KEY_EVENT",
	"witnessed-fork":                        "INDETERMINATE E_KEL_DUPLICITY",
	"witnessed-k7-signer-first":             "INVALID E_KEL_AUTHORITY",
	"witnessed-k9-older-ancestor-op-key":    "INVALID E_KEL",
	"witnessed-k9-parent-rotation-keys":     "VALID",
	"witnessed-k9-signer-first":             "INVALID E_KEL_AUTHORITY",
}

// witnessAgreementChecklist maps each agreement/ item of the README
// "Required coverage for M6 witnesses" list to its verdict and error code.
// The carry-forwards with witnessed participants (X6) are continuity
// vectors (cont-*), listed in contAgreementChecklist.
var witnessAgreementChecklist = map[string]string{
	"witness-fresh":                            "VALID",
	"witness-quorum-time":                      "VALID",
	"witness-one-checkpoint":                   "INDETERMINATE E_KEY_STATE_STALE",
	"witness-same-witness-twice":               "INDETERMINATE E_KEY_STATE_STALE",
	"witness-undesignated-key":                 "INDETERMINATE E_KEY_STATE_STALE",
	"witness-age-max-age":                      "VALID",
	"witness-age-max-age-plus-1":               "INDETERMINATE E_KEY_STATE_STALE",
	"witness-issued-at-verification-time":      "VALID",
	"witness-issued-after-verification-time":   "INDETERMINATE E_KEY_STATE_STALE",
	"witness-checkpoint-of-parent":             "VALID",
	"witness-conflict-after-verification-time": "VALID",
	"witness-wrong-sequence":                   "INDETERMINATE E_KEY_STATE_CONFLICT",
	"witness-conflict-older-than-max-age":      "INDETERMINATE E_KEY_STATE_CONFLICT",
	"witness-head-of-other-identity":           "INDETERMINATE E_KEY_STATE_CONFLICT",
	"witness-tip-max-age":                      "INDETERMINATE E_KEY_STATE_STALE",
	"witness-fresh-year-0001":                  "VALID",
	"witness-s4-within-max-age":                "VALID",
	"witness-s4-beyond-max-age":                "INDETERMINATE E_KEY_STATE_STALE",
	"witness-s4-conflict":                      "INDETERMINATE E_KEY_STATE_CONFLICT",
	"witness-s4-rotation-presented":            "INDETERMINATE E_KEY_COMPROMISED",
	"witness-compromised-and-stale":            "INDETERMINATE E_KEY_COMPROMISED",
	"witness-gap-fresh":                        "INDETERMINATE E_KEL_MISSING",
	"witness-gap-dangling-head":                "INDETERMINATE E_KEL_MISSING",
	"witness-log-missing":                      "INDETERMINATE E_KEL_MISSING",
	"witness-adoption-withheld":                "VALID",
	"witness-adoption-withheld-checkpoint":     "VALID",
	"witness-adoption-withheld-new-key":        "INDETERMINATE E_KEY_UNKNOWN",
	"witness-delegated-fresh":                  "VALID",
	"witness-delegated-stale":                  "INDETERMINATE E_KEY_STATE_STALE",
	"witness-delegated-conflict":               "INDETERMINATE E_KEY_STATE_CONFLICT",
	"witness-delegated-check-none-stale":       "INDETERMINATE E_KEY_STATE_STALE",
	"witness-delegated-expired-and-stale":      "INDETERMINATE E_AUTHORITY_EXPIRED",
	"witness-delegated-stale-and-status-stale": "INDETERMINATE E_KEY_STATE_STALE",
	"witness-revoking-status-fresh":            "INVALID E_REVOKED",
	"witness-revoking-status-stale":            "INVALID E_REVOKED",
	"witness-revoking-status-conflict":         "INVALID E_REVOKED",
	"witness-status-issuer-stale":              "VALID",
	"witness-unjudged-identity":                "VALID",
	"witness-did-key-participant":              "VALID",
	"witness-unwitnessed-participant":          "VALID",
	"witness-dropped":                          "VALID",
	"witness-fork-superseded":                  "VALID",
	"witness-fork-duplicity":                   "INDETERMINATE E_KEL_DUPLICITY",
	"witness-reconfigured-old-witness":         "INDETERMINATE E_KEY_STATE_STALE",
	"witness-reconfigured":                     "VALID",
	"witness-reconfiguration-withheld":         "INDETERMINATE E_KEY_STATE_CONFLICT",
	"witness-terminal-tip":                     "VALID",
	"witness-cp-extra-member":                  "INVALID E_SCHEMA",
	"witness-cp-spec-member":                   "INVALID E_SCHEMA",
	"witness-cp-witness-warded":                "INVALID E_SCHEMA",
	"witness-cp-identity-did-key":              "INVALID E_SCHEMA",
	"witness-cp-sequence-65536":                "INVALID E_SCHEMA",
	"witness-cp-wrong-type":                    "INVALID E_SCHEMA",
	"witness-cp-bad-timestamp":                 "INVALID E_SCHEMA",
	"witness-cp-signature-key-warded":          "INVALID E_SCHEMA",
	"witness-cp-key-rejected":                  "INVALID E_KEY",
	"witness-cp-duplicate":                     "INVALID E_DUPLICATE_CHECKPOINT",
	"witness-cp-signer-mismatch":               "INVALID E_SIGNER_MISMATCH",
	"witness-cp-signature-encoding":            "INVALID E_SIGNATURE_ENCODING",
	"witness-cp-signature":                     "INVALID E_SIGNATURE",
	"witness-cp-wrong-tag":                     "INVALID E_SIGNATURE",
	"witness-cp-element-order":                 "INVALID E_SIGNATURE",
	"witness-cp-duplicate-alg-unsupported":     "INVALID E_DUPLICATE_CHECKPOINT",
	"witness-cp-duplicate-of-unusable":         "INVALID E_DUPLICATE_CHECKPOINT",
	"witness-step-order-key-event":             "INVALID E_KEL_AUTHORITY",
	"witness-step-order-delegation":            "INVALID E_SIGNATURE",
	"witness-cp-alg-unsupported":               "INDETERMINATE E_UNSUPPORTED_ALG",
	"witness-cp-256":                           "VALID",
	"witness-cp-257":                           "INVALID E_SCHEMA",
	"witness-cp-not-array":                     "INVALID E_SCHEMA",
	"witness-cp-null":                          "INVALID E_SCHEMA",
	"witness-note-order-key-event":             "INDETERMINATE E_UNSUPPORTED_KEY_EVENT",
	"witness-note-order-checkpoint":            "INDETERMINATE E_UNSUPPORTED_ALG",
	"witness-bundle-spec-0-7":                  "INDETERMINATE E_UNSUPPORTED_SPEC",
	"witness-bundle-spec-0-9":                  "INDETERMINATE E_UNSUPPORTED_SPEC",
	"witness-fork-configuration":               "VALID",
	"witness-fork-branch-witnesses":            "INDETERMINATE E_KEY_STATE_STALE",
	"witness-cp-head-not-hashref":              "INVALID E_SCHEMA",
	"witness-cp-duplicate-before-signer":       "INVALID E_DUPLICATE_CHECKPOINT",
	"witness-cp-signer-before-alg":             "INVALID E_SIGNER_MISMATCH",
	"witness-equal-times":                      "VALID",
	// A fork from a state without witnesses (ADR-0012, clarification 9); with a
	// supplied key history, see snapshotAgreementChecklist.
	"witness-adoption-presented": "INDETERMINATE E_KEY_STATE_STALE",
	"witness-adoption-forked":    "VALID",
	// A revocation by another key than the one that signed the link.
	"witness-revoking-status-successor-stale":    "INVALID E_REVOKED",
	"witness-revoking-status-successor-conflict": "INVALID E_REVOKED",
	// Bounds and signature syntax at CP1.
	"witness-cp-sequence-65535":    "INDETERMINATE E_KEY_STATE_CONFLICT",
	"witness-cp-sequence-negative": "INVALID E_SCHEMA",
	"witness-cp-alg-malformed":     "INVALID E_SCHEMA",
	"witness-cp-value-malformed":   "INVALID E_SCHEMA",
}

// witnessRequestChecklist maps each request/ item of the README "Required
// coverage for M6 witnesses" list to its verdict and error code.
var witnessRequestChecklist = map[string]string{
	"witness-owner":                       "VALID",
	"witness-owner-stale":                 "INDETERMINATE E_KEY_STATE_STALE",
	"witness-owner-stale-request-expired": "INDETERMINATE E_REQUEST_EXPIRED",
	"witness-owner-conflict":              "INDETERMINATE E_KEY_STATE_CONFLICT",
	"witness-request-cp-signature":        "INVALID E_SIGNATURE",
	"witness-request-cp-257":              "INVALID E_SCHEMA",
	"witness-request-order-args":          "INVALID E_REQUEST_ARGS",
	"witness-request-order-delegation":    "INVALID E_SIGNATURE",
	"witness-bound-fresh":                 "VALID",
	"witness-bound-embedded-stale":        "INDETERMINATE E_AGREEMENT_UNCONFIRMED",
	"witness-bound-request-stale":         "INDETERMINATE E_KEY_STATE_STALE",
	"witness-request-cp-alg-unsupported":  "INDETERMINATE E_UNSUPPORTED_ALG",
	// The checkpoint steps of RFC-0007 §10 that no vector above reaches (CP3
	// is x-request-duplicate-checkpoint's).
	"witness-request-cp-schema":             "INVALID E_SCHEMA",
	"witness-request-cp-key":                "INVALID E_KEY",
	"witness-request-cp-signer-mismatch":    "INVALID E_SIGNER_MISMATCH",
	"witness-request-cp-signature-encoding": "INVALID E_SIGNATURE_ENCODING",
	// A fork from a state without witnesses (ADR-0012, clarification 9).
	"witness-owner-adoption-forked": "VALID",
}

// witnessNegChecklist maps each negotiation/ item of the README "Required
// coverage for M6 witnesses" list to its verdict and error code.
var witnessNegChecklist = map[string]string{
	"witness-negotiation-fresh":                      "VALID",
	"witness-negotiation-stale":                      "VALID",
	"witness-negotiation-embedded-checkpoint-forged": "VALID",
	"witness-negotiation-outer-checkpoints":          "INVALID E_SCHEMA",
}
