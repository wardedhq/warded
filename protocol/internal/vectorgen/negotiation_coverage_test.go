// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

// TestNegotiationCoverage checks the parts of the README "Required
// coverage for M3" list that can be checked mechanically: every RFC-0005
// §15 code, every inert code, status and state, the §11.3 shape of every
// expected result, the permutation twins, and one named vector per item.
func TestNegotiationCoverage(t *testing.T) {
	vs := newGen().negotiationVectors()
	byName := map[string]negVector{}
	codes, inert, statuses, states, cats := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, v := range vs {
		if _, dup := byName[v.name]; dup {
			t.Errorf("duplicate name %s", v.name)
		}
		byName[v.name] = v
		cats[v.category] = true
		if v.at == "" || v.desc == "" {
			t.Errorf("%s: no verification time or description", v.name)
		}
		if v.exp.Error != nil {
			codes[*v.exp.Error] = true
		}
		if v.exp.State != nil {
			states[*v.exp.State] = true
		}
		for _, in := range v.exp.Inert {
			inert[in.Code] = true
		}
		for _, c := range v.exp.Candidates {
			statuses[c.Status] = true
		}
		checkNegExpectedShape(t, v)
	}
	// Every verdict code of §15 (RFC-0005 §20), the P1 codes included.
	for _, c := range []string{"E_SIZE", "E_UTF8", "E_JSON", "E_STRING", "E_NUMBER", "E_SCHEMA", "E_DUPLICATE_PARTICIPANT", "E_KEY", "E_WRONG_NEGOTIATION",
		"E_DUPLICATE_EVENT", "E_SIGNER_MISMATCH", "E_SIGNATURE_ENCODING", "E_SIGNATURE",
		"E_DUPLICATE_AGREEMENT", "E_UNREFERENCED_AGREEMENT", "E_UNSUPPORTED_SPEC",
		"E_UNSUPPORTED_ADMISSION_POLICY", "E_UNSUPPORTED_ALG", "E_EVENT_MISSING",
		"E_PROPOSAL_CONTENT_MISSING", "E_DEPTH", "E_DUPLICATE_KEY"} {
		if !codes[c] {
			t.Errorf("no negotiation vector for %s", c)
		}
	}
	for _, c := range []string{"E_NOT_INVITED", "E_NOT_MEMBER", "E_CAUSALITY", "E_SELF_INVITE", "E_NOT_PROPOSER", "E_ORIGIN_PROPOSED"} {
		if !inert[c] {
			t.Errorf("no negotiation vector with an inert %s event", c)
		}
	}
	for _, s := range []string{accepted, unattributed, withdrawnSt, rejected, pending} {
		if !statuses[s] {
			t.Errorf("no candidate with status %s", s)
		}
	}
	for _, s := range []string{stOpen, stDiscussion, stPartial, stResolved, stNoAgree} {
		if !states[s] {
			t.Errorf("no negotiation vector in state %s", s)
		}
	}
	for _, c := range []string{"valid", "invalid", "indeterminate", "adversarial"} {
		if !cats[c] {
			t.Errorf("no negotiation vector in category %s", c)
		}
	}

	// Permutation twins (§13): same expected result and category as the
	// original, different bytes.
	twins := 0
	for _, v := range vs {
		of, ok := strings.CutPrefix(v.name, "twin-")
		if !ok {
			continue
		}
		twins++
		o, ok := byName[of]
		if !ok {
			t.Errorf("%s: no original %s", v.name, of)
			continue
		}
		vj, _ := json.Marshal(v.exp)
		oj, _ := json.Marshal(o.exp)
		if !bytes.Equal(vj, oj) {
			t.Errorf("%s: expected result differs from %s", v.name, of)
		}
		if bytes.Equal(v.bundle, o.bundle) {
			t.Errorf("%s: same bytes as %s", v.name, of)
		}
		if v.category != o.category {
			t.Errorf("%s: category %s, original %s", v.name, v.category, o.category)
		}
	}
	if twins < 6 {
		t.Errorf("%d permutation twins, want at least 6", twins)
	}
	// The only order-dependent field: INVALID with two defects.
	a, b := byName["order-invalid-schema-first"], byName["order-invalid-signature-first"]
	if len(a.bundle) != len(b.bundle) || bytes.Equal(a.bundle, b.bundle) {
		t.Error("order-invalid pair is not a permutation")
	}

	for name, code := range m3Checklist {
		v, ok := byName[name]
		if !ok {
			t.Errorf("M3 checklist: no vector %s", name)
			continue
		}
		got := v.exp.Verdict
		if v.exp.Error != nil {
			got += " " + *v.exp.Error
		}
		if got != code {
			t.Errorf("M3 checklist: %s expects %q, checklist says %q", name, got, code)
		}
	}

	// Spec version: every bundle declares warded/0.4 unless its point is
	// another spec; INVALID vectors are exempt.
	for _, v := range vs {
		if v.exp.Verdict == "INVALID" || (v.exp.Error != nil && *v.exp.Error == "E_UNSUPPORTED_SPEC") {
			continue
		}
		if !bytes.Contains(v.bundle, []byte(`"spec": "warded/0.4"`)) {
			t.Errorf("%s: not a warded/0.4 negotiation bundle", v.name)
		}
	}
}

// checkNegExpectedShape enforces RFC-0005 §11.3 on a hand-written
// expected result.
func checkNegExpectedShape(t *testing.T, v negVector) {
	t.Helper()
	e := v.exp
	if e.KeyRevocation != "unsupported" || e.ConflictCheck != "unsupported" || e.Time != "declared" {
		t.Errorf("%s: fixed members %q %q %q", v.name, e.KeyRevocation, e.ConflictCheck, e.Time)
	}
	allNull := e.State == nil && e.Members == nil && e.Heads == nil && e.Inert == nil && e.IgnoredAgreements == nil && e.Candidates == nil
	noneNull := e.State != nil && e.Members != nil && e.Heads != nil && e.Inert != nil && e.IgnoredAgreements != nil && e.Candidates != nil
	halt := e.Error != nil && (*e.Error == "E_UNSUPPORTED_SPEC" || *e.Error == "E_UNSUPPORTED_ADMISSION_POLICY")
	switch {
	case e.Verdict == "INVALID":
		if e.Error == nil || e.NegotiationID != nil || !allNull {
			t.Errorf("%s: INVALID with non-null fields", v.name)
		}
	case e.Verdict == "INDETERMINATE" && halt:
		wantID := *e.Error == "E_UNSUPPORTED_ADMISSION_POLICY"
		if !allNull || (e.NegotiationID != nil) != wantID {
			t.Errorf("%s: halted INDETERMINATE shape", v.name)
		}
	case e.Verdict == "INDETERMINATE":
		if e.Error == nil || e.NegotiationID == nil || !noneNull {
			t.Errorf("%s: INDETERMINATE shape", v.name)
		}
	case e.Verdict == "VALID":
		if e.Error != nil || e.NegotiationID == nil || !noneNull {
			t.Errorf("%s: VALID shape", v.name)
		}
	default:
		t.Errorf("%s: verdict %q", v.name, e.Verdict)
	}
	sortedUnique := func(what string, l []string) {
		if !sort.StringsAreSorted(l) {
			t.Errorf("%s: %s not sorted", v.name, what)
		}
		for i := 1; i < len(l); i++ {
			if l[i] == l[i-1] {
				t.Errorf("%s: %s has a duplicate", v.name, what)
			}
		}
	}
	sortedUnique("members", e.Members)
	sortedUnique("heads", e.Heads)
	sortedUnique("ignored_agreements", e.IgnoredAgreements)
	ev := make([]string, len(e.Inert))
	for i, in := range e.Inert {
		ev[i] = in.Event
	}
	sortedUnique("inert", ev)
	vids := make([]string, len(e.Candidates))
	for i, c := range e.Candidates {
		vids[i] = c.VersionID
		sortedUnique("proposals", c.Proposals)
		sortedUnique("proposers", c.Proposers)
		sortedUnique("counters", c.Counters)
		// participants and unadmitted are in agreement order (§10.1).
		sortedUnique("rejected_by", c.RejectedBy)
		if len(c.Proposals) == 0 || len(c.Proposers) == 0 {
			t.Errorf("%s: candidate without proposals", v.name)
		}
		if c.Result == nil && (c.Status != pending || c.Participants != nil || c.AgreementID != nil) {
			t.Errorf("%s: candidate without result must be PENDING with null participants", v.name)
		}
		if c.Result != nil && c.Result.Verdict == "VALID" && c.AgreementID == nil {
			t.Errorf("%s: VALID candidate without agreement_id", v.name)
		}
		if c.Status == accepted && (c.Result == nil || c.Result.Verdict != "VALID" || len(c.Unadmitted) != 0) {
			t.Errorf("%s: ACCEPTED requires a VALID result and no unadmitted participant", v.name)
		}
		if c.Status == unattributed && (c.Result == nil || c.Result.Verdict != "VALID" || len(c.Unadmitted) == 0) {
			t.Errorf("%s: UNATTRIBUTED requires a VALID result and an unadmitted participant", v.name)
		}
		if c.Status == withdrawnSt && !c.Withdrawn {
			t.Errorf("%s: WITHDRAWN with withdrawn false", v.name)
		}
		if c.Status == rejected && len(c.RejectedBy) == 0 {
			t.Errorf("%s: REJECTED with empty rejected_by", v.name)
		}
	}
	sortedUnique("candidates", vids)
	for _, vid := range e.IgnoredAgreements {
		for _, c := range vids {
			if c == vid {
				t.Errorf("%s: %s both ignored and a candidate", v.name, vid)
			}
		}
	}
}

// m3Checklist maps each item of the README M3 coverage list to the vector
// that covers it: its verdict, then its error code if any.
var m3Checklist = map[string]string{
	// MVP and snapshots.
	"mvp-resolved-self-signed":           "VALID",
	"mvp-resolved-delegated":             "VALID",
	"snapshot-after-e2-open":             "VALID",
	"snapshot-after-e2-agreements-empty": "VALID",
	"snapshot-after-e3-draft":            "VALID",
	"snapshot-after-e5-no-consents":      "VALID",
	// AGR-001 unchanged.
	"origin-proposed-relabel":            "VALID",
	"agr-001-unreferenced":               "INVALID E_UNREFERENCED_AGREEMENT",
	"circumvention-delegation-scoped-v1": "VALID",
	"revocation-retroactive":             "VALID",
	// Verdict codes.
	"wrong-negotiation":                   "INVALID E_WRONG_NEGOTIATION",
	"duplicate-event-identical":           "INVALID E_DUPLICATE_EVENT",
	"duplicate-event-different-signature": "INVALID E_DUPLICATE_EVENT",
	"duplicate-agreement":                 "INVALID E_DUPLICATE_AGREEMENT",
	"unreferenced-agreement-warded-0-3":   "INVALID E_UNREFERENCED_AGREEMENT",
	"unreferenced-agreement-version-2":    "INVALID E_UNREFERENCED_AGREEMENT",
	"event-missing":                       "INDETERMINATE E_EVENT_MISSING",
	"proposal-content-missing":            "INDETERMINATE E_PROPOSAL_CONTENT_MISSING",
	"unsupported-spec-warded-0-3":         "INDETERMINATE E_UNSUPPORTED_SPEC",
	"unsupported-spec-warded-0-5":         "INDETERMINATE E_UNSUPPORTED_SPEC",
	"unsupported-admission-policy":        "INDETERMINATE E_UNSUPPORTED_ADMISSION_POLICY",
	"event-alg-x":                         "INDETERMINATE E_UNSUPPORTED_ALG",
	"founder-key-rejected":                "INVALID E_KEY",
	"invitee-key-rejected":                "INVALID E_KEY",
	"signer-mismatch":                     "INVALID E_SIGNER_MISMATCH",
	"signature-encoding":                  "INVALID E_SIGNATURE_ENCODING",
	"signature-forged":                    "INVALID E_SIGNATURE",
	"signature-consent-tag":               "INVALID E_SIGNATURE",
	"duplicate-founder":                   "INVALID E_DUPLICATE_PARTICIPANT",
	"proposed-warded-0-3-bundle":          "VALID",
	"proposed-version-2":                  "VALID",
	"embedded-depth-31":                   "INVALID E_DEPTH",
	// Schema.
	"schema-prev-unsorted":          "INVALID E_SCHEMA",
	"schema-prev-duplicate":         "INVALID E_SCHEMA",
	"schema-kind-unknown":           "INVALID E_SCHEMA",
	"schema-kind-declare-conflict":  "INVALID E_SCHEMA",
	"schema-kind-resolve":           "INVALID E_SCHEMA",
	"schema-member-of-other-kind":   "INVALID E_SCHEMA",
	"schema-invite-role":            "INVALID E_SCHEMA",
	"schema-event-authority":        "INVALID E_SCHEMA",
	"schema-founders-empty":         "INVALID E_SCHEMA",
	"schema-admission-extra-member": "INVALID E_SCHEMA",
	"schema-event-spec-0-3":         "INVALID E_SCHEMA",
	// Inert codes.
	"inert-not-invited-no-invite":           "VALID",
	"inert-not-invited-founder-with-invite": "VALID",
	"inert-not-invited-wrong-invitee":       "VALID",
	"inert-not-invited-not-in-causal-past":  "VALID",
	"inert-not-member-outsider-propose":     "VALID",
	"inert-causality-concurrent-invite":     "VALID",
	"inert-self-invite":                     "VALID",
	"inert-not-proposer":                    "VALID",
	// Graph shapes.
	"graph-diamond":                       "VALID",
	"graph-out-of-order":                  "VALID",
	"graph-unusable-ancestor":             "INDETERMINATE E_UNSUPPORTED_ALG",
	"graph-honest-descendant-of-inert":    "VALID",
	"graph-member-through-inert-outsider": "VALID",
	"graph-body-reference-to-inert":       "VALID",
	// Concurrency and status precedence.
	"concurrent-same-version":                "VALID",
	"withdraw-concurrent-with-final-consent": "VALID",
	"reject-and-consent-same-participant":    "VALID",
	"reject-by-non-participant":              "VALID",
	"reject-by-participant":                  "VALID",
	"withdraw-one-of-two-proposals":          "VALID",
	"withdraw-both-proposals":                "VALID",
	"unattributed-participant-never-joined":  "VALID",
	"rejected-poisoned-bundle":               "VALID",
	"ignored-agreement-outsider":             "VALID",
	// States.
	"state-partially-resolved":      "VALID",
	"state-resolved-with-rejection": "VALID",
	"state-no-agreement":            "VALID",
	// Order of notes.
	"notes-order-v6-g1-o4":      "INDETERMINATE E_UNSUPPORTED_ALG",
	"twin-notes-order-v6-g1-o4": "INDETERMINATE E_UNSUPPORTED_ALG",
	"notes-order-g1-o4":         "INDETERMINATE E_EVENT_MISSING",
	"twin-notes-order-g1-o4":    "INDETERMINATE E_EVENT_MISSING",
	// Limits.
	"limit-256-events":       "VALID",
	"limit-257-events":       "INVALID E_SCHEMA",
	"limit-16-agreements":    "VALID",
	"limit-17-agreements":    "INVALID E_SCHEMA",
	"limit-16-prev":          "VALID",
	"limit-17-prev":          "INVALID E_SCHEMA",
	"limit-32-founders":      "VALID",
	"limit-33-founders":      "INVALID E_SCHEMA",
	"limit-deepest-embedded": "VALID",
	// Further cases (RFC-0005 §20): status precedence, O3, identifier
	// syntax, Member, G2 kinds and check order, V4, genesis limits.
	"status-withdrawn-over-rejected":           "VALID",
	"status-unattributed-over-withdrawn":       "VALID",
	"status-unattributed-over-rejected":        "VALID",
	"o3-unusable-propose":                      "INDETERMINATE E_UNSUPPORTED_ALG",
	"o3-unresolved-propose":                    "INDETERMINATE E_EVENT_MISSING",
	"schema-founder-not-did-key":               "INVALID E_SCHEMA",
	"schema-invitee-not-did-key":               "INVALID E_SCHEMA",
	"schema-bundle-spec-not-string":            "INVALID E_SCHEMA",
	"inert-not-member-after-inert-join":        "VALID",
	"inert-causality-reject-names-invite":      "VALID",
	"inert-order-not-member-before-origin":     "VALID",
	"inert-order-not-member-before-causality":  "VALID",
	"inert-order-causality-before-self-invite": "VALID",
	"inert-causality-counters-not-in-past":     "VALID",
	"duplicate-event-first-copy-alg-x":         "INVALID E_DUPLICATE_EVENT",
	"duplicate-event-first-copy-forged":        "INVALID E_SIGNATURE",
	"limit-16-origin":                          "VALID",
	"limit-17-origin":                          "INVALID E_SCHEMA",
	"limit-64-byte-nonce":                      "VALID",
	"limit-65-byte-nonce":                      "INVALID E_SCHEMA",
	"limit-256-byte-title":                     "VALID",
	"limit-257-byte-title":                     "INVALID E_SCHEMA",
	"limit-4096-byte-intent":                   "VALID",
	"limit-4097-byte-intent":                   "INVALID E_SCHEMA",
}

// TestCheckAgainstVerifierDetectsMismatch makes sure the generator's
// guard fails on a wrong hand-written expectation.
func TestCheckAgainstVerifierDetectsMismatch(t *testing.T) {
	vs := newGen().negotiationVectors()
	var v negVector
	for _, x := range vs {
		if x.name == "mvp-resolved-self-signed" {
			v = x
		}
	}
	if err := checkAgainstVerifier(nil, []negVector{v}); err != nil {
		t.Fatalf("correct expectation rejected: %v", err)
	}
	bad := v
	st := stDiscussion
	bad.exp.State = &st
	err := checkAgainstVerifier(nil, []negVector{bad})
	if err == nil || !strings.Contains(err.Error(), "negotiation mvp-resolved-self-signed") {
		t.Fatalf("mismatch not detected: %v", err)
	}
	// Agreement vectors are checked too.
	av := newGen().agreementVectors()[0]
	av.exp.Verdict = "INVALID"
	if err := checkAgainstVerifier([]agrVector{av}, nil); err == nil {
		t.Fatal("agreement mismatch not detected")
	}
}
