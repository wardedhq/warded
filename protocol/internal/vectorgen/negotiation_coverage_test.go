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
// coverage for M3", "Required coverage for M4" and "Required coverage
// for M2b" lists that can be
// checked mechanically: every RFC-0005 §15 code, every inert code, status,
// state and conflict status, the §11.3 shape of every expected result, the
// permutation twins, and one named vector per item.
func TestNegotiationCoverage(t *testing.T) {
	g := newGen()
	vs := g.negotiationVectors()
	byName := map[string]negVector{}
	codes, inert, statuses, states, cats := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	conflictStatuses := map[string]bool{}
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
		for _, c := range v.exp.Conflicts {
			conflictStatuses[c.Status] = true
		}
		if !v.usageError { // TestSnapshotCoverage checks these
			checkNegExpectedShape(t, v)
		}
	}
	for _, s := range []string{cResolved, cUnresolved} {
		if !conflictStatuses[s] {
			t.Errorf("no negotiation vector with a conflict %s", s)
		}
	}
	// Every verdict code of §15 (RFC-0005 §20), the P1 codes included.
	for _, c := range []string{"E_SIZE", "E_UTF8", "E_JSON", "E_STRING", "E_NUMBER", "E_SCHEMA", "E_DUPLICATE_PARTICIPANT", "E_KEY", "E_WRONG_NEGOTIATION",
		"E_DUPLICATE_EVENT", "E_SIGNER_MISMATCH", "E_SIGNATURE_ENCODING", "E_SIGNATURE",
		"E_DUPLICATE_AGREEMENT", "E_UNREFERENCED_AGREEMENT", "E_UNSUPPORTED_SPEC",
		"E_UNSUPPORTED_ADMISSION_POLICY", "E_UNSUPPORTED_ALG", "E_EVENT_MISSING",
		"E_PROPOSAL_CONTENT_MISSING", "E_DEPTH", "E_DUPLICATE_KEY",
		// M2b: the key steps (K1–K9) and V9.
		"E_KEL_AUTHORITY", "E_UNSUPPORTED_KEY_EVENT", "E_KEL_MISSING", "E_KEY_UNKNOWN", "E_KEY_COMPROMISED", "E_KEL_DUPLICITY"} {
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
	if twins < 12 {
		t.Errorf("%d permutation twins, want at least 6 for M3 and 6 for M4", twins)
	}
	m4Twins := 0
	for _, v := range g.m4NegotiationVectors() {
		if strings.HasPrefix(v.name, "twin-") {
			m4Twins++
		}
	}
	if m4Twins < 6 {
		t.Errorf("%d M4 permutation twins, want at least 6", m4Twins)
	}
	for _, name := range []string{"twin-conflict-subject-missing", "twin-conflict-redeclared-by-second-member",
		"twin-conflict-overlapping-keys-prefix", "twin-conflict-overlapping-keys-not-prefix"} {
		if _, ok := byName[name]; !ok {
			t.Errorf("no M4 twin %s", name)
		}
	}
	// The only order-dependent field: INVALID with two defects.
	a, b := byName["order-invalid-schema-first"], byName["order-invalid-signature-first"]
	if len(a.bundle) != len(b.bundle) || bytes.Equal(a.bundle, b.bundle) {
		t.Error("order-invalid pair is not a permutation")
	}

	for milestone, list := range map[string]map[string]string{"M3": m3Checklist, "M4": m4NegChecklist, "M2b": m2bNegChecklist} {
		for name, code := range list {
			v, ok := byName[name]
			if !ok {
				t.Errorf("%s checklist: no vector %s", milestone, name)
				continue
			}
			got := v.exp.Verdict
			if v.exp.Error != nil {
				got += " " + *v.exp.Error
			}
			if got != code {
				t.Errorf("%s checklist: %s expects %q, checklist says %q", milestone, name, got, code)
			}
		}
	}
	for _, v := range g.m4NegotiationVectors() {
		if _, ok := m4NegChecklist[v.name]; !ok && !strings.HasPrefix(v.name, "twin-") {
			t.Errorf("M4 vector %s is not in the M4 checklist", v.name)
		}
	}
	m2bTwins := 0
	for _, v := range g.kelNegVectors() {
		if strings.HasPrefix(v.name, "twin-") {
			m2bTwins++
			continue
		}
		if _, ok := m2bNegChecklist[v.name]; !ok {
			t.Errorf("M2b vector %s is not in the M2b checklist", v.name)
		}
	}
	if m2bTwins < 5 {
		t.Errorf("%d M2b permutation twins, want at least 5", m2bTwins)
	}

	// Spec version: every bundle declares warded/0.8 unless its point is
	// another spec; INVALID vectors are exempt.
	for _, v := range vs {
		if v.exp.Verdict == "INVALID" || v.usageError || (v.exp.Error != nil && *v.exp.Error == "E_UNSUPPORTED_SPEC") {
			continue
		}
		if !bytes.Contains(v.bundle, []byte(`"spec": "warded/0.8"`)) {
			t.Errorf("%s: not a warded/0.8 negotiation bundle", v.name)
		}
	}
	// M5 (testvectors/README.md, "Required coverage for M5",
	// negotiations): an embedded bundle with an unused resource
	// delegation; its candidate result is its standalone result.
	m5 := g.m5NegotiationVectors()
	if len(m5) != 1 || m5[0].name != "embedded-resource-delegation-unused" || m5[0].exp.Verdict != "VALID" {
		t.Errorf("M5 negotiation vectors: %v", m5)
	} else if _, ok := byName[m5[0].name]; !ok {
		t.Error("M5 negotiation vector not in negotiationVectors")
	}
}

// checkNegExpectedShape enforces RFC-0005 §11.3 on a hand-written
// expected result.
func checkNegExpectedShape(t *testing.T, v negVector) {
	t.Helper()
	e := v.exp
	if e.ConflictCheck != "declared" || e.Time != "declared" {
		t.Errorf("%s: fixed members %q %q", v.name, e.ConflictCheck, e.Time)
	}
	allNull := e.State == nil && e.Members == nil && e.Heads == nil && e.Inert == nil && e.IgnoredAgreements == nil && e.Candidates == nil && e.Conflicts == nil
	noneNull := e.State != nil && e.Members != nil && e.Heads != nil && e.Inert != nil && e.IgnoredAgreements != nil && e.Candidates != nil && e.Conflicts != nil
	halt := e.Error != nil && (*e.Error == "E_UNSUPPORTED_SPEC" || *e.Error == "E_UNSUPPORTED_ADMISSION_POLICY")
	// key_revocation is computed, "unchecked" only on a run that did not
	// halt; identities and key_basis are null exactly on INVALID and
	// halted runs (§11.3), each sorted; key_snapshots with identities.
	if e.KeyRevocation != "unsupported" && (e.KeyRevocation != "unchecked" || e.Verdict == "INVALID" || halt) {
		t.Errorf("%s: key_revocation %q", v.name, e.KeyRevocation)
	}
	noKeys := e.Verdict == "INVALID" || halt
	if (e.Identities == nil) != noKeys || (e.KeyBasis == nil) != noKeys {
		t.Errorf("%s: identities and key_basis must be null exactly on INVALID and halted runs", v.name)
	}
	checkKeyReports(t, v.name, e.Identities, e.KeyBasis)
	checkSnapshotIDs(t, v.name, e.Identities, e.KeySnapshots)
	for _, c := range e.Candidates {
		if c.Result != nil {
			checkExpectedShape(t, agrVector{name: v.name + " candidate " + c.VersionID, exp: *c.Result})
		}
	}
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
		// version and agreement_id come from Structure (RFC-0005 §9.8.1).
		if (c.Version == nil) != (c.Participants == nil) {
			t.Errorf("%s: version must be null exactly when participants is", v.name)
		}
		if c.Participants == nil && c.AgreementID != nil {
			t.Errorf("%s: agreement_id without participants", v.name)
		}
		if c.Version != nil && *c.Version == 1 && c.AgreementID != nil && *c.AgreementID != c.VersionID {
			t.Errorf("%s: a version 1 candidate has agreement_id = version_id", v.name)
		}
		if c.AmendsOrigin && (c.AgreementID == nil || c.Version == nil || *c.Version < 2) {
			t.Errorf("%s: amends_origin on a candidate that is not a later version", v.name)
		}
	}
	sortedUnique("candidates", vids)
	checkConflictShape(t, v, sortedUnique)
	for _, vid := range e.IgnoredAgreements {
		for _, c := range vids {
			if c == vid {
				t.Errorf("%s: %s both ignored and a candidate", v.name, vid)
			}
		}
	}
}

// checkConflictShape enforces RFC-0005 §10.4.2–§10.4.3 on the conflicts
// of a hand-written expected result.
func checkConflictShape(t *testing.T, v negVector, sortedUnique func(string, []string)) {
	t.Helper()
	e := v.exp
	for i, c := range e.Conflicts {
		if i > 0 && !keyLess(e.Conflicts[i-1].Versions, c.Versions) {
			t.Errorf("%s: conflicts not sorted element-wise by key", v.name)
		}
		sortedUnique("versions", c.Versions)
		if len(c.Versions) < 2 || len(c.Versions) > 16 || len(c.Subjects) != len(c.Versions) {
			t.Errorf("%s: conflict key of %d versions, %d subjects", v.name, len(c.Versions), len(c.Subjects))
		}
		// affected is null only if some subject has no participants, and
		// such a subject also has no agreement_id (§9.8.1); a subject
		// without agreement_id may still have participants (A7 failed).
		someNullAID := false
		for j, s := range c.Subjects {
			if j < len(c.Versions) && s.VersionID != c.Versions[j] {
				t.Errorf("%s: subjects not in the order of the key", v.name)
			}
			sortedUnique("later_versions", s.LaterVersions)
			someNullAID = someNullAID || s.AgreementID == nil
		}
		if c.Affected == nil && !someNullAID {
			t.Errorf("%s: affected null although every subject has an agreement_id", v.name)
		}
		sortedUnique("declarations", c.Declarations)
		sortedUnique("declared_by", c.DeclaredBy)
		if len(c.Declarations) == 0 || len(c.DeclaredBy) == 0 || len(c.DeclaredBy) > len(c.Declarations) {
			t.Errorf("%s: declarations and declared_by", v.name)
		}
		if c.Affected != nil {
			sortedUnique("affected", c.Affected)
		}
		effective := false
		var rids []string
		for _, r := range c.Resolutions {
			rids = append(rids, r.VersionID)
			if (r.MissingAffected == nil) != (c.Affected == nil) || r.MissingInstruments == nil {
				t.Errorf("%s: resolution %s: missing_affected null exactly when affected is", v.name, r.VersionID)
			}
			if r.Effective && (c.Affected == nil || len(r.MissingAffected) != 0 || len(r.MissingInstruments) != 0) {
				t.Errorf("%s: resolution %s effective with something missing", v.name, r.VersionID)
			}
			effective = effective || r.Effective
			found := false
			for _, cand := range e.Candidates {
				found = found || cand.VersionID == r.VersionID
			}
			if !found {
				t.Errorf("%s: resolution %s is not a candidate", v.name, r.VersionID)
			}
		}
		sortedUnique("resolutions", rids)
		if want := map[bool]string{true: cResolved, false: cUnresolved}[effective]; c.Status != want {
			t.Errorf("%s: conflict status %s, want %s", v.name, c.Status, want)
		}
	}
}

// m4NegChecklist maps each item of the README M4 coverage list for
// negotiation/ to the vector that covers it: its verdict, then its error
// code if any.
var m4NegChecklist = map[string]string{
	// Conflicts, MVP (RFC-0005 §19 steps 10–11).
	"conflict-step10-declared":                          "VALID",
	"conflict-step11-approval":                          "VALID",
	"conflict-step11-approval-delegated":                "VALID",
	"conflict-step11-rejection":                         "VALID",
	"conflict-step11-reject-and-consent":                "VALID",
	"conflict-step11-reject-by-non-participant":         "VALID",
	"conflict-unilateral-resolution":                    "VALID",
	"conflict-resolution-unattributed":                  "VALID",
	"conflict-resolution-delegated-counterparties-only": "VALID",
	// Conflicts, edge cases.
	"conflict-declared-by-outsider":                    "VALID",
	"conflict-subject-named-only-by-inert-declaration": "VALID",
	"conflict-subject-missing":                         "VALID",
	"conflict-subject-fails-a1-a5":                     "VALID",
	"conflict-subject-lineage-missing":                 "VALID",
	"conflict-unreferenced-agreement":                  "INVALID E_UNREFERENCED_AGREEMENT",
	"schema-declare-conflict-one-version":              "INVALID E_SCHEMA",
	"schema-declare-conflict-17-versions":              "INVALID E_SCHEMA",
	"schema-declare-conflict-unsorted":                 "INVALID E_SCHEMA",
	"schema-declare-conflict-duplicate-version":        "INVALID E_SCHEMA",
	"schema-declare-conflict-reason-1025-bytes":        "INVALID E_SCHEMA",
	"schema-declare-conflict-reason-empty":             "INVALID E_SCHEMA",
	"schema-declare-conflict-proposal-member":          "INVALID E_SCHEMA",
	"conflict-reason-1024-bytes":                       "VALID",
	"conflict-key-16-versions":                         "VALID",
	// Conflicts, semantics.
	"conflict-redeclared-by-second-member":   "VALID",
	"conflict-redeclared-by-same-member":     "VALID",
	"conflict-overlapping-keys-prefix":       "VALID",
	"conflict-overlapping-keys-not-prefix":   "VALID",
	"conflict-resolution-expired":            "VALID",
	"conflict-instrument-absent":             "VALID",
	"conflict-instrument-not-valid":          "VALID",
	"conflict-instrument-lineage-mismatch":   "VALID",
	"conflict-instrument-in-force":           "VALID",
	"conflict-amendment-without-instruments": "VALID",
	"conflict-stale-key-later-version":       "VALID",
	"conflict-subject-two-later-versions":    "VALID",
	// Amendment candidates.
	"amendment-candidate-origin":          "VALID",
	"amendment-candidate-without-join":    "VALID",
	"amendment-candidate-missing-consent": "VALID",
	"amendment-propose-origin-v1-inert":   "VALID",
	"amendment-origin-lists-v1b":          "VALID",
	"amendment-origin-lists-only-v1b":     "VALID",
	"amendment-self-dependency":           "VALID",
	"amendment-lineage-missing":           "VALID",
	"amendment-poisoned-junk-consent":     "VALID",
	"amendment-poisoned-lineage":          "VALID",
	"candidate-version-1-with-lineage":    "VALID",
	"limit-deepest-embedded-lineage":      "VALID", // RFC-0005 §7.3, §20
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
	"unsupported-spec-warded-0-4":         "INDETERMINATE E_UNSUPPORTED_SPEC",
	"unsupported-spec-warded-0-5":         "INDETERMINATE E_UNSUPPORTED_SPEC",
	"unreferenced-agreement-warded-0-5":   "INVALID E_UNREFERENCED_AGREEMENT",
	"proposed-warded-0-5-bundle":          "VALID",
	"unsupported-spec-warded-0-9":         "INDETERMINATE E_UNSUPPORTED_SPEC",
	"unsupported-spec-warded-0-6":         "INDETERMINATE E_UNSUPPORTED_SPEC",
	"unsupported-spec-warded-0-7":         "INDETERMINATE E_UNSUPPORTED_SPEC",
	"unreferenced-agreement-warded-0-6":   "INVALID E_UNREFERENCED_AGREEMENT",
	"unreferenced-agreement-warded-0-7":   "INVALID E_UNREFERENCED_AGREEMENT",
	"proposed-warded-0-6-bundle":          "VALID",
	"unreferenced-agreement-warded-0-4":   "INVALID E_UNREFERENCED_AGREEMENT",
	"proposed-warded-0-4-bundle":          "VALID",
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
	"schema-event-spec-0-4":         "INVALID E_SCHEMA",
	"schema-event-spec-0-5":         "INVALID E_SCHEMA",
	"schema-event-spec-0-6":         "INVALID E_SCHEMA",
	"schema-event-spec-0-7":         "INVALID E_SCHEMA",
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
	if err := checkAgainstVerifier(nil, []negVector{v}, nil); err != nil {
		t.Fatalf("correct expectation rejected: %v", err)
	}
	bad := v
	st := stDiscussion
	bad.exp.State = &st
	err := checkAgainstVerifier(nil, []negVector{bad}, nil)
	if err == nil || !strings.Contains(err.Error(), "negotiation mvp-resolved-self-signed") {
		t.Fatalf("mismatch not detected: %v", err)
	}
	// Agreement vectors are checked too.
	av := newGen().agreementVectors()[0]
	av.exp.Verdict = "INVALID"
	if err := checkAgainstVerifier([]agrVector{av}, nil, nil); err == nil {
		t.Fatal("agreement mismatch not detected")
	}
}
