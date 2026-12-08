// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// Schema checks of RFC-0004 §4, §6 and §7. Every function here reports
// only "fits the schema" or not; the caller maps "not" to E_SCHEMA.

// hasExactly reports whether v is an object whose member names are all in
// required or optional, with every required name present. null is never a
// valid member value in M1 objects; members are checked individually by
// the callers, which never accept null.
func hasExactly(v canonical.Value, required, optional []string) bool {
	if v.Kind != canonical.KindObject {
		return false
	}
	for _, m := range v.Members {
		if !contains(required, m.Name) && !contains(optional, m.Name) {
			return false
		}
	}
	for _, r := range required {
		if _, ok := v.Get(r); !ok {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// getString returns member name of object v if it is a string.
func getString(v canonical.Value, name string) (string, bool) {
	m, ok := v.Get(name)
	if !ok || m.Kind != canonical.KindString {
		return "", false
	}
	return m.Str, true
}

func isExactly(v canonical.Value, name, want string) bool {
	s, ok := getString(v, name)
	return ok && s == want
}

// byteLen reports whether 1 <= len(s) <= max (UTF-8 bytes).
func byteLen(s string, max int) bool { return len(s) >= 1 && len(s) <= max }

func isLowerAlnum(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }

// isRole matches ^[a-z][a-z0-9-]{0,62}$ (also used for consent.rule).
func isRole(s string) bool {
	if len(s) < 1 || len(s) > 63 || !(s[0] >= 'a' && s[0] <= 'z') {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isLowerAlnum(s[i]) && s[i] != '-' {
			return false
		}
	}
	return true
}

// isCommitmentID matches ^[a-z0-9][a-z0-9-]{0,62}$.
func isCommitmentID(s string) bool {
	if len(s) < 1 || len(s) > 63 || !isLowerAlnum(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isLowerAlnum(s[i]) && s[i] != '-' {
			return false
		}
	}
	return true
}

// isAlg matches ^[A-Za-z0-9-]{1,32}$.
func isAlg(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
			return false
		}
	}
	return true
}

// isSigValue matches ^[A-Za-z0-9_-]{1,128}$.
func isSigValue(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// isDIDSyntax applies RFC-0002 §3 rules 1–4.
func isDIDSyntax(s string) bool {
	_, err := identity.ParseDIDKey(s)
	return err == nil
}

// participant and parsedAgreement hold what later steps need.
type participant struct{ actor, role string }

type parsedAgreement struct {
	version      int64
	participants []participant
	commitBy     []string
	rule         string
	notBefore    string // "" when absent
	notAfter     string // "" when absent
}

// checkAgreement is step A1: every rule of RFC-0004 §4 except those of
// A2–A6 and A8.
func checkAgreement(a canonical.Value) (parsedAgreement, bool) {
	var pa parsedAgreement
	if !hasExactly(a,
		[]string{"type", "spec", "version", "nonce", "created_at", "title", "participants", "commitments", "consent"},
		[]string{"intent", "validity", "origin"}) {
		return pa, false
	}
	if !isExactly(a, "type", agreement.TypeAgreement) || !isExactly(a, "spec", agreement.Spec) {
		return pa, false
	}
	// version: integer >= 1 (the value 1 itself is checked in A6).
	ver, _ := a.Get("version")
	if ver.Kind != canonical.KindNumber || ver.Int < 1 {
		return pa, false
	}
	pa.version = ver.Int
	// nonce: b64url decoding to 16–64 bytes.
	nonce, ok := getString(a, "nonce")
	if !ok {
		return pa, false
	}
	nb, ok := identity.DecodeB64URL(nonce)
	if !ok || len(nb) < 16 || len(nb) > 64 {
		return pa, false
	}
	if ts, ok := getString(a, "created_at"); !ok || !canonical.IsTimestamp(ts) {
		return pa, false
	}
	if t, ok := getString(a, "title"); !ok || !byteLen(t, 256) {
		return pa, false
	}
	if _, present := a.Get("intent"); present {
		if t, ok := getString(a, "intent"); !ok || !byteLen(t, 4096) {
			return pa, false
		}
	}
	// participants: 2–32 objects {actor, role}.
	ps, _ := a.Get("participants")
	if ps.Kind != canonical.KindArray || len(ps.Elems) < 2 || len(ps.Elems) > 32 {
		return pa, false
	}
	for _, p := range ps.Elems {
		if !hasExactly(p, []string{"actor", "role"}, nil) {
			return pa, false
		}
		actor, ok1 := getString(p, "actor")
		role, ok2 := getString(p, "role")
		if !ok1 || !ok2 || !isDIDSyntax(actor) || !isRole(role) {
			return pa, false
		}
		pa.participants = append(pa.participants, participant{actor, role})
	}
	// commitments: 0–64 objects {id, by, text}, ids unique.
	cs, _ := a.Get("commitments")
	if cs.Kind != canonical.KindArray || len(cs.Elems) > 64 {
		return pa, false
	}
	ids := map[string]bool{}
	for _, c := range cs.Elems {
		if !hasExactly(c, []string{"id", "by", "text"}, nil) {
			return pa, false
		}
		id, ok1 := getString(c, "id")
		by, ok2 := getString(c, "by")
		text, ok3 := getString(c, "text")
		if !ok1 || !ok2 || !ok3 || !isCommitmentID(id) || ids[id] || !isDIDSyntax(by) || !byteLen(text, 4096) {
			return pa, false
		}
		ids[id] = true
		pa.commitBy = append(pa.commitBy, by)
	}
	// consent: exactly {rule}, rule matching the role pattern.
	cons, _ := a.Get("consent")
	if !hasExactly(cons, []string{"rule"}, nil) {
		return pa, false
	}
	rule, ok := getString(cons, "rule")
	if !ok || !isRole(rule) {
		return pa, false
	}
	pa.rule = rule
	// validity: at least one of not_before / not_after, each a timestamp.
	if val, present := a.Get("validity"); present {
		if !hasExactly(val, nil, []string{"not_before", "not_after"}) || len(val.Members) == 0 {
			return pa, false
		}
		for _, m := range val.Members {
			if m.Value.Kind != canonical.KindString || !canonical.IsTimestamp(m.Value.Str) {
				return pa, false
			}
		}
		pa.notBefore, _ = getString(val, "not_before")
		pa.notAfter, _ = getString(val, "not_after")
	}
	// origin: 1–16 unique hashrefs.
	if o, present := a.Get("origin"); present {
		if o.Kind != canonical.KindArray || len(o.Elems) < 1 || len(o.Elems) > 16 {
			return pa, false
		}
		seen := map[string]bool{}
		for _, h := range o.Elems {
			if h.Kind != canonical.KindString || !canonical.IsHashRef(h.Str) || seen[h.Str] {
				return pa, false
			}
			seen[h.Str] = true
		}
	}
	return pa, true
}

type parsedConsent struct {
	payload     canonical.Value
	agreementID string
	versionID   string
	participant string
	role        string
	alg         string
	key         string
	value       string
}

// checkConsent is step C1: RFC-0004 §6.2 envelope and §6.1 payload.
func checkConsent(e canonical.Value) (parsedConsent, bool) {
	var pc parsedConsent
	if !hasExactly(e, []string{"payload", "signature"}, nil) {
		return pc, false
	}
	p, _ := e.Get("payload")
	if !hasExactly(p, []string{"type", "spec", "agreement_id", "version_id", "participant", "role", "decision", "signed_at"}, nil) {
		return pc, false
	}
	if !isExactly(p, "type", agreement.TypeConsent) || !isExactly(p, "spec", agreement.Spec) ||
		!isExactly(p, "decision", agreement.DecisionAccept) {
		return pc, false
	}
	var ok [5]bool
	pc.agreementID, ok[0] = getString(p, "agreement_id")
	pc.versionID, ok[1] = getString(p, "version_id")
	pc.participant, ok[2] = getString(p, "participant")
	pc.role, ok[3] = getString(p, "role")
	signedAt, ok4 := getString(p, "signed_at")
	ok[4] = ok4
	for _, b := range ok {
		if !b {
			return pc, false
		}
	}
	if !canonical.IsHashRef(pc.agreementID) || !canonical.IsHashRef(pc.versionID) ||
		!isDIDSyntax(pc.participant) || !isRole(pc.role) || !canonical.IsTimestamp(signedAt) {
		return pc, false
	}
	s, _ := e.Get("signature")
	if !hasExactly(s, []string{"alg", "key", "value"}, nil) {
		return pc, false
	}
	var ok1, ok2, ok3 bool
	pc.alg, ok1 = getString(s, "alg")
	pc.key, ok2 = getString(s, "key")
	pc.value, ok3 = getString(s, "value")
	if !ok1 || !ok2 || !ok3 || !isAlg(pc.alg) || !isDIDSyntax(pc.key) || !isSigValue(pc.value) {
		return pc, false
	}
	pc.payload = p
	return pc, true
}
