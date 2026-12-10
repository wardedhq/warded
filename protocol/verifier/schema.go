// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"strings"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// Schema checks of RFC-0004 §4, §6 and §7 and RFC-0003 §4–§5. Every
// function here reports only "fits the schema" or not; the caller maps
// "not" to E_SCHEMA.

// hasExactly reports whether v is an object whose member names are all in
// required or optional, with every required name present. null is never a
// valid member value in protocol objects; members are checked individually by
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
	if len(s) < 1 || len(s) > 63 || s[0] < 'a' || s[0] > 'z' {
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
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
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
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// isDIDSyntax applies RFC-0002 §3.1 rules 1–4: a did:key, in a position
// that accepts only that form (signature.key, delegation audience).
func isDIDSyntax(s string) bool {
	_, err := identity.ParseDIDKey(s)
	return err == nil
}

// isActorSyntax applies the syntax rules of RFC-0002 §3.3 to a position
// that accepts both forms: a did:key (rules 1–4) or a did:warded (W1).
func isActorSyntax(s string) bool { return identity.IsActorSyntax(s) }

// participant and parsedAgreement hold what later steps need.
type participant struct{ actor, role string }

type parsedAgreement struct {
	spec         string // a value of the continuity set (RFC-0004 §4.1)
	version      int64
	base         string // "" when absent (version 1)
	participants []participant
	commitBy     []string
	rule         string
	notBefore    string       // "" when absent
	notAfter     string       // "" when absent
	dependsOn    []Dependency // nil when absent
	resolves     *parsedResolution
}

// parsedResolution is the resolves member of an agreement (RFC-0004 §4).
type parsedResolution struct {
	versions    []string
	outcome     string
	instruments []string // nil when absent
}

// actors returns the participant actors, in agreement order.
func (pa parsedAgreement) actors() []string {
	out := make([]string, len(pa.participants))
	for i, p := range pa.participants {
		out[i] = p.actor
	}
	return out
}

// ascendingHashRefs checks that v is an array of min..max hashrefs in
// strictly ascending byte order (hence unique), and returns them.
func ascendingHashRefs(v canonical.Value, min, max int) ([]string, bool) {
	if v.Kind != canonical.KindArray || len(v.Elems) < min || len(v.Elems) > max {
		return nil, false
	}
	out := make([]string, 0, len(v.Elems))
	for i, e := range v.Elems {
		if e.Kind != canonical.KindString || !canonical.IsHashRef(e.Str) {
			return nil, false
		}
		if i > 0 && out[i-1] >= e.Str {
			return nil, false
		}
		out = append(out, e.Str)
	}
	return out, true
}

// getHashRef returns member name of object v if it is a hashref.
func getHashRef(v canonical.Value, name string) (string, bool) {
	s, ok := getString(v, name)
	return s, ok && canonical.IsHashRef(s)
}

// checkAgreement is step A1: every rule of RFC-0004 §4 except those of
// A2–A5, A7 and A8. In current mode (continuity false) spec must be the
// current value; in continuity mode (a lineage element, or an agreement
// read by RFC-0005 Structure) it may be any value of the continuity set,
// and every other rule is the current one (RFC-0004 §4.1).
func checkAgreement(a canonical.Value, continuity bool) (parsedAgreement, bool) {
	var pa parsedAgreement
	if !hasExactly(a,
		[]string{"type", "spec", "version", "nonce", "created_at", "title", "participants", "commitments", "consent"},
		[]string{"base", "intent", "validity", "origin", "depends_on", "resolves"}) {
		return pa, false
	}
	if !isExactly(a, "type", agreement.TypeAgreement) {
		return pa, false
	}
	spec, ok := getString(a, "spec")
	if !ok || (!continuity && spec != agreement.Spec) || (continuity && agreement.ContinuityRank(spec) < 0) {
		return pa, false
	}
	pa.spec = spec
	// version: integer from 1 to 32.
	ver, _ := a.Get("version")
	if ver.Kind != canonical.KindNumber || ver.Int < 1 || ver.Int > agreement.MaxVersion {
		return pa, false
	}
	pa.version = ver.Int
	// base: a hashref, present if and only if version >= 2 (its value is
	// checked against the lineage in A7).
	_, hasBase := a.Get("base")
	if hasBase != (pa.version >= 2) {
		return pa, false
	}
	if hasBase {
		var ok bool
		if pa.base, ok = getHashRef(a, "base"); !ok {
			return pa, false
		}
	}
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
		if !ok1 || !ok2 || !isActorSyntax(actor) || !isRole(role) {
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
		if !ok1 || !ok2 || !ok3 || !isCommitmentID(id) || ids[id] || !isActorSyntax(by) || !byteLen(text, 4096) {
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
		if _, ok := stringSet(o, 1, 16, canonical.IsHashRef); !ok {
			return pa, false
		}
	}
	// depends_on: 1–16 objects {agreement, version?}, strictly ascending
	// by agreement.
	if d, present := a.Get("depends_on"); present {
		if d.Kind != canonical.KindArray || len(d.Elems) < 1 || len(d.Elems) > agreement.MaxDependsOn {
			return pa, false
		}
		pa.dependsOn = []Dependency{}
		for i, e := range d.Elems {
			if !hasExactly(e, []string{"agreement"}, []string{"version"}) {
				return pa, false
			}
			var dep Dependency
			if dep.Agreement, ok = getHashRef(e, "agreement"); !ok {
				return pa, false
			}
			if _, present := e.Get("version"); present {
				if dep.Version, ok = getHashRef(e, "version"); !ok {
					return pa, false
				}
			}
			if i > 0 && pa.dependsOn[i-1].Agreement >= dep.Agreement {
				return pa, false
			}
			pa.dependsOn = append(pa.dependsOn, dep)
		}
	}
	// resolves: exactly {versions, outcome, instruments?}.
	if rv, present := a.Get("resolves"); present {
		if !hasExactly(rv, []string{"versions", "outcome"}, []string{"instruments"}) {
			return pa, false
		}
		res := &parsedResolution{}
		vs, _ := rv.Get("versions")
		if res.versions, ok = ascendingHashRefs(vs, agreement.MinResolves, agreement.MaxResolves); !ok {
			return pa, false
		}
		if res.outcome, ok = getString(rv, "outcome"); !ok || !contains(agreement.Outcomes, res.outcome) {
			return pa, false
		}
		if in, present := rv.Get("instruments"); present {
			if res.instruments, ok = ascendingHashRefs(in, 1, agreement.MaxInstruments); !ok {
				return pa, false
			}
		}
		pa.resolves = res
	}
	return pa, true
}

type parsedConsent struct {
	payload     canonical.Value
	authority   string // "" when absent (self-signed)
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
	if !hasExactly(p, []string{"type", "spec", "agreement_id", "version_id", "participant", "role", "decision", "signed_at"}, []string{"authority"}) {
		return pc, false
	}
	if _, present := p.Get("authority"); present {
		a, ok := getString(p, "authority")
		if !ok || !canonical.IsHashRef(a) {
			return pc, false
		}
		pc.authority = a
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
		!isActorSyntax(pc.participant) || !isRole(pc.role) || !canonical.IsTimestamp(signedAt) {
		return pc, false
	}
	sig, sigOK := checkSignature(e)
	if !sigOK {
		return pc, false
	}
	pc.alg, pc.key, pc.value = sig.alg, sig.key, sig.value
	pc.payload = p
	return pc, true
}

// parsedSignature is the signature member of an envelope.
type parsedSignature struct{ alg, key, value string }

// checkSignature checks the signature member of envelope e (RFC-0004
// §6.2, shared by RFC-0003 §4.2 and §5.2 and RFC-0005 §6.3): exactly alg,
// key and value with their patterns, key a did:key (RFC-0002 rules 1–4; a
// did:warded never signs, RFC-0002 §3.3).
func checkSignature(e canonical.Value) (parsedSignature, bool) {
	var ps parsedSignature
	s, _ := e.Get("signature")
	if !hasExactly(s, []string{"alg", "key", "value"}, nil) {
		return ps, false
	}
	var ok1, ok2, ok3 bool
	ps.alg, ok1 = getString(s, "alg")
	ps.key, ok2 = getString(s, "key")
	ps.value, ok3 = getString(s, "value")
	if !ok1 || !ok2 || !ok3 || !isAlg(ps.alg) || !isDIDSyntax(ps.key) || !isSigValue(ps.value) {
		return ps, false
	}
	return ps, true
}

// isAction matches ^[a-z][a-z0-9-]{0,62}(\.[a-z][a-z0-9-]{0,62}){0,3}$
// (RFC-0003 §4.1): one to four dot-separated segments, each matching the
// role pattern.
func isAction(s string) bool {
	segs := 0
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			if !isRole(s[start:i]) {
				return false
			}
			segs++
			start = i + 1
		}
	}
	return segs <= 4
}

// inAgreementNamespace reports whether the first segment of action a (the
// part before the first ".", or the whole action if it has none) is
// "agreement": the namespace reserved for consent authority (RFC-0003
// §7.1, §4.1 kind rule; RFC-0007 §4.1).
func inAgreementNamespace(a string) bool {
	first, _, _ := strings.Cut(a, ".")
	return first == authority.ActionNamespace
}

// isResource matches the resource identifier pattern
// ^[a-z][a-z0-9-]{0,15}:[!-~]{1,256}$ (RFC-0007 §4.1): a scheme of 1 to
// 16 bytes (a lowercase letter, then lowercase letters, digits or
// hyphens), a colon, and a value of 1 to 256 printable ASCII characters
// other than space, which may contain further colons. The scheme holds no
// colon, so the first colon is the separator.
func isResource(s string) bool {
	scheme, value, found := strings.Cut(s, ":")
	if !found || len(scheme) > authority.MaxResourceScheme || !isRole(scheme) ||
		len(value) < 1 || len(value) > authority.MaxResourceValue {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '!' || value[i] > '~' {
			return false
		}
	}
	return true
}

// stringSet checks that v is an array of min..max unique strings each
// accepted by ok, and returns them in order.
func stringSet(v canonical.Value, min, max int, ok func(string) bool) ([]string, bool) {
	if v.Kind != canonical.KindArray || len(v.Elems) < min || len(v.Elems) > max {
		return nil, false
	}
	out := make([]string, 0, len(v.Elems))
	seen := map[string]bool{}
	for _, e := range v.Elems {
		if e.Kind != canonical.KindString || !ok(e.Str) || seen[e.Str] {
			return nil, false
		}
		seen[e.Str] = true
		out = append(out, e.Str)
	}
	return out, true
}

// parsedDelegation holds a delegation that passed D1, and what later steps
// compute for it.
type parsedDelegation struct {
	payload        canonical.Value
	issuer         string
	audience       string
	actions        []string
	roles          []string // nil when absent (a resource delegation)
	servers        []string // nil when absent (a consent delegation)
	resources      []string // nil when absent (a consent delegation)
	agreements     []string // nil when absent
	counterparties []string // nil when absent
	commitNone     bool
	delegate       int64
	parent         string // "" when absent (root)
	notBefore      string
	notAfter       string
	checkStatus    bool  // revocation.check == "status"
	maxAge         int64 // when checkStatus
	sig            parsedSignature

	id      string // delegation_id (D4)
	usable  bool   // passed D8, and D9 for a did:warded issuer
	keyCode string // the key-state code recorded at D9 ("" otherwise)
}

// isResource reports whether d is a resource delegation: one with servers
// (RFC-0003 §4.1, kind rule). Otherwise it is a consent delegation.
func (d *parsedDelegation) isResource() bool { return d.servers != nil }

// kindRule is the kind rule of RFC-0003 §4.1, with the root rule of each
// kind: servers and resources are both present (a resource delegation) or
// both absent (a consent delegation). A resource delegation has no roles
// and no commitments, no action of the agreement namespace, and
// agreements if and only if counterparties, then with exactly one
// counterparty; its servers and resources bound it, root included. A
// consent delegation has roles, and its root carries agreements or
// counterparties, or both (warded/0.3): no delegation is open-ended.
func (d *parsedDelegation) kindRule() bool {
	if (d.servers == nil) != (d.resources == nil) {
		return false
	}
	if !d.isResource() {
		return d.roles != nil && (d.parent != "" || d.agreements != nil || d.counterparties != nil)
	}
	if d.roles != nil || d.commitNone {
		return false
	}
	for _, a := range d.actions {
		if inAgreementNamespace(a) {
			return false
		}
	}
	if (d.agreements == nil) != (d.counterparties == nil) {
		return false
	}
	return d.counterparties == nil || len(d.counterparties) == 1
}

// checkDelegation is step D1: RFC-0003 §4.2 envelope and §4.1 payload,
// both kinds, with the kind rule.
func checkDelegation(e canonical.Value) (*parsedDelegation, bool) {
	d := &parsedDelegation{}
	if !hasExactly(e, []string{"payload", "signature"}, nil) {
		return nil, false
	}
	p, _ := e.Get("payload")
	if !hasExactly(p,
		[]string{"type", "spec", "issuer", "audience", "nonce", "actions", "delegate", "validity", "revocation"},
		[]string{"roles", "servers", "resources", "agreements", "counterparties", "commitments", "parent"}) {
		return nil, false
	}
	if !isExactly(p, "type", authority.TypeDelegation) || !isExactly(p, "spec", agreement.Spec) {
		return nil, false
	}
	var ok1, ok2 bool
	d.issuer, ok1 = getString(p, "issuer")
	d.audience, ok2 = getString(p, "audience")
	if !ok1 || !ok2 || !isActorSyntax(d.issuer) || !isDIDSyntax(d.audience) || d.issuer == d.audience {
		return nil, false
	}
	nonce, ok := getString(p, "nonce")
	if !ok {
		return nil, false
	}
	if nb, ok := identity.DecodeB64URL(nonce); !ok || len(nb) < 16 || len(nb) > 64 {
		return nil, false
	}
	a, _ := p.Get("actions")
	if d.actions, ok = stringSet(a, 1, authority.MaxActions, isAction); !ok {
		return nil, false
	}
	if v, present := p.Get("roles"); present {
		if d.roles, ok = stringSet(v, 1, authority.MaxRoles, isRole); !ok {
			return nil, false
		}
	}
	// servers are checked for syntax only (either form), like
	// counterparties: a server signs nothing in warded/0.8.
	if v, present := p.Get("servers"); present {
		if d.servers, ok = stringSet(v, 1, authority.MaxServers, isActorSyntax); !ok {
			return nil, false
		}
	}
	if v, present := p.Get("resources"); present {
		if d.resources, ok = stringSet(v, 1, authority.MaxResources, isResource); !ok {
			return nil, false
		}
	}
	if v, present := p.Get("agreements"); present {
		if d.agreements, ok = stringSet(v, 1, authority.MaxAgreements, canonical.IsHashRef); !ok {
			return nil, false
		}
	}
	if v, present := p.Get("counterparties"); present {
		if d.counterparties, ok = stringSet(v, 1, authority.MaxCounterparties, isActorSyntax); !ok {
			return nil, false
		}
	}
	if _, present := p.Get("commitments"); present {
		if !isExactly(p, "commitments", authority.CommitmentsNone) {
			return nil, false
		}
		d.commitNone = true
	}
	dl, _ := p.Get("delegate")
	if dl.Kind != canonical.KindNumber || dl.Int < 0 || dl.Int > authority.MaxDelegate {
		return nil, false
	}
	d.delegate = dl.Int
	if _, present := p.Get("parent"); present {
		if d.parent, ok = getString(p, "parent"); !ok || !canonical.IsHashRef(d.parent) {
			return nil, false
		}
	}
	// The kind rule and the root rule of each kind (RFC-0003 §4.1).
	if !d.kindRule() {
		return nil, false
	}
	val, _ := p.Get("validity")
	if !hasExactly(val, []string{"not_before", "not_after"}, nil) {
		return nil, false
	}
	d.notBefore, ok1 = getString(val, "not_before")
	d.notAfter, ok2 = getString(val, "not_after")
	if !ok1 || !ok2 || !canonical.IsTimestamp(d.notBefore) || !canonical.IsTimestamp(d.notAfter) {
		return nil, false
	}
	rev, _ := p.Get("revocation")
	check, ok := getString(rev, "check")
	switch {
	case !ok:
		return nil, false
	case check == authority.CheckNone:
		if !hasExactly(rev, []string{"check"}, nil) {
			return nil, false
		}
	case check == authority.CheckStatus:
		if !hasExactly(rev, []string{"check", "max_age"}, nil) {
			return nil, false
		}
		ma, _ := rev.Get("max_age")
		if ma.Kind != canonical.KindNumber || ma.Int < authority.MinMaxAge || ma.Int > authority.MaxMaxAge {
			return nil, false
		}
		d.checkStatus, d.maxAge = true, ma.Int
	default:
		return nil, false
	}
	if d.sig, ok = checkSignature(e); !ok {
		return nil, false
	}
	d.payload = p
	return d, true
}

// parsedStatus holds a revocation status that passed S1.
type parsedStatus struct {
	payload  canonical.Value
	issuer   string
	issuedAt string
	active   map[string]bool
	revoked  []string
	sig      parsedSignature

	id     string // status_id (S3)
	usable bool   // passed S7, and S8 for a did:warded issuer
	// ownKey: unusable at S8 while InChain(issuer, signature.key) holds,
	// so its revoked list counts for the delegations signed by its own
	// key only (RFC-0003 §8, RFC-0002 §7.4).
	ownKey bool
}

// maxStatusIDs is the maximum length of active and of revoked.
const maxStatusIDs = 256

// checkStatus is step S1: RFC-0003 §5.2 envelope and §5.1 payload.
func checkStatus(e canonical.Value) (*parsedStatus, bool) {
	st := &parsedStatus{}
	if !hasExactly(e, []string{"payload", "signature"}, nil) {
		return nil, false
	}
	p, _ := e.Get("payload")
	if !hasExactly(p, []string{"type", "spec", "issuer", "issued_at", "active", "revoked"}, nil) {
		return nil, false
	}
	if !isExactly(p, "type", authority.TypeRevocationStatus) || !isExactly(p, "spec", agreement.Spec) {
		return nil, false
	}
	var ok bool
	if st.issuer, ok = getString(p, "issuer"); !ok || !isActorSyntax(st.issuer) {
		return nil, false
	}
	if st.issuedAt, ok = getString(p, "issued_at"); !ok || !canonical.IsTimestamp(st.issuedAt) {
		return nil, false
	}
	av, _ := p.Get("active")
	active, ok := stringSet(av, 0, maxStatusIDs, canonical.IsHashRef)
	if !ok {
		return nil, false
	}
	rv, _ := p.Get("revoked")
	if st.revoked, ok = stringSet(rv, 0, maxStatusIDs, canonical.IsHashRef); !ok {
		return nil, false
	}
	st.active = map[string]bool{}
	for _, id := range active {
		st.active[id] = true
	}
	for _, id := range st.revoked {
		if st.active[id] {
			return nil, false // active and revoked must be disjoint
		}
	}
	if st.sig, ok = checkSignature(e); !ok {
		return nil, false
	}
	st.payload = p
	return st, true
}
