// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"fmt"
	"sort"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/negotiation"
)

// negVector is one negotiation vector (testvectors/README.md, M3 and M4).
type negVector struct {
	name       string
	desc       string
	category   string
	invariants []string
	at         string
	bundle     []byte
	exp        negExpected
	fixture    string // a continuity fixture whose agreement_id a candidate or subject carries
	history    vecHistory
	usageError bool // no result is expected (exp is unset)
}

// negExpected is the RFC-0005 §11.3 result, without detail, members in
// the order of §11.3.
type negExpected struct {
	Verdict           string        `json:"verdict"`
	Error             *string       `json:"error"`
	NegotiationID     *string       `json:"negotiation_id"`
	State             *string       `json:"state"`
	Members           []string      `json:"members"`
	Heads             []string      `json:"heads"`
	Inert             []inertExp    `json:"inert"`
	IgnoredAgreements []string      `json:"ignored_agreements"`
	Candidates        []candExp     `json:"candidates"`
	Conflicts         []conflictExp `json:"conflicts"`
	KeyRevocation     string        `json:"key_revocation"`
	Identities        []idReport    `json:"identities"`
	KeyBasis          []basisEntry  `json:"key_basis"`
	KeySnapshots      []string      `json:"key_snapshots"`
	ConflictCheck     string        `json:"conflict_check"`
	Time              string        `json:"time"`
}

// The constant members of every RFC-0005 result (RFC-0005 §11.3).
const (
	conflictCheck = "declared"
	timeDeclared  = "declared"
)

// inertExp is one element of inert.
type inertExp struct {
	Event string `json:"event"`
	Code  string `json:"code"`
}

// candExp is the candidate object of RFC-0005 §10.1, members in its order.
type candExp struct {
	VersionID    string    `json:"version_id"`
	Version      *int64    `json:"version"`
	AgreementID  *string   `json:"agreement_id"`
	AmendsOrigin bool      `json:"amends_origin"`
	Proposals    []string  `json:"proposals"`
	Proposers    []string  `json:"proposers"`
	Counters     []string  `json:"counters"`
	Participants []string  `json:"participants"`
	Unadmitted   []string  `json:"unadmitted"`
	RejectedBy   []string  `json:"rejected_by"`
	Withdrawn    bool      `json:"withdrawn"`
	Status       string    `json:"status"`
	Result       *expected `json:"result"`
}

// conflictExp is the conflict object of RFC-0005 §10.4.2, members in its
// order.
type conflictExp struct {
	Versions     []string        `json:"versions"`
	Subjects     []subjectExp    `json:"subjects"`
	Declarations []string        `json:"declarations"`
	DeclaredBy   []string        `json:"declared_by"`
	Affected     []string        `json:"affected"`
	Resolutions  []resolutionExp `json:"resolutions"`
	Status       string          `json:"status"`
}

// subjectExp is one element of a conflict's subjects (RFC-0005 §10.4.2).
type subjectExp struct {
	VersionID     string   `json:"version_id"`
	AgreementID   *string  `json:"agreement_id"`
	LaterVersions []string `json:"later_versions"`
}

// resolutionExp is the resolution object of RFC-0005 §10.4.3.
type resolutionExp struct {
	VersionID          string   `json:"version_id"`
	Outcome            string   `json:"outcome"`
	MissingAffected    []string `json:"missing_affected"`
	MissingInstruments []string `json:"missing_instruments"`
	Effective          bool     `json:"effective"`
}

// Fixed M3 times. Negotiation times are declarations (RFC-0005 §4).
const genesisAt = "2026-12-08T09:10:00Z"

// tm returns 2026-12-08T09:mm:00Z, the signed_at of scenario events.
func tm(mm int) string { return fmt.Sprintf("2026-12-08T09:%02d:00Z", mm) }

// agr001 is AGR-001 of RFC-0005 §19 step 1: Alice, Agent A and Bob, all
// self-signed. Its agreement_id is the origin of every negotiation vector.
func (g *gen) agr001() agreement.Agreement {
	return agreement.Agreement{
		Version:   1,
		Nonce:     nonce("agr-001"),
		CreatedAt: createdAt,
		Title:     "Calendar coordination",
		Intent:    "Agent A schedules meetings between Alice and Bob.",
		Participants: []agreement.Participant{
			{Actor: g.did("alice"), Role: "resource-owner"},
			{Actor: g.did("agent-a"), Role: "agent"},
			{Actor: g.did("bob"), Role: "counterparty"},
		},
		Commitments: []agreement.Commitment{
			{ID: "c1", By: g.did("bob"), Text: "Bob answers scheduling requests within 2 business days."},
			{ID: "c2", By: g.did("agent-a"), Text: "Agent A only proposes slots inside Alice's working hours."},
		},
		ConsentRule: agreement.RuleUnanimous,
		Validity:    &agreement.Validity{NotBefore: notBefore, NotAfter: notAfter},
	}
}

// agr002 is AGR-002 (RFC-0005 §19 step 3): Alice, Bob and Charlie, drafted
// by Bob, with AGR-001 as origin.
func (g *gen) agr002(v1 string) agreement.Agreement {
	return agreement.Agreement{
		Version:   1,
		Nonce:     nonce("agr-002"),
		CreatedAt: "2026-12-08T09:13:00Z",
		Title:     "Calendar coordination with Charlie",
		Intent:    "Alice, Bob and Charlie coordinate meeting slots.",
		Participants: []agreement.Participant{
			{Actor: g.did("alice"), Role: "resource-owner"},
			{Actor: g.did("bob"), Role: "counterparty"},
			{Actor: g.did("charlie"), Role: "participant"},
		},
		Commitments: []agreement.Commitment{
			{ID: "c1", By: g.did("charlie"), Text: "Charlie confirms or declines each proposed slot within one business day."},
		},
		ConsentRule: agreement.RuleUnanimous,
		Validity:    &agreement.Validity{NotBefore: notBefore, NotAfter: notAfter},
		Origin:      []string{v1},
	}
}

// agr003 is a partial agreement among Alice and Bob only (RFC-0005 §12.2),
// labelled so that several distinct drafts can be built.
func (g *gen) agr003(v1, label string) agreement.Agreement {
	return agreement.Agreement{
		Version:   1,
		Nonce:     nonce("agr-003 " + label),
		CreatedAt: "2026-12-08T09:20:00Z",
		Title:     "Calendar coordination between Alice and Bob",
		Participants: []agreement.Participant{
			{Actor: g.did("alice"), Role: "resource-owner"},
			{Actor: g.did("bob"), Role: "counterparty"},
		},
		Commitments: []agreement.Commitment{},
		ConsentRule: agreement.RuleUnanimous,
		Validity:    &agreement.Validity{NotBefore: notBefore, NotAfter: notAfter},
		Origin:      []string{v1},
	}
}

// respecBundle builds a self-signed bundle of a in which the bundle, the
// agreement and every consent declare spec.
func (g *gen) respecBundle(a agreement.Agreement, spec string) canonical.Value {
	agr := set(a.Value(), "spec", S(spec))
	var cs []canonical.Value
	for _, p := range a.Participants {
		name := g.byDID[p.Actor].name
		cs = append(cs, g.signAs(set(g.payload(agr, name, p.Role), "spec", S(spec)), name))
	}
	return set(agreement.Bundle(agr, cs...), "spec", S(spec))
}

// nev is one signed negotiation event of a scenario.
type nev struct {
	actor   string // test identity name of the signer
	payload canonical.Value
	env     canonical.Value
	id      string
}

// signEvent signs payload p with actor's key.
func (g *gen) signEvent(actor string, p canonical.Value) nev {
	return nev{actor: actor, payload: p, env: negotiation.Sign(p, g.actors[actor].sk), id: negotiation.EventID(p)}
}

// withEnv returns e with its envelope replaced (same payload, same id).
func (e nev) withEnv(env canonical.Value) nev {
	e.env = env
	return e
}

// negScenario holds one genesis and builds events and bundles for it.
type negScenario struct {
	g       *gen
	genesis canonical.Value
	nid     string
}

func (g *gen) scenario(gv canonical.Value) *negScenario {
	return &negScenario{g: g, genesis: gv, nid: negotiation.NegotiationID(gv)}
}

// mvpGenesis is the genesis of RFC-0005 §19 step 2.
func (g *gen) mvpGenesis(v1 string) negotiation.Genesis {
	return negotiation.Genesis{
		Nonce:     nonce("negotiation mvp"),
		CreatedAt: genesisAt,
		Title:     "Calendar coordination with Charlie",
		Intent:    "Extend the calendar coordination to Charlie's organization.",
		Founders:  []string{g.did("alice"), g.did("bob")},
		Policy:    negotiation.PolicyMemberInvite,
		Origin:    []string{v1},
	}
}

func (s *negScenario) event(actor string, e negotiation.Event, prev ...nev) nev {
	e.NegotiationID = s.nid
	e.Actor = s.g.did(actor)
	for _, p := range prev {
		e.Prev = append(e.Prev, p.id)
	}
	return s.g.signEvent(actor, e.Value())
}

func (s *negScenario) join(actor, at string, invite *nev, prev ...nev) nev {
	e := negotiation.Event{Kind: negotiation.KindJoin, SignedAt: at}
	if invite != nil {
		e.Invite = invite.id
	}
	return s.event(actor, e, prev...)
}

func (s *negScenario) propose(actor, at, vid string, counters *nev, prev ...nev) nev {
	e := negotiation.Event{Kind: negotiation.KindPropose, SignedAt: at, Agreement: vid}
	if counters != nil {
		e.Counters = counters.id
	}
	return s.event(actor, e, prev...)
}

func (s *negScenario) invite(actor, at, invitee string, proposal nev, prev ...nev) nev {
	return s.event(actor, negotiation.Event{Kind: negotiation.KindInvite, SignedAt: at,
		Invitee: s.g.did(invitee), Proposal: proposal.id}, prev...)
}

func (s *negScenario) reject(actor, at string, proposal nev, reason string, prev ...nev) nev {
	return s.event(actor, negotiation.Event{Kind: negotiation.KindReject, SignedAt: at,
		Proposal: proposal.id, Reason: reason}, prev...)
}

func (s *negScenario) withdraw(actor, at string, proposal nev, prev ...nev) nev {
	return s.event(actor, negotiation.Event{Kind: negotiation.KindWithdraw, SignedAt: at,
		Proposal: proposal.id}, prev...)
}

// declare is a declare-conflict event; the builder writes versions sorted
// (RFC-0005 §6.2).
func (s *negScenario) declare(actor, at string, versions []string, reason string, prev ...nev) nev {
	return s.event(actor, negotiation.Event{Kind: negotiation.KindDeclareConflict, SignedAt: at,
		Versions: versions, Reason: reason}, prev...)
}

// bytes renders the negotiation bundle. agreements nil omits the member.
func (s *negScenario) bytes(events []nev, agreements []canonical.Value) []byte {
	return pretty(s.value(events, agreements))
}

func (s *negScenario) value(events []nev, agreements []canonical.Value) canonical.Value {
	envs := make([]canonical.Value, len(events))
	for i, e := range events {
		envs[i] = e.env
	}
	return negotiation.Bundle(s.genesis, envs, agreements)
}

// inertSpec is one expected inert event.
type inertSpec struct {
	ev   nev
	code string
}

// outcome is the hand-written content of a non-halted result: members are
// test identity names, heads and inert events are scenario events.
// expect turns names into did:keys and sorts every list as RFC-0005 §9.9
// requires.
type outcome struct {
	state     string
	members   []string
	heads     []nev
	inert     []inertSpec
	ignored   []string
	cands     []candExp
	conflicts []conflictExp
}

// expect builds a non-halted result: VALID when code is "", otherwise
// INDETERMINATE with the first note code.
func (s *negScenario) expect(code string, o outcome) negExpected {
	e := negExpected{Verdict: "VALID", NegotiationID: ptr(s.nid), State: ptr(o.state),
		KeyRevocation: keyRevocation, Identities: []idReport{}, KeyBasis: []basisEntry{},
		ConflictCheck: conflictCheck, Time: timeDeclared}
	if code != "" {
		e.Verdict, e.Error = "INDETERMINATE", ptr(code)
	}
	var members []string
	for _, m := range o.members {
		members = append(members, s.g.did(m))
	}
	e.Members = sortedIDs(members)
	var heads []string
	for _, h := range o.heads {
		heads = append(heads, h.id)
	}
	e.Heads = sortedIDs(heads)
	e.Inert = []inertExp{}
	for _, in := range o.inert {
		e.Inert = append(e.Inert, inertExp{Event: in.ev.id, Code: in.code})
	}
	sort.Slice(e.Inert, func(i, j int) bool { return e.Inert[i].Event < e.Inert[j].Event })
	e.IgnoredAgreements = sortedIDs(o.ignored)
	e.Candidates = append([]candExp{}, o.cands...)
	sort.Slice(e.Candidates, func(i, j int) bool { return e.Candidates[i].VersionID < e.Candidates[j].VersionID })
	e.Conflicts = append([]conflictExp{}, o.conflicts...)
	sort.Slice(e.Conflicts, func(i, j int) bool { return keyLess(e.Conflicts[i].Versions, e.Conflicts[j].Versions) })
	return e
}

// keyLess orders conflict keys element-wise, a proper prefix first
// (RFC-0005 §4, §10.4.4).
func keyLess(a, b []string) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

// expNegInvalid: INVALID results carry only the error code (§11.3).
func expNegInvalid(code string) negExpected {
	return negExpected{Verdict: "INVALID", Error: ptr(code), KeyRevocation: keyRevocation, ConflictCheck: conflictCheck, Time: timeDeclared}
}

// expNegHalt: a halted INDETERMINATE run; nid is "" for a B1 halt.
func expNegHalt(code, nid string) negExpected {
	e := negExpected{Verdict: "INDETERMINATE", Error: ptr(code), KeyRevocation: keyRevocation, ConflictCheck: conflictCheck, Time: timeDeclared}
	if nid != "" {
		e.NegotiationID = ptr(nid)
	}
	return e
}

// sortedIDs sorts ascending without duplicates and never returns nil.
func sortedIDs(list []string) []string {
	out := negotiation.SortedIDs(list)
	if out == nil {
		return []string{}
	}
	return out
}

// candSpec is the hand-written content of one candidate.
//
// version, agreement_id and amends_origin come from Structure(V) (RFC-0005
// §9.8.1, §10.1), never from result. Unless overridden, a candidate whose
// participants are set is a version 1 without lineage: version 1 and
// agreement_id = V; a candidate whose participants are null has version
// and agreement_id null.
type candSpec struct {
	v            string
	props        []nev
	counters     []nev
	participants []string // names in agreement order; nil means null
	unadmitted   []string // names in agreement order ([] when participants is set and this is nil)
	rejectedBy   []string // names
	withdrawn    bool
	status       string
	result       *expected // nil means null

	version      int64  // the agreement's version when not 1 (participants set)
	aid          string // the agreement_id when not V (participants set)
	noAID        bool   // agreement_id null although participants are set (A7 fails or halts)
	amendsOrigin bool
}

func (g *gen) cand(c candSpec) candExp {
	out := candExp{VersionID: c.v, Withdrawn: c.withdrawn, Status: c.status, Result: c.result, AmendsOrigin: c.amendsOrigin}
	if c.participants != nil {
		version := int64(1)
		if c.version != 0 {
			version = c.version
		}
		out.Version = &version
		aid := c.v
		if c.aid != "" {
			aid = c.aid
		}
		if !c.noAID {
			out.AgreementID = ptr(aid)
		}
	}
	var props, proposers, counters, rejected []string
	for _, p := range c.props {
		props = append(props, p.id)
		proposers = append(proposers, g.did(p.actor))
	}
	for _, p := range c.counters {
		counters = append(counters, p.id)
	}
	for _, n := range c.rejectedBy {
		rejected = append(rejected, g.did(n))
	}
	out.Proposals, out.Proposers, out.Counters, out.RejectedBy = sortedIDs(props), sortedIDs(proposers), sortedIDs(counters), sortedIDs(rejected)
	if c.participants != nil {
		out.Participants, out.Unadmitted = []string{}, []string{}
		for _, n := range c.participants {
			out.Participants = append(out.Participants, g.did(n))
		}
		for _, n := range c.unadmitted {
			out.Unadmitted = append(out.Unadmitted, g.did(n))
		}
	}
	return out
}

func rp(e expected) *expected { return &e }

// conflictSpec is the hand-written content of one conflict (RFC-0005
// §10.4.2). conflict sorts versions, subjects, declarations, declared_by,
// affected and resolutions as §10.4.2 requires.
type conflictSpec struct {
	versions    []string // the key
	subjects    []subjectExp
	decls       []nev
	affected    []string // names; nil means null
	resolutions []resolutionExp
	status      string
}

func (g *gen) conflict(c conflictSpec) conflictExp {
	out := conflictExp{Versions: sortedIDs(c.versions), Status: c.status}
	out.Subjects = append([]subjectExp{}, c.subjects...)
	sort.Slice(out.Subjects, func(i, j int) bool { return out.Subjects[i].VersionID < out.Subjects[j].VersionID })
	var decls, by []string
	for _, d := range c.decls {
		decls = append(decls, d.id)
		by = append(by, g.did(d.actor))
	}
	out.Declarations, out.DeclaredBy = sortedIDs(decls), sortedIDs(by)
	if c.affected != nil {
		out.Affected = g.dids(c.affected)
	}
	out.Resolutions = append([]resolutionExp{}, c.resolutions...)
	sort.Slice(out.Resolutions, func(i, j int) bool { return out.Resolutions[i].VersionID < out.Resolutions[j].VersionID })
	return out
}

// dids returns the did:keys of the named identities, sorted.
func (g *gen) dids(names []string) []string {
	var out []string
	for _, n := range names {
		out = append(out, g.did(n))
	}
	return sortedIDs(out)
}

// subject is one subject object; aid "" means agreement_id null.
func subject(v, aid string, later ...string) subjectExp {
	out := subjectExp{VersionID: v, LaterVersions: sortedIDs(later)}
	if aid != "" {
		out.AgreementID = ptr(aid)
	}
	return out
}

// resolution is one resolution object: missingAffected are names (nil
// means null), missingInstruments are version_ids in the order of
// resolves.instruments.
func (g *gen) resolution(v, outcome string, missingAffected, missingInstruments []string, effective bool) resolutionExp {
	out := resolutionExp{VersionID: v, Outcome: outcome, MissingInstruments: append([]string{}, missingInstruments...), Effective: effective}
	if missingAffected != nil {
		out.MissingAffected = g.dids(missingAffected)
	}
	return out
}

// delegatedLink is a one-link chain alice -> agent-a (or another
// principal and delegate) scoped to the given agreements, with a fresh
// status of its issuer.
type delegatedLink struct {
	link   link
	status canonical.Value
	entry  authEntry
}

func (g *gen) scopedLink(principal, delegate, role, label string, agreements []string) delegatedLink {
	l := g.link(authority.Delegation{
		Issuer: g.did(principal), Audience: g.did(delegate), Nonce: nonce("delegation " + label),
		Actions: []string{authority.ActionConsent}, Roles: []string{role}, Agreements: agreements,
		NotBefore: dNB, NotAfter: dNA, Check: authority.CheckStatus, MaxAge: dayAge,
	})
	return delegatedLink{
		link:   l,
		status: g.status(principal, stAt, []string{l.id}, nil),
		entry:  authEntry{Participant: g.did(principal), Signer: g.did(delegate), Chain: []string{l.id}, StatusTimes: times(stAt)},
	}
}

// permute returns list reordered by perm (a permutation of its indexes).
func permute[T any](list []T, perm ...int) []T {
	if len(perm) != len(list) {
		panic("vectorgen: permutation length")
	}
	out := make([]T, len(list))
	seen := map[int]bool{}
	for i, p := range perm {
		if seen[p] {
			panic("vectorgen: not a permutation")
		}
		seen[p] = true
		out[i] = list[p]
	}
	return out
}

// reversed returns list in reverse order.
func reversed[T any](list []T) []T {
	out := make([]T, len(list))
	for i, x := range list {
		out[len(list)-1-i] = x
	}
	return out
}
