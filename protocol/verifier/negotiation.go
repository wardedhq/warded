// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"errors"
	"sort"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/negotiation"
)

// Error codes of RFC-0005 §15 not shared with RFC-0004: verdict codes,
// then inert codes.
const (
	EWrongNegotiation           = "E_WRONG_NEGOTIATION"
	EDuplicateEvent             = "E_DUPLICATE_EVENT"
	EDuplicateAgreement         = "E_DUPLICATE_AGREEMENT"
	EUnreferencedAgreement      = "E_UNREFERENCED_AGREEMENT"
	EUnsupportedAdmissionPolicy = "E_UNSUPPORTED_ADMISSION_POLICY"
	EEventMissing               = "E_EVENT_MISSING"
	EProposalContentMissing     = "E_PROPOSAL_CONTENT_MISSING"

	ENotInvited     = "E_NOT_INVITED"
	ENotMember      = "E_NOT_MEMBER"
	ECausality      = "E_CAUSALITY"
	ESelfInvite     = "E_SELF_INVITE"
	ENotProposer    = "E_NOT_PROPOSER"
	EOriginProposed = "E_ORIGIN_PROPOSED"
)

// Markers of every negotiation result (RFC-0005 §11.2).
const (
	ConflictCheckDeclared = "declared"
	TimeDeclared          = "declared"
)

// Negotiation states (RFC-0005 §10.3) and candidate statuses (§10.2).
const (
	StateOpen              = "OPEN"
	StateUnderDiscussion   = "UNDER_DISCUSSION"
	StatePartiallyResolved = "PARTIALLY_RESOLVED"
	StateResolved          = "RESOLVED"
	StateNoAgreement       = "NO_AGREEMENT"

	StatusAccepted     = "ACCEPTED"
	StatusUnattributed = "UNATTRIBUTED"
	StatusWithdrawn    = "WITHDRAWN"
	StatusRejected     = "REJECTED"
	StatusPending      = "PENDING"
)

// Conflict statuses (RFC-0005 §10.4.2).
const (
	ConflictResolved   = "RESOLVED"
	ConflictUnresolved = "UNRESOLVED"
)

// NegotiationResult is the result object of RFC-0005 §11.3. Nil pointers
// and nil slices encode as JSON null; the JSON member order is the order
// of §11.3.
type NegotiationResult struct {
	Verdict           string                  `json:"verdict"`
	Error             *string                 `json:"error"`
	NegotiationID     *string                 `json:"negotiation_id"`
	State             *string                 `json:"state"`
	Members           []string                `json:"members"`
	Heads             []string                `json:"heads"`
	Inert             []InertEvent            `json:"inert"`
	IgnoredAgreements []string                `json:"ignored_agreements"`
	Candidates        []Candidate             `json:"candidates"`
	Conflicts         []Conflict              `json:"conflicts"`
	KeyRevocation     string                  `json:"key_revocation"`
	Identities        []keylog.IdentityReport `json:"identities"`
	KeyBasis          []keylog.KeyBasis       `json:"key_basis"`
	KeySnapshots      []string                `json:"key_snapshots"`
	ConflictCheck     string                  `json:"conflict_check"`
	Time              string                  `json:"time"`
}

// InertEvent is one element of inert (RFC-0005 §9.9 Z1).
type InertEvent struct {
	Event string `json:"event"`
	Code  string `json:"code"`
}

// Candidate is the candidate object of RFC-0005 §10.1. Version,
// Participants and Unadmitted are nil (null) when the agreement content is
// absent or fails RFC-0004 A1–A5; AgreementID is nil unless, in addition,
// RFC-0004 A7 passes on the agreement and its lineage (Structure, §9.8.1);
// Result is nil when the content is absent.
type Candidate struct {
	VersionID    string   `json:"version_id"`
	Version      *int64   `json:"version"`
	AgreementID  *string  `json:"agreement_id"`
	AmendsOrigin bool     `json:"amends_origin"`
	Proposals    []string `json:"proposals"`
	Proposers    []string `json:"proposers"`
	Counters     []string `json:"counters"`
	Participants []string `json:"participants"`
	Unadmitted   []string `json:"unadmitted"`
	RejectedBy   []string `json:"rejected_by"`
	Withdrawn    bool     `json:"withdrawn"`
	Status       string   `json:"status"`
	Result       *Result  `json:"result"`
}

// Conflict is the conflict object of RFC-0005 §10.4.2. Affected is nil
// (null) when a subject's content is absent or fails RFC-0004 A1–A5.
type Conflict struct {
	Versions     []string             `json:"versions"`
	Subjects     []ConflictSubject    `json:"subjects"`
	Declarations []string             `json:"declarations"`
	DeclaredBy   []string             `json:"declared_by"`
	Affected     []string             `json:"affected"`
	Resolutions  []ConflictResolution `json:"resolutions"`
	Status       string               `json:"status"`
}

// ConflictSubject is one element of a conflict's subjects (RFC-0005
// §10.4.2). AgreementID is Structure(S).agreement_id.
type ConflictSubject struct {
	VersionID     string   `json:"version_id"`
	AgreementID   *string  `json:"agreement_id"`
	LaterVersions []string `json:"later_versions"`
}

// ConflictResolution is the resolution object of RFC-0005 §10.4.3.
// MissingAffected is nil (null) when the conflict's affected is null.
type ConflictResolution struct {
	VersionID          string   `json:"version_id"`
	Outcome            string   `json:"outcome"`
	MissingAffected    []string `json:"missing_affected"`
	MissingInstruments []string `json:"missing_instruments"`
	Effective          bool     `json:"effective"`
}

// negRun is the algorithm state of RFC-0005 §9.1 (fail, note, halt as in
// RFC-0004 §8.1).
type negRun struct {
	invalid       string
	indeterminate []string
	halted        bool

	nidComputed   bool // N4 reached
	negotiationID string
	summary       bool      // Z1–Z4 ran
	judge         *keyJudge // the key state of K1–K9; nil before K9 passed
	keyRevocation string    // over the actors of the established events

	members    []string
	heads      []string
	inert      []InertEvent
	ignored    []string
	candidates []Candidate
	conflicts  []Conflict
	state      string
}

func (r *negRun) fail(code string) { r.invalid = code }
func (r *negRun) note(code string) { r.indeterminate = append(r.indeterminate, code) }
func (r *negRun) halt(code string) {
	r.note(code)
	r.halted = true
}

// VerifyNegotiation runs the RFC-0005 §9 algorithm on the raw negotiation
// bundle bytes at verification time at, with no supplied key history. It
// returns ErrInvalidTime, and no result, when at is not a valid timestamp.
// Like Verify, it is pure: the result depends only on its two inputs.
func VerifyNegotiation(bundle []byte, at string) (NegotiationResult, error) {
	return VerifyNegotiationWithHistory(bundle, at, keylog.History{})
}

// VerifyNegotiationWithHistory is VerifyNegotiation with a supplied key
// history (RFC-0005 §9.1), which the outer record and every embedded
// agreement run share. It returns ErrInvalidTime, or an error that wraps
// ErrInvalidHistory when the history fails one of H1–H6 (RFC-0002 §6.6),
// and then no result.
func VerifyNegotiationWithHistory(bundle []byte, at string, history keylog.History) (NegotiationResult, error) {
	h, err := checkInputs(at, history)
	if err != nil {
		return NegotiationResult{}, err
	}
	r := &negRun{}
	r.exec(bundle, at, h)
	return r.result(), nil
}

// embedded is one element of agreements that passed O1–O3.
type embedded struct {
	value canonical.Value
	vid   string
}

// structure is Structure(a) of RFC-0005 §9.8.1, read from the bytes of
// a.agreement and a.lineage only, in continuity mode. Every field is nil
// (null) when the element is absent; participants and version when
// a.agreement fails RFC-0004 A1–A5; lineage and agreementID also when
// a.lineage is not an array of at most 31 elements or A7.1–A7.5 fail or
// halt. resolves is the agreement's resolves member when participants is
// not nil and the agreement carries the current spec value (§10.4.2).
type structure struct {
	participants []string
	version      *int64
	lineage      []string
	agreementID  *string
	resolves     *parsedResolution
}

// structureOf computes Structure(a) for an element a that passed O1. The
// agreement and its lineage are read in continuity mode (RFC-0004 §4.1,
// RFC-0005 §9.8.1); its resolves member is read only when the agreement
// carries the current spec value (RFC-0005 §10.4.2).
func structureOf(a canonical.Value) structure {
	var st structure
	agr, _ := a.Get("agreement")
	pa, _, code := agreementSteps(agr, true)
	if code != "" {
		return st
	}
	st.participants = pa.actors()
	version := pa.version
	st.version = &version
	if pa.spec == agreement.Spec {
		st.resolves = pa.resolves
	}
	var lineage []canonical.Value
	if l, present := a.Get("lineage"); present {
		if l.Kind != canonical.KindArray || len(l.Elems) > agreement.MaxLineage {
			return st
		}
		lineage = l.Elems
	}
	lin := lineageSteps(pa, agreement.VersionID(agr), lineage)
	if lin.halted || lin.code != "" {
		return st
	}
	st.lineage = lin.ids
	st.agreementID = &lin.agreementID
	return st
}

func (r *negRun) exec(bundle []byte, at string, history *keylog.CheckedHistory) {
	// P1. warded-json-v1 checks (RFC-0006 §2.1).
	root, err := canonical.Parse(bundle)
	if err != nil {
		var ce *canonical.Error
		if errors.As(err, &ce) {
			r.fail(ce.Code)
		} else {
			r.fail(canonical.EJSON)
		}
		return
	}

	// B1. An object with a string spec; spec must be warded/0.8.
	if root.Kind != canonical.KindObject {
		r.fail(ESchema)
		return
	}
	spec, ok := getString(root, "spec")
	if !ok {
		r.fail(ESchema)
		return
	}
	if spec != agreement.Spec {
		r.halt(EUnsupportedSpec)
		return
	}

	// B2. Bundle members (§7.1). Absent agreements and key_events are [].
	if !hasExactly(root, []string{"type", "spec", "negotiation", "events"}, []string{"agreements", "key_events"}) ||
		!isExactly(root, "type", negotiation.TypeBundle) {
		r.fail(ESchema)
		return
	}
	gen, _ := root.Get("negotiation")
	events, _ := root.Get("events")
	if gen.Kind != canonical.KindObject || events.Kind != canonical.KindArray || len(events.Elems) > negotiation.MaxEvents {
		r.fail(ESchema)
		return
	}
	var agreementElems []canonical.Value
	if a, present := root.Get("agreements"); present {
		if a.Kind != canonical.KindArray || len(a.Elems) > negotiation.MaxEmbedded {
			r.fail(ESchema)
			return
		}
		agreementElems = a.Elems
	}
	var keyElems []canonical.Value
	if k, present := root.Get("key_events"); present {
		if k.Kind != canonical.KindArray || len(k.Elems) > keylog.MaxEvents {
			r.fail(ESchema)
			return
		}
		keyElems = k.Elems
	}

	// N1. Genesis schema (§5.1), syntax rules of RFC-0002 §3.3 for
	// founders (either form).
	pg, ok := checkGenesis(gen)
	if !ok {
		r.fail(ESchema)
		return
	}
	// N2. Founders are unique.
	isFounder := map[string]bool{}
	for _, f := range pg.founders {
		if isFounder[f] {
			r.fail(EDuplicateParticipant)
			return
		}
		isFounder[f] = true
	}
	// N3. The keys of did:key founders satisfy RFC-0002 §3.1 rules 5–6,
	// in array order.
	for _, f := range pg.founders {
		if identity.IsWarded(f) {
			continue
		}
		if _, ok := validKey(f); !ok {
			r.fail(EKey)
			return
		}
	}
	// N4. negotiation_id (§5.2).
	r.negotiationID = negotiation.NegotiationID(gen)
	r.nidComputed = true
	// N5. Only member-invite is supported.
	if pg.policy != negotiation.PolicyMemberInvite {
		r.halt(EUnsupportedAdmissionPolicy)
		return
	}

	// K1–K9. The bundle's own key events, then the supplied ones (RFC-0002
	// §6), used by V9 only; embedded bundles carry and validate their own,
	// and share the supplied ones. The outer record carries no witness
	// checkpoints and reads no at: KeyFresh never runs on this state
	// (RFC-0005 §9.1), so it gets no verification time.
	judge, keyNotes, code := keySteps(keyElems, history, "")
	if code != "" {
		r.fail(code)
		return
	}
	for _, n := range keyNotes {
		r.note(n)
	}
	r.judge = judge

	// V1–V8, for each element of events in array order (§9.5).
	evs := make([]*parsedEvent, 0, len(events.Elems))
	byID := map[string]*parsedEvent{}
	for _, e := range events.Elems {
		ev, ok := r.checkEventSteps(e, byID)
		if !ok {
			return
		}
		evs = append(evs, ev)
		byID[ev.id] = ev
	}

	// V9. Key state of every usable event of a did:warded actor, in
	// ascending event_id order (the first note then does not depend on
	// the order of events). A noted event is unestablished: it stays
	// usable and takes part in G1, but G2 never admits it.
	var wardedEvents []*parsedEvent
	for _, ev := range evs {
		if ev.usable && identity.IsWarded(ev.actor) {
			wardedEvents = append(wardedEvents, ev)
		}
	}
	sort.Slice(wardedEvents, func(i, j int) bool { return wardedEvents[i].id < wardedEvents[j].id })
	for _, ev := range wardedEvents {
		if code := judge.keyState(ev.actor, ev.sig.key, negotiation.TagEvent, ev.payload); code != "" {
			r.note(code)
			ev.unestablished = true
		}
	}
	// key_revocation (§11.3) relies on the actors of the established
	// events: usable and not noted at V9.
	var relied []string
	for _, ev := range evs {
		if ev.usable && !ev.unestablished {
			relied = append(relied, ev.actor)
		}
	}
	r.keyRevocation = keyRevocation(relied)

	// G1. Resolution: the smallest set R closed under "usable and every
	// prev entry in R". order records events in the order they joined R,
	// so parents always precede children.
	var order []*parsedEvent
	for changed := true; changed; {
		changed = false
		for _, ev := range evs {
			if ev.resolved || !ev.usable {
				continue
			}
			all := true
			for _, p := range ev.prev {
				if pe, ok := byID[p]; !ok || !pe.resolved {
					all = false
					break
				}
			}
			if all {
				ev.resolved = true
				order = append(order, ev)
				changed = true
			}
		}
	}
	for _, ev := range evs {
		if !ev.usable || ev.resolved {
			continue
		}
		for _, p := range ev.prev {
			if _, ok := byID[p]; !ok {
				r.note(EEventMissing)
				break
			}
		}
	}

	// G2. Admission (§9.7), parents before children. anc[e] is Anc(e),
	// computed over prev regardless of admission. An unestablished event
	// is neither admitted nor inert, and no check runs.
	anc := map[*parsedEvent]map[*parsedEvent]bool{}
	for _, ev := range order {
		a := map[*parsedEvent]bool{}
		for _, p := range ev.prev {
			pe := byID[p]
			a[pe] = true
			for x := range anc[pe] {
				a[x] = true
			}
		}
		anc[ev] = a
		if ev.unestablished {
			continue
		}
		ev.inert = admissionCheck(ev, a, byID, isFounder, pg.origin)
		ev.admitted = ev.inert == ""
	}

	// O1–O3, for each element of agreements in array order (§9.8). Every
	// element of evs is well-formed here (V1–V5 passed for all of them):
	// admitted, inert, unestablished, unresolved or unusable.
	named := map[string]bool{} // named by a well-formed propose or declare-conflict
	for _, ev := range evs {
		switch ev.kind {
		case negotiation.KindPropose:
			named[ev.agreement] = true
		case negotiation.KindDeclareConflict:
			for _, v := range ev.versions {
				named[v] = true
			}
		}
	}
	content := map[string]embedded{}
	var vids []string
	for _, a := range agreementElems {
		// O1. An object with an object member agreement.
		if a.Kind != canonical.KindObject {
			r.fail(ESchema)
			return
		}
		agr, present := a.Get("agreement")
		if !present || agr.Kind != canonical.KindObject {
			r.fail(ESchema)
			return
		}
		vid := agreement.VersionID(agr)
		// O2. No earlier element with the same vid.
		if _, dup := content[vid]; dup {
			r.fail(EDuplicateAgreement)
			return
		}
		// O3. Named by at least one well-formed propose or declare-conflict.
		if !named[vid] {
			r.fail(EUnreferencedAgreement)
			return
		}
		content[vid] = embedded{value: a, vid: vid}
		vids = append(vids, vid)
	}

	// O4. Candidates: the version_ids named by admitted proposes, sorted;
	// each is verified by RFC-0004 on the canonical bytes of its element.
	pv := map[string][]*parsedEvent{} // P(V)
	for _, ev := range order {
		if ev.admitted && ev.kind == negotiation.KindPropose {
			pv[ev.agreement] = append(pv[ev.agreement], ev)
		}
	}
	var cvids []string
	for v := range pv {
		cvids = append(cvids, v)
	}
	sort.Strings(cvids)
	results := map[string]*Result{}
	for _, v := range cvids {
		el, present := content[v]
		if !present {
			r.note(EProposalContentMissing)
			continue
		}
		res := verifyAgreement(canonical.Encode(el.value), at, history)
		results[v] = &res
	}

	// O5. Subjects: the version_ids named by admitted declare-conflicts,
	// sorted. They are never verified; only their Structure is read. O5
	// never fails and adds no note.
	var declarations []*parsedEvent
	isSubject := map[string]bool{}
	for _, ev := range order {
		if ev.admitted && ev.kind == negotiation.KindDeclareConflict {
			declarations = append(declarations, ev)
			for _, v := range ev.versions {
				isSubject[v] = true
			}
		}
	}
	structures := map[string]structure{}
	structOf := func(v string) structure {
		st, done := structures[v]
		if !done {
			if el, present := content[v]; present {
				st = structureOf(el.value)
			}
			structures[v] = st
		}
		return st
	}

	// Z1. members, heads, inert, ignored_agreements.
	var members []string
	cited := map[string]bool{}
	for _, ev := range order {
		if ev.admitted && ev.kind == negotiation.KindJoin {
			members = append(members, ev.actor)
		}
		for _, p := range ev.prev {
			cited[p] = true
		}
	}
	r.members = negotiation.SortedIDs(members)
	isMember := map[string]bool{}
	for _, m := range r.members {
		isMember[m] = true
	}
	var heads []string
	r.inert = []InertEvent{}
	for _, ev := range order {
		if !cited[ev.id] {
			heads = append(heads, ev.id)
		}
		if ev.inert != "" {
			r.inert = append(r.inert, InertEvent{Event: ev.id, Code: ev.inert})
		}
	}
	r.heads = negotiation.SortedIDs(heads)
	sort.Slice(r.inert, func(i, j int) bool { return r.inert[i].Event < r.inert[j].Event })
	var ignored []string
	for _, v := range vids {
		if _, isCandidate := pv[v]; !isCandidate && !isSubject[v] {
			ignored = append(ignored, v)
		}
	}
	r.ignored = negotiation.SortedIDs(ignored)

	// Z2–Z3. One candidate per version_id, in ascending order.
	r.candidates = []Candidate{}
	for _, v := range cvids {
		r.candidates = append(r.candidates, buildCandidate(v, pv[v], order, structOf(v), results[v], isMember, pg.origin))
	}

	// Z4. Negotiation state (§10.3).
	accepted, open := false, false
	for _, c := range r.candidates {
		switch c.Status {
		case StatusAccepted:
			accepted = true
		case StatusPending, StatusUnattributed:
			open = true
		}
	}
	switch {
	case len(r.candidates) == 0:
		r.state = StateOpen
	case open && !accepted:
		r.state = StateUnderDiscussion
	case open && accepted:
		r.state = StatePartiallyResolved
	case accepted:
		r.state = StateResolved
	default:
		r.state = StateNoAgreement
	}

	// Z5. Conflicts (§10.4).
	var svids []string
	for v := range isSubject {
		svids = append(svids, v)
	}
	r.conflicts = buildConflicts(declarations, cvids, negotiation.SortedIDs(svids), structOf, results)
	r.summary = true
}

// keyString joins a conflict key into a map key. Keys hold hashrefs, which
// never contain a space.
func keyString(key []string) string {
	out := ""
	for i, v := range key {
		if i > 0 {
			out += " "
		}
		out += v
	}
	return out
}

// lessKey orders conflict keys element-wise (RFC-0005 §4): by the first
// differing element in byte order, a proper prefix first.
func lessKey(a, b []string) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

// buildConflicts is step Z5: one conflict object per distinct key of the
// admitted declarations, sorted by key (§10.4.2), with its resolutions
// among the candidates cvids (sorted) and their effectiveness (§10.4.3).
// svids are the subjects, sorted.
func buildConflicts(declarations []*parsedEvent, cvids, svids []string, structOf func(string) structure, results map[string]*Result) []Conflict {
	isCandidate := map[string]bool{}
	for _, v := range cvids {
		isCandidate[v] = true
	}
	// InForce(V): a candidate whose result is VALID and WITHIN_VALIDITY at at.
	inForce := func(v string) bool {
		res := results[v]
		return isCandidate[v] && res != nil && res.Verdict == Valid && res.Window != nil && *res.Window == WithinValidity
	}
	// later[s] is later_versions of s: the candidates and subjects W,
	// sorted, whose Structure lineage contains s. Only embedded elements
	// (at most 16) have a non-nil lineage (at most 31 ids), so the index
	// is built once in linear time. Scanning every candidate and subject
	// for each subject of each key instead would be quadratic in the
	// number of subjects, which can reach about 4000 (255 declarations of
	// 16 versions that need not be embedded).
	later := map[string][]string{}
	for _, w := range negotiation.SortedIDs(append(append([]string{}, cvids...), svids...)) {
		for _, l := range structOf(w).lineage {
			later[l] = append(later[l], w)
		}
	}

	var keys [][]string
	byKey := map[string][]*parsedEvent{}
	for _, ev := range declarations {
		k := keyString(ev.versions)
		if _, seen := byKey[k]; !seen {
			keys = append(keys, ev.versions)
		}
		byKey[k] = append(byKey[k], ev)
	}
	sort.Slice(keys, func(i, j int) bool { return lessKey(keys[i], keys[j]) })

	conflicts := []Conflict{}
	for _, key := range keys {
		c := Conflict{Versions: append([]string{}, key...), Subjects: []ConflictSubject{},
			Resolutions: []ConflictResolution{}, Status: ConflictUnresolved}
		inKey := map[string]bool{}
		var affected []string
		affectedKnown := true
		for _, s := range key {
			inKey[s] = true
			st := structOf(s)
			subj := ConflictSubject{VersionID: s, AgreementID: st.agreementID, LaterVersions: append([]string{}, later[s]...)}
			c.Subjects = append(c.Subjects, subj)
			if st.participants == nil {
				affectedKnown = false
			}
			affected = append(affected, st.participants...)
		}
		if affectedKnown {
			c.Affected = negotiation.SortedIDs(affected)
		}
		var ids, actors []string
		for _, ev := range byKey[keyString(key)] {
			ids = append(ids, ev.id)
			actors = append(actors, ev.actor)
		}
		c.Declarations = negotiation.SortedIDs(ids)
		c.DeclaredBy = negotiation.SortedIDs(actors)

		// Resolutions: candidates whose agreement passes A1–A5 and declares
		// resolves.versions equal to the key, in version_id order.
		for _, rv := range cvids {
			st := structOf(rv)
			if st.participants == nil || st.resolves == nil || keyString(st.resolves.versions) != keyString(key) {
				continue
			}
			res := ConflictResolution{VersionID: rv, Outcome: st.resolves.outcome, MissingInstruments: []string{}}
			if c.Affected != nil {
				res.MissingAffected = []string{}
				for _, a := range c.Affected {
					if !has(st.participants, a) {
						res.MissingAffected = append(res.MissingAffected, a)
					}
				}
			}
			for _, inst := range st.resolves.instruments {
				missing := !inForce(inst)
				if !missing && st.resolves.outcome == agreement.OutcomeAmendment {
					later := false
					for _, l := range structOf(inst).lineage {
						if inKey[l] {
							later = true
						}
					}
					missing = !later
				}
				if missing {
					res.MissingInstruments = append(res.MissingInstruments, inst)
				}
			}
			res.Effective = c.Affected != nil && len(res.MissingAffected) == 0 &&
				len(res.MissingInstruments) == 0 && inForce(rv)
			if res.Effective {
				c.Status = ConflictResolved
			}
			c.Resolutions = append(c.Resolutions, res)
		}
		conflicts = append(conflicts, c)
	}
	return conflicts
}

// checkEventSteps runs V1–V8 on one element of events (V9 runs once all
// elements passed V1–V8). It returns ok =
// false when the run failed (r.invalid is set). An element noted at V6 is
// returned with usable = false.
func (r *negRun) checkEventSteps(e canonical.Value, byID map[string]*parsedEvent) (*parsedEvent, bool) {
	// V1. Envelope and payload schema (§6).
	ev, ok := checkEvent(e)
	if !ok {
		r.fail(ESchema)
		return nil, false
	}
	// V2. Bound to this negotiation.
	if ev.negotiationID != r.negotiationID {
		r.fail(EWrongNegotiation)
		return nil, false
	}
	// V3. Actor key, then invitee key, each if it is a did:key, satisfy
	// rules 5–6.
	warded := identity.IsWarded(ev.actor)
	if !warded {
		if _, ok := validKey(ev.actor); !ok {
			r.fail(EKey)
			return nil, false
		}
	}
	if ev.invitee != "" && !identity.IsWarded(ev.invitee) {
		if _, ok := validKey(ev.invitee); !ok {
			r.fail(EKey)
			return nil, false
		}
	}
	// V4. event_id, unique.
	ev.id = negotiation.EventID(ev.payload)
	if _, dup := byID[ev.id]; dup {
		r.fail(EDuplicateEvent)
		return nil, false
	}
	// V5. Signer: the actor itself (did:key), or a key satisfying rules
	// 5–6 (did:warded), judged at V9. e is now well-formed.
	if !warded && ev.sig.key != ev.actor {
		r.fail(ESignerMismatch)
		return nil, false
	}
	signerKey, ok := validKey(ev.sig.key)
	if !ok {
		r.fail(EKey)
		return nil, false
	}
	// V6. Unsupported algorithm: note, unusable, next element.
	if ev.sig.alg != agreement.AlgEd25519 {
		r.note(EUnsupportedAlg)
		return ev, true
	}
	// V7. Signature encoding (RFC-0006 §6.4 steps 1–4).
	if _, err := identity.CheckSignatureEncoding(ev.sig.value); err != nil {
		r.fail(ESignatureEncoding)
		return nil, false
	}
	// V8. Signature over M("warded/v1/negotiation-event", payload).
	msg := agreement.SigningInput(negotiation.TagEvent, ev.payload)
	if err := identity.VerifySignature(signerKey, msg, ev.sig.value); err != nil {
		r.fail(ESignature)
		return nil, false
	}
	ev.usable = true
	return ev, true
}

// admissionCheck applies the member-invite checks of §9.7 to a resolved
// event e whose ancestors anc were all decided before. It returns "" when
// e is admitted, otherwise the inert code of the first failing check.
func admissionCheck(e *parsedEvent, anc map[*parsedEvent]bool, byID map[string]*parsedEvent,
	isFounder map[string]bool, origin map[string]bool) string {
	// admittedAnc returns the event named by id if it is an admitted
	// event of kind in Anc(e).
	admittedAnc := func(id, kind string) *parsedEvent {
		x, ok := byID[id]
		if !ok || !anc[x] || !x.admitted || x.kind != kind {
			return nil
		}
		return x
	}
	if e.kind == negotiation.KindJoin {
		// 1. A founder joins without an invite.
		if isFounder[e.actor] {
			if e.invite != "" {
				return ENotInvited
			}
			return ""
		}
		// 2. Anyone else cites an admitted invite addressed to it in Anc(e).
		if e.invite == "" {
			return ENotInvited
		}
		inv := admittedAnc(e.invite, negotiation.KindInvite)
		if inv == nil || inv.invitee != e.actor {
			return ENotInvited
		}
		return ""
	}
	// 1. Member(actor, e): the only check of a declare-conflict.
	member := false
	for x := range anc {
		if x.admitted && x.kind == negotiation.KindJoin && x.actor == e.actor {
			member = true
			break
		}
	}
	if !member {
		return ENotMember
	}
	// 2. Every body reference names an admitted propose in Anc(e). A
	// declare-conflict has none.
	var refs []string
	switch e.kind {
	case negotiation.KindPropose:
		if e.counters != "" {
			refs = append(refs, e.counters)
		}
	case negotiation.KindInvite, negotiation.KindReject, negotiation.KindWithdraw:
		refs = append(refs, e.proposal)
	}
	for _, id := range refs {
		if admittedAnc(id, negotiation.KindPropose) == nil {
			return ECausality
		}
	}
	switch e.kind {
	case negotiation.KindInvite:
		// 3. Not oneself.
		if e.invitee == e.actor {
			return ESelfInvite
		}
	case negotiation.KindWithdraw:
		// 4. Only the proposer withdraws its proposal.
		if byID[e.proposal].actor != e.actor {
			return ENotProposer
		}
	case negotiation.KindPropose:
		// 5. Agreements listed in genesis.origin cannot be proposed.
		if origin[e.agreement] {
			return EOriginProposed
		}
	}
	return ""
}

// buildCandidate builds the candidate object of §10.1 and its status
// (§10.2) for version_id v proposed by the admitted events ps, from its
// Structure st (§9.8.1) and its RFC-0004 result res.
func buildCandidate(v string, ps, order []*parsedEvent, st structure, res *Result, isMember, origin map[string]bool) Candidate {
	c := Candidate{VersionID: v, Version: st.version, AgreementID: st.agreementID, Result: res,
		Counters: []string{}, RejectedBy: []string{}}
	// amends_origin: the agreement_id or a lineage element is in origin.
	if st.agreementID != nil {
		c.AmendsOrigin = origin[*st.agreementID]
		for _, l := range st.lineage {
			if origin[l] {
				c.AmendsOrigin = true
			}
		}
	}
	inP := map[string]bool{}
	var proposals, proposers, counters []string
	for _, p := range ps {
		inP[p.id] = true
		proposals = append(proposals, p.id)
		proposers = append(proposers, p.actor)
		if p.counters != "" {
			counters = append(counters, p.counters)
		}
	}
	c.Proposals = negotiation.SortedIDs(proposals)
	c.Proposers = negotiation.SortedIDs(proposers)
	c.Counters = negotiation.SortedIDs(counters)
	// participants and unadmitted: from the agreement bytes, if they pass
	// RFC-0004 A1–A5 on their own (Structure).
	if st.participants != nil {
		c.Participants, c.Unadmitted = append([]string{}, st.participants...), []string{}
		for _, p := range st.participants {
			if !isMember[p] {
				c.Unadmitted = append(c.Unadmitted, p)
			}
		}
	}
	// rejected_by and withdrawn.
	var rejectedBy []string
	withdrawnP := map[string]bool{}
	for _, ev := range order {
		if !ev.admitted || !inP[ev.proposal] {
			continue
		}
		switch ev.kind {
		case negotiation.KindReject:
			rejectedBy = append(rejectedBy, ev.actor)
		case negotiation.KindWithdraw:
			withdrawnP[ev.proposal] = true
		}
	}
	c.RejectedBy = negotiation.SortedIDs(rejectedBy)
	c.Withdrawn = len(withdrawnP) == len(ps)
	// Status (§10.2): the first matching rule wins.
	valid := res != nil && res.Verdict == Valid
	participantRejected := false
	for _, a := range c.RejectedBy {
		for _, p := range c.Participants {
			if a == p {
				participantRejected = true
			}
		}
	}
	switch {
	case valid && len(c.Unadmitted) == 0:
		c.Status = StatusAccepted
	case valid:
		c.Status = StatusUnattributed
	case c.Withdrawn:
		c.Status = StatusWithdrawn
	case c.Participants != nil && participantRejected:
		c.Status = StatusRejected
	default:
		c.Status = StatusPending
	}
	return c
}

// result builds the §11.3 result object from the algorithm state (§9.10).
func (r *negRun) result() NegotiationResult {
	ptr := func(s string) *string { return &s }
	res := NegotiationResult{
		KeyRevocation: KeyRevocationUnsupported,
		ConflictCheck: ConflictCheckDeclared,
		Time:          TimeDeclared,
	}
	if r.invalid != "" {
		res.Verdict = Invalid
		res.Error = ptr(r.invalid)
		return res
	}
	if r.nidComputed {
		res.NegotiationID = ptr(r.negotiationID)
	}
	if r.summary {
		res.State = ptr(r.state)
		res.Members = nonNil(r.members)
		res.Heads = nonNil(r.heads)
		res.Inert = r.inert
		res.IgnoredAgreements = nonNil(r.ignored)
		res.Candidates = r.candidates
		res.Conflicts = r.conflicts
		res.KeyRevocation = r.keyRevocation
		res.Identities = r.judge.identities()
		res.KeyBasis = r.judge.keyBasis()
		res.KeySnapshots = r.judge.keySnapshots(res.Identities)
	}
	if len(r.indeterminate) > 0 {
		res.Verdict = Indeterminate
		res.Error = ptr(r.indeterminate[0])
		return res
	}
	res.Verdict = Valid
	return res
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
