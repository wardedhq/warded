// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"errors"
	"sort"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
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
	ConflictCheckUnsupported = "unsupported"
	TimeDeclared             = "declared"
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

// NegotiationResult is the result object of RFC-0005 §11.3. Nil pointers
// and nil slices encode as JSON null; the JSON member order is the order
// of §11.3.
type NegotiationResult struct {
	Verdict           string       `json:"verdict"`
	Error             *string      `json:"error"`
	NegotiationID     *string      `json:"negotiation_id"`
	State             *string      `json:"state"`
	Members           []string     `json:"members"`
	Heads             []string     `json:"heads"`
	Inert             []InertEvent `json:"inert"`
	IgnoredAgreements []string     `json:"ignored_agreements"`
	Candidates        []Candidate  `json:"candidates"`
	KeyRevocation     string       `json:"key_revocation"`
	ConflictCheck     string       `json:"conflict_check"`
	Time              string       `json:"time"`
}

// InertEvent is one element of inert (RFC-0005 §9.9 Z1).
type InertEvent struct {
	Event string `json:"event"`
	Code  string `json:"code"`
}

// Candidate is the candidate object of RFC-0005 §10.1. Participants and
// Unadmitted are nil (null) when the agreement content is absent or fails
// RFC-0004 A1–A5; Result is nil when the content is absent.
type Candidate struct {
	VersionID    string   `json:"version_id"`
	AgreementID  *string  `json:"agreement_id"`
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

// negRun is the algorithm state of RFC-0005 §9.1 (fail, note, halt as in
// RFC-0004 §8.1).
type negRun struct {
	invalid       string
	indeterminate []string
	halted        bool

	nidComputed   bool // N4 reached
	negotiationID string
	summary       bool // Z1–Z4 ran

	members    []string
	heads      []string
	inert      []InertEvent
	ignored    []string
	candidates []Candidate
	state      string
}

func (r *negRun) fail(code string) { r.invalid = code }
func (r *negRun) note(code string) { r.indeterminate = append(r.indeterminate, code) }
func (r *negRun) halt(code string) {
	r.note(code)
	r.halted = true
}

// VerifyNegotiation runs the RFC-0005 §9 algorithm on the raw negotiation
// bundle bytes at verification time at. It returns ErrInvalidTime, and no
// result, when at is not a valid timestamp. Like Verify, it is pure: the
// result depends only on its two inputs.
func VerifyNegotiation(bundle []byte, at string) (NegotiationResult, error) {
	if !canonical.IsTimestamp(at) {
		return NegotiationResult{}, ErrInvalidTime
	}
	r := &negRun{}
	r.exec(bundle, at)
	return r.result(), nil
}

// embedded is one element of agreements that passed O1–O3.
type embedded struct {
	value canonical.Value
	vid   string
}

func (r *negRun) exec(bundle []byte, at string) {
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

	// B1. An object with a string spec; spec must be warded/0.4.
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

	// B2. Bundle members (§7.1). Absent agreements is [].
	if !hasExactly(root, []string{"type", "spec", "negotiation", "events"}, []string{"agreements"}) ||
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

	// N1. Genesis schema (§5.1), identifier rules 1–4 for founders.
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
	// N3. Founder keys satisfy RFC-0002 §3 rules 5–6, in array order.
	for _, f := range pg.founders {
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
	// computed over prev regardless of admission.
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
		ev.inert = admissionCheck(ev, a, byID, isFounder, pg.origin)
		ev.admitted = ev.inert == ""
	}

	// O1–O3, for each element of agreements in array order (§9.8).
	proposed := map[string]bool{} // agreement of every well-formed propose
	for _, ev := range evs {
		if ev.kind == negotiation.KindPropose {
			proposed[ev.agreement] = true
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
		// O3. Named by at least one well-formed propose.
		if !proposed[vid] {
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
		res, err := Verify(canonical.Encode(el.value), at)
		if err != nil { // unreachable: at was checked by VerifyNegotiation
			r.fail(ESchema)
			return
		}
		results[v] = &res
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
		if !ev.admitted {
			r.inert = append(r.inert, InertEvent{Event: ev.id, Code: ev.inert})
		}
	}
	r.heads = negotiation.SortedIDs(heads)
	sort.Slice(r.inert, func(i, j int) bool { return r.inert[i].Event < r.inert[j].Event })
	var ignored []string
	for _, v := range vids {
		if _, isCandidate := pv[v]; !isCandidate {
			ignored = append(ignored, v)
		}
	}
	r.ignored = negotiation.SortedIDs(ignored)

	// Z2–Z3. One candidate per version_id, in ascending order.
	r.candidates = []Candidate{}
	for _, v := range cvids {
		r.candidates = append(r.candidates, buildCandidate(v, pv[v], order, content, results[v], isMember))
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
	r.summary = true
}

// checkEventSteps runs V1–V8 on one element of events. It returns ok =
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
	// V3. Actor key, then invitee key, satisfy rules 5–6.
	actorKey, ok := validKey(ev.actor)
	if !ok {
		r.fail(EKey)
		return nil, false
	}
	if ev.invitee != "" {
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
	// V5. Signed by the actor; e is now well-formed.
	if ev.sig.key != ev.actor {
		r.fail(ESignerMismatch)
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
	if err := identity.VerifySignature(actorKey, msg, ev.sig.value); err != nil {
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
	// 1. Member(actor, e).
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
	// 2. Every body reference names an admitted propose in Anc(e).
	var refs []string
	switch e.kind {
	case negotiation.KindPropose:
		if e.counters != "" {
			refs = append(refs, e.counters)
		}
	default: // invite, reject, withdraw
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
// (§10.2) for version_id v proposed by the admitted events ps.
func buildCandidate(v string, ps, order []*parsedEvent, content map[string]embedded, res *Result, isMember map[string]bool) Candidate {
	c := Candidate{VersionID: v, Result: res, Counters: []string{}, RejectedBy: []string{}}
	if res != nil {
		c.AgreementID = res.AgreementID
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
	// RFC-0004 A1–A5 on their own.
	if el, present := content[v]; present {
		agr, _ := el.value.Get("agreement")
		if pa, _, code := agreementSteps(agr); code == "" {
			c.Participants, c.Unadmitted = []string{}, []string{}
			for _, p := range pa.participants {
				c.Participants = append(c.Participants, p.actor)
				if !isMember[p.actor] {
					c.Unadmitted = append(c.Unadmitted, p.actor)
				}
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
		ConflictCheck: ConflictCheckUnsupported,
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
