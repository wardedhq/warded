// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/request"
)

// Error codes of RFC-0007 §10 that only VerifyRequest produces: INVALID,
// then INDETERMINATE. RFC-0004 and RFC-0005 never produce them.
const (
	ERequestArgs          = "E_REQUEST_ARGS"
	EAgreement            = "E_AGREEMENT"
	EAgreementUnconfirmed = "E_AGREEMENT_UNCONFIRMED"
	ERequestNotYetValid   = "E_REQUEST_NOT_YET_VALID"
	ERequestExpired       = "E_REQUEST_EXPIRED"
)

// The arguments states of RFC-0007 step Q5.
const (
	ArgsVerified    = "verified"    // the bundle discloses the arguments object, whose digest matches
	ArgsUndisclosed = "undisclosed" // the request has a digest and the bundle no object
	ArgsNone        = "none"        // neither has
)

// RequestResult is the verification result of RFC-0007 §9.2. Nil pointers
// and nil slices encode as JSON null; the JSON member order is the order
// of §9.2.
type RequestResult struct {
	Verdict              string                   `json:"verdict"`
	Error                *string                  `json:"error"`
	RequestID            *string                  `json:"request_id"`
	Owner                *string                  `json:"owner"`
	Agent                *string                  `json:"agent"`
	Server               *string                  `json:"server"`
	Action               *string                  `json:"action"`
	Resource             *string                  `json:"resource"`
	Resources            []string                 `json:"resources"`
	Args                 *string                  `json:"args"`
	Authority            *RequestAuthority        `json:"authority"`
	DelegationRevocation *string                  `json:"delegation_revocation"`
	KeyRevocation        string                   `json:"key_revocation"`
	Identities           []keylog.IdentityReport  `json:"identities"`
	KeyBasis             []keylog.KeyBasis        `json:"key_basis"`
	KeyFreshness         []keylog.FreshnessReport `json:"key_freshness"`
	KeySnapshots         []string                 `json:"key_snapshots"`
	Agreement            *AgreementSummary        `json:"agreement"`
}

// RequestAuthority is the authority member of a request result
// (RFC-0007 §9.2): the delegation_ids of the chain from root to leaf and,
// for each link, null for check=none or the greatest issued_at among the
// usable statuses that make it fresh (RFC-0003 §10.3).
type RequestAuthority struct {
	Chain       []string  `json:"chain"`
	StatusTimes []*string `json:"status_times"`
}

// AgreementSummary is the agreement member of a request result
// (RFC-0007 §9.2): the verdict, error, version_id, window and key_snapshots
// of the embedded RFC-0004 run of step QA, all nil when QA ended at its step
// 1 (no embedded bundle). KeySnapshots names the supplied key snapshots of
// the identities that the embedded run judged, as RequestResult.KeySnapshots
// does for the run of the request bundle; it is nil when that run halted.
type AgreementSummary struct {
	Verdict      *string  `json:"verdict"`
	Error        *string  `json:"error"`
	VersionID    *string  `json:"version_id"`
	Window       *string  `json:"window"`
	KeySnapshots []string `json:"key_snapshots"`
}

// parsedRequest holds a request envelope that passed Q1. The optional
// members are "" when absent (a present one is never empty).
type parsedRequest struct {
	payload   canonical.Value
	issuer    string
	server    string
	action    string
	resource  string
	args      string
	authority string
	agreement string
	issuedAt  string
	expiresAt string
	sig       parsedSignature
}

// checkRequest is step Q1: RFC-0007 §4.2 envelope and §4.1 payload.
func checkRequest(e canonical.Value) (parsedRequest, bool) {
	var pq parsedRequest
	if !hasExactly(e, []string{"payload", "signature"}, nil) {
		return pq, false
	}
	p, _ := e.Get("payload")
	if !hasExactly(p,
		[]string{"type", "spec", "issuer", "server", "action", "authority", "nonce", "issued_at", "expires_at"},
		[]string{"resource", "args", "agreement"}) {
		return pq, false
	}
	if !isExactly(p, "type", request.TypeRequest) || !isExactly(p, "spec", agreement.Spec) {
		return pq, false
	}
	var ok bool
	// The agent is a did:key (rules 1–4); a did:warded issuer is
	// E_SCHEMA. The server, either form, is checked for syntax only.
	if pq.issuer, ok = getString(p, "issuer"); !ok || !isDIDSyntax(pq.issuer) {
		return pq, false
	}
	if pq.server, ok = getString(p, "server"); !ok || !isActorSyntax(pq.server) {
		return pq, false
	}
	// The agreement namespace is reserved for consent authority.
	if pq.action, ok = getString(p, "action"); !ok || !isAction(pq.action) || inAgreementNamespace(pq.action) {
		return pq, false
	}
	if _, present := p.Get("resource"); present {
		if pq.resource, ok = getString(p, "resource"); !ok || !isResource(pq.resource) {
			return pq, false
		}
	}
	if _, present := p.Get("args"); present {
		if pq.args, ok = getHashRef(p, "args"); !ok {
			return pq, false
		}
	}
	if pq.authority, ok = getHashRef(p, "authority"); !ok {
		return pq, false
	}
	if _, present := p.Get("agreement"); present {
		if pq.agreement, ok = getHashRef(p, "agreement"); !ok {
			return pq, false
		}
	}
	nonce, ok := getString(p, "nonce")
	if !ok {
		return pq, false
	}
	if nb, ok := identity.DecodeB64URL(nonce); !ok || len(nb) < 16 || len(nb) > 64 {
		return pq, false
	}
	pq.issuedAt, ok = getString(p, "issued_at")
	if !ok || !canonical.IsTimestamp(pq.issuedAt) {
		return pq, false
	}
	pq.expiresAt, ok = getString(p, "expires_at")
	if !ok || !canonical.IsTimestamp(pq.expiresAt) {
		return pq, false
	}
	if life := canonical.Secs(pq.expiresAt) - canonical.Secs(pq.issuedAt); life < 1 || life > request.MaxLifetime {
		return pq, false
	}
	if pq.sig, ok = checkSignature(e); !ok {
		return pq, false
	}
	pq.payload = p
	return pq, true
}

// reqRun is the algorithm state of RFC-0007 §8.1: the shared state of
// RFC-0004 §8.1 (core), and the request fields, the arguments state, the
// chain, whether it was resolved and counted, and the summary of the
// embedded agreement run.
type reqRun struct {
	core
	halted bool // stopped at QB1, the only halt

	requested bool // Q1–Q5 passed: the request fields are set
	requestID string
	req       parsedRequest
	args      string

	resolved  bool // C10 returned a chain
	owner     string
	resources []string

	counted     bool // C15 returned an authority entry
	chainIDs    []string
	statusTimes []*string
	unchecked   bool // some link has check=none

	qaRan   bool // the leaf is bound: QA ran
	summary AgreementSummary
}

func (r *reqRun) halt(code string) {
	r.note(code)
	r.halted = true
}

// VerifyRequest runs the RFC-0007 §8 algorithm on the raw request bundle
// bytes at verification time at, with no supplied key history. It returns
// ErrInvalidTime, and no result, when at is not a valid timestamp.
//
// A VALID result names the owner whose authority it establishes, whoever
// that actor is: the caller compares Owner and Server with the owner and
// the server it recognizes (RFC-0007 §11.2, §11.9), and a server enforces
// single use itself (§11.4).
func VerifyRequest(bundle []byte, at string) (RequestResult, error) {
	return VerifyRequestWithHistory(bundle, at, keylog.History{})
}

// VerifyRequestWithHistory is VerifyRequest with a supplied key history
// (RFC-0007 §8.1), which the request and its embedded agreement run share.
// It returns ErrInvalidTime, or an error that wraps ErrInvalidHistory when
// the history fails one of H1–H6 (RFC-0002 §6.6), and then no result.
func VerifyRequestWithHistory(bundle []byte, at string, history keylog.History) (RequestResult, error) {
	h, err := checkInputs(at, history)
	if err != nil {
		return RequestResult{}, err
	}
	r := &reqRun{}
	r.exec(bundle, at, h)
	return r.result(), nil
}

func (r *reqRun) exec(bundle []byte, at string, history *keylog.CheckedHistory) {
	// P1. warded-json-v1 checks (RFC-0006 §2.1).
	root, err := canonical.Parse(bundle)
	if err != nil {
		r.fail(parseCode(err))
		return
	}

	// QB1. An object with a string spec; spec must be warded/0.8.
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

	// QB2. Bundle members (§5.1). Absent revocations, key_events and
	// witness_checkpoints are []; the elements are checked at Q1, K1, CP1,
	// D1 and S1, the agreement bundle only at QA.
	if !hasExactly(root, []string{"type", "spec", "request", "delegations"},
		[]string{"args", "revocations", "key_events", "witness_checkpoints", "agreement"}) ||
		!isExactly(root, "type", request.TypeBundle) {
		r.fail(ESchema)
		return
	}
	q, _ := root.Get("request")
	argsObj, hasArgs := root.Get("args")
	agrBundle, hasAgreement := root.Get("agreement")
	delegationElems, ok1 := optArray(root, "delegations", request.MaxDelegations)
	revocationElems, ok2 := optArray(root, "revocations", request.MaxRevocations)
	keyElems, ok3 := optArray(root, "key_events", request.MaxKeyEvents)
	checkpointElems, ok4 := optArray(root, "witness_checkpoints", keylog.MaxCheckpoints)
	if q.Kind != canonical.KindObject || (hasArgs && argsObj.Kind != canonical.KindObject) ||
		(hasAgreement && agrBundle.Kind != canonical.KindObject) || !ok1 || !ok2 || !ok3 || !ok4 {
		r.fail(ESchema)
		return
	}

	// Q1. Schema of the request envelope and payload; then request_id.
	pq, ok := checkRequest(q)
	if !ok {
		r.fail(ESchema)
		return
	}
	requestID := request.RequestID(pq.payload)
	// Q2. The issuer's key satisfies rules 5–6, then the signer is the
	// issuer.
	issuerKey, ok := validKey(pq.issuer)
	if !ok {
		r.fail(EKey)
		return
	}
	if pq.sig.key != pq.issuer {
		r.fail(ESignerMismatch)
		return
	}
	// Q3. Unsupported algorithm: note, skip Q4; the other steps run.
	if pq.sig.alg != agreement.AlgEd25519 {
		r.note(EUnsupportedAlg)
	} else {
		// Q4. RFC-0006 §6.4 steps 1–4, then step 5 over
		// M("warded/v1/request", payload) under the issuer's key.
		if _, err := identity.CheckSignatureEncoding(pq.sig.value); err != nil {
			r.fail(ESignatureEncoding)
			return
		}
		if err := identity.VerifySignature(issuerKey, agreement.SigningInput(request.TagRequest, pq.payload), pq.sig.value); err != nil {
			r.fail(ESignature)
			return
		}
	}
	// Q5. Disclosures: an arguments object or an embedded agreement that
	// the request does not name is refused, then the disclosed arguments
	// object must have the request's digest.
	if (hasArgs && pq.args == "") || (hasAgreement && pq.agreement == "") {
		r.fail(ESchema)
		return
	}
	if hasArgs && request.ArgsDigest(argsObj) != pq.args {
		r.fail(ERequestArgs)
		return
	}
	switch {
	case hasArgs:
		r.args = ArgsVerified
	case pq.args != "":
		r.args = ArgsUndisclosed
	default:
		r.args = ArgsNone
	}
	r.requested, r.requestID, r.req = true, requestID, pq

	// K1–K9. Key events (RFC-0002 §6), as RFC-0004 §8.4: the derived
	// state is fixed for the rest of the run.
	judge, keyNotes, code := keySteps(keyElems, history, at)
	if code != "" {
		r.fail(code)
		return
	}
	for _, n := range keyNotes {
		r.note(n)
	}
	r.judge = judge

	// CP1–CP7. The request bundle's own witness checkpoints (RFC-0002
	// §6.5); they never apply to the embedded agreement bundle, which
	// carries its own.
	if !r.checkpointSteps(checkpointElems) {
		return
	}

	// D1–D9 for each delegation, S1–S8 for each status, each in array
	// order, then RevokedSet: the steps of RFC-0004 §8.5–§8.6.
	ev, ok := r.authoritySteps(delegationElems, revocationElems)
	if !ok {
		return
	}

	// C10. Resolve the chain from the leaf the request names. A note, or a
	// link unusable at D6, leaves the chain unresolved: C11 to QT are
	// skipped.
	chain, out, ok := resolveChain(ev.byID, pq.authority)
	if !ok {
		switch out.kind {
		case outcomeFail:
			r.fail(out.code)
		case outcomeNote:
			r.note(out.code)
		}
		return
	}
	leaf := chain[len(chain)-1]
	r.resolved, r.owner = true, chain[0].issuer
	r.resources = append([]string(nil), leaf.resources...)

	// C11. Shape, without the participant clause of RFC-0003 C11: the
	// root may be issued by any actor, reported as the owner.
	if !linked(chain, pq.issuer) {
		r.fail(EAuthorityChain)
		return
	}
	// C12. Attenuation, kinds, servers and resources included.
	if !attenuated(chain) {
		r.fail(EAmplification)
		return
	}
	// QS. Scope of the leaf against the request.
	if !requestInScope(leaf, pq) {
		r.fail(EScope)
		return
	}
	// C14. Revocation by the link's own issuer.
	if isRevoked(chain, ev.revoked) {
		r.fail(ERevoked)
		return
	}
	// QA. Agreement binding, only for a bound leaf.
	if leaf.agreements != nil {
		r.qaRan = true
		if !r.agreementBinding(agrBundle, hasAgreement, pq.agreement, r.owner, leaf.counterparties[0], at, history) {
			return
		}
	}

	// QT. Time: both parts run, each noting at most one code.
	// QT1. The request lifetime, with the allowance on issued_at only.
	switch {
	case canonical.Secs(pq.issuedAt) > canonical.Secs(at)+request.Allowance:
		r.note(ERequestNotYetValid)
	case canonical.Secs(at) >= canonical.Secs(pq.expiresAt):
		r.note(ERequestExpired)
	}
	// QT2. RFC-0003 C15 on the chain, key-state freshness of a
	// did:warded owner (C15.2) included.
	ids, times, unchecked, code := timeChecks(chain, ev.statuses, r.judge, at)
	if code != "" {
		r.note(code)
		return
	}
	r.counted, r.chainIDs, r.statusTimes, r.unchecked = true, ids, times, unchecked
}

// requestInScope is step QS (RFC-0007 §8.6, RFC-0003 §7.8): the leaf is a
// resource delegation that lists the request's server and action, and its
// resource if the request names one; and the leaf is bound to agreements
// exactly when the request names one, which the leaf then lists. QS is a
// group with one code.
func requestInScope(leaf *parsedDelegation, pq parsedRequest) bool {
	if !leaf.isResource() || !has(leaf.servers, pq.server) || !has(leaf.actions, pq.action) {
		return false
	}
	if pq.resource != "" && !has(leaf.resources, pq.resource) {
		return false
	}
	if (leaf.agreements != nil) != (pq.agreement != "") {
		return false
	}
	return pq.agreement == "" || has(leaf.agreements, pq.agreement)
}

// agreementBinding is step QA (RFC-0007 §8.7) for a bound leaf whose
// counterparty is counterparty, and the request naming the version
// version: every failing condition is decided before any note that
// depends on at. It returns false when the run failed.
func (r *reqRun) agreementBinding(bundle canonical.Value, present bool, version, owner, counterparty, at string, history *keylog.CheckedHistory) bool {
	// 1. No embedded bundle: the binding is not confirmed.
	if !present {
		r.note(EAgreementUnconfirmed)
		return true
	}
	// 2. The RFC-0004 algorithm on the canonical bytes of the embedded
	// bundle, at the same at and with the same supplied history: an
	// independent run, with its own key events and witness checkpoints.
	er := verifyAgreement(canonical.Encode(bundle), at, history)
	// 3. An INVALID embedded bundle.
	if er.Verdict == Invalid {
		r.fail(EAgreement)
		return false
	}
	verdict := er.Verdict
	r.summary = AgreementSummary{Verdict: &verdict, Error: copyPtr(er.Error), VersionID: copyPtr(er.VersionID), Window: copyPtr(er.Window), KeySnapshots: er.KeySnapshots}
	// 4. Halted at RFC-0004 B1 (an unsupported spec): not confirmed.
	if er.VersionID == nil {
		r.note(EAgreementUnconfirmed)
		return true
	}
	// 5. Another version, or the owner or the counterparty not a
	// participant. The agreement passed RFC-0004 A1–A5, since the run is
	// neither INVALID nor halted at B1.
	inner, _ := bundle.Get("agreement")
	pa, ok := checkAgreement(inner, false)
	actors := pa.actors()
	if !ok || *er.VersionID != version || !has(actors, owner) || !has(actors, counterparty) {
		r.fail(EAgreement)
		return false
	}
	// 6. Not VALID within its validity period at at: not confirmed.
	if er.Verdict == Indeterminate || er.Window == nil || *er.Window != WithinValidity {
		r.note(EAgreementUnconfirmed)
	}
	return true
}

func copyPtr(p *string) *string {
	if p == nil {
		return nil
	}
	s := *p
	return &s
}

// result builds the §9.2 result object from the algorithm state (§8.9).
func (r *reqRun) result() RequestResult {
	ptr := func(s string) *string { return &s }
	res := RequestResult{KeyRevocation: KeyRevocationUnsupported}
	if r.invalid != "" {
		res.Verdict = Invalid
		res.Error = ptr(r.invalid)
		return res
	}
	if r.halted {
		res.Verdict = Indeterminate
		res.Error = ptr(r.indeterminate[0])
		return res
	}
	// Neither INVALID nor halted: no step failed, so Q1–Q5 passed and set
	// the request fields (requested), and K1–K9 passed. The guard keeps
	// those fields, identities and key_basis null should a later change
	// end a run before Q5 without failing it.
	if r.requested {
		res.RequestID = ptr(r.requestID)
		res.Agent, res.Server, res.Action = ptr(r.req.issuer), ptr(r.req.server), ptr(r.req.action)
		if r.req.resource != "" {
			res.Resource = ptr(r.req.resource)
		}
		res.Args = ptr(r.args)
		res.Identities = r.judge.identities()
		res.KeyBasis = r.judge.keyBasis()
		res.KeyFreshness = r.judge.keyFreshness(res.Identities)
		res.KeySnapshots = r.judge.keySnapshots(res.Identities)
	}
	if r.resolved {
		res.Owner = ptr(r.owner)
		res.Resources = r.resources
	}
	if r.counted {
		res.Authority = &RequestAuthority{Chain: r.chainIDs, StatusTimes: r.statusTimes}
		dr := DelegationFresh
		if r.unchecked {
			dr = DelegationUnchecked
		}
		res.DelegationRevocation = ptr(dr)
		// key_revocation relies on the owner only, and only when the
		// chain was counted (RFC-0002 §9.4): "fresh" for a witnessed
		// owner, which QT.2 found fresh.
		res.KeyRevocation = r.judge.keyRevocation([]string{r.owner})
	}
	if r.qaRan {
		s := r.summary
		res.Agreement = &s
	}
	if len(r.indeterminate) > 0 {
		res.Verdict = Indeterminate
		res.Error = ptr(r.indeterminate[0])
		return res
	}
	res.Verdict = Valid
	return res
}
