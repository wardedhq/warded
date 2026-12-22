// Package verifier implements the warded/0.8 validation algorithm of
// RFC-0004 §8, including the lineage steps of amendments (A7), the key
// event steps (K1–K9, RFC-0002 §6, through package keylog), the witness
// checkpoint steps (CP1–CP7, RFC-0002 §6.5), the delegation and
// revocation steps (D1–D9 for delegations of both kinds, S1–S8), the
// judgement of did:warded signers (C9a, RFC-0002 §7) and of the freshness
// of their key state (C9b, RFC-0002 §7.6), the VerifyChain sub-procedure
// of RFC-0003 §10 (C10–C15 with C14a and C15.2), and the verification
// result of RFC-0004 §9.3. VerifyNegotiation implements RFC-0005 §9
// (negotiation bundles, candidates and declared conflicts, with V9).
// VerifyRequest implements RFC-0007 §8 (resource requests under resource
// delegations, with the agreement binding of step QA), reusing the same
// steps K1–K9, CP1–CP7, D1–D9, S1–S8, C10, C12, C14 and C15. CheckLink and
// CheckLinkWith are experimental helpers, not part of any specification,
// that check one delegation against statuses, key events and witness
// checkpoints with those same steps.
//
// VerifyWithHistory, VerifyNegotiationWithHistory, VerifyRequestWithHistory
// and CheckLinkWith also take the key history that the verifier supplies
// (RFC-0002 §6.6): key event logs and key snapshots, checked once per call
// (H1–H6), and given to every embedded run.
//
// Verify, VerifyNegotiation, VerifyRequest and CheckLink, with or without a
// history, are pure: their results depend only on the bytes, the
// verification time and the history they are given. They read no clock,
// network or state.
package verifier

import (
	"errors"
	"sort"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
)

// Verdicts (RFC-0004 §8.9).
const (
	Valid         = "VALID"
	Invalid       = "INVALID"
	Indeterminate = "INDETERMINATE"
)

// States and windows (RFC-0004 §8.8).
const (
	StateAccepted  = "ACCEPTED"
	StateProposed  = "PROPOSED"
	BeforeValidity = "BEFORE_VALIDITY"
	WithinValidity = "WITHIN_VALIDITY"
	AfterValidity  = "AFTER_VALIDITY"
)

// Constant and revocation fields of the result (RFC-0004 §9.3).
const (
	KeyRevocationUnsupported   = "unsupported"
	DelegationNone             = "none"
	DelegationFresh            = "fresh"
	DelegationUnchecked        = "unchecked"
	DependencyCheckUnsupported = "unsupported"
	SupersessionUnchecked      = "unchecked"
)

// Error codes of RFC-0004 §11 not defined by the canonical and identity
// packages.
const (
	ESchema                 = "E_SCHEMA"
	EDuplicateParticipant   = "E_DUPLICATE_PARTICIPANT"
	EKey                    = "E_KEY"
	EUnknownParticipant     = "E_UNKNOWN_PARTICIPANT"
	EValidity               = "E_VALIDITY"
	ELineage                = "E_LINEAGE"
	EParticipantDropped     = "E_PARTICIPANT_DROPPED"
	EDependency             = "E_DEPENDENCY"
	EDuplicateDelegation    = "E_DUPLICATE_DELEGATION"
	EDuplicateRevocation    = "E_DUPLICATE_REVOCATION"
	EWrongAgreement         = "E_WRONG_AGREEMENT"
	ENotParticipant         = "E_NOT_PARTICIPANT"
	ERoleMismatch           = "E_ROLE_MISMATCH"
	EDuplicateConsent       = "E_DUPLICATE_CONSENT"
	ESignerMismatch         = "E_SIGNER_MISMATCH"
	ESignatureEncoding      = "E_SIGNATURE_ENCODING"
	ESignature              = "E_SIGNATURE"
	EAuthorityChain         = "E_AUTHORITY_CHAIN"
	EAmplification          = "E_AMPLIFICATION"
	EScope                  = "E_SCOPE"
	ERevoked                = "E_REVOKED"
	EUnsupportedSpec        = "E_UNSUPPORTED_SPEC"
	ELineageMissing         = "E_LINEAGE_MISSING"
	EUnsupportedConsentRule = "E_UNSUPPORTED_CONSENT_RULE"
	EUnsupportedAlg         = "E_UNSUPPORTED_ALG"
	EAuthorityMissing       = "E_AUTHORITY_MISSING"
	EAuthorityNotYetValid   = "E_AUTHORITY_NOT_YET_VALID"
	EAuthorityExpired       = "E_AUTHORITY_EXPIRED"
	ERevocationStale        = "E_REVOCATION_STALE"
	EConsentMissing         = "E_CONSENT_MISSING"
	maxConsents             = 32
	maxDelegations          = 32
	maxRevocations          = 32
)

// E_UNSUPPORTED_VERSION (warded/0.1 to warded/0.4) is retired: a version
// outside 1–32 is E_SCHEMA at A1 (RFC-0004 §11). It has no constant here
// and must not be reused.

// ErrInvalidTime is returned when the verification time is not a valid
// RFC-0006 timestamp. No result is produced (RFC-0004 §8.1).
var ErrInvalidTime = errors.New("verifier: verification time is not a valid timestamp (YYYY-MM-DDTHH:MM:SSZ)")

// Result is the verification result of RFC-0004 §9.3. Nil pointers and nil
// slices encode as JSON null; the JSON member order is the order of §9.3.
type Result struct {
	Verdict              string                   `json:"verdict"`
	Error                *string                  `json:"error"`
	AgreementID          *string                  `json:"agreement_id"`
	VersionID            *string                  `json:"version_id"`
	Lineage              []string                 `json:"lineage"`
	DependsOn            []Dependency             `json:"depends_on"`
	State                *string                  `json:"state"`
	MissingConsents      []string                 `json:"missing_consents"`
	Window               *string                  `json:"window"`
	KeyRevocation        string                   `json:"key_revocation"`
	Identities           []keylog.IdentityReport  `json:"identities"`
	KeyBasis             []keylog.KeyBasis        `json:"key_basis"`
	KeyFreshness         []keylog.FreshnessReport `json:"key_freshness"`
	KeySnapshots         []string                 `json:"key_snapshots"`
	DelegationRevocation *string                  `json:"delegation_revocation"`
	Authority            []AuthorityEntry         `json:"authority"`
	DependencyCheck      string                   `json:"dependency_check"`
	Supersession         string                   `json:"supersession"`
}

// Dependency is one entry of an agreement's depends_on, echoed in the
// result exactly as in the agreement bytes (RFC-0004 §9.3). Version is ""
// when the entry pins no version.
type Dependency struct {
	Agreement string `json:"agreement"`
	Version   string `json:"version,omitempty"`
}

// AuthorityEntry is one counted delegated consent (RFC-0003 §10.3).
// StatusTimes[i] is nil for a check=none link.
type AuthorityEntry struct {
	Participant string    `json:"participant"`
	Signer      string    `json:"signer"`
	Chain       []string  `json:"chain"`
	StatusTimes []*string `json:"status_times"`
}

// countedEntry is an authority entry with what the result needs to order
// and summarize it.
type countedEntry struct {
	entry     AuthorityEntry
	position  int  // index of the participant in agreement.participants
	unchecked bool // some link has check=none
}

// core is the part of the algorithm state of RFC-0004 §8.1 that the
// entry points share (RFC-0004 Verify, RFC-0007 VerifyRequest and
// CheckLink): the first INVALID code, the INDETERMINATE reasons in order,
// and the key state of K1–K9. Steps D1–D9 and S1–S8 are methods of core,
// so that every entry point runs the same code.
type core struct {
	invalid       string    // first INVALID code; set means stop
	indeterminate []string  // INDETERMINATE reasons, in order
	judge         *keyJudge // the key state of K1–K9; nil before K9 passed
}

func (c *core) fail(code string) { c.invalid = code }
func (c *core) note(code string) { c.indeterminate = append(c.indeterminate, code) }

// run is the algorithm state of RFC-0004 §8.1.
type run struct {
	core
	halted        bool // stopped at B1 or A7.1
	validConsents map[string]bool
	entries       []countedEntry

	vidComputed bool // step A6 reached
	versionID   string
	idsComputed bool // step A7.5 passed
	agreementID string
	lineageIDs  []string
	dependsOn   []Dependency
	r2Ran       bool
	missing     []string
	state       string
	window      string
}

// halt is "append and stop"; callers return right after it.
func (r *run) halt(code string) {
	r.note(code)
	r.halted = true
}

// Verify runs the RFC-0004 §8 algorithm on the raw bundle bytes at
// verification time at, with no supplied key history. It returns
// ErrInvalidTime, and no result, when at is not a valid timestamp.
func Verify(bundle []byte, at string) (Result, error) {
	return VerifyWithHistory(bundle, at, keylog.History{})
}

// VerifyWithHistory is Verify with a supplied key history (RFC-0004 §8.1).
// The events of its logs count as if they were in the bundle, and its key
// snapshots stand for the events they summarize (RFC-0002 §5.12); the
// result lists the snapshots of the identities it judges in KeySnapshots.
// It returns ErrInvalidTime, or an error that wraps ErrInvalidHistory when
// the history fails one of H1–H6 (RFC-0002 §6.6), and then no result.
func VerifyWithHistory(bundle []byte, at string, history keylog.History) (Result, error) {
	h, err := checkInputs(at, history)
	if err != nil {
		return Result{}, err
	}
	return verifyAgreement(bundle, at, h), nil
}

// verifyAgreement runs the algorithm on inputs that checkInputs passed. The
// embedded runs of VerifyNegotiation (O4) and VerifyRequest (QA) call it
// with the history of their outer run.
func verifyAgreement(bundle []byte, at string, history *keylog.CheckedHistory) Result {
	r := &run{validConsents: map[string]bool{}}
	r.exec(bundle, at, history)
	return r.result()
}

// parseCode is the code of a P1 failure (RFC-0006 §2.1).
func parseCode(err error) string {
	var ce *canonical.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return canonical.EJSON
}

// optArray returns the elements of the optional array member name of
// object v (nil when absent, which is equivalent to []), and false when
// the member is present but not an array of at most max elements.
func optArray(v canonical.Value, name string, max int) ([]canonical.Value, bool) {
	m, present := v.Get(name)
	if !present {
		return nil, true
	}
	if m.Kind != canonical.KindArray || len(m.Elems) > max {
		return nil, false
	}
	return m.Elems, true
}

func (r *run) exec(bundle []byte, at string, history *keylog.CheckedHistory) {
	// P1. warded-json-v1 checks (RFC-0006 §2.1).
	root, err := canonical.Parse(bundle)
	if err != nil {
		r.fail(parseCode(err))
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

	// B2. Bundle members (§7). Absent lineage / delegations / revocations
	// / key_events / witness_checkpoints are [].
	if !hasExactly(root, []string{"type", "spec", "agreement", "consents"},
		[]string{"lineage", "delegations", "revocations", "key_events", "witness_checkpoints"}) ||
		!isExactly(root, "type", agreement.TypeBundle) {
		r.fail(ESchema)
		return
	}
	agr, _ := root.Get("agreement")
	consents, _ := root.Get("consents")
	if agr.Kind != canonical.KindObject || consents.Kind != canonical.KindArray || len(consents.Elems) > maxConsents {
		r.fail(ESchema)
		return
	}
	lineageElems, ok0 := optArray(root, "lineage", agreement.MaxLineage)
	delegationElems, ok1 := optArray(root, "delegations", maxDelegations)
	revocationElems, ok2 := optArray(root, "revocations", maxRevocations)
	keyElems, ok3 := optArray(root, "key_events", keylog.MaxEvents)
	checkpointElems, ok4 := optArray(root, "witness_checkpoints", keylog.MaxCheckpoints)
	if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 {
		r.fail(ESchema)
		return
	}

	// A1–A5. The agreement object alone.
	pa, keyOf, code := agreementSteps(agr, false)
	if code != "" {
		r.fail(code)
		return
	}
	roleOf := map[string]string{}
	position := map[string]int{}
	for i, p := range pa.participants {
		roleOf[p.actor] = p.role
		position[p.actor] = i
	}

	// A6. version_id (§5).
	r.versionID = agreement.VersionID(agr)
	r.vidComputed = true

	// A7. Lineage and agreement identifier (A7.1–A7.5).
	lin := lineageSteps(pa, r.versionID, lineageElems)
	if lin.halted {
		r.halt(ELineageMissing)
		return
	}
	if lin.code != "" {
		r.fail(lin.code)
		return
	}
	r.agreementID, r.lineageIDs = lin.agreementID, lin.ids
	r.dependsOn = pa.dependsOn
	if r.dependsOn == nil {
		r.dependsOn = []Dependency{}
	}
	r.idsComputed = true

	// A8. Only the unanimous rule is supported.
	ruleSupported := pa.rule == agreement.RuleUnanimous
	if !ruleSupported {
		r.note(EUnsupportedConsentRule)
	}

	// K1–K9. Key events (RFC-0002 §6): every element, in array order, then
	// the supplied elements, then the pending notes (K1 first, then K4),
	// then resolution and the chain checks. The derived state is fixed for
	// the rest of the run.
	judge, keyNotes, code := keySteps(keyElems, history, at)
	if code != "" {
		r.fail(code)
		return
	}
	for _, n := range keyNotes {
		r.note(n)
	}
	r.judge = judge

	// CP1–CP7. Witness checkpoints (RFC-0004 §8.4a, RFC-0002 §6.5): every
	// element, in array order, CP5 notes at once.
	if !r.checkpointSteps(checkpointElems) {
		return
	}

	// D1–D9 for each delegation, S1–S8 for each revocation status, each
	// in array order (§8.5, §8.6), then RevokedSet.
	ev, ok := r.authoritySteps(delegationElems, revocationElems)
	if !ok {
		return
	}
	// The op keys of the did:warded participants, for C14a.
	partyKeys := map[string]bool{}
	for _, p := range pa.participants {
		if identity.IsWarded(p.actor) {
			for _, k := range judge.st.OpKeys(p.actor) {
				partyKeys[k] = true
			}
		}
	}

	ctx := chainContext{
		versionID:      r.versionID,
		needsRootScope: pa.base != "" || pa.resolves != nil,
		participants:   roleOf,
		commitBy:       pa.commitBy,
		byID:           ev.byID,
		statuses:       ev.statuses,
		revoked:        ev.revoked,
		partyKeys:      partyKeys,
		judge:          judge,
		at:             at,
	}

	// C1–C15 (with C9a, C9b and C14a), for each consent in array order
	// (§8.7).
	seen := map[string]bool{}
	for _, e := range consents.Elems {
		// C1. Envelope (§6.2) and payload (§6.1) schema.
		pc, ok := checkConsent(e)
		if !ok {
			r.fail(ESchema)
			return
		}
		// C2. Bound to this agreement and this version (A6, A7.5).
		if pc.agreementID != r.agreementID || pc.versionID != r.versionID {
			r.fail(EWrongAgreement)
			return
		}
		// C3. The consenting actor is a participant.
		role, isParticipant := roleOf[pc.participant]
		if !isParticipant {
			r.fail(ENotParticipant)
			return
		}
		// C4. In that participant's role.
		if pc.role != role {
			r.fail(ERoleMismatch)
			return
		}
		// C5. At most one consent per participant.
		if seen[pc.participant] {
			r.fail(EDuplicateConsent)
			return
		}
		seen[pc.participant] = true
		// C6. Signer rule.
		var signerKey []byte
		warded := identity.IsWarded(pc.participant)
		switch {
		case pc.authority == "" && !warded:
			// Self-signed did:key: the signer is the participant (key
			// checked in A3).
			if pc.key != pc.participant {
				r.fail(ESignerMismatch)
				return
			}
			signerKey = keyOf[pc.key]
		case pc.authority == "":
			// Self-signed did:warded: the key satisfies rules 5–6; whether
			// it counts for the participant is judged at C9a.
			pub, ok := validKey(pc.key)
			if !ok {
				r.fail(EKey)
				return
			}
			signerKey = pub
		default:
			// Delegated: the signer is not the participant, and its key
			// satisfies rules 5–6 before any signature operation.
			if pc.key == pc.participant {
				r.fail(ESignerMismatch)
				return
			}
			pub, ok := validKey(pc.key)
			if !ok {
				r.fail(EKey)
				return
			}
			signerKey = pub
		}
		// C7. Unsupported algorithm: note, do not count, next element.
		if pc.alg != agreement.AlgEd25519 {
			r.note(EUnsupportedAlg)
			continue
		}
		// C8. RFC-0006 §6.4 steps 1–4.
		if _, err := identity.CheckSignatureEncoding(pc.value); err != nil {
			r.fail(ESignatureEncoding)
			return
		}
		// C9. RFC-0006 §6.4 step 5, over M("warded/v1/consent", payload).
		msg := agreement.SigningInput(agreement.TagConsent, pc.payload)
		if err := identity.VerifySignature(signerKey, msg, pc.value); err != nil {
			r.fail(ESignature)
			return
		}
		if pc.authority == "" && !warded {
			r.validConsents[pc.participant] = true
			continue
		}
		// C9a. A self-signed consent of a did:warded participant counts if
		// its key state is ok (RFC-0002 §7.1), and C9b, if the
		// participant is unwitnessed or fresh at at (RFC-0002 §7.6).
		if pc.authority == "" {
			if code := r.judge.keyState(pc.participant, pc.key, agreement.TagConsent, pc.payload); code != "" {
				r.note(code)
				continue
			}
			if code := r.judge.freshCode(pc.participant); code != "" {
				r.note(code)
				continue
			}
			r.validConsents[pc.participant] = true
			continue
		}
		// C10–C15. VerifyChain (RFC-0003 §10).
		out := ctx.verifyChain(pc.participant, pc.key, pc.authority, pc.role)
		switch out.kind {
		case outcomeFail:
			r.fail(out.code)
			return
		case outcomeNote:
			r.note(out.code)
		case outcomeUncounted:
		case outcomeCounted:
			r.validConsents[pc.participant] = true
			r.entries = append(r.entries, countedEntry{entry: out.entry, position: position[pc.participant], unchecked: out.unchecked})
		}
	}

	// R1. Unsupported rule: state unknown, skip R2–R3.
	if !ruleSupported {
		return
	}
	// R2. Unanimous: every participant is required.
	r.missing = []string{}
	for _, p := range pa.participants {
		if !r.validConsents[p.actor] {
			r.missing = append(r.missing, p.actor)
		}
	}
	r.r2Ran = true
	// R3. State.
	if len(r.missing) == 0 {
		r.state = StateAccepted
	} else {
		r.state = StateProposed
		r.note(EConsentMissing)
	}
	// R4. Window, only when accepted and nothing was noted.
	if r.state == StateAccepted && len(r.indeterminate) == 0 {
		switch {
		case pa.notBefore != "" && at < pa.notBefore:
			r.window = BeforeValidity
		case pa.notAfter != "" && at >= pa.notAfter:
			r.window = AfterValidity
		default:
			r.window = WithinValidity
		}
	}
}

// agreementSteps runs RFC-0004 steps A1–A5, which read the agreement
// object only, and returns the parsed agreement and the participant keys,
// or the code of the first failing step. A1 runs in current mode for the
// agreement being verified and in continuity mode (RFC-0004 §4.1) when
// continuity is true: step A7.2 reuses it that way for each lineage
// element, and RFC-0005 Structure (§9.8.1) to read an embedded agreement
// from its bytes alone.
func agreementSteps(agr canonical.Value, continuity bool) (parsedAgreement, map[string][]byte, string) {
	// A1. Agreement schema (§4), identifier rules 1–4.
	pa, ok := checkAgreement(agr, continuity)
	if !ok {
		return pa, nil, ESchema
	}
	// A2. Participant actors are unique.
	seen := map[string]bool{}
	for _, p := range pa.participants {
		if seen[p.actor] {
			return pa, nil, EDuplicateParticipant
		}
		seen[p.actor] = true
	}
	// A3. The keys of did:key participants satisfy RFC-0002 §3.1 rules
	// 5–6, in array order. A did:warded participant has no key here.
	keyOf := map[string][]byte{}
	for _, p := range pa.participants {
		if identity.IsWarded(p.actor) {
			continue
		}
		pub, ok := validKey(p.actor)
		if !ok {
			return pa, nil, EKey
		}
		keyOf[p.actor] = pub
	}
	// A4. Commitment authors are participants, in array order.
	for _, by := range pa.commitBy {
		if !seen[by] {
			return pa, nil, EUnknownParticipant
		}
	}
	// A5. not_before < not_after when both are present.
	if pa.notBefore != "" && pa.notAfter != "" && pa.notBefore >= pa.notAfter {
		return pa, nil, EValidity
	}
	return pa, keyOf, ""
}

// lineageResult is what step A7 derives: the agreement_id and the
// lineage_ids (A7.5), or the code of the first failing sub-step, or a halt
// at A7.1 (E_LINEAGE_MISSING).
type lineageResult struct {
	agreementID string
	ids         []string
	code        string
	halted      bool
}

// lineageSteps runs RFC-0004 step A7 (A7.1–A7.5) for an agreement pa that
// passed A1–A5, whose version_id is versionID, and the lineage elements L
// (nil when the bundle has no lineage member). It reads only the bytes of
// the agreement and of the lineage. RFC-0005 Structure (§9.8.1) reuses it.
func lineageSteps(pa parsedAgreement, versionID string, L []canonical.Value) lineageResult {
	n := int(pa.version)
	fail := func(code string) lineageResult { return lineageResult{code: code} }
	// A7.1. Count: an extra element fails, a missing one halts.
	if len(L) > n-1 {
		return fail(ELineage)
	}
	if len(L) < n-1 {
		return lineageResult{halted: true}
	}
	// A7.2. Elements, in order, each checked completely (A1 in continuity
	// mode to A5, then its version, then the order of its spec value)
	// before the next. A8 does not apply to them.
	elems := make([]parsedAgreement, len(L))
	ids := make([]string, len(L))
	for k, l := range L {
		lpa, _, code := agreementSteps(l, true)
		if code != "" {
			return fail(code)
		}
		if lpa.version != int64(k+1) {
			return fail(ELineage)
		}
		if k >= 1 && agreement.ContinuityRank(elems[k-1].spec) > agreement.ContinuityRank(lpa.spec) {
			return fail(ELineage)
		}
		elems[k] = lpa
		ids[k] = agreement.VersionID(l)
	}
	// Then the last element is not later than the agreement itself. This
	// never fails for the agreement of a bundle (current mode); it can for
	// an agreement read by RFC-0005 Structure (continuity mode).
	if n >= 2 && agreement.ContinuityRank(elems[n-2].spec) > agreement.ContinuityRank(pa.spec) {
		return fail(ELineage)
	}
	// A7.3. Hash links: each base is the version_id of the previous version.
	for k := 1; k < len(L); k++ {
		if elems[k].base != ids[k-1] {
			return fail(ELineage)
		}
	}
	if n >= 2 && pa.base != ids[n-2] {
		return fail(ELineage)
	}
	// A7.4. No removal: every actor of a version is an actor of the next.
	for k := 0; k+1 < len(L); k++ {
		if !subset(elems[k].actors(), elems[k+1].actors()) {
			return fail(EParticipantDropped)
		}
	}
	if n >= 2 && !subset(elems[n-2].actors(), pa.actors()) {
		return fail(EParticipantDropped)
	}
	// A7.5. Identifier, then no dependency on the agreement itself. The
	// check reads depends_on only from an agreement carrying the current
	// value: an earlier-labelled agreement, which only RFC-0005 Structure
	// reads, contributes structure only (RFC-0004 §4.1, A7.5).
	agreementID := versionID
	if n >= 2 {
		agreementID = ids[0]
	}
	if pa.spec == agreement.Spec {
		for _, d := range pa.dependsOn {
			if d.Agreement == agreementID || (d.Version != "" && has(ids, d.Version)) {
				return fail(EDependency)
			}
		}
	}
	return lineageResult{agreementID: agreementID, ids: ids}
}

// validKey decodes an actor identifier whose syntax (rules 1–4) was
// already checked and reports whether its key satisfies rules 5–6.
func validKey(did string) ([]byte, bool) {
	pub, err := identity.ParseDIDKey(did)
	if err != nil {
		return nil, false
	}
	if err := identity.CheckKey(pub); err != nil {
		return nil, false
	}
	return pub, true
}

// evidence is what steps D1–D9, S1–S8 and the construction of
// RevokedSet derive from the delegations and statuses of a bundle
// (RFC-0004 §8.5–§8.6, RFC-0003 §8): every delegation by delegation_id,
// the usable statuses, which alone give freshness, and RevokedSet as
// (issuer, delegation_id) pairs.
type evidence struct {
	delegations []*parsedDelegation // in array order
	byID        map[string]*parsedDelegation
	statuses    []*parsedStatus
	revoked     map[[2]string]bool
}

// checkpointSteps runs CP1–CP7 (RFC-0002 §6.5) on the elements of
// witness_checkpoints, after K1–K9 and before D1, and appends the CP5
// notes. It returns false when the run failed (r.invalid is set). RFC-0004
// Verify, RFC-0007 VerifyRequest and CheckLinkWith all run it.
func (r *core) checkpointSteps(elems []canonical.Value) bool {
	notes, code := r.judge.checkpointSteps(elems)
	if code != "" {
		r.fail(code)
		return false
	}
	for _, n := range notes {
		r.note(n)
	}
	return true
}

// authoritySteps runs D1–D9 on every element of delegations, then S1–S8
// on every element of revocations, each in array order, whether or not a
// chain uses it, and then builds RevokedSet. It returns ok = false when
// the run failed (r.invalid is set). RFC-0004 Verify, RFC-0007
// VerifyRequest and CheckLink all run it, after K1–K9.
func (r *core) authoritySteps(delegations, revocations []canonical.Value) (evidence, bool) {
	ev := evidence{byID: map[string]*parsedDelegation{}, revoked: map[[2]string]bool{}}
	for _, e := range delegations {
		d, ok := r.checkDelegationSteps(e, ev.byID)
		if !ok {
			return ev, false
		}
		ev.delegations = append(ev.delegations, d)
		ev.byID[d.id] = d
	}
	var statuses []*parsedStatus
	seen := map[string]bool{}
	for _, e := range revocations {
		st, ok := r.checkStatusSteps(e, seen)
		if !ok {
			return ev, false
		}
		statuses = append(statuses, st)
	}
	// RevokedSet (RFC-0003 §8): the revoked list of a usable status
	// counts in full; that of a status unusable at S8 whose key is in its
	// issuer's presented chain counts for the delegations signed by that
	// same key only; any other counts for nothing. Only usable statuses
	// give freshness. A status revokes delegations of both kinds alike.
	for _, st := range statuses {
		switch {
		case st.usable:
			ev.statuses = append(ev.statuses, st)
			for _, id := range st.revoked {
				ev.revoked[[2]string{st.issuer, id}] = true
			}
		case st.ownKey:
			for _, id := range st.revoked {
				if d, ok := ev.byID[id]; ok && d.sig.key == st.sig.key {
					ev.revoked[[2]string{st.issuer, id}] = true
				}
			}
		}
	}
	return ev, true
}

// checkDelegationSteps runs D1–D9 on one element. It returns ok = false
// when the run failed (r.invalid is set). An unusable delegation (D6, or
// D9 with its key-state code) is returned with usable = false.
func (r *core) checkDelegationSteps(e canonical.Value, byID map[string]*parsedDelegation) (*parsedDelegation, bool) {
	// D1. Schema (RFC-0003 §4).
	d, ok := checkDelegation(e)
	if !ok {
		r.fail(ESchema)
		return nil, false
	}
	// D2. Issuer key if it is a did:key, then audience key, satisfy rules
	// 5–6.
	warded := identity.IsWarded(d.issuer)
	if !warded {
		if _, ok := validKey(d.issuer); !ok {
			r.fail(EKey)
			return nil, false
		}
	}
	if _, ok := validKey(d.audience); !ok {
		r.fail(EKey)
		return nil, false
	}
	// D3. Window order and, for check=none, the 24-hour cap.
	if d.notBefore >= d.notAfter ||
		(!d.checkStatus && canonical.Secs(d.notAfter)-canonical.Secs(d.notBefore) > authority.MaxNoneWindow) {
		r.fail(EValidity)
		return nil, false
	}
	// D4. delegation_id, unique.
	d.id = authority.DelegationID(d.payload)
	if _, dup := byID[d.id]; dup {
		r.fail(EDuplicateDelegation)
		return nil, false
	}
	// D5. Signer: the issuer itself (did:key), or a key satisfying rules
	// 5–6 (did:warded), judged at D9.
	if !warded && d.sig.key != d.issuer {
		r.fail(ESignerMismatch)
		return nil, false
	}
	signerKey, ok := validKey(d.sig.key)
	if !ok {
		r.fail(EKey)
		return nil, false
	}
	// D6. Unsupported algorithm: note, unusable, next element.
	if d.sig.alg != agreement.AlgEd25519 {
		r.note(EUnsupportedAlg)
		return d, true
	}
	// D7. Signature encoding.
	if _, err := identity.CheckSignatureEncoding(d.sig.value); err != nil {
		r.fail(ESignatureEncoding)
		return nil, false
	}
	// D8. Signature over M("warded/v1/delegation", payload).
	msg := agreement.SigningInput(authority.TagDelegation, d.payload)
	if err := identity.VerifySignature(signerKey, msg, d.sig.value); err != nil {
		r.fail(ESignature)
		return nil, false
	}
	// D9. Key state of a did:warded issuer: a note makes the delegation
	// unusable and is recorded for C10, not noted here.
	if warded {
		if code := r.judge.keyState(d.issuer, d.sig.key, authority.TagDelegation, d.payload); code != "" {
			d.keyCode = code
			return d, true
		}
	}
	d.usable = true
	return d, true
}

// checkStatusSteps runs S1–S8 on one element, like checkDelegationSteps.
func (r *core) checkStatusSteps(e canonical.Value, seen map[string]bool) (*parsedStatus, bool) {
	// S1. Schema (RFC-0003 §5).
	st, ok := checkStatus(e)
	if !ok {
		r.fail(ESchema)
		return nil, false
	}
	// S2. Issuer key, if it is a did:key, satisfies rules 5–6.
	warded := identity.IsWarded(st.issuer)
	if !warded {
		if _, ok := validKey(st.issuer); !ok {
			r.fail(EKey)
			return nil, false
		}
	}
	// S3. status_id, unique.
	st.id = authority.StatusID(st.payload)
	if seen[st.id] {
		r.fail(EDuplicateRevocation)
		return nil, false
	}
	seen[st.id] = true
	// S4. Signer: the issuer itself (did:key), or a key satisfying rules
	// 5–6 (did:warded), judged at S8.
	if !warded && st.sig.key != st.issuer {
		r.fail(ESignerMismatch)
		return nil, false
	}
	signerKey, ok := validKey(st.sig.key)
	if !ok {
		r.fail(EKey)
		return nil, false
	}
	// S5. Unsupported algorithm: note, unusable, next element.
	if st.sig.alg != agreement.AlgEd25519 {
		r.note(EUnsupportedAlg)
		return st, true
	}
	// S6. Signature encoding.
	if _, err := identity.CheckSignatureEncoding(st.sig.value); err != nil {
		r.fail(ESignatureEncoding)
		return nil, false
	}
	// S7. Signature over M("warded/v1/revocation-status", payload).
	msg := agreement.SigningInput(authority.TagRevocationStatus, st.payload)
	if err := identity.VerifySignature(signerKey, msg, st.sig.value); err != nil {
		r.fail(ESignature)
		return nil, false
	}
	// S8. Key state of a did:warded issuer. On a note, the status is
	// unusable; its revoked list still counts for its own key, without a
	// note, if that key is in the issuer's presented chain (polarity,
	// RFC-0002 §7.4); otherwise the note is appended.
	if warded {
		if code := r.judge.keyState(st.issuer, st.sig.key, authority.TagRevocationStatus, st.payload); code != "" {
			if r.judge.st.InChain(st.issuer, st.sig.key) {
				st.ownKey = true
			} else {
				r.note(code)
			}
			return st, true
		}
	}
	st.usable = true
	return st, true
}

// result builds the §9.3 result object from the algorithm state (§8.9).
func (r *run) result() Result {
	ptr := func(s string) *string { return &s }
	res := Result{KeyRevocation: KeyRevocationUnsupported,
		DependencyCheck: DependencyCheckUnsupported, Supersession: SupersessionUnchecked}
	if r.invalid != "" {
		res.Verdict = Invalid
		res.Error = ptr(r.invalid)
		return res
	}
	if r.vidComputed {
		res.VersionID = ptr(r.versionID)
	}
	if r.idsComputed {
		res.AgreementID = ptr(r.agreementID)
		res.Lineage = r.lineageIDs
		res.DependsOn = r.dependsOn
	}
	if r.r2Ran {
		res.State = ptr(r.state)
		res.MissingConsents = r.missing
	}
	if !r.halted {
		// key_revocation over the counted participants, and the reports of
		// the key state judgements (RFC-0002 §7.5, §9.4). A run that is
		// neither INVALID nor halted has passed K1–K9.
		counted := make([]string, 0, len(r.validConsents))
		for p := range r.validConsents {
			counted = append(counted, p)
		}
		res.KeyRevocation = r.judge.keyRevocation(counted)
		res.Identities = r.judge.identities()
		res.KeyBasis = r.judge.keyBasis()
		res.KeyFreshness = r.judge.keyFreshness(res.Identities)
		res.KeySnapshots = r.judge.keySnapshots(res.Identities)
		// Entries ordered by the participant's position (§9.3).
		sort.Slice(r.entries, func(i, j int) bool { return r.entries[i].position < r.entries[j].position })
		res.Authority = []AuthorityEntry{}
		dr := DelegationNone
		for _, e := range r.entries {
			res.Authority = append(res.Authority, e.entry)
			if e.unchecked {
				dr = DelegationUnchecked
			} else if dr == DelegationNone {
				dr = DelegationFresh
			}
		}
		res.DelegationRevocation = ptr(dr)
	}
	if len(r.indeterminate) > 0 {
		res.Verdict = Indeterminate
		res.Error = ptr(r.indeterminate[0])
		return res
	}
	res.Verdict = Valid
	res.Window = ptr(r.window)
	return res
}
