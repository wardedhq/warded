// Package verifier implements the warded/0.4 validation algorithm of
// RFC-0004 §8, including the delegation and revocation steps (D1–D8,
// S1–S7) and the VerifyChain sub-procedure of RFC-0003 §10 (C10–C15), and
// the verification result of RFC-0004 §9.3.
//
// Verify is pure: its result depends only on the bundle bytes and the
// verification time it is given. It reads no clock, network or state.
package verifier

import (
	"errors"
	"sort"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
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

// Revocation fields of the result (RFC-0004 §9.3).
const (
	KeyRevocationUnsupported = "unsupported"
	DelegationNone           = "none"
	DelegationFresh          = "fresh"
	DelegationUnchecked      = "unchecked"
)

// Error codes of RFC-0004 §11 not defined by the canonical and identity
// packages.
const (
	ESchema                 = "E_SCHEMA"
	EDuplicateParticipant   = "E_DUPLICATE_PARTICIPANT"
	EKey                    = "E_KEY"
	EUnknownParticipant     = "E_UNKNOWN_PARTICIPANT"
	EValidity               = "E_VALIDITY"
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
	EUnsupportedVersion     = "E_UNSUPPORTED_VERSION"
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
	supportedVersion        = 1
)

// ErrInvalidTime is returned when the verification time is not a valid
// RFC-0006 timestamp. No result is produced (RFC-0004 §8.1).
var ErrInvalidTime = errors.New("verifier: verification time is not a valid timestamp (YYYY-MM-DDTHH:MM:SSZ)")

// Result is the verification result of RFC-0004 §9.3. Nil pointers and nil
// slices encode as JSON null; the JSON member order is the order of §9.3.
type Result struct {
	Verdict              string           `json:"verdict"`
	Error                *string          `json:"error"`
	AgreementID          *string          `json:"agreement_id"`
	VersionID            *string          `json:"version_id"`
	State                *string          `json:"state"`
	MissingConsents      []string         `json:"missing_consents"`
	Window               *string          `json:"window"`
	KeyRevocation        string           `json:"key_revocation"`
	DelegationRevocation *string          `json:"delegation_revocation"`
	Authority            []AuthorityEntry `json:"authority"`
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

// run is the algorithm state of RFC-0004 §8.1.
type run struct {
	invalid       string   // first INVALID code; set means stop
	indeterminate []string // INDETERMINATE reasons, in order
	halted        bool     // stopped at B1 or A6
	validConsents map[string]bool
	entries       []countedEntry

	idsComputed bool // step A7 reached
	agreementID string
	versionID   string
	r2Ran       bool
	missing     []string
	state       string
	window      string
}

func (r *run) fail(code string) { r.invalid = code }
func (r *run) note(code string) { r.indeterminate = append(r.indeterminate, code) }

// halt is "append and stop"; callers return right after it.
func (r *run) halt(code string) {
	r.note(code)
	r.halted = true
}

// Verify runs the RFC-0004 §8 algorithm on the raw bundle bytes at
// verification time at. It returns ErrInvalidTime, and no result, when at
// is not a valid timestamp.
func Verify(bundle []byte, at string) (Result, error) {
	if !canonical.IsTimestamp(at) {
		return Result{}, ErrInvalidTime
	}
	r := &run{validConsents: map[string]bool{}}
	r.exec(bundle, at)
	return r.result(), nil
}

func (r *run) exec(bundle []byte, at string) {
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

	// B2. Bundle members (§7). Absent delegations / revocations are [].
	if !hasExactly(root, []string{"type", "spec", "agreement", "consents"}, []string{"delegations", "revocations"}) ||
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
	optArray := func(name string, max int) ([]canonical.Value, bool) {
		v, present := root.Get(name)
		if !present {
			return nil, true
		}
		if v.Kind != canonical.KindArray || len(v.Elems) > max {
			return nil, false
		}
		return v.Elems, true
	}
	delegationElems, ok1 := optArray("delegations", maxDelegations)
	revocationElems, ok2 := optArray("revocations", maxRevocations)
	if !ok1 || !ok2 {
		r.fail(ESchema)
		return
	}

	// A1–A5. The agreement object alone.
	pa, keyOf, code := agreementSteps(agr)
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

	// A6. Only version 1 is supported.
	if pa.version != supportedVersion {
		r.halt(EUnsupportedVersion)
		return
	}

	// A7. Identifiers (§5).
	r.versionID = agreement.VersionID(agr)
	r.agreementID = r.versionID
	r.idsComputed = true

	// A8. Only the unanimous rule is supported.
	ruleSupported := pa.rule == agreement.RuleUnanimous
	if !ruleSupported {
		r.note(EUnsupportedConsentRule)
	}

	// D1–D8, for each delegation in array order (§8.5).
	byID := map[string]*parsedDelegation{}
	for _, e := range delegationElems {
		d, ok := r.checkDelegationSteps(e, byID)
		if !ok {
			return
		}
		if d != nil {
			byID[d.id] = d
		}
	}

	// S1–S7, for each revocation status in array order (§8.6).
	var statuses []*parsedStatus
	seenStatus := map[string]bool{}
	for _, e := range revocationElems {
		st, ok := r.checkStatusSteps(e, seenStatus)
		if !ok {
			return
		}
		statuses = append(statuses, st)
	}
	// RevokedSet (RFC-0003 §8): only usable statuses contribute.
	revoked := map[[2]string]bool{}
	var usableStatuses []*parsedStatus
	for _, st := range statuses {
		if !st.usable {
			continue
		}
		usableStatuses = append(usableStatuses, st)
		for _, id := range st.revoked {
			revoked[[2]string{st.issuer, id}] = true
		}
	}

	ctx := chainContext{
		agreementID:  r.agreementID,
		participants: roleOf,
		commitBy:     pa.commitBy,
		byID:         byID,
		statuses:     usableStatuses,
		revoked:      revoked,
		at:           at,
	}

	// C1–C15, for each consent in array order (§8.7).
	seen := map[string]bool{}
	for _, e := range consents.Elems {
		// C1. Envelope (§6.2) and payload (§6.1) schema.
		pc, ok := checkConsent(e)
		if !ok {
			r.fail(ESchema)
			return
		}
		// C2. Bound to this agreement and this version.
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
		if pc.authority == "" {
			// Self-signed: the signer is the participant (key checked in A3).
			if pc.key != pc.participant {
				r.fail(ESignerMismatch)
				return
			}
			signerKey = keyOf[pc.key]
		} else {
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
		if pc.authority == "" {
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
// or the code of the first failing step. RFC-0005 §10.1 reuses it to read
// a candidate's participants from the agreement bytes alone.
func agreementSteps(agr canonical.Value) (parsedAgreement, map[string][]byte, string) {
	// A1. Agreement schema (§4), identifier rules 1–4.
	pa, ok := checkAgreement(agr)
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
	// A3. Participant keys satisfy RFC-0002 §3 rules 5–6, in array order.
	keyOf := map[string][]byte{}
	for _, p := range pa.participants {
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
	if pa.notBefore != "" && pa.notAfter != "" && !(pa.notBefore < pa.notAfter) {
		return pa, nil, EValidity
	}
	return pa, keyOf, ""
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

// checkDelegationSteps runs D1–D8 on one element. It returns ok = false
// when the run failed (r.invalid is set). An unusable delegation (D6) is
// returned with usable = false.
func (r *run) checkDelegationSteps(e canonical.Value, byID map[string]*parsedDelegation) (*parsedDelegation, bool) {
	// D1. Schema (RFC-0003 §4).
	d, ok := checkDelegation(e)
	if !ok {
		r.fail(ESchema)
		return nil, false
	}
	// D2. Issuer key, then audience key, satisfy rules 5–6.
	issuerKey, ok := validKey(d.issuer)
	if !ok {
		r.fail(EKey)
		return nil, false
	}
	if _, ok := validKey(d.audience); !ok {
		r.fail(EKey)
		return nil, false
	}
	// D3. Window order and, for check=none, the 24-hour cap.
	if !(d.notBefore < d.notAfter) ||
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
	// D5. Signed by the issuer.
	if d.sig.key != d.issuer {
		r.fail(ESignerMismatch)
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
	if err := identity.VerifySignature(issuerKey, msg, d.sig.value); err != nil {
		r.fail(ESignature)
		return nil, false
	}
	d.usable = true
	return d, true
}

// checkStatusSteps runs S1–S7 on one element, like checkDelegationSteps.
func (r *run) checkStatusSteps(e canonical.Value, seen map[string]bool) (*parsedStatus, bool) {
	// S1. Schema (RFC-0003 §5).
	st, ok := checkStatus(e)
	if !ok {
		r.fail(ESchema)
		return nil, false
	}
	// S2. Issuer key satisfies rules 5–6.
	issuerKey, ok := validKey(st.issuer)
	if !ok {
		r.fail(EKey)
		return nil, false
	}
	// S3. status_id, unique.
	st.id = authority.StatusID(st.payload)
	if seen[st.id] {
		r.fail(EDuplicateRevocation)
		return nil, false
	}
	seen[st.id] = true
	// S4. Signed by the issuer.
	if st.sig.key != st.issuer {
		r.fail(ESignerMismatch)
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
	if err := identity.VerifySignature(issuerKey, msg, st.sig.value); err != nil {
		r.fail(ESignature)
		return nil, false
	}
	st.usable = true
	return st, true
}

// result builds the §9.3 result object from the algorithm state (§8.9).
func (r *run) result() Result {
	ptr := func(s string) *string { return &s }
	res := Result{KeyRevocation: KeyRevocationUnsupported}
	if r.invalid != "" {
		res.Verdict = Invalid
		res.Error = ptr(r.invalid)
		return res
	}
	if r.idsComputed {
		res.AgreementID, res.VersionID = ptr(r.agreementID), ptr(r.versionID)
	}
	if r.r2Ran {
		res.State = ptr(r.state)
		res.MissingConsents = r.missing
	}
	if !r.halted {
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
