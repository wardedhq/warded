// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Package verifier implements the M1 validation algorithm of RFC-0004 §8
// and the verification result of RFC-0004 §9.3.
//
// Verify is pure: its result depends only on the bundle bytes and the
// verification time it is given. It reads no clock, network or state.
package verifier

import (
	"errors"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// Verdicts (RFC-0004 §8.7).
const (
	Valid         = "VALID"
	Invalid       = "INVALID"
	Indeterminate = "INDETERMINATE"
)

// States and windows (RFC-0004 §8.6).
const (
	StateAccepted  = "ACCEPTED"
	StateProposed  = "PROPOSED"
	BeforeValidity = "BEFORE_VALIDITY"
	WithinValidity = "WITHIN_VALIDITY"
	AfterValidity  = "AFTER_VALIDITY"
)

// Error codes of RFC-0004 §11 not defined by the canonical and identity
// packages.
const (
	ESchema                 = "E_SCHEMA"
	EDuplicateParticipant   = "E_DUPLICATE_PARTICIPANT"
	EKey                    = "E_KEY"
	EUnknownParticipant     = "E_UNKNOWN_PARTICIPANT"
	EValidity               = "E_VALIDITY"
	EWrongAgreement         = "E_WRONG_AGREEMENT"
	ENotParticipant         = "E_NOT_PARTICIPANT"
	ERoleMismatch           = "E_ROLE_MISMATCH"
	EDuplicateConsent       = "E_DUPLICATE_CONSENT"
	ESignerMismatch         = "E_SIGNER_MISMATCH"
	ESignatureEncoding      = "E_SIGNATURE_ENCODING"
	ESignature              = "E_SIGNATURE"
	EUnsupportedSpec        = "E_UNSUPPORTED_SPEC"
	EUnsupportedVersion     = "E_UNSUPPORTED_VERSION"
	EUnsupportedConsentRule = "E_UNSUPPORTED_CONSENT_RULE"
	EUnsupportedAlg         = "E_UNSUPPORTED_ALG"
	EConsentMissing         = "E_CONSENT_MISSING"
	maxConsents             = 32
	revocationNone          = "none"
	supportedVersion        = 1
)

// ErrInvalidTime is returned when the verification time is not a valid
// RFC-0006 timestamp. No result is produced (RFC-0004 §8.1).
var ErrInvalidTime = errors.New("verifier: verification time is not a valid timestamp (YYYY-MM-DDTHH:MM:SSZ)")

// Result is the verification result of RFC-0004 §9.3. Nil pointers and a
// nil MissingConsents encode as JSON null; the JSON member order is the
// order of §9.3.
type Result struct {
	Verdict         string   `json:"verdict"`
	Error           *string  `json:"error"`
	AgreementID     *string  `json:"agreement_id"`
	VersionID       *string  `json:"version_id"`
	State           *string  `json:"state"`
	MissingConsents []string `json:"missing_consents"`
	Window          *string  `json:"window"`
	Revocation      string   `json:"revocation"`
}

// run is the algorithm state of RFC-0004 §8.1.
type run struct {
	invalid       string   // first INVALID code; set means stop
	indeterminate []string // INDETERMINATE reasons, in order
	validConsents map[string]bool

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
func (r *run) halt(code string) { r.note(code) }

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

	// B1. An object with a string spec; spec must be warded/0.1.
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

	// B2. Bundle members (§7).
	if !hasExactly(root, []string{"type", "spec", "agreement", "consents"}, nil) ||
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

	// A1. Agreement schema (§4), identifier rules 1–4.
	pa, ok := checkAgreement(agr)
	if !ok {
		r.fail(ESchema)
		return
	}

	// A2. Participant actors are unique.
	roleOf := map[string]string{}
	for _, p := range pa.participants {
		if _, dup := roleOf[p.actor]; dup {
			r.fail(EDuplicateParticipant)
			return
		}
		roleOf[p.actor] = p.role
	}

	// A3. Participant keys satisfy RFC-0002 §3 rules 5–6, in array order.
	keyOf := map[string][]byte{}
	for _, p := range pa.participants {
		pub, err := identity.ParseDIDKey(p.actor) // rules 1–4 passed in A1
		if err != nil {
			r.fail(ESchema)
			return
		}
		if err := identity.CheckKey(pub); err != nil {
			r.fail(EKey)
			return
		}
		keyOf[p.actor] = pub
	}

	// A4. Commitment authors are participants, in array order.
	for _, by := range pa.commitBy {
		if _, ok := roleOf[by]; !ok {
			r.fail(EUnknownParticipant)
			return
		}
	}

	// A5. not_before < not_after when both are present.
	if pa.notBefore != "" && pa.notAfter != "" && !(pa.notBefore < pa.notAfter) {
		r.fail(EValidity)
		return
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

	// C1–C9, for each consent in array order.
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
		// C6. The signer is the participant itself.
		if pc.key != pc.participant {
			r.fail(ESignerMismatch)
			return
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
		// C9. RFC-0006 §6.4 step 5, over M("warded/v1/consent", payload),
		// with the key validated in A3.
		msg := agreement.SigningInput(agreement.TagConsent, pc.payload)
		if err := identity.VerifySignature(keyOf[pc.key], msg, pc.value); err != nil {
			r.fail(ESignature)
			return
		}
		r.validConsents[pc.participant] = true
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
	// R4. Window, only when accepted.
	if r.state == StateAccepted {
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

// result builds the §9.3 result object from the algorithm state (§8.7).
func (r *run) result() Result {
	ptr := func(s string) *string { return &s }
	res := Result{Revocation: revocationNone}
	switch {
	case r.invalid != "":
		res.Verdict = Invalid
		res.Error = ptr(r.invalid)
	case len(r.indeterminate) > 0:
		res.Verdict = Indeterminate
		res.Error = ptr(r.indeterminate[0])
		if r.idsComputed {
			res.AgreementID, res.VersionID = ptr(r.agreementID), ptr(r.versionID)
		}
		if r.r2Ran {
			// R3 ran; with a reason noted, the state can only be PROPOSED.
			res.State = ptr(r.state)
			res.MissingConsents = r.missing
		}
	default:
		res.Verdict = Valid
		res.AgreementID, res.VersionID = ptr(r.agreementID), ptr(r.versionID)
		res.State = ptr(r.state)
		res.MissingConsents = r.missing
		res.Window = ptr(r.window)
	}
	return res
}
