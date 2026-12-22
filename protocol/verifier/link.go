// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/request"
)

// Kinds of a delegation (RFC-0003 §4.1), as CheckLink reports them.
const (
	KindConsent  = "consent"
	KindResource = "resource"
)

// LinkResult is the result of CheckLink. It is not a result object of any
// specification. Nil pointers and nil slices encode as JSON null.
//
//   - INVALID: Error is the failing code; every other field is nil, and
//     KeyRevocation is "unsupported".
//   - Otherwise: DelegationID, Issuer, Audience and Kind describe the link,
//     and Identities, KeyBasis, KeyFreshness and KeySnapshots report the
//     key state judgements (at D9 and S8), the key-state freshness of the
//     witnessed identities among them at at, and the supplied key
//     snapshots of the judged identities, as in RFC-0004 §9.3. When the
//     link counts at at, DelegationRevocation is "fresh" (StatusTime
//     is then the greatest issued_at among the usable statuses that make
//     it fresh) or "unchecked" (check=none; StatusTime is nil), and
//     KeyRevocation is "fresh" if the issuer is a witnessed did:warded
//     (fresh at at, by C15.2), "unchecked" if it is another did:warded.
//     Otherwise both are nil and KeyRevocation is "unsupported".
type LinkResult struct {
	Verdict              string                   `json:"verdict"`
	Error                *string                  `json:"error"`
	DelegationID         *string                  `json:"delegation_id"`
	Issuer               *string                  `json:"issuer"`
	Audience             *string                  `json:"audience"`
	Kind                 *string                  `json:"kind"`
	StatusTime           *string                  `json:"status_time"`
	DelegationRevocation *string                  `json:"delegation_revocation"`
	KeyRevocation        string                   `json:"key_revocation"`
	Identities           []keylog.IdentityReport  `json:"identities"`
	KeyBasis             []keylog.KeyBasis        `json:"key_basis"`
	KeyFreshness         []keylog.FreshnessReport `json:"key_freshness"`
	KeySnapshots         []string                 `json:"key_snapshots"`
}

// LinkInputs are the optional inputs of CheckLinkWith. The zero value
// supplies none.
type LinkInputs struct {
	// Checkpoints are the raw bytes of at most 256 witness checkpoint
	// envelopes (RFC-0002 §5.11), the bound of a bundle.
	Checkpoints [][]byte
	// History is the supplied key history (RFC-0002 §6.6), as for
	// VerifyRequestWithHistory.
	History keylog.History
}

// CheckLink is an experimental helper (ADR-0010 MD2), not part of any
// specification: it checks one delegation link, of either kind, against
// revocation statuses and key events at verification time at, with the
// code of Verify and VerifyRequest. It is meant for diagnostics when a
// relying party stores an object (RFC-0007 §11.1).
//
// CheckLink never authorizes anything. It runs P1 on each input, K1–K9 on
// keyEvents, D1–D9 on link, S1–S8 on statuses and RevokedSet (RFC-0004
// §8.4–§8.6), then, for the link alone, C10 step 3 (a link unusable at
// D9 notes its key-state code; one unusable at D6 is not counted), C14
// and C15 (RFC-0003 §10.2). It resolves no parent, and runs no shape,
// attenuation, kind or scope check (C11, C12, C13, QS) and no request or
// agreement step: a consent delegation, a link whose parent is missing or
// revoked, or an out-of-scope grant can pass it. Only a VALID result of
// VerifyRequest (or Verify, for a consent) establishes authority.
//
// CheckLink takes no witness checkpoints, so the link of a witnessed
// did:warded issuer is noted E_KEY_STATE_STALE at C15.2 when it reaches
// that step: use CheckLinkWith to supply them.
//
// The inputs are the raw bytes of one delegation envelope, of at most 32
// status envelopes and of at most 256 key event envelopes (the bounds of
// a request bundle, RFC-0007 §5.1; more is E_SCHEMA). Each input passes
// P1 on its own, in this order: link, statuses, key events. Objects of a
// spec other than warded/0.8 are E_SCHEMA, as inside a bundle. CheckLink
// returns ErrInvalidTime, and no result, when at is not a valid
// timestamp. Like Verify, it is pure.
func CheckLink(link []byte, statuses, keyEvents [][]byte, at string) (LinkResult, error) {
	return CheckLinkWith(link, statuses, keyEvents, LinkInputs{}, at)
}

// CheckLinkWith is CheckLink with optional inputs: the witness
// checkpoints in.Checkpoints pass P1 after the key events, then CP1–CP7
// (RFC-0002 §6.5) after K1–K9, and serve KeyFresh at C15.2 and in
// KeyFreshness, as the witness_checkpoints of a bundle do. More than 256
// checkpoints is E_SCHEMA. The key history in.History is checked before
// any other step (H1–H6; a failure returns an error that wraps
// ErrInvalidHistory, and no result) and serves K1–K9 as in
// VerifyRequestWithHistory. Like CheckLink, CheckLinkWith is an
// experimental helper, not part of any specification, and pure.
func CheckLinkWith(link []byte, statuses, keyEvents [][]byte, in LinkInputs, at string) (LinkResult, error) {
	h, err := checkInputs(at, in.History)
	if err != nil {
		return LinkResult{}, err
	}
	r := &linkRun{}
	r.exec(link, statuses, keyEvents, in.Checkpoints, at, h)
	return r.result(), nil
}

// linkRun is the state of one CheckLink run.
type linkRun struct {
	core
	link       *parsedDelegation // after D1–D9
	counted    bool              // C15 passed
	statusTime *string
	unchecked  bool // check=none
}

func (r *linkRun) exec(link []byte, statuses, keyEvents, checkpoints [][]byte, at string, history *keylog.CheckedHistory) {
	if len(statuses) > request.MaxRevocations || len(keyEvents) > request.MaxKeyEvents || len(checkpoints) > keylog.MaxCheckpoints {
		r.fail(ESchema)
		return
	}
	// P1 on each input.
	parse := func(raw [][]byte) ([]canonical.Value, bool) {
		out := make([]canonical.Value, 0, len(raw))
		for _, b := range raw {
			v, err := canonical.Parse(b)
			if err != nil {
				r.fail(parseCode(err))
				return nil, false
			}
			out = append(out, v)
		}
		return out, true
	}
	linkVals, ok := parse([][]byte{link})
	if !ok {
		return
	}
	statusVals, ok := parse(statuses)
	if !ok {
		return
	}
	keyVals, ok := parse(keyEvents)
	if !ok {
		return
	}
	checkpointVals, ok := parse(checkpoints)
	if !ok {
		return
	}

	// K1–K9.
	judge, keyNotes, code := keySteps(keyVals, history, at)
	if code != "" {
		r.fail(code)
		return
	}
	for _, n := range keyNotes {
		r.note(n)
	}
	r.judge = judge

	// CP1–CP7.
	if !r.checkpointSteps(checkpointVals) {
		return
	}

	// D1–D9 on the link, S1–S8 on the statuses, RevokedSet.
	ev, ok := r.authoritySteps(linkVals, statusVals)
	if !ok {
		return
	}
	d := ev.delegations[0]
	r.link = d

	// C10 step 3, for the link alone.
	if out, ok := usableLink(d); !ok {
		if out.kind == outcomeNote {
			r.note(out.code)
		}
		return
	}
	chain := []*parsedDelegation{d}
	// C14.
	if isRevoked(chain, ev.revoked) {
		r.fail(ERevoked)
		return
	}
	// C15, key-state freshness of a did:warded issuer (C15.2) included.
	_, times, unchecked, code := timeChecks(chain, ev.statuses, r.judge, at)
	if code != "" {
		r.note(code)
		return
	}
	r.counted, r.statusTime, r.unchecked = true, times[0], unchecked
}

func (r *linkRun) result() LinkResult {
	ptr := func(s string) *string { return &s }
	res := LinkResult{KeyRevocation: KeyRevocationUnsupported}
	if r.invalid != "" {
		res.Verdict = Invalid
		res.Error = ptr(r.invalid)
		return res
	}
	// Neither INVALID: K1–K9 and D1–D9 passed.
	d := r.link
	res.DelegationID, res.Issuer, res.Audience = ptr(d.id), ptr(d.issuer), ptr(d.audience)
	if d.isResource() {
		res.Kind = ptr(KindResource)
	} else {
		res.Kind = ptr(KindConsent)
	}
	res.Identities = r.judge.identities()
	res.KeyBasis = r.judge.keyBasis()
	res.KeyFreshness = r.judge.keyFreshness(res.Identities)
	res.KeySnapshots = r.judge.keySnapshots(res.Identities)
	if r.counted {
		res.StatusTime = r.statusTime
		if r.unchecked {
			res.DelegationRevocation = ptr(DelegationUnchecked)
		} else {
			res.DelegationRevocation = ptr(DelegationFresh)
		}
		res.KeyRevocation = r.judge.keyRevocation([]string{d.issuer})
	}
	if len(r.indeterminate) > 0 {
		res.Verdict = Indeterminate
		res.Error = ptr(r.indeterminate[0])
		return res
	}
	res.Verdict = Valid
	return res
}
