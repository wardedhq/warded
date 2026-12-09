// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package verifier

import (
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
)

// Error codes of the key steps (RFC-0002 §6–§7; RFC-0004 §11, RFC-0005
// §15): INVALID, then INDETERMINATE.
const (
	EDuplicateKeyEvent   = keylog.EDuplicateKeyEvent
	EKEL                 = keylog.EKEL
	EKELAuthority        = keylog.EKELAuthority
	EUnsupportedKeyEvent = keylog.EUnsupportedKeyEvent
	EKELMissing          = keylog.EKELMissing
	EKeyUnknown          = keylog.EKeyUnknown
	EKeyCompromised      = keylog.EKeyCompromised
	EKELDuplicity        = keylog.EKELDuplicity
	EPartyKey            = "E_PARTY_KEY"
)

// KeyRevocationUnchecked is the key_revocation of a result that relies
// only on did:warded actors (RFC-0002 §9.4). "fresh" is reserved for
// M2b.1 and never produced.
const KeyRevocationUnchecked = "unchecked"

// keyJudge holds the key state that steps K1–K9 derived for one run
// (RFC-0002 §6.4) and what the run reports about its judgements (RFC-0002
// §7.5): the did:warded actors on which KeyState was called and the bases
// of its ok(superseded) and ok(sealed) judgements.
type keyJudge struct {
	st     *keylog.State
	judged map[string]bool
	basis  []keylog.KeyBasis
}

// keySteps runs K1–K9 (RFC-0002 §6) on the key_events of a bundle. It
// returns the INVALID code of the first failing step (then judge is nil),
// or the judge and the pending notes (K1 notes first, then K4 notes).
func keySteps(elems []canonical.Value) (judge *keyJudge, notes []string, code string) {
	st := keylog.Check(elems)
	if st.Code != "" {
		return nil, nil, st.Code
	}
	return &keyJudge{st: st, judged: map[string]bool{}}, st.Notes, ""
}

// keyState computes KeyState(x, k, seal(tag, payload)) (RFC-0002 §7.1) for
// the did:warded actor x and the key k that signed the statement whose
// payload is payload and whose signature tag is tag. It returns "" when
// the judgement is ok, and the INDETERMINATE code otherwise.
func (j *keyJudge) keyState(x, k, tag string, payload canonical.Value) string {
	j.judged[x] = true
	res := j.st.KeyState(x, k, func() string { return keylog.Seal(tag, payload) })
	if res.Code != "" {
		return res.Code
	}
	if res.Basis != keylog.BasisCurrent {
		j.basis = append(j.basis, keylog.KeyBasis{Actor: x, Key: k, Basis: res.Basis})
	}
	return ""
}

// identities is the identities member of a result: one report per judged
// actor, sorted by identifier, [] if none.
func (j *keyJudge) identities() []keylog.IdentityReport {
	xs := make([]string, 0, len(j.judged))
	for x := range j.judged {
		xs = append(xs, x)
	}
	return j.st.Reports(xs)
}

// keyBasis is the key_basis member of a result: the distinct triples,
// sorted, [] if none.
func (j *keyJudge) keyBasis() []keylog.KeyBasis { return keylog.SortBasis(j.basis) }

// keyRevocation computes key_revocation over the actors a result relies
// on (RFC-0002 §9.4): "unchecked" if there is at least one and every one
// is a did:warded, "unsupported" otherwise.
func keyRevocation(actors []string) string {
	if len(actors) == 0 {
		return KeyRevocationUnsupported
	}
	for _, a := range actors {
		if !identity.IsWarded(a) {
			return KeyRevocationUnsupported
		}
	}
	return KeyRevocationUnchecked
}
