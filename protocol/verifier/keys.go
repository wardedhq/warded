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
	EDuplicateCheckpoint = keylog.EDuplicateCheckpoint
	EKeyStateStale       = keylog.EKeyStateStale
	EKeyStateConflict    = keylog.EKeyStateConflict
	EKeySnapshotConflict = keylog.EKeySnapshotConflict
)

// Values of key_revocation for results that rely only on did:warded actors
// (RFC-0002 §9.4): "unchecked" when one of them is unwitnessed, "fresh"
// when every one is witnessed, and therefore was found fresh at the
// verification time by RFC-0004 C9b or RFC-0003 C15.2. The outer RFC-0005
// record never reports "fresh".
const (
	KeyRevocationUnchecked = "unchecked"
	KeyRevocationFresh     = "fresh"
)

// ErrInvalidHistory is returned, wrapped, when the supplied key history
// fails one of the checks H1–H6 (RFC-0002 §6.6). No result is produced
// (RFC-0004 §8.1).
var ErrInvalidHistory = keylog.ErrInvalidHistory

// checkInputs checks the inputs beside the bundle, before any step of an
// algorithm: the verification time, then the supplied key history (H1–H6).
// A failure is a usage error, and no result is produced. It runs once per
// call: the embedded runs of a call share the checked history.
func checkInputs(at string, history keylog.History) (*keylog.CheckedHistory, error) {
	if !canonical.IsTimestamp(at) {
		return nil, ErrInvalidTime
	}
	return keylog.CheckHistory(history)
}

// keyJudge holds the key state that steps K1–K9 derived for one run
// (RFC-0002 §6.4), the usable witness checkpoints of CP1–CP7 (§6.5) and
// the verification time, and what the run reports about its judgements
// (RFC-0002 §7.5): the did:warded actors on which KeyState was called and
// the bases of its ok(superseded) and ok(sealed) judgements.
type keyJudge struct {
	st     *keylog.State
	judged map[string]bool
	basis  []keylog.KeyBasis
	cps    *keylog.Checkpoints // nil before CP1–CP7 ran: no checkpoint
	at     string
	fresh  map[string]keylog.Freshness // KeyFresh, memoized per identity
}

// keySteps runs K1–K9 (RFC-0002 §6) on the presented key events: the
// key_events of a bundle, then the supplied elements of history. It
// returns the INVALID code of the first failing step (then judge is nil),
// or the judge and the pending notes (K1 notes first, then K4 notes). at
// is the verification time, read only by KeyFresh.
func keySteps(elems []canonical.Value, history *keylog.CheckedHistory, at string) (judge *keyJudge, notes []string, code string) {
	st := keylog.CheckWithHistory(elems, history)
	if st.Code != "" {
		return nil, nil, st.Code
	}
	return &keyJudge{st: st, judged: map[string]bool{}, at: at, fresh: map[string]keylog.Freshness{}}, st.Notes, ""
}

// checkpointSteps runs CP1–CP7 (RFC-0002 §6.5) on the witness_checkpoints
// of a bundle, after K1–K9: it returns the INVALID code of the first
// failing element, or "" and the CP5 notes, in array order, and keeps the
// usable checkpoints for KeyFresh.
func (j *keyJudge) checkpointSteps(elems []canonical.Value) (notes []string, code string) {
	cs, notes, code := keylog.CheckCheckpoints(elems)
	if code != "" {
		return nil, code
	}
	j.cps = cs
	return notes, ""
}

// keyFresh computes KeyFresh(x, at) (RFC-0002 §7.6) for the did:warded
// actor x.
func (j *keyJudge) keyFresh(x string) keylog.Freshness {
	f, ok := j.fresh[x]
	if !ok {
		f = j.st.KeyFresh(x, j.cps, j.at)
		j.fresh[x] = f
	}
	return f
}

// freshCode is the note of a grant by the did:warded actor x (RFC-0004
// C9b, RFC-0003 C15.2): E_KEY_STATE_STALE or E_KEY_STATE_CONFLICT when x
// is witnessed and not fresh at the verification time, "" otherwise.
func (j *keyJudge) freshCode(x string) string { return j.keyFresh(x).Code() }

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

// keyFreshness is the key_freshness member of a result (RFC-0002 §7.5):
// KeyFresh at the verification time for each witnessed identity of
// identities, in the same order, [] if none.
func (j *keyJudge) keyFreshness(identities []keylog.IdentityReport) []keylog.FreshnessReport {
	return j.st.FreshnessReports(identities, j.keyFresh)
}

// keySnapshots is the key_snapshots member of a result (RFC-0002 §7.5): the
// snapshot_id of each supplied key snapshot whose identity has a report in
// identities, sorted, [] if none.
func (j *keyJudge) keySnapshots(identities []keylog.IdentityReport) []string {
	return j.st.KeySnapshots(identities)
}

// keyRevocation computes key_revocation over the actors a result of
// RFC-0004, RFC-0007 or CheckLink relies on (RFC-0002 §9.4): "fresh" if
// there is at least one and every one is a witnessed did:warded,
// "unchecked" if every one is a did:warded and one is unwitnessed,
// "unsupported" otherwise. A witnessed actor is relied on only when C9b or
// C15.2 found it fresh.
func (j *keyJudge) keyRevocation(actors []string) string {
	kr := keyRevocation(actors)
	if kr != KeyRevocationUnchecked {
		return kr
	}
	for _, a := range actors {
		if j.st.Witnesses(a) == nil {
			return KeyRevocationUnchecked
		}
	}
	return KeyRevocationFresh
}

// keyRevocation computes key_revocation over the actors a result relies
// on without judging key-state freshness (RFC-0002 §9.4), as the outer
// RFC-0005 record does: "unchecked" if there is at least one and every one
// is a did:warded, "unsupported" otherwise. It is never "fresh".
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
