// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package keylog

import (
	"crypto/ed25519"
	"sort"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// Checkpoint is a witness checkpoint payload (RFC-0002 §5.11): as of
// IssuedAt, the latest key event of Identity that Witness had accepted is
// Head, at Sequence. It carries no spec member (§5.8).
type Checkpoint struct {
	Identity string
	Sequence int64
	Head     string
	Witness  string
	IssuedAt string
}

// Value returns the checkpoint payload. Value writes what it is given; it
// does not validate it.
func (c Checkpoint) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	return canonical.Object(M("type", S(TypeCheckpoint)), M("identity", S(c.Identity)),
		M("sequence", canonical.Int(c.Sequence)), M("head", S(c.Head)), M("witness", S(c.Witness)),
		M("issued_at", S(c.IssuedAt)))
}

// NewCheckpoint returns the payload of the checkpoint by which witness
// states that, as of issuedAt, the latest key event of identity it had
// accepted is head, at sequence (RFC-0002 §5.11).
func NewCheckpoint(identity string, sequence int64, head, witness, issuedAt string) canonical.Value {
	return Checkpoint{Identity: identity, Sequence: sequence, Head: head, Witness: witness, IssuedAt: issuedAt}.Value()
}

// CheckpointID returns checkpoint_id = hashref("warded/v1/witness-checkpoint-id",
// payload) (RFC-0002 §5.11). It covers the payload, not the signature.
func CheckpointID(payload canonical.Value) string {
	return canonical.HashRef(TagCheckpointID, payload)
}

// CheckpointSigningInput returns M("warded/v1/witness-checkpoint",
// payload) = UTF8(tag) || 0x00 || C(payload) (RFC-0006 §6.2).
func CheckpointSigningInput(payload canonical.Value) []byte {
	c := canonical.Encode(payload)
	m := make([]byte, 0, len(TagCheckpoint)+1+len(c))
	m = append(m, TagCheckpoint...)
	m = append(m, 0)
	return append(m, c...)
}

// CheckpointEnvelope returns the checkpoint envelope {payload, signature}
// (RFC-0002 §5.11) with the given signature object.
func CheckpointEnvelope(payload canonical.Value, sig Signature) canonical.Value {
	S, M := canonical.String, canonical.M
	return canonical.Object(M("payload", payload),
		M("signature", canonical.Object(M("alg", S(sig.Alg)), M("key", S(sig.Key)), M("value", S(sig.Value)))))
}

// SignCheckpoint signs a checkpoint payload with sk (deterministic Ed25519
// over M("warded/v1/witness-checkpoint", payload)) and returns the
// envelope. The witness member must name the key of sk (step CP4).
func SignCheckpoint(payload canonical.Value, sk ed25519.PrivateKey) canonical.Value {
	sig := ed25519.Sign(sk, CheckpointSigningInput(payload))
	return CheckpointEnvelope(payload, Signature{Alg: AlgEd25519,
		Key: identity.EncodeDIDKey(sk.Public().(ed25519.PublicKey)), Value: identity.EncodeB64URL(sig)})
}

// checkpoint is an element of witness_checkpoints that passed CP1.
type checkpoint struct {
	payload  canonical.Value
	identity string
	sequence int64
	head     string
	witness  string
	issuedAt string
	sig      Signature
	id       string // checkpoint_id (CP3)
}

// parseCheckpoint is step CP1: the envelope {payload, signature} with the
// signature syntax of RFC-0004 §6.2, and the payload of RFC-0002 §5.11
// with exactly its six members.
func parseCheckpoint(e canonical.Value) (*checkpoint, bool) {
	if !hasExactly(e, []string{"payload", "signature"}, nil) {
		return nil, false
	}
	s, _ := e.Get("signature")
	if !hasExactly(s, []string{"alg", "key", "value"}, nil) {
		return nil, false
	}
	alg, ok1 := getString(s, "alg")
	key, ok2 := getString(s, "key")
	value, ok3 := getString(s, "value")
	if !ok1 || !ok2 || !ok3 || !isAlg(alg) || !isDIDKey(key) || !isSigValue(value) {
		return nil, false
	}
	p, _ := e.Get("payload")
	if !hasExactly(p, []string{"type", "identity", "sequence", "head", "witness", "issued_at"}, nil) {
		return nil, false
	}
	c := &checkpoint{payload: p, sig: Signature{Alg: alg, Key: key, Value: value}}
	var ok bool
	if t, ok := getString(p, "type"); !ok || t != TypeCheckpoint {
		return nil, false
	}
	if c.identity, ok = getString(p, "identity"); !ok || !identity.IsDIDWarded(c.identity) {
		return nil, false
	}
	if c.sequence, ok = getInt(p, "sequence"); !ok || c.sequence < 0 || c.sequence > MaxSequence {
		return nil, false
	}
	if c.head, ok = getString(p, "head"); !ok || !canonical.IsHashRef(c.head) {
		return nil, false
	}
	if c.witness, ok = getString(p, "witness"); !ok || !isDIDKey(c.witness) {
		return nil, false
	}
	if c.issuedAt, ok = getString(p, "issued_at"); !ok || !canonical.IsTimestamp(c.issuedAt) {
		return nil, false
	}
	return c, true
}

// Checkpoints holds the usable witness checkpoints of a run: those that
// passed CP1–CP7 (RFC-0002 §6.5). The zero value (and nil) holds none.
type Checkpoints struct {
	usable []*checkpoint
}

// CheckCheckpoints runs CP1–CP7 (RFC-0002 §6.5) on the elements of
// witness_checkpoints, in array order, all steps for one element before
// the next. It returns the INVALID code of the first failing step, or the
// usable checkpoints and one E_UNSUPPORTED_ALG note per element marked at
// CP5, in array order. No step reads the verification time or the key
// state: a checkpoint for an unknown identity, by an undesignated key, for
// a head the key events lack or dated after the verification time is not
// an error here (KeyFresh decides what it means).
func CheckCheckpoints(elems []canonical.Value) (cs *Checkpoints, notes []string, code string) {
	cs = &Checkpoints{}
	seen := map[string]bool{}
	for _, e := range elems {
		// CP1. Schema.
		c, ok := parseCheckpoint(e)
		if !ok {
			return nil, nil, ESchema
		}
		// CP2. The witness key satisfies rules 5–6.
		if _, err := identity.ValidateDIDKey(c.witness); err != nil {
			return nil, nil, EKey
		}
		// CP3. checkpoint_id, unique.
		c.id = CheckpointID(c.payload)
		if seen[c.id] {
			return nil, nil, EDuplicateCheckpoint
		}
		seen[c.id] = true
		// CP4. The signer is the witness.
		if c.sig.Key != c.witness {
			return nil, nil, ESignerMismatch
		}
		// CP5. Unsupported algorithm: note, unusable, next element.
		if c.sig.Alg != AlgEd25519 {
			notes = append(notes, EUnsupportedAlg)
			continue
		}
		// CP6. RFC-0006 §6.4 steps 1–4.
		if _, err := identity.CheckSignatureEncoding(c.sig.Value); err != nil {
			return nil, nil, ESignatureEncoding
		}
		// CP7. RFC-0006 §6.4 step 5, over M("warded/v1/witness-checkpoint",
		// payload) under the witness key.
		pub, err := identity.ParseDIDKey(c.witness)
		if err != nil || identity.VerifySignature(pub, CheckpointSigningInput(c.payload), c.sig.Value) != nil {
			return nil, nil, ESignature
		}
		cs.usable = append(cs.usable, c)
	}
	return cs, notes, ""
}

// Freshness kinds of KeyFresh (RFC-0002 §7.6) and of the freshness member
// of a key_freshness entry (§7.5).
const (
	FreshnessUnwitnessed = "unwitnessed"
	FreshnessFresh       = "fresh"
	FreshnessStale       = "stale"
	FreshnessConflict    = "conflict"
)

// Freshness is the outcome of KeyFresh: Kind, and for "fresh" the time t
// of fresh(t) in At ("" otherwise).
type Freshness struct {
	Kind string
	At   string
}

// Code returns the note of a grant judged against f (RFC-0004 C9b,
// RFC-0003 C15.2): E_KEY_STATE_STALE for stale, E_KEY_STATE_CONFLICT for
// conflict, "" for unwitnessed and fresh.
func (f Freshness) Code() string {
	switch f.Kind {
	case FreshnessStale:
		return EKeyStateStale
	case FreshnessConflict:
		return EKeyStateConflict
	}
	return ""
}

// KeyFresh computes KeyFresh(x, at) (RFC-0002 §7.6, KF1–KF4) for the
// did:warded identity x over the derived state st and the usable
// checkpoints cs (nil holds none). It must be called only on a State whose
// Code is "". It depends on no order: only membership, maxima and a
// sorted list of at most 8 timestamps.
func (st *State) KeyFresh(x string, cs *Checkpoints, at string) Freshness {
	// KF1. Unwitnessed when Tip(x) designates no witnesses.
	w := st.Witnesses(x)
	if w == nil {
		return Freshness{Kind: FreshnessUnwitnessed}
	}
	var usable []*checkpoint
	if cs != nil {
		usable = cs.usable
	}
	lower := canonical.Secs(at) - w.MaxAge // may be negative
	latest := map[string]string{}          // t_w, per designated witness
	for _, c := range usable {
		// KF2. Relevant: for x, by a designated witness, issued at or
		// before at (string comparison of timestamps).
		if c.identity != x || !contains(w.Keys, c.witness) || c.issuedAt > at {
			continue
		}
		// KF3. A relevant checkpoint that is not consistent (no event of
		// E(x) has its head at its sequence) is a conflict.
		if !st.holds(x, c.head, c.sequence) {
			return Freshness{Kind: FreshnessConflict}
		}
		// KF4. Within max_age of at, inclusive, signed arithmetic.
		if lower > canonical.Secs(c.issuedAt) {
			continue
		}
		if t, ok := latest[c.witness]; !ok || c.issuedAt > t {
			latest[c.witness] = c.issuedAt
		}
	}
	if int64(len(latest)) < w.Threshold {
		return Freshness{Kind: FreshnessStale}
	}
	times := make([]string, 0, len(latest))
	for _, t := range latest {
		times = append(times, t)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(times)))
	return Freshness{Kind: FreshnessFresh, At: times[w.Threshold-1]}
}

// FreshnessReport is one entry of the key_freshness member of a result
// (RFC-0002 §7.5): KeyFresh(identity, at) for a witnessed identity, with
// WitnessedAt the time t of fresh(t), nil (null) for stale and conflict.
type FreshnessReport struct {
	Identity    string  `json:"identity"`
	Freshness   string  `json:"freshness"`
	WitnessedAt *string `json:"witnessed_at"`
}

// FreshnessReports returns the key_freshness entries for the identities
// of reports, in their order: one entry for each identity with a resolved
// inception that is witnessed (Witnesses not none), whose KeyFresh is
// computed by fresh. It never returns nil.
func (st *State) FreshnessReports(reports []IdentityReport, fresh func(x string) Freshness) []FreshnessReport {
	out := []FreshnessReport{}
	for _, r := range reports {
		if st.Witnesses(r.Identity) == nil {
			continue
		}
		f := fresh(r.Identity)
		e := FreshnessReport{Identity: r.Identity, Freshness: f.Kind}
		if f.Kind == FreshnessFresh {
			t := f.At
			e.WitnessedAt = &t
		}
		out = append(out, e)
	}
	return out
}
