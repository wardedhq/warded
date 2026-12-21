// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Package agreement builds warded/0.8 protocol objects of RFC-0004:
// agreement versions (version 1 and amendments, with their dependencies and
// resolution declarations), consent payloads (self-signed or delegated),
// signed envelopes and bundles (with their lineage), and computes their
// identifiers and signing inputs. Delegations and revocation statuses
// (RFC-0003) are built by the authority package.
//
// It is the producer side. It does not validate what it builds; the
// verifier package decides whether a bundle is VALID.
package agreement

import (
	"crypto/ed25519"
	"errors"
	"io"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// Protocol constants (RFC-0004, RFC-0006).
const (
	Spec                = "warded/0.8"
	TypeAgreement       = "warded.agreement"
	TypeConsent         = "warded.consent"
	TypeBundle          = "warded.bundle"
	RuleUnanimous       = "unanimous"
	DecisionAccept      = "accept"
	AlgEd25519          = "Ed25519"
	TagAgreementVersion = "warded/v1/agreement-version" // RFC-0006 §5
	TagConsent          = "warded/v1/consent"           // RFC-0006 §6.2

	MaxVersion     = 32 // agreement versions are 1 to 32 (RFC-0004 §4)
	MaxLineage     = MaxVersion - 1
	MaxDependsOn   = 16
	MinResolves    = 2 // resolves.versions: 2–16 version_ids
	MaxResolves    = 16
	MaxInstruments = 16
)

// Resolution outcomes (RFC-0004 §4, resolves.outcome).
const (
	OutcomeException   = "exception"
	OutcomeAmendment   = "amendment"
	OutcomeReplacement = "replacement"
	OutcomeSuspension  = "suspension"
	OutcomeTermination = "termination"
)

// Outcomes lists the five resolution outcomes of warded/0.8.
var Outcomes = []string{OutcomeException, OutcomeAmendment, OutcomeReplacement, OutcomeSuspension, OutcomeTermination}

// continuity is the continuity set of RFC-0004 §4.1, in protocol order,
// Spec last.
var continuity = [...]string{"warded/0.7", Spec}

// Continuity returns a copy of the continuity set of RFC-0004 §4.1: the
// spec values that a lineage element may carry, in protocol order, Spec
// last. The set is append-only (RFC-0004 §4.1.1, S1): a later version
// appends its own value and never removes, reorders or inserts one. The
// bundle, the agreement being verified and every statement carry Spec
// only.
func Continuity() []string {
	return append([]string(nil), continuity[:]...)
}

// ContinuityRank returns the rank of s in the continuity set (its 0-based
// index, RFC-0004 §4.1), or -1 when s is not a member. Membership is exact
// string equality.
func ContinuityRank(s string) int {
	for i, v := range continuity {
		if v == s {
			return i
		}
	}
	return -1
}

// Participant is one entry of participants (RFC-0004 §4).
type Participant struct {
	Actor string // did:key or did:warded
	Role  string
}

// Commitment is one entry of commitments (RFC-0004 §4).
type Commitment struct {
	ID   string
	By   string // the actor of a participant
	Text string
}

// Validity is the optional declared validity period. An empty field is
// omitted.
type Validity struct {
	NotBefore string
	NotAfter  string
}

// Dependency is one entry of depends_on (RFC-0004 §4, §10.3): the
// agreement_id depended on and, optionally (Version ""), the version_id
// pinned.
type Dependency struct {
	Agreement string
	Version   string
}

// Resolution is the resolves member (RFC-0004 §4, §10.4): the conflict key
// (the version_ids in conflict), the outcome and, optionally (Instruments
// nil), the instruments.
type Resolution struct {
	Versions    []string
	Outcome     string
	Instruments []string
}

// Agreement is an agreement version object (RFC-0004 §4). Optional members
// are omitted when empty (Base "", Intent "", Validity nil, Origin,
// DependsOn empty, Resolves nil).
//
// Like the rest of this package, Value writes what it is given: the arrays
// of DependsOn (by Agreement), Resolves.Versions and Resolves.Instruments
// must be strictly ascending, and Base must be set exactly when Version is
// at least 2, for the agreement to pass RFC-0004 A1.
type Agreement struct {
	Version      int64
	Base         string // version_id of version Version-1; "" for a version 1
	Nonce        []byte
	CreatedAt    string
	Title        string
	Intent       string
	Participants []Participant
	Commitments  []Commitment
	ConsentRule  string
	Validity     *Validity
	Origin       []string
	DependsOn    []Dependency
	Resolves     *Resolution
}

// NewNonce reads a 16-byte nonce (128 bits) from r, which should be
// crypto/rand.Reader in production.
func NewNonce(r io.Reader) ([]byte, error) {
	n := make([]byte, 16)
	if _, err := io.ReadFull(r, n); err != nil {
		return nil, errors.New("agreement: reading nonce: " + err.Error())
	}
	return n, nil
}

// Value returns the agreement as a JSON value, members in the order of
// RFC-0004 §4.
func (a Agreement) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	parts := make([]canonical.Value, len(a.Participants))
	for i, p := range a.Participants {
		parts[i] = canonical.Object(M("actor", S(p.Actor)), M("role", S(p.Role)))
	}
	comms := make([]canonical.Value, len(a.Commitments))
	for i, c := range a.Commitments {
		comms[i] = canonical.Object(M("id", S(c.ID)), M("by", S(c.By)), M("text", S(c.Text)))
	}
	v := canonical.Object(
		M("type", S(TypeAgreement)),
		M("spec", S(Spec)),
		M("version", canonical.Int(a.Version)),
	)
	if a.Base != "" {
		v.Set("base", S(a.Base))
	}
	v.Set("nonce", S(identity.EncodeB64URL(a.Nonce)))
	v.Set("created_at", S(a.CreatedAt))
	v.Set("title", S(a.Title))
	if a.Intent != "" {
		v.Set("intent", S(a.Intent))
	}
	v.Set("participants", canonical.Array(parts...))
	v.Set("commitments", canonical.Array(comms...))
	v.Set("consent", canonical.Object(M("rule", S(a.ConsentRule))))
	if a.Validity != nil {
		val := canonical.Object()
		if a.Validity.NotBefore != "" {
			val.Set("not_before", S(a.Validity.NotBefore))
		}
		if a.Validity.NotAfter != "" {
			val.Set("not_after", S(a.Validity.NotAfter))
		}
		v.Set("validity", val)
	}
	if len(a.Origin) > 0 {
		v.Set("origin", stringArray(a.Origin))
	}
	if len(a.DependsOn) > 0 {
		deps := make([]canonical.Value, len(a.DependsOn))
		for i, d := range a.DependsOn {
			deps[i] = canonical.Object(M("agreement", S(d.Agreement)))
			if d.Version != "" {
				deps[i].Set("version", S(d.Version))
			}
		}
		v.Set("depends_on", canonical.Array(deps...))
	}
	if a.Resolves != nil {
		res := canonical.Object(M("versions", stringArray(a.Resolves.Versions)), M("outcome", S(a.Resolves.Outcome)))
		if a.Resolves.Instruments != nil {
			res.Set("instruments", stringArray(a.Resolves.Instruments))
		}
		v.Set("resolves", res)
	}
	return v
}

// stringArray returns list as a JSON array of strings.
func stringArray(list []string) canonical.Value {
	out := make([]canonical.Value, len(list))
	for i, s := range list {
		out[i] = canonical.String(s)
	}
	return canonical.Array(out...)
}

// VersionID returns hashref("warded/v1/agreement-version", agreement)
// (RFC-0004 §5) of an agreement version value.
func VersionID(agreement canonical.Value) string {
	return canonical.HashRef(TagAgreementVersion, agreement)
}

// AgreementID returns the agreement identifier of a first version
// (version 1), which equals its version_id (RFC-0004 §5).
func AgreementID(agreement canonical.Value) string {
	return VersionID(agreement)
}

// AgreementIDOf returns the agreement identifier of a version given its
// lineage (RFC-0004 §5): the version_id of lineage[0] for a version n >= 2,
// whose lineage holds versions 1 to n-1, and the version's own version_id
// when lineage is empty (a version 1).
func AgreementIDOf(agreement canonical.Value, lineage []canonical.Value) string {
	if len(lineage) > 0 {
		return VersionID(lineage[0])
	}
	return VersionID(agreement)
}

// LineageIDs returns the version_ids of the lineage elements, in order
// (RFC-0004 A7.5 lineage_ids).
func LineageIDs(lineage []canonical.Value) []string {
	ids := make([]string, len(lineage))
	for i, l := range lineage {
		ids[i] = VersionID(l)
	}
	return ids
}

// Consent is a consent payload (RFC-0004 §6.1). Decision is always
// "accept". Authority is the delegation_id of the leaf of the delegation
// chain for a delegated consent, and "" (member absent) for a self-signed
// one.
type Consent struct {
	AgreementID string
	VersionID   string
	Participant string
	Role        string
	SignedAt    string
	Authority   string
}

// NewConsent returns a consent by participant in role to the given first
// agreement version (version 1, whose agreement_id is its version_id).
func NewConsent(agreement canonical.Value, participant, role, signedAt string) Consent {
	id := VersionID(agreement)
	return Consent{AgreementID: id, VersionID: id, Participant: participant, Role: role, SignedAt: signedAt}
}

// NewVersionConsent returns a consent by participant in role to the given
// agreement version, whose lineage (versions 1 to n-1, empty for a version
// 1) fixes the agreement_id (RFC-0004 §5, §6.1).
func NewVersionConsent(agreement canonical.Value, lineage []canonical.Value, participant, role, signedAt string) Consent {
	return Consent{AgreementID: AgreementIDOf(agreement, lineage), VersionID: VersionID(agreement),
		Participant: participant, Role: role, SignedAt: signedAt}
}

// Value returns the consent payload, members in the order of RFC-0004 §6.1.
func (c Consent) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	v := canonical.Object(
		M("type", S(TypeConsent)),
		M("spec", S(Spec)),
		M("agreement_id", S(c.AgreementID)),
		M("version_id", S(c.VersionID)),
		M("participant", S(c.Participant)),
		M("role", S(c.Role)),
		M("decision", S(DecisionAccept)),
		M("signed_at", S(c.SignedAt)),
	)
	if c.Authority != "" {
		v.Set("authority", S(c.Authority))
	}
	return v
}

// SigningInput returns M(tag, payload) = UTF8(tag) || 0x00 || C(payload)
// (RFC-0006 §6.2).
func SigningInput(tag string, payload canonical.Value) []byte {
	return SigningInputBytes(tag, canonical.Encode(payload))
}

// SigningInputBytes returns UTF8(tag) || 0x00 || payloadBytes. The bytes
// should be canonical; this variant exists for building test inputs.
func SigningInputBytes(tag string, payloadBytes []byte) []byte {
	m := make([]byte, 0, len(tag)+1+len(payloadBytes))
	m = append(m, tag...)
	m = append(m, 0)
	return append(m, payloadBytes...)
}

// Envelope returns the signed envelope {payload, signature} (RFC-0004
// §6.2) for a signature value already computed.
func Envelope(payload canonical.Value, alg, key, value string) canonical.Value {
	S, M := canonical.String, canonical.M
	return canonical.Object(
		M("payload", payload),
		M("signature", canonical.Object(M("alg", S(alg)), M("key", S(key)), M("value", S(value)))),
	)
}

// Sign signs a consent payload with sk (deterministic Ed25519 over
// M("warded/v1/consent", payload)) and returns the signed envelope. The
// signature key is the did:key of sk's public key: for a self-signed
// consent, the participant if it is a did:key, or an op key of its key
// events if it is a did:warded; the delegate for a delegated one.
func Sign(payload canonical.Value, sk ed25519.PrivateKey) canonical.Value {
	return SignTagged(TagConsent, payload, sk)
}

// SignTagged signs payload with sk over M(tag, payload) (RFC-0006 §6.2)
// and returns the signed envelope {payload, signature}. It is shared by
// every signed object kind; each kind has its own signature tag.
func SignTagged(tag string, payload canonical.Value, sk ed25519.PrivateKey) canonical.Value {
	sig := ed25519.Sign(sk, SigningInput(tag, payload))
	pub := sk.Public().(ed25519.PublicKey)
	return Envelope(payload, AlgEd25519, identity.EncodeDIDKey(pub), identity.EncodeB64URL(sig))
}

// Bundle returns a bundle (RFC-0004 §7) holding agreement and consents,
// without the optional lineage, delegations, revocations and key_events
// members.
func Bundle(agreement canonical.Value, consents ...canonical.Value) canonical.Value {
	S, M := canonical.String, canonical.M
	return canonical.Object(
		M("type", S(TypeBundle)),
		M("spec", S(Spec)),
		M("agreement", agreement),
		M("consents", canonical.Array(consents...)),
	)
}

// BundleWith returns a bundle (RFC-0004 §7) holding agreement, consents,
// and the delegations and revocations members, both always present (an
// empty slice gives []).
func BundleWith(agreement canonical.Value, consents, delegations, revocations []canonical.Value) canonical.Value {
	b := Bundle(agreement, consents...)
	b.Set("delegations", canonical.Array(delegations...))
	b.Set("revocations", canonical.Array(revocations...))
	return b
}

// WithLineage returns a copy of bundle with the lineage member (RFC-0004
// §7) set to the given agreement versions, in the given order (versions 1
// to n-1 for a version n). The member is placed right after agreement, in
// the order of RFC-0004 §7; a nil lineage writes [].
func WithLineage(bundle canonical.Value, lineage []canonical.Value) canonical.Value {
	b := bundle.Clone()
	b.Delete("lineage")
	out := make([]canonical.Member, 0, len(b.Members)+1)
	inserted := false
	for _, m := range b.Members {
		out = append(out, m)
		if m.Name == "agreement" {
			out = append(out, canonical.M("lineage", canonical.Array(lineage...)))
			inserted = true
		}
	}
	if !inserted {
		out = append(out, canonical.M("lineage", canonical.Array(lineage...)))
	}
	b.Members = out
	return b
}

// WithKeyEvents returns a copy of bundle with the key_events member set to
// the given key event envelopes (RFC-0004 §7; RFC-0002 §5), placed last,
// in the member order of RFC-0004 §7. It also serves for a negotiation
// bundle, whose key_events member is last too (RFC-0005 §7.1). A nil
// keyEvents writes [].
func WithKeyEvents(bundle canonical.Value, keyEvents []canonical.Value) canonical.Value {
	b := bundle.Clone()
	b.Delete("key_events")
	b.Set("key_events", canonical.Array(keyEvents...))
	return b
}

// WithCheckpoints returns a copy of bundle with the witness_checkpoints
// member set to the given witness checkpoint envelopes (RFC-0004 §7;
// RFC-0002 §5.11), placed last, after key_events when the bundle has one,
// in the member order of RFC-0004 §7. A nil checkpoints writes []. A
// negotiation bundle has no witness_checkpoints member (RFC-0005 §7.1).
func WithCheckpoints(bundle canonical.Value, checkpoints []canonical.Value) canonical.Value {
	b := bundle.Clone()
	b.Delete("witness_checkpoints")
	b.Set("witness_checkpoints", canonical.Array(checkpoints...))
	return b
}
