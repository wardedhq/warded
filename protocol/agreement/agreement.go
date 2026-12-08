// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Package agreement builds M1 protocol objects (RFC-0004): agreement
// versions, consent payloads, signed consent envelopes and bundles, and
// computes their identifiers and signing inputs.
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
	Spec                = "warded/0.1"
	TypeAgreement       = "warded.agreement"
	TypeConsent         = "warded.consent"
	TypeBundle          = "warded.bundle"
	RuleUnanimous       = "unanimous"
	DecisionAccept      = "accept"
	AlgEd25519          = "Ed25519"
	TagAgreementVersion = "warded/v1/agreement-version" // RFC-0006 §5
	TagConsent          = "warded/v1/consent"           // RFC-0006 §6.2
)

// Participant is one entry of participants (RFC-0004 §4).
type Participant struct {
	Actor string // did:key
	Role  string
}

// Commitment is one entry of commitments (RFC-0004 §4).
type Commitment struct {
	ID   string
	By   string // did:key of a participant
	Text string
}

// Validity is the optional declared validity period. An empty field is
// omitted.
type Validity struct {
	NotBefore string
	NotAfter  string
}

// Agreement is an agreement version object (RFC-0004 §4). Optional members
// are omitted when empty (Intent "", Validity nil, Origin empty).
type Agreement struct {
	Version      int64
	Nonce        []byte
	CreatedAt    string
	Title        string
	Intent       string
	Participants []Participant
	Commitments  []Commitment
	ConsentRule  string
	Validity     *Validity
	Origin       []string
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
		M("nonce", S(identity.EncodeB64URL(a.Nonce))),
		M("created_at", S(a.CreatedAt)),
		M("title", S(a.Title)),
	)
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
		o := make([]canonical.Value, len(a.Origin))
		for i, h := range a.Origin {
			o[i] = S(h)
		}
		v.Set("origin", canonical.Array(o...))
	}
	return v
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

// Consent is a consent payload (RFC-0004 §6.1). Decision is always
// "accept".
type Consent struct {
	AgreementID string
	VersionID   string
	Participant string
	Role        string
	SignedAt    string
}

// NewConsent returns a consent by participant in role to the given first
// agreement version.
func NewConsent(agreement canonical.Value, participant, role, signedAt string) Consent {
	id := VersionID(agreement)
	return Consent{AgreementID: id, VersionID: id, Participant: participant, Role: role, SignedAt: signedAt}
}

// Value returns the consent payload, members in the order of RFC-0004 §6.1.
func (c Consent) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	return canonical.Object(
		M("type", S(TypeConsent)),
		M("spec", S(Spec)),
		M("agreement_id", S(c.AgreementID)),
		M("version_id", S(c.VersionID)),
		M("participant", S(c.Participant)),
		M("role", S(c.Role)),
		M("decision", S(DecisionAccept)),
		M("signed_at", S(c.SignedAt)),
	)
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
// signature key is the did:key of sk's public key.
func Sign(payload canonical.Value, sk ed25519.PrivateKey) canonical.Value {
	sig := ed25519.Sign(sk, SigningInput(TagConsent, payload))
	pub := sk.Public().(ed25519.PublicKey)
	return Envelope(payload, AlgEd25519, identity.EncodeDIDKey(pub), identity.EncodeB64URL(sig))
}

// Bundle returns a bundle (RFC-0004 §7) holding agreement and consents.
func Bundle(agreement canonical.Value, consents ...canonical.Value) canonical.Value {
	S, M := canonical.String, canonical.M
	return canonical.Object(
		M("type", S(TypeBundle)),
		M("spec", S(Spec)),
		M("agreement", agreement),
		M("consents", canonical.Array(consents...)),
	)
}
