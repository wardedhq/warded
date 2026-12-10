// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Package negotiation builds the warded/0.7 objects of RFC-0005: the
// negotiation genesis, signed negotiation events (including conflict
// declarations) and negotiation bundles, and computes negotiation_id and
// event_id.
//
// It is the producer side. It does not validate what it builds; the
// verifier package (VerifyNegotiation) decides what a negotiation bundle
// establishes. Like the agreement and authority packages, the builders do
// not enforce the schema, so that negative test vectors can be built; the
// one exception is Event.Value, which writes prev in the only order the
// schema allows (sorted, unique), as every honest client must, and likewise
// the versions of a declare-conflict.
package negotiation

import (
	"crypto/ed25519"
	"sort"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// Protocol constants (RFC-0005, RFC-0006 §5 and §6.2).
const (
	TypeNegotiation = "warded.negotiation"
	TypeEvent       = "warded.negotiation-event"
	TypeBundle      = "warded.negotiation-bundle"

	PolicyMemberInvite = "member-invite" // the only admission policy of warded/0.7

	KindJoin            = "join"
	KindPropose         = "propose"
	KindInvite          = "invite"
	KindReject          = "reject"
	KindWithdraw        = "withdraw"
	KindDeclareConflict = "declare-conflict"

	// KindResolve is reserved and unused (RFC-0005 §6.5): under warded/0.7
	// it is an unknown kind (E_SCHEMA at V1).
	KindResolve = "resolve"

	MaxFounders = 32
	MaxOrigin   = 16
	MaxEvents   = 256
	MaxPrev     = 16
	MaxEmbedded = 16
	MinVersions = 2 // declare-conflict versions: 2–16 version_ids
	MaxVersions = 16
	MaxReason   = 1024 // bytes

	TagNegotiationID = "warded/v1/negotiation-id"       // hash, RFC-0006 §5
	TagEventID       = "warded/v1/negotiation-event-id" // hash, RFC-0006 §5
	TagEvent         = "warded/v1/negotiation-event"    // signature, RFC-0006 §6.2
)

// Kinds lists the six event kinds of warded/0.7 (RFC-0005 §6.1).
var Kinds = []string{KindJoin, KindPropose, KindInvite, KindReject, KindWithdraw, KindDeclareConflict}

// Genesis is the negotiation genesis (RFC-0005 §5.1). Optional members are
// omitted when empty (Intent "", Origin nil). Policy "" is written as
// PolicyMemberInvite.
type Genesis struct {
	Nonce     []byte
	CreatedAt string
	Title     string
	Intent    string
	Founders  []string // did:key or did:warded
	Policy    string
	Origin    []string // agreement_ids or version_ids, provenance only
}

func strArray(list []string) canonical.Value {
	out := make([]canonical.Value, len(list))
	for i, s := range list {
		out[i] = canonical.String(s)
	}
	return canonical.Array(out...)
}

// Value returns the genesis object, members in the order of RFC-0005
// §5.1.
func (g Genesis) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	policy := g.Policy
	if policy == "" {
		policy = PolicyMemberInvite
	}
	v := canonical.Object(
		M("type", S(TypeNegotiation)),
		M("spec", S(agreement.Spec)),
		M("nonce", S(identity.EncodeB64URL(g.Nonce))),
		M("created_at", S(g.CreatedAt)),
		M("title", S(g.Title)),
	)
	if g.Intent != "" {
		v.Set("intent", S(g.Intent))
	}
	v.Set("founders", strArray(g.Founders))
	v.Set("admission", canonical.Object(M("policy", S(policy))))
	if g.Origin != nil {
		v.Set("origin", strArray(g.Origin))
	}
	return v
}

// NegotiationID returns hashref("warded/v1/negotiation-id", genesis)
// (RFC-0005 §5.2).
func NegotiationID(genesis canonical.Value) string {
	return canonical.HashRef(TagNegotiationID, genesis)
}

// Event is a negotiation event payload (RFC-0005 §6.1–§6.2). The members
// that Kind does not list must be "" or nil (they are written whenever they
// are not empty, so that negative vectors can mix kinds). Prev and Versions
// are written sorted and without duplicates.
type Event struct {
	NegotiationID string
	Actor         string // did:key (also the signer) or did:warded
	Kind          string
	Prev          []string // event_ids of the causal parents
	SignedAt      string

	Invite    string   // join: the invite event (absent for a founder)
	Agreement string   // propose: the version_id of the proposed agreement
	Counters  string   // propose: the proposal this one answers (optional)
	Invitee   string   // invite: the invitee (did:key or did:warded)
	Proposal  string   // invite, reject, withdraw: the proposal event
	Versions  []string // declare-conflict: the version_ids in conflict
	Reason    string   // reject, declare-conflict: optional, uninterpreted
}

// SortedIDs returns ids sorted in ascending byte order without duplicates,
// the order RFC-0005 §4 calls "sorted".
func SortedIDs(ids []string) []string {
	out := append([]string{}, ids...)
	sort.Strings(out)
	n := 0
	for i, s := range out {
		if i == 0 || s != out[n-1] {
			out[n] = s
			n++
		}
	}
	return out[:n]
}

// Value returns the event payload, the common members in the order of
// RFC-0005 §6.1 followed by the members of its kind (§6.2). Versions is
// written when it is not nil.
func (e Event) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	v := canonical.Object(
		M("type", S(TypeEvent)),
		M("spec", S(agreement.Spec)),
		M("negotiation_id", S(e.NegotiationID)),
		M("actor", S(e.Actor)),
		M("kind", S(e.Kind)),
		M("prev", strArray(SortedIDs(e.Prev))),
		M("signed_at", S(e.SignedAt)),
	)
	for _, m := range []struct{ name, value string }{
		{"invite", e.Invite}, {"agreement", e.Agreement}, {"counters", e.Counters},
		{"invitee", e.Invitee}, {"proposal", e.Proposal},
	} {
		if m.value != "" {
			v.Set(m.name, S(m.value))
		}
	}
	if e.Versions != nil {
		v.Set("versions", strArray(SortedIDs(e.Versions)))
	}
	if e.Reason != "" {
		v.Set("reason", S(e.Reason))
	}
	return v
}

// EventID returns hashref("warded/v1/negotiation-event-id", payload)
// (RFC-0005 §6.4). It covers the payload, not the signature.
func EventID(payload canonical.Value) string {
	return canonical.HashRef(TagEventID, payload)
}

// Sign signs an event payload with the actor's key sk over
// M("warded/v1/negotiation-event", payload) and returns the signed
// envelope (RFC-0005 §6.3). signature.key is the did:key of sk, which must
// be the payload's actor when it is a did:key, or an op key of the actor's
// key events when it is a did:warded (RFC-0005 V5, V9).
func Sign(payload canonical.Value, sk ed25519.PrivateKey) canonical.Value {
	return agreement.SignTagged(TagEvent, payload, sk)
}

// Bundle returns a negotiation bundle (RFC-0005 §7.1) holding the genesis,
// the signed events and the embedded RFC-0004 bundles. agreements nil
// omits the optional member (equivalent to []); an empty non-nil slice
// writes [].
func Bundle(genesis canonical.Value, events, agreements []canonical.Value) canonical.Value {
	S, M := canonical.String, canonical.M
	v := canonical.Object(
		M("type", S(TypeBundle)),
		M("spec", S(agreement.Spec)),
		M("negotiation", genesis),
		M("events", canonical.Array(events...)),
	)
	if agreements != nil {
		v.Set("agreements", canonical.Array(agreements...))
	}
	return v
}
