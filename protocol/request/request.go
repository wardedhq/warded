// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Package request builds the warded/0.8 objects of RFC-0007: requests (one
// operation asked by one agent of one resource server, under one leaf
// resource delegation, signed by the agent) and request bundles (a
// request with the arguments object, delegations, revocation statuses,
// key events and bound agreement bundle that support it), and computes
// the request identifier, the arguments digest and the request signature.
//
// It is the producer side. It does not validate what it builds; the
// verifier package (VerifyRequest) decides whether a request bundle is
// VALID. Resource delegations themselves are built by the authority
// package.
package request

import (
	"crypto/ed25519"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
)

// Protocol constants (RFC-0007 §4–§6, RFC-0006 §5, §6.2).
const (
	TypeRequest = "warded.request"
	TypeBundle  = "warded.request-bundle"

	TagRequestID   = "warded/v1/request-id"   // hash, RFC-0006 §5
	TagRequestArgs = "warded/v1/request-args" // hash, RFC-0006 §5
	TagRequest     = "warded/v1/request"      // signature, RFC-0006 §6.2

	// MaxLifetime is the greatest lifetime of a request, in seconds:
	// 1 <= secs(expires_at) - secs(issued_at) <= MaxLifetime (Q1).
	MaxLifetime = 300
	// Allowance is the clock allowance on issued_at, in seconds: a
	// request is within its lifetime at at while
	// secs(issued_at) - Allowance <= secs(at) < secs(expires_at) (QT).
	Allowance = 60

	MaxDelegations = 8  // delegations of a request bundle: one chain of at most 8 links
	MaxRevocations = 32 // revocations of a request bundle
	MaxKeyEvents   = keylog.MaxEvents
)

// Request is a request payload (RFC-0007 §4.1). Resource, Args and
// Agreement are optional and omitted when "".
type Request struct {
	Issuer    string // the agent: a did:key, the audience of the leaf
	Server    string // the resource server asked to act (either form)
	Action    string
	Resource  string // the one resource concerned; "" for the leaf's set
	Args      string // ArgsDigest of the arguments object
	Authority string // the delegation_id of the leaf of the chain
	Agreement string // the version_id of the bound agreement
	Nonce     []byte // 16 to 64 random bytes, fresh for each request
	IssuedAt  string
	ExpiresAt string
}

// Value returns the request payload, members in the order of RFC-0007
// §4.1.
func (q Request) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	v := canonical.Object(
		M("type", S(TypeRequest)),
		M("spec", S(agreement.Spec)),
		M("issuer", S(q.Issuer)),
		M("server", S(q.Server)),
		M("action", S(q.Action)),
	)
	if q.Resource != "" {
		v.Set("resource", S(q.Resource))
	}
	if q.Args != "" {
		v.Set("args", S(q.Args))
	}
	v.Set("authority", S(q.Authority))
	if q.Agreement != "" {
		v.Set("agreement", S(q.Agreement))
	}
	v.Set("nonce", S(identity.EncodeB64URL(q.Nonce)))
	v.Set("issued_at", S(q.IssuedAt))
	v.Set("expires_at", S(q.ExpiresAt))
	return v
}

// RequestID returns hashref("warded/v1/request-id", payload) (RFC-0007
// §6) of a request payload value. The signature is not part of it: two
// envelopes with the same payload are the same request.
func RequestID(payload canonical.Value) string {
	return canonical.HashRef(TagRequestID, payload)
}

// ArgsDigest returns hashref("warded/v1/request-args", args) (RFC-0007
// §6), the digest of an arguments object. The arguments object is data,
// not a protocol object (RFC-0007 §3): any JSON object that
// warded-json-v1 accepts, null values included, is canonicalized and
// hashed.
func ArgsDigest(args canonical.Value) string {
	return canonical.HashRef(TagRequestArgs, args)
}

// SignRequest signs a request payload with the agent's key sk over
// M("warded/v1/request", payload) and returns the signed envelope
// (RFC-0007 §4.2).
func SignRequest(payload canonical.Value, sk ed25519.PrivateKey) canonical.Value {
	return agreement.SignTagged(TagRequest, payload, sk)
}

// Bundle is a request bundle (RFC-0007 §5.1). Delegations is always
// written (nil gives []); Revocations and KeyEvents are omitted when nil
// (absent is equivalent to []); Args and Agreement are omitted when nil.
type Bundle struct {
	Request     canonical.Value   // the signed request envelope
	Args        *canonical.Value  // the disclosed arguments object
	Delegations []canonical.Value // signed delegation envelopes: the chain
	Revocations []canonical.Value // signed revocation status envelopes
	KeyEvents   []canonical.Value // signed key event envelopes
	// WitnessCheckpoints are signed witness checkpoint envelopes
	// (RFC-0002 §5.11); nil omits the member.
	WitnessCheckpoints []canonical.Value
	Agreement          *canonical.Value // the RFC-0004 bundle of the bound agreement
}

// Value returns the request bundle, members in the order of RFC-0007
// §5.1.
func (b Bundle) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	v := canonical.Object(
		M("type", S(TypeBundle)),
		M("spec", S(agreement.Spec)),
		M("request", b.Request),
	)
	if b.Args != nil {
		v.Set("args", *b.Args)
	}
	v.Set("delegations", canonical.Array(b.Delegations...))
	if b.Revocations != nil {
		v.Set("revocations", canonical.Array(b.Revocations...))
	}
	if b.KeyEvents != nil {
		v.Set("key_events", canonical.Array(b.KeyEvents...))
	}
	if b.WitnessCheckpoints != nil {
		v.Set("witness_checkpoints", canonical.Array(b.WitnessCheckpoints...))
	}
	if b.Agreement != nil {
		v.Set("agreement", *b.Agreement)
	}
	return v
}
