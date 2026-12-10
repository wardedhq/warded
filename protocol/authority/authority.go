// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Package authority builds the warded/0.7 objects of RFC-0003: delegations
// of both kinds (consent delegations, and resource delegations with the
// members servers and resources, RFC-0003 §7.8), which are signed,
// attenuating links of authority, and revocation statuses, and computes
// their identifiers and signatures.
//
// It is the producer side. It does not validate what it builds; the
// verifier package decides whether a delegated consent counts.
package authority

import (
	"crypto/ed25519"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// Protocol constants (RFC-0003 §4–§7, RFC-0006 §5, §6.2).
const (
	TypeDelegation       = "warded.delegation"
	TypeRevocationStatus = "warded.revocation-status"
	ActionConsent        = "agreement.consent" // the only action of a consent delegation with a meaning in warded/0.7
	ActionNamespace      = "agreement"         // the first segment of the actions reserved for consent authority (RFC-0003 §7.1)
	CommitmentsNone      = "none"
	CheckStatus          = "status"
	CheckNone            = "none"
	MinMaxAge            = 60
	MaxMaxAge            = 31536000
	MaxDelegate          = 7
	MaxChain             = 8
	MaxNoneWindow        = 86400 // seconds, check=none window cap (D3)
	MaxActions           = 16
	MaxRoles             = 16
	MaxServers           = 8  // servers of a resource delegation (RFC-0003 §4.1)
	MaxResources         = 64 // resources of a resource delegation (RFC-0003 §4.1)
	MaxAgreements        = 16
	MaxCounterparties    = 16
	MaxResourceScheme    = 16  // bytes of a resource identifier's scheme (RFC-0007 §4.1)
	MaxResourceValue     = 256 // bytes of a resource identifier's value (RFC-0007 §4.1)

	TagDelegationID       = "warded/v1/delegation-id"        // hash, RFC-0006 §5
	TagRevocationStatusID = "warded/v1/revocation-status-id" // hash, RFC-0006 §5
	TagDelegation         = "warded/v1/delegation"           // signature, RFC-0006 §6.2
	TagRevocationStatus   = "warded/v1/revocation-status"    // signature, RFC-0006 §6.2
)

// Delegation is a delegation payload (RFC-0003 §4.1). Optional caveats are
// omitted when nil (Agreements, Counterparties, Servers, Resources) or
// false (CommitmentsNone); Parent is omitted when "" (a root). Check is
// CheckStatus (MaxAge is then written) or CheckNone (MaxAge is ignored).
//
// The kind of a delegation is given by Servers (RFC-0003 §4.1, kind
// rule): with Servers it is a resource delegation, which also carries
// Resources, never Roles or CommitmentsNone, no action of the agreement
// namespace, and Agreements if and only if Counterparties, then with
// exactly one counterparty; without Servers it is a consent delegation,
// which carries Roles. Value writes roles when Roles is not nil, and on
// a consent delegation always (nil Roles then gives []), so that a
// consent delegation built without roles is still rejected by D1.
//
// A consent root (Parent "") MUST carry Agreements or Counterparties, or
// both (RFC-0003 §4.1, warded/0.3); a verifier rejects an open consent
// root with E_SCHEMA at D1. A resource root is bounded by its Servers and
// Resources. Like the rest of this package, Value does not enforce these
// rules (negative test vectors need to break them); use IsOpenRoot and
// IsResource to check.
//
// Agreements lists exact agreement version_ids: since warded/0.5 the caveat
// is matched against the version consented to, and a delegated consent to
// an amendment or a resolution agreement needs it on the root (RFC-0003
// §7.3).
type Delegation struct {
	Issuer          string
	Audience        string
	Nonce           []byte
	Actions         []string
	Roles           []string
	Servers         []string // resource delegation: the resource servers (RFC-0003 §7.8)
	Resources       []string // resource delegation: the resource identifiers (RFC-0007 §4.1)
	Agreements      []string
	Counterparties  []string
	CommitmentsNone bool
	Delegate        int64
	Parent          string
	NotBefore       string
	NotAfter        string
	Check           string
	MaxAge          int64
}

func strArray(list []string) canonical.Value {
	out := make([]canonical.Value, len(list))
	for i, s := range list {
		out[i] = canonical.String(s)
	}
	return canonical.Array(out...)
}

// IsResource reports whether d is a resource delegation: one with
// Servers (RFC-0003 §4.1, kind rule).
func (d Delegation) IsResource() bool { return d.Servers != nil }

// IsOpenRoot reports whether d is a consent root with neither Agreements
// nor Counterparties, which warded/0.3 forbids (RFC-0003 §4.1). A
// resource root is bounded by its servers and resources.
func (d Delegation) IsOpenRoot() bool {
	return !d.IsResource() && d.Parent == "" && d.Agreements == nil && d.Counterparties == nil
}

// Value returns the delegation payload, members in the order of RFC-0003
// §4.1.
func (d Delegation) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	v := canonical.Object(
		M("type", S(TypeDelegation)),
		M("spec", S(agreement.Spec)),
		M("issuer", S(d.Issuer)),
		M("audience", S(d.Audience)),
		M("nonce", S(identity.EncodeB64URL(d.Nonce))),
		M("actions", strArray(d.Actions)),
	)
	if d.Roles != nil || !d.IsResource() {
		v.Set("roles", strArray(d.Roles))
	}
	if d.Servers != nil {
		v.Set("servers", strArray(d.Servers))
	}
	if d.Resources != nil {
		v.Set("resources", strArray(d.Resources))
	}
	if d.Agreements != nil {
		v.Set("agreements", strArray(d.Agreements))
	}
	if d.Counterparties != nil {
		v.Set("counterparties", strArray(d.Counterparties))
	}
	if d.CommitmentsNone {
		v.Set("commitments", S(CommitmentsNone))
	}
	v.Set("delegate", canonical.Int(d.Delegate))
	if d.Parent != "" {
		v.Set("parent", S(d.Parent))
	}
	v.Set("validity", canonical.Object(M("not_before", S(d.NotBefore)), M("not_after", S(d.NotAfter))))
	rev := canonical.Object(M("check", S(d.Check)))
	if d.Check == CheckStatus {
		rev.Set("max_age", canonical.Int(d.MaxAge))
	}
	v.Set("revocation", rev)
	return v
}

// Status is a revocation status payload (RFC-0003 §5.1). Nil lists are
// written as [].
type Status struct {
	Issuer   string
	IssuedAt string
	Active   []string
	Revoked  []string
}

// Value returns the status payload, members in the order of RFC-0003
// §5.1.
func (s Status) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	return canonical.Object(
		M("type", S(TypeRevocationStatus)),
		M("spec", S(agreement.Spec)),
		M("issuer", S(s.Issuer)),
		M("issued_at", S(s.IssuedAt)),
		M("active", strArray(s.Active)),
		M("revoked", strArray(s.Revoked)),
	)
}

// DelegationID returns hashref("warded/v1/delegation-id", payload)
// (RFC-0003 §6) of a delegation payload value.
func DelegationID(payload canonical.Value) string {
	return canonical.HashRef(TagDelegationID, payload)
}

// StatusID returns hashref("warded/v1/revocation-status-id", payload)
// (RFC-0003 §6) of a status payload value.
func StatusID(payload canonical.Value) string {
	return canonical.HashRef(TagRevocationStatusID, payload)
}

// SignDelegation signs a delegation payload with the issuer's key sk over
// M("warded/v1/delegation", payload) and returns the signed envelope
// (RFC-0003 §4.2).
func SignDelegation(payload canonical.Value, sk ed25519.PrivateKey) canonical.Value {
	return agreement.SignTagged(TagDelegation, payload, sk)
}

// SignStatus signs a status payload with the issuer's key sk over
// M("warded/v1/revocation-status", payload) and returns the signed
// envelope (RFC-0003 §5.2).
func SignStatus(payload canonical.Value, sk ed25519.PrivateKey) canonical.Value {
	return agreement.SignTagged(TagRevocationStatus, payload, sk)
}
