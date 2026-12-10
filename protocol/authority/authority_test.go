// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package authority

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

func key(name string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("warded test vector key: " + name))
	return ed25519.NewKeyFromSeed(s[:])
}

func did(sk ed25519.PrivateKey) string { return identity.EncodeDIDKey(sk.Public().(ed25519.PublicKey)) }

func sample() Delegation {
	return Delegation{
		Issuer: did(key("alice")), Audience: did(key("agent-a")), Nonce: bytes.Repeat([]byte{7}, 16),
		Actions: []string{ActionConsent}, Roles: []string{"resource-owner"},
		NotBefore: "2026-12-08T00:00:00Z", NotAfter: "2027-01-08T00:00:00Z", Check: CheckStatus, MaxAge: 86400,
	}
}

func names(v canonical.Value) string {
	var out []string
	for _, m := range v.Members {
		out = append(out, m.Name)
	}
	return strings.Join(out, ",")
}

func TestDelegationValue(t *testing.T) {
	v := sample().Value()
	if got := names(v); got != "type,spec,issuer,audience,nonce,actions,roles,delegate,validity,revocation" {
		t.Fatalf("members %s", got)
	}
	if s, _ := v.Get("spec"); s.Str != agreement.Spec {
		t.Fatalf("spec %q", s.Str)
	}
	rev, _ := v.Get("revocation")
	if names(rev) != "check,max_age" {
		t.Fatalf("revocation %s", canonical.Encode(rev))
	}
	d := sample()
	d.Agreements, d.Counterparties, d.CommitmentsNone, d.Parent = []string{"sha256:x"}, []string{"k"}, true, "sha256:p"
	d.Check, d.MaxAge = CheckNone, 99
	v = d.Value()
	if got := names(v); got != "type,spec,issuer,audience,nonce,actions,roles,agreements,counterparties,commitments,delegate,parent,validity,revocation" {
		t.Fatalf("members %s", got)
	}
	rev, _ = v.Get("revocation")
	if string(canonical.Encode(rev)) != `{"check":"none"}` {
		t.Fatalf("revocation %s", canonical.Encode(rev))
	}
	d.Agreements = []string{}
	if a, ok := d.Value().Get("agreements"); !ok || len(a.Elems) != 0 {
		t.Fatal("an empty non-nil caveat must be written as [] (for negative vectors)")
	}
	// A consent delegation built without roles still writes roles ([]),
	// so that D1 rejects it.
	d = sample()
	d.Roles = nil
	if r, ok := d.Value().Get("roles"); !ok || len(r.Elems) != 0 {
		t.Fatal("a consent delegation without roles must write roles []")
	}
}

func TestResourceDelegationValue(t *testing.T) {
	d := sample()
	d.Actions, d.Roles = []string{"msg.read", "msg.send"}, nil
	d.Servers, d.Resources = []string{"did:key:server"}, []string{"wa:1@s.whatsapp.net", "wa:2@lid"}
	if !d.IsResource() || d.IsOpenRoot() {
		t.Fatal("a delegation with servers is a resource delegation, never an open root")
	}
	v := d.Value()
	if got := names(v); got != "type,spec,issuer,audience,nonce,actions,servers,resources,delegate,validity,revocation" {
		t.Fatalf("members %s", got)
	}
	if r, _ := v.Get("resources"); len(r.Elems) != 2 || r.Elems[0].Str != "wa:1@s.whatsapp.net" || r.Elems[1].Str != "wa:2@lid" {
		t.Fatalf("resources %s", canonical.Encode(r))
	}
	// Every optional member, in the order of RFC-0003 §4.1; roles only
	// when given (a negative vector: a resource delegation with roles).
	d.Roles, d.Agreements, d.Counterparties, d.Parent = []string{"r"}, []string{"sha256:x"}, []string{"k"}, "sha256:p"
	if got := names(d.Value()); got != "type,spec,issuer,audience,nonce,actions,roles,servers,resources,agreements,counterparties,delegate,parent,validity,revocation" {
		t.Fatalf("members %s", got)
	}
	// servers without resources, and resources without servers, are
	// written as given (negative vectors).
	d = sample()
	d.Roles, d.Servers = nil, []string{"did:key:server"}
	if got := names(d.Value()); got != "type,spec,issuer,audience,nonce,actions,servers,delegate,validity,revocation" {
		t.Fatalf("members %s", got)
	}
}

func TestIDsAndTags(t *testing.T) {
	p := sample().Value()
	sum := sha256.Sum256(append([]byte("warded/v1/delegation-id\x00"), canonical.Encode(p)...))
	if DelegationID(p) != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatal("delegation_id")
	}
	s := Status{Issuer: did(key("alice")), IssuedAt: "2026-12-08T09:00:00Z"}.Value()
	if string(canonical.Encode(s)) != `{"active":[],"issued_at":"2026-12-08T09:00:00Z","issuer":"`+did(key("alice"))+`","revoked":[],"spec":"warded/0.7","type":"warded.revocation-status"}` {
		t.Fatalf("status %s", canonical.Encode(s))
	}
	sum = sha256.Sum256(append([]byte("warded/v1/revocation-status-id\x00"), canonical.Encode(s)...))
	if StatusID(s) != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatal("status_id")
	}
	// Hash and signature tags are disjoint (RFC-0006 §5, §6.2).
	tags := map[string]bool{}
	for _, tag := range []string{TagDelegationID, TagRevocationStatusID, TagDelegation, TagRevocationStatus,
		agreement.TagAgreementVersion, agreement.TagConsent} {
		if tags[tag] {
			t.Fatalf("tag %s registered twice", tag)
		}
		tags[tag] = true
	}
}

func TestSign(t *testing.T) {
	sk := key("alice")
	for _, tc := range []struct {
		tag  string
		sign func(canonical.Value, ed25519.PrivateKey) canonical.Value
		p    canonical.Value
	}{
		{TagDelegation, SignDelegation, sample().Value()},
		{TagRevocationStatus, SignStatus, Status{Issuer: did(sk), IssuedAt: "2026-12-08T09:00:00Z"}.Value()},
	} {
		env := tc.sign(tc.p, sk)
		sig, _ := env.Get("signature")
		k, _ := sig.Get("key")
		val, _ := sig.Get("value")
		raw, _ := identity.DecodeB64URL(val.Str)
		if k.Str != did(sk) || !ed25519.Verify(sk.Public().(ed25519.PublicKey), agreement.SigningInput(tc.tag, tc.p), raw) {
			t.Fatalf("%s: signature does not verify under its tag", tc.tag)
		}
		if ed25519.Verify(sk.Public().(ed25519.PublicKey), agreement.SigningInput(agreement.TagConsent, tc.p), raw) {
			t.Fatalf("%s: signature verifies under the consent tag", tc.tag)
		}
	}
}

func TestIsOpenRoot(t *testing.T) {
	d := sample()
	if !d.IsOpenRoot() {
		t.Fatal("root without caveats is open")
	}
	d.Counterparties = []string{"k"}
	if d.IsOpenRoot() {
		t.Fatal("root with counterparties is not open")
	}
	d.Counterparties, d.Agreements = nil, []string{"sha256:x"}
	if d.IsOpenRoot() {
		t.Fatal("root with agreements is not open")
	}
	d.Agreements, d.Parent = nil, "sha256:p"
	if d.IsOpenRoot() {
		t.Fatal("a non-root link is never an open root")
	}
}
