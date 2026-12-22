// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package agreement

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

func key(name string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("warded test vector key: " + name))
	return ed25519.NewKeyFromSeed(s[:])
}

func did(sk ed25519.PrivateKey) string {
	return identity.EncodeDIDKey(sk.Public().(ed25519.PublicKey))
}

func sample() Agreement {
	return Agreement{
		Version: 1, Nonce: bytes.Repeat([]byte{1}, 16), CreatedAt: "2026-12-08T10:00:00Z", Title: "T",
		Participants: []Participant{{Actor: did(key("alice")), Role: "a"}, {Actor: did(key("bob")), Role: "b"}},
		ConsentRule:  RuleUnanimous,
	}
}

func TestAgreementValueOmitsOptionalMembers(t *testing.T) {
	v := sample().Value()
	var names []string
	for _, m := range v.Members {
		names = append(names, m.Name)
	}
	want := "type,spec,version,nonce,created_at,title,participants,commitments,consent"
	if strings.Join(names, ",") != want {
		t.Fatalf("members %v", names)
	}
	c, _ := v.Get("commitments")
	if c.Kind != canonical.KindArray || len(c.Elems) != 0 {
		t.Fatal("commitments must be an empty array")
	}
	n, _ := v.Get("nonce")
	if n.Str != "AQEBAQEBAQEBAQEBAQEBAQ" {
		t.Fatalf("nonce %s", n.Str)
	}
}

func TestAgreementValueOptionalMembers(t *testing.T) {
	a := sample()
	a.Intent = "i"
	a.Validity = &Validity{NotAfter: "2027-01-01T00:00:00Z"}
	a.Origin = []string{"sha256:" + strings.Repeat("0", 64)}
	a.Commitments = []Commitment{{ID: "c1", By: a.Participants[1].Actor, Text: "x"}}
	v := a.Value()
	for _, name := range []string{"intent", "validity", "origin"} {
		if _, ok := v.Get(name); !ok {
			t.Fatalf("missing %s", name)
		}
	}
	val, _ := v.Get("validity")
	if _, ok := val.Get("not_before"); ok {
		t.Fatal("empty not_before must be omitted")
	}
}

func TestVersionID(t *testing.T) {
	v := sample().Value()
	sum := sha256.Sum256(append([]byte("warded/v1/agreement-version\x00"), canonical.Encode(v)...))
	want := "sha256:" + hex.EncodeToString(sum[:])
	if VersionID(v) != want || AgreementID(v) != want {
		t.Fatalf("VersionID = %s, want %s", VersionID(v), want)
	}
	other := sample()
	other.Nonce = bytes.Repeat([]byte{2}, 16)
	if VersionID(other.Value()) == want {
		t.Fatal("different nonce, same identifier")
	}
}

func TestSignConsent(t *testing.T) {
	agr := sample().Value()
	sk := key("bob")
	c := NewConsent(agr, did(sk), "b", "2026-12-08T10:05:00Z")
	if c.AgreementID != VersionID(agr) || c.VersionID != c.AgreementID {
		t.Fatal("consent identifiers")
	}
	env := Sign(c.Value(), sk)
	sig, _ := env.Get("signature")
	alg, _ := sig.Get("alg")
	k, _ := sig.Get("key")
	val, _ := sig.Get("value")
	if alg.Str != AlgEd25519 || k.Str != did(sk) || len(val.Str) != 86 {
		t.Fatalf("envelope %s", canonical.Encode(env))
	}
	raw, ok := identity.DecodeB64URL(val.Str)
	if !ok {
		t.Fatal("signature value is not b64url")
	}
	msg := SigningInput(TagConsent, c.Value())
	if !bytes.HasPrefix(msg, []byte("warded/v1/consent\x00{")) {
		t.Fatalf("signing input %q", msg)
	}
	if !ed25519.Verify(sk.Public().(ed25519.PublicKey), msg, raw) {
		t.Fatal("signature does not verify")
	}
	// Deterministic.
	if !bytes.Equal(canonical.Encode(Sign(c.Value(), sk)), canonical.Encode(env)) {
		t.Fatal("signing is not deterministic")
	}
	b := Bundle(agr, env)
	if string(canonical.Encode(b))[:len(`{"agreement":`)] != `{"agreement":` {
		t.Fatal("bundle encoding")
	}
}

type shortReader struct{}

func (shortReader) Read(p []byte) (int, error) { return 0, bytes.ErrTooLarge }

func TestNewNonce(t *testing.T) {
	n, err := NewNonce(bytes.NewReader(bytes.Repeat([]byte{9}, 32)))
	if err != nil || len(n) != 16 {
		t.Fatalf("NewNonce: %x %v", n, err)
	}
	if _, err := NewNonce(shortReader{}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestConsentAuthorityAndBundleWith(t *testing.T) {
	agr := sample().Value()
	c := NewConsent(agr, did(key("alice")), "a", "2026-12-08T10:05:00Z")
	if _, ok := c.Value().Get("authority"); ok {
		t.Fatal("self-signed consent must not carry authority")
	}
	c.Authority = "sha256:" + strings.Repeat("a", 64)
	v := c.Value()
	if a, ok := v.Get("authority"); !ok || a.Str != c.Authority || v.Members[len(v.Members)-1].Name != "authority" {
		t.Fatalf("authority member: %s", canonical.Encode(v))
	}
	if s, _ := v.Get("spec"); s.Str != "warded/0.8" {
		t.Fatalf("spec %q", s.Str)
	}
	b := BundleWith(agr, nil, nil, nil)
	for _, m := range []string{"delegations", "revocations", "consents"} {
		x, ok := b.Get(m)
		if !ok || x.Kind != canonical.KindArray || len(x.Elems) != 0 {
			t.Fatalf("%s: %s", m, canonical.Encode(b))
		}
	}
	if _, ok := Bundle(agr).Get("delegations"); ok {
		t.Fatal("Bundle must omit delegations")
	}
}

func memberNames(v canonical.Value) string {
	var names []string
	for _, m := range v.Members {
		names = append(names, m.Name)
	}
	return strings.Join(names, ",")
}

func TestAmendmentMembersAndOrder(t *testing.T) {
	h := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	a := sample()
	a.Version = 2
	a.Base = h("1")
	a.Intent = "i"
	a.Validity = &Validity{NotBefore: "2026-12-08T00:00:00Z"}
	a.Origin = []string{h("2")}
	a.DependsOn = []Dependency{{Agreement: h("3")}, {Agreement: h("4"), Version: h("5")}}
	a.Resolves = &Resolution{Versions: []string{h("6"), h("7")}, Outcome: OutcomeException}
	v := a.Value()
	want := "type,spec,version,base,nonce,created_at,title,intent,participants,commitments,consent,validity,origin,depends_on,resolves"
	if got := memberNames(v); got != want {
		t.Fatalf("members %s", got)
	}
	d, _ := v.Get("depends_on")
	if got := string(canonical.Encode(d)); got != `[{"agreement":"`+h("3")+`"},{"agreement":"`+h("4")+`","version":"`+h("5")+`"}]` {
		t.Fatalf("depends_on %s", got)
	}
	r, _ := v.Get("resolves")
	if memberNames(r) != "versions,outcome" {
		t.Fatalf("resolves %s", canonical.Encode(r))
	}
	a.Resolves.Instruments = []string{h("8")}
	r, _ = a.Value().Get("resolves")
	if memberNames(r) != "versions,outcome,instruments" {
		t.Fatalf("resolves %s", canonical.Encode(r))
	}
	if len(Outcomes) != 5 || MaxVersion != 32 || MaxLineage != 31 {
		t.Fatal("constants")
	}
}

func TestVersionConsentAndLineage(t *testing.T) {
	v1 := sample().Value()
	a2 := sample()
	a2.Version, a2.Base = 2, VersionID(v1)
	v2 := a2.Value()
	a3 := sample()
	a3.Version, a3.Base = 3, VersionID(v2)
	v3 := a3.Value()
	lineage := []canonical.Value{v1, v2}
	if AgreementIDOf(v3, lineage) != VersionID(v1) || AgreementIDOf(v1, nil) != VersionID(v1) {
		t.Fatal("AgreementIDOf")
	}
	if ids := LineageIDs(lineage); len(ids) != 2 || ids[0] != VersionID(v1) || ids[1] != VersionID(v2) {
		t.Fatalf("LineageIDs %v", ids)
	}
	c := NewVersionConsent(v3, lineage, did(key("alice")), "a", "2026-12-08T10:05:00Z")
	if c.AgreementID != VersionID(v1) || c.VersionID != VersionID(v3) {
		t.Fatalf("consent ids %+v", c)
	}
	if c1 := NewVersionConsent(v1, nil, did(key("alice")), "a", "2026-12-08T10:05:00Z"); c1 != NewConsent(v1, did(key("alice")), "a", "2026-12-08T10:05:00Z") {
		t.Fatal("a version 1 consent must equal NewConsent")
	}
	b := WithLineage(BundleWith(v3, nil, nil, nil), lineage)
	if got := memberNames(b); got != "type,spec,agreement,lineage,consents,delegations,revocations" {
		t.Fatalf("bundle members %s", got)
	}
	l, _ := b.Get("lineage")
	if len(l.Elems) != 2 || VersionID(l.Elems[0]) != VersionID(v1) {
		t.Fatal("lineage elements")
	}
	// Replacing the lineage keeps one member; nil writes [].
	b = WithLineage(b, nil)
	if got := memberNames(b); got != "type,spec,agreement,lineage,consents,delegations,revocations" {
		t.Fatalf("bundle members %s", got)
	}
	if l, _ := b.Get("lineage"); l.Kind != canonical.KindArray || len(l.Elems) != 0 {
		t.Fatal("nil lineage must be []")
	}
	// Without an agreement member, lineage is appended.
	if got := memberNames(WithLineage(canonical.Object(), nil)); got != "lineage" {
		t.Fatalf("members %s", got)
	}
}

// TestContinuity checks the continuity set of RFC-0004 §4.1: warded/0.7
// then Spec, ranks by index, exact string membership, and a copy that
// callers cannot use to change the set.
func TestContinuity(t *testing.T) {
	set := Continuity()
	if len(set) != 2 || set[0] != "warded/0.7" || set[1] != Spec || Spec != "warded/0.8" {
		t.Fatalf("continuity set %v", set)
	}
	for s, want := range map[string]int{
		"warded/0.7": 0, Spec: 1,
		"warded/0.70": -1, "warded/0.07": -1, "Warded/0.7": -1, "warded/0.7 ": -1, " warded/0.7": -1,
		"warded/0.6": -1, "warded/0.9": -1, "warded/1.0": -1, "": -1,
	} {
		if got := ContinuityRank(s); got != want {
			t.Errorf("ContinuityRank(%q) = %d, want %d", s, got, want)
		}
	}
	set[0] = "warded/0.6"
	if ContinuityRank("warded/0.6") != -1 || Continuity()[0] != "warded/0.7" {
		t.Fatal("Continuity returned the set itself")
	}
}
