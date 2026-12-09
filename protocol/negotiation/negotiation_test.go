// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package negotiation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

func names(v canonical.Value) []string {
	out := make([]string, len(v.Members))
	for i, m := range v.Members {
		out[i] = m.Name
	}
	return out
}

func key(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(append(make([]byte, 31), b))
}

func did(sk ed25519.PrivateKey) string {
	return identity.EncodeDIDKey(sk.Public().(ed25519.PublicKey))
}

func ref(c byte) string { return "sha256:" + strings.Repeat(string(c), 64) }

func TestGenesisValue(t *testing.T) {
	g := Genesis{Nonce: make([]byte, 16), CreatedAt: "2026-12-08T09:10:00Z", Title: "t", Founders: []string{did(key(1))}}
	v := g.Value()
	if got, want := names(v), []string{"type", "spec", "nonce", "created_at", "title", "founders", "admission"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("members %v, want %v", got, want)
	}
	if s, _ := v.Get("spec"); s.Str != "warded/0.5" {
		t.Fatalf("spec %q", s.Str)
	}
	if a, _ := v.Get("admission"); string(canonical.Encode(a)) != `{"policy":"member-invite"}` {
		t.Fatalf("admission %s", canonical.Encode(a))
	}
	g.Intent, g.Origin, g.Policy = "i", []string{ref('a')}, "other"
	v = g.Value()
	if got, want := names(v), []string{"type", "spec", "nonce", "created_at", "title", "intent", "founders", "admission", "origin"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("members %v, want %v", got, want)
	}
	if a, _ := v.Get("admission"); string(canonical.Encode(a)) != `{"policy":"other"}` {
		t.Fatalf("admission %s", canonical.Encode(a))
	}
	// An empty non-nil origin is written (negative vectors need it).
	g.Origin = []string{}
	if o, ok := g.Value().Get("origin"); !ok || len(o.Elems) != 0 {
		t.Fatal("empty origin not written")
	}
}

func TestSortedIDs(t *testing.T) {
	in := []string{ref('c'), ref('a'), ref('c'), ref('b'), ref('a')}
	got := SortedIDs(in)
	if want := []string{ref('a'), ref('b'), ref('c')}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if in[0] != ref('c') {
		t.Fatal("SortedIDs modified its input")
	}
	if got := SortedIDs(nil); len(got) != 0 {
		t.Fatalf("nil: %v", got)
	}
}

func TestEventValue(t *testing.T) {
	e := Event{
		NegotiationID: ref('0'), Actor: did(key(1)), Kind: KindPropose,
		Prev: []string{ref('2'), ref('1'), ref('2')}, SignedAt: "2026-12-08T09:11:00Z",
		Agreement: ref('3'), Counters: ref('4'),
	}
	v := e.Value()
	if got, want := names(v), []string{"type", "spec", "negotiation_id", "actor", "kind", "prev", "signed_at", "agreement", "counters"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("members %v, want %v", got, want)
	}
	prev, _ := v.Get("prev")
	if string(canonical.Encode(prev)) != `["`+ref('1')+`","`+ref('2')+`"]` {
		t.Fatalf("prev %s", canonical.Encode(prev))
	}
	// Empty prev is written as [] (a root event).
	e = Event{NegotiationID: ref('0'), Actor: did(key(1)), Kind: KindJoin, SignedAt: "2026-12-08T09:11:00Z"}
	if p, ok := e.Value().Get("prev"); !ok || p.Kind != canonical.KindArray || len(p.Elems) != 0 {
		t.Fatal("empty prev not written as []")
	}
	for _, c := range []struct {
		e    Event
		want []string
	}{
		{Event{Kind: KindJoin, Invite: ref('5')}, []string{"invite"}},
		{Event{Kind: KindInvite, Invitee: did(key(2)), Proposal: ref('5')}, []string{"invitee", "proposal"}},
		{Event{Kind: KindReject, Proposal: ref('5'), Reason: "no"}, []string{"proposal", "reason"}},
		{Event{Kind: KindWithdraw, Proposal: ref('5')}, []string{"proposal"}},
		{Event{Kind: KindDeclareConflict, Versions: []string{ref('7'), ref('6')}}, []string{"versions"}},
		{Event{Kind: KindDeclareConflict, Versions: []string{ref('6'), ref('7')}, Reason: "r"}, []string{"versions", "reason"}},
	} {
		got := names(c.e.Value())[7:]
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: kind members %v, want %v", c.e.Kind, got, c.want)
		}
	}
}

// TestIDs recomputes both identifiers from the RFC-0006 §5 formula
// SHA-256(UTF8(tag) || 0x00 || C(v)) without the canonical helpers.
func TestIDs(t *testing.T) {
	g := Genesis{Nonce: []byte("0123456789abcdef"), CreatedAt: "2026-12-08T09:10:00Z", Title: "t", Founders: []string{did(key(1))}}.Value()
	manual := func(tag string, v canonical.Value) string {
		d := sha256.Sum256(append(append([]byte(tag), 0), canonical.Encode(v)...))
		return "sha256:" + hex.EncodeToString(d[:])
	}
	nid := NegotiationID(g)
	if nid != manual("warded/v1/negotiation-id", g) {
		t.Fatal("negotiation_id")
	}
	ev := Event{NegotiationID: nid, Actor: did(key(1)), Kind: KindJoin, SignedAt: "2026-12-08T09:11:00Z"}.Value()
	eid := EventID(ev)
	if eid != manual("warded/v1/negotiation-event-id", ev) {
		t.Fatal("event_id")
	}
	if eid == manual("warded/v1/negotiation-id", ev) || nid == manual("warded/v1/negotiation-event-id", g) {
		t.Fatal("domain tags not separated")
	}
	// The event_id covers the payload only: two signers give one id.
	if EventID(Sign(ev, key(1)).Members[0].Value) != eid {
		t.Fatal("event_id depends on the envelope")
	}
}

func TestSign(t *testing.T) {
	sk := key(7)
	ev := Event{NegotiationID: ref('0'), Actor: did(sk), Kind: KindJoin, SignedAt: "2026-12-08T09:11:00Z"}.Value()
	env := Sign(ev, sk)
	if got := names(env); !reflect.DeepEqual(got, []string{"payload", "signature"}) {
		t.Fatalf("envelope %v", got)
	}
	sig, _ := env.Get("signature")
	k, _ := sig.Get("key")
	if k.Str != did(sk) {
		t.Fatal("signature.key is not the signer")
	}
	val, _ := sig.Get("value")
	raw, ok := identity.DecodeB64URL(val.Str)
	if !ok {
		t.Fatal("signature value is not base64url")
	}
	pub := sk.Public().(ed25519.PublicKey)
	if !ed25519.Verify(pub, agreement.SigningInput(TagEvent, ev), raw) {
		t.Fatal("signature does not verify under warded/v1/negotiation-event")
	}
	if ed25519.Verify(pub, agreement.SigningInput(agreement.TagConsent, ev), raw) {
		t.Fatal("signature verifies under the consent tag")
	}
}

func TestBundle(t *testing.T) {
	g := Genesis{Nonce: make([]byte, 16), CreatedAt: "2026-12-08T09:10:00Z", Title: "t", Founders: []string{did(key(1))}}.Value()
	b := Bundle(g, nil, nil)
	if got, want := names(b), []string{"type", "spec", "negotiation", "events"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("members %v, want %v", got, want)
	}
	if e, _ := b.Get("events"); e.Kind != canonical.KindArray || len(e.Elems) != 0 {
		t.Fatal("events not []")
	}
	b = Bundle(g, nil, []canonical.Value{})
	if a, ok := b.Get("agreements"); !ok || a.Kind != canonical.KindArray || len(a.Elems) != 0 {
		t.Fatal("empty agreements not written as []")
	}
	if ty, _ := b.Get("type"); ty.Str != TypeBundle {
		t.Fatal("type")
	}
}

func TestDeclareConflictValue(t *testing.T) {
	e := Event{NegotiationID: ref('0'), Actor: did(key(1)), Kind: KindDeclareConflict, SignedAt: "2026-12-08T09:11:00Z",
		Versions: []string{ref('b'), ref('a'), ref('b')}, Reason: "why"}
	v := e.Value()
	vs, _ := v.Get("versions")
	if string(canonical.Encode(vs)) != `["`+ref('a')+`","`+ref('b')+`"]` {
		t.Fatalf("versions %s", canonical.Encode(vs))
	}
	if e.Versions[0] != ref('b') {
		t.Fatal("Value modified Versions")
	}
	if len(Kinds) != 6 || Kinds[5] != KindDeclareConflict {
		t.Fatalf("kinds %v", Kinds)
	}
	for _, k := range Kinds {
		if k == KindResolve {
			t.Fatal("resolve is reserved, not a kind")
		}
	}
	// A nil Versions is not written; an empty non-nil one is (negative vectors).
	if _, ok := (Event{Kind: KindDeclareConflict}).Value().Get("versions"); ok {
		t.Fatal("nil versions written")
	}
	if x, ok := (Event{Kind: KindDeclareConflict, Versions: []string{}}).Value().Get("versions"); !ok || len(x.Elems) != 0 {
		t.Fatal("empty versions not written")
	}
}
