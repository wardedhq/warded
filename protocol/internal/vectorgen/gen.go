// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"strconv"
	"strings"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// keyNames are the public test identities (testvectors/README.md).
var keyNames = []string{"alice", "agent-a", "agent-b", "bob", "charlie", "mallory"}

// Fixed times used by the vectors.
const (
	createdAt = "2026-12-08T10:00:00Z"
	verifyAt  = "2026-12-08T12:00:00Z"
	notBefore = "2026-12-08T00:00:00Z"
	notAfter  = "2027-12-08T00:00:00Z"
)

type actor struct {
	name     string
	seed     []byte
	sk       ed25519.PrivateKey
	did      string
	signedAt string
}

// gen holds the deterministic test identities.
type gen struct {
	actors map[string]*actor
	byDID  map[string]*actor
}

// testSeed is SHA-256("warded test vector key: " || name).
func testSeed(name string) []byte {
	s := sha256.Sum256([]byte("warded test vector key: " + name))
	return s[:]
}

func newGen() *gen {
	g := &gen{actors: map[string]*actor{}, byDID: map[string]*actor{}}
	for i, name := range append(append([]string{}, keyNames...), "mixed-order") {
		seed := testSeed(name)
		sk := ed25519.NewKeyFromSeed(seed)
		a := &actor{
			name:     name,
			seed:     seed,
			sk:       sk,
			did:      identity.EncodeDIDKey(sk.Public().(ed25519.PublicKey)),
			signedAt: fmt.Sprintf("2026-12-08T10:%02d:00Z", 5+i),
		}
		g.actors[name] = a
		g.byDID[a.did] = a
	}
	return g
}

func (g *gen) did(name string) string { return g.actors[name].did }

// nonce returns a fixed 16-byte nonce for a label.
func nonce(label string) []byte {
	s := sha256.Sum256([]byte("warded test vector nonce: " + label))
	return s[:16]
}

// twoParty is the reference two-party agreement: Alice (resource-owner)
// and Bob (counterparty), with intent, one commitment and a validity
// period.
func (g *gen) twoParty() agreement.Agreement {
	return agreement.Agreement{
		Version:   1,
		Nonce:     nonce("two-party"),
		CreatedAt: createdAt,
		Title:     "Calendar coordination",
		Intent:    "Alice and Bob coordinate meeting slots.",
		Participants: []agreement.Participant{
			{Actor: g.did("alice"), Role: "resource-owner"},
			{Actor: g.did("bob"), Role: "counterparty"},
		},
		Commitments: []agreement.Commitment{
			{ID: "c1", By: g.did("bob"), Text: "Bob answers scheduling requests within 2 business days."},
		},
		ConsentRule: agreement.RuleUnanimous,
		Validity:    &agreement.Validity{NotBefore: notBefore, NotAfter: notAfter},
	}
}

// mvp is the 4-actor MVP cast agreement (handoff §12).
func (g *gen) mvp() agreement.Agreement {
	return agreement.Agreement{
		Version:   1,
		Nonce:     nonce("mvp"),
		CreatedAt: createdAt,
		Title:     "Calendar coordination",
		Intent:    "Agent A schedules meetings between Alice, Bob and Charlie.",
		Participants: []agreement.Participant{
			{Actor: g.did("alice"), Role: "resource-owner"},
			{Actor: g.did("agent-a"), Role: "agent"},
			{Actor: g.did("bob"), Role: "counterparty"},
			{Actor: g.did("charlie"), Role: "participant"},
		},
		Commitments: []agreement.Commitment{
			{ID: "c1", By: g.did("bob"), Text: "Bob answers scheduling requests within 2 business days."},
			{ID: "c2", By: g.did("agent-a"), Text: "Agent A only proposes slots inside Alice's working hours."},
			{ID: "c3", By: g.did("charlie"), Text: "Charlie confirms or declines each proposed slot."},
		},
		ConsentRule: agreement.RuleUnanimous,
		Validity:    &agreement.Validity{NotBefore: notBefore, NotAfter: notAfter},
	}
}

// payload returns the consent payload of actor name, as the participant
// with role, for agreement value agr.
func (g *gen) payload(agr canonical.Value, name, role string) canonical.Value {
	a := g.actors[name]
	return agreement.NewConsent(agr, a.did, role, a.signedAt).Value()
}

// signAs signs payload p with actor name's key.
func (g *gen) signAs(p canonical.Value, name string) canonical.Value {
	return agreement.Sign(p, g.actors[name].sk)
}

// consent is a correct, signed consent of actor name in role.
func (g *gen) consent(agr canonical.Value, name, role string) canonical.Value {
	return g.signAs(g.payload(agr, name, role), name)
}

// allConsents signs one correct consent per participant, in order. Every
// participant must be a named test identity.
func (g *gen) allConsents(agr canonical.Value) []canonical.Value {
	var out []canonical.Value
	ps, _ := agr.Get("participants")
	for _, p := range ps.Elems {
		actor, _ := p.Get("actor")
		role, _ := p.Get("role")
		out = append(out, g.consent(agr, g.byDID[actor.Str].name, role.Str))
	}
	return out
}

// bundle builds a bundle of agr with all participants' consents.
func (g *gen) fullBundle(agr canonical.Value) canonical.Value {
	return agreement.Bundle(agr, g.allConsents(agr)...)
}

// set returns a deep copy of v with the member at a dotted path replaced
// (array elements are addressed by index). The last component is
// created if absent.
func set(v canonical.Value, path string, x canonical.Value) canonical.Value {
	c := v.Clone()
	setIn(&c, strings.Split(path, "."), x)
	return c
}

func setIn(v *canonical.Value, path []string, x canonical.Value) {
	if v.Kind == canonical.KindArray {
		i, err := strconv.Atoi(path[0])
		if err != nil {
			panic("vectorgen: bad index " + path[0])
		}
		if len(path) == 1 {
			v.Elems[i] = x
			return
		}
		setIn(&v.Elems[i], path[1:], x)
		return
	}
	if len(path) == 1 {
		v.Set(path[0], x)
		return
	}
	for i := range v.Members {
		if v.Members[i].Name == path[0] {
			setIn(&v.Members[i].Value, path[1:], x)
			return
		}
	}
	panic("vectorgen: no member " + path[0])
}

// del returns a deep copy of v without the member at a dotted path.
func del(v canonical.Value, path string) canonical.Value {
	c := v.Clone()
	parts := strings.Split(path, ".")
	target := &c
	for _, p := range parts[:len(parts)-1] {
		if target.Kind == canonical.KindArray {
			i, _ := strconv.Atoi(p)
			target = &target.Elems[i]
			continue
		}
		found := false
		for i := range target.Members {
			if target.Members[i].Name == p {
				target = &target.Members[i].Value
				found = true
				break
			}
		}
		if !found {
			panic("vectorgen: no member " + p)
		}
	}
	target.Delete(parts[len(parts)-1])
	return c
}

// replaceOnce replaces the single occurrence of old in b; it panics if old
// does not occur exactly once, so that hand-crafted byte edits stay exact.
func replaceOnce(b []byte, old, new string) []byte {
	if n := bytes.Count(b, []byte(old)); n != 1 {
		panic("vectorgen: " + strconv.Quote(old) + " occurs " + strconv.Itoa(n) + " times")
	}
	return bytes.Replace(b, []byte(old), []byte(new), 1)
}

// didFromBytes encodes arbitrary 34 bytes (multicodec + key) as did:key.
func didFromBytes(raw []byte) string {
	return identity.DIDKeyPrefix + identity.Base58Encode(raw)
}

func S(s string) canonical.Value { return canonical.String(s) }
