// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"strconv"
	"strings"
	"time"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// keyNames are the public test identities, in the order of keys.json
// (testvectors/README.md).
var keyNames = []string{"alice", "agent-a", "agent-b", "agent-c", "bob", "charlie", "dave", "mallory"}

// signerOrder fixes the signed_at of each identity's consents
// (10:05 + its index): the M1–M3 identities first, in their original
// order, then the mixed-order key, then the identities added by M4, so
// that adding an identity never changes an existing vector. The
// did:warded identities of M2b (wardedNames) continue the sequence, and
// the did:key identities of M2b (wardedKeyNames) follow them, then the
// servers of M5 (m5Names), which sign nothing, then the witness keys of
// M6 (witnessNames) and its witnessed identities (witnessedNames).
var signerOrder = []string{"alice", "agent-a", "agent-b", "bob", "charlie", "mallory", "mixed-order", "agent-c", "dave"}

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

// gen holds the deterministic test identities. A did:warded identity is
// an actor whose sk is its default op key (wardedNames); incs holds its
// inception. fx holds the warded/0.7 continuity fixtures, read from
// continuityDir (RFC-0004 §4.1.1 S5).
type gen struct {
	actors map[string]*actor
	byDID  map[string]*actor
	incs   map[string]kev
	fx     fixtures
}

// testSeed is SHA-256("warded test vector key: " || name).
func testSeed(name string) []byte {
	s := sha256.Sum256([]byte("warded test vector key: " + name))
	return s[:]
}

func newGen() *gen {
	g := &gen{actors: map[string]*actor{}, byDID: map[string]*actor{}, incs: map[string]kev{}}
	add := func(name string, i int) {
		seed := testSeed(name)
		sk := ed25519.NewKeyFromSeed(seed)
		a := &actor{
			name:     name,
			seed:     seed,
			sk:       sk,
			did:      identity.EncodeDIDKey(sk.Public().(ed25519.PublicKey)),
			signedAt: signedAt(i),
		}
		g.actors[name] = a
		g.byDID[a.did] = a
	}
	for i, name := range signerOrder {
		add(name, i)
	}
	for i, name := range wardedKeyNames {
		add(name, len(signerOrder)+len(wardedNames)+i)
	}
	for i, w := range wardedNames {
		g.addWarded(w, len(signerOrder)+i)
	}
	for i, name := range m5Names {
		add(name, len(signerOrder)+len(wardedNames)+len(wardedKeyNames)+i)
	}
	// The witness keys of M6, then its witnessed identities.
	base := len(signerOrder) + len(wardedNames) + len(wardedKeyNames) + len(m5Names)
	for i, name := range witnessNames {
		add(name, base+i)
	}
	for i, w := range witnessedNames {
		g.addWitnessed(w, base+len(witnessNames)+i)
	}
	fx, err := g.loadFixtures(continuityDir)
	if err != nil {
		panic("vectorgen: " + err.Error())
	}
	g.fx = fx
	return g
}

// signedAt is 2026-12-08T10:05:00Z plus i minutes.
func signedAt(i int) string {
	return time.Date(2026, 12, 8, 10, 5+i, 0, 0, time.UTC).Format(time.RFC3339)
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

// vpayload is the consent payload of actor name, as the participant with
// role, for agreement version agr whose lineage (versions 1 to n-1, nil
// for a version 1) fixes its agreement_id (RFC-0004 §5, §6.1).
func (g *gen) vpayload(agr canonical.Value, lineage []canonical.Value, name, role string) canonical.Value {
	a := g.actors[name]
	return agreement.NewVersionConsent(agr, lineage, a.did, role, a.signedAt).Value()
}

// vconsent is a correct, signed consent of actor name to agr.
func (g *gen) vconsent(agr canonical.Value, lineage []canonical.Value, name, role string) canonical.Value {
	return g.signAs(g.vpayload(agr, lineage, name, role), name)
}

// allVConsents signs one correct consent per participant of agr, in
// order, with the agreement_id that lineage fixes.
func (g *gen) allVConsents(agr canonical.Value, lineage []canonical.Value) []canonical.Value {
	var out []canonical.Value
	ps, _ := agr.Get("participants")
	for _, p := range ps.Elems {
		actor, _ := p.Get("actor")
		role, _ := p.Get("role")
		out = append(out, g.vconsent(agr, lineage, g.byDID[actor.Str].name, role.Str))
	}
	return out
}

// versionBundle is the bundle of a version n >= 2 with its lineage and
// the given consents.
func versionBundle(agr canonical.Value, lineage []canonical.Value, consents ...canonical.Value) canonical.Value {
	return agreement.WithLineage(agreement.Bundle(agr, consents...), lineage)
}

// fullVersionBundle is the bundle of a version n >= 2 with its lineage and
// every participant's consent.
func (g *gen) fullVersionBundle(agr canonical.Value, lineage []canonical.Value) canonical.Value {
	return versionBundle(agr, lineage, g.allVConsents(agr, lineage)...)
}

// nextVersion returns version prev.Version+1 of prev: the same content
// with base = vid(prev), a fresh nonce for label and created_at at.
// Slices are copied so that the caller may modify the result.
func nextVersion(prev agreement.Agreement, label, at string) agreement.Agreement {
	a := prev
	a.Version = prev.Version + 1
	a.Base = agreement.VersionID(prev.Value())
	a.Nonce = nonce("version " + label)
	a.CreatedAt = at
	a.Participants = append([]agreement.Participant{}, prev.Participants...)
	a.Commitments = append([]agreement.Commitment{}, prev.Commitments...)
	a.Origin = append([]string(nil), prev.Origin...)
	a.DependsOn = append([]agreement.Dependency(nil), prev.DependsOn...)
	if prev.Resolves != nil {
		r := *prev.Resolves
		a.Resolves = &r
	}
	return a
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
