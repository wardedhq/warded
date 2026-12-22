// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"crypto/ed25519"
	"sort"
	"strconv"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
)

// wardedKeyNames are the did:key test identities added by M2b, in the
// order of keys.json after keyNames: the op keys (-op-) and rotation keys
// (-rot-) of the did:warded identities alice-w, bob-w and mallory-w, and
// mallory-op, a key that no key event of alice-w or bob-w contains
// (testvectors/README.md, "Test identities"); then alice-op-5 to
// alice-op-16, the further op keys of the chain that declares 16 keys
// (keys/compromised-16), appended so that no earlier key changes.
var wardedKeyNames = []string{
	"alice-op-1", "alice-op-2", "alice-op-3", "alice-op-4",
	"alice-rot-1", "alice-rot-2", "alice-rot-3", "alice-rot-4", "alice-rot-5", "alice-rot-6",
	"alice-rot-7", "alice-rot-8", "alice-rot-9", "alice-rot-10", "alice-rot-11", "alice-rot-12",
	"bob-op-1", "bob-op-2", "bob-rot-1", "bob-rot-2", "bob-rot-3", "bob-rot-4", "bob-rot-5", "bob-rot-6",
	"mallory-op", "mallory-rot-1",
	"alice-op-5", "alice-op-6", "alice-op-7", "alice-op-8", "alice-op-9", "alice-op-10",
	"alice-op-11", "alice-op-12", "alice-op-13", "alice-op-14", "alice-op-15", "alice-op-16",
}

// wardedSpec is the inception of a did:warded test identity: its op key
// and the rotation keys it commits to with threshold m. The inception's
// nonce is fixed by its name (keyNonce(name + " inception")).
type wardedSpec struct {
	name, op string
	m        int64
	rots     []string
}

// wardedNames are the did:warded test identities (testvectors/README.md,
// "Required coverage for M2b"): alice-w and bob-w commit to three
// rotation keys with threshold 2; mallory-w, whose op key is mallory-op,
// to one with threshold 1.
var wardedNames = []wardedSpec{
	{"alice-w", "alice-op-1", 2, []string{"alice-rot-1", "alice-rot-2", "alice-rot-3"}},
	{"bob-w", "bob-op-1", 2, []string{"bob-rot-1", "bob-rot-2", "bob-rot-3"}},
	{"mallory-w", "mallory-op", 1, []string{"mallory-rot-1"}},
}

// addWarded registers a did:warded identity as an actor whose identifier
// is derived from its inception (RFC-0002 §2.2) and whose sk is its first
// op key, so that the M1–M4 helpers sign its consents, delegations,
// statuses and events with that key by default. index fixes signed_at.
func (g *gen) addWarded(w wardedSpec, index int) {
	inc := g.incept(w.name+" inception", w.op, w.m, w.rots...)
	a := &actor{name: w.name, sk: g.actors[w.op].sk, did: keylog.Identity(inc.payload), signedAt: signedAt(index)}
	g.actors[w.name] = a
	g.byDID[a.did] = a
	g.incs[w.name] = inc
}

// kev is one signed key event of a test identity.
type kev struct {
	ev      keylog.Event
	payload canonical.Value
	env     canonical.Value
	id      string // event_id
}

// x is the did:warded identity the key event belongs to: identity(I) for
// an inception, the identity member for a rotation.
func (k kev) x() string {
	if k.ev.Kind == keylog.KindInception {
		return keylog.Identity(k.payload)
	}
	return k.ev.Identity
}

// didList returns the identifiers of the named identities, in order.
func (g *gen) didList(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = g.did(n)
	}
	return out
}

// keyNonce is the fixed nonce of the key event labelled label.
func keyNonce(label string) []byte { return nonce("key event " + label) }

// signKE signs a key event payload with the named keys; the signatures
// are ascending by key (RFC-0002 §5.6).
func (g *gen) signKE(p canonical.Value, signers ...string) canonical.Value {
	sks := make([]ed25519.PrivateKey, len(signers))
	for i, n := range signers {
		sks[i] = g.actors[n].sk
	}
	return keylog.Sign(p, sks...)
}

// keyEvent signs e with the named keys.
func (g *gen) keyEvent(e keylog.Event, signers ...string) kev {
	p := e.Value()
	return kev{ev: e, payload: p, env: g.signKE(p, signers...), id: keylog.EventID(p)}
}

// incept is the inception labelled label: op key op, committing to the
// rotation keys rots with threshold m, signed by op (RFC-0002 §5.2,
// §5.7).
func (g *gen) incept(label, op string, m int64, rots ...string) kev {
	n := keyNonce(label)
	return g.keyEvent(keylog.Event{Kind: keylog.KindInception, Nonce: n, Key: g.did(op),
		Next: keylog.Commit(n, m, g.didList(rots)...)}, op)
}

// rot is a rotation of a parent event (RFC-0002 §5.3). A rotation with op
// "" is terminal (no key, no next).
type rot struct {
	label       string
	op          string            // the new op key
	m           int64             // threshold of the new commitment; 0 means 2
	rots        []string          // committed rotation keys
	compromised []string          // declared keys; sorted by rotate
	seals       []string          // seals; sorted by rotate
	witnesses   *keylog.Witnesses // the witnessed type when set (RFC-0002 §5.10)
	signers     []string
}

// rotate builds the rotation r of parent: same identity, sequence + 1,
// prev the parent's event_id.
func (g *gen) rotate(parent kev, r rot) kev {
	n := keyNonce(r.label)
	e := keylog.Event{Kind: keylog.KindRotation, Identity: parent.x(), Sequence: parent.ev.Sequence + 1,
		Prev: parent.id, Nonce: n}
	if r.op != "" {
		m := r.m
		if m == 0 {
			m = 2
		}
		e.Key = g.did(r.op)
		e.Next = keylog.Commit(n, m, g.didList(r.rots)...)
	}
	if r.compromised != nil {
		e.Compromised = sortedIDs(g.didList(r.compromised))
	}
	if r.seals != nil {
		e.Seals = sortedIDs(r.seals)
	}
	e.Witnesses = r.witnesses
	return g.keyEvent(e, r.signers...)
}

// names returns prefix+from, …, prefix+to.
func names(prefix string, from, to int) []string {
	var out []string
	for i := from; i <= to; i++ {
		out = append(out, prefix+strconv.Itoa(i))
	}
	return out
}

// stdKEL are the standard key events of alice-w (testvectors/README.md,
// "Required coverage for M2b"): each rotation is signed by two rotation
// keys its parent committed to and by its new op key, and commits to fresh
// rotation keys; rotation 1 names alice-op-2 and rotation 2 alice-op-3.
type stdKEL struct {
	inc kev // inception: alice-op-1; alice-rot-1..3, threshold 2
	r1  kev // soft rotation 1: alice-op-2; alice-rot-4..6
	r1h kev // hard rotation 1 declaring alice-op-1, otherwise as r1
	r1k kev // rotation 1 keeping alice-op-1
	r1b kev // rotation 1 of another branch: signed by alice-rot-2 and alice-rot-3; alice-op-4; alice-rot-10..12
	r2  kev // soft rotation 2 (parent r1): alice-op-3; alice-rot-7..9
	r2h kev // hard rotation 2 (parent r1) declaring alice-op-1
	r3t kev // terminal rotation 3 (parent r2h)
}

func (g *gen) alice() stdKEL {
	var k stdKEL
	k.inc = g.incs["alice-w"]
	r1 := func(label string, op string, compromised []string, signers ...string) kev {
		return g.rotate(k.inc, rot{label: label, op: op, rots: names("alice-rot-", 4, 6), compromised: compromised, signers: signers})
	}
	k.r1 = r1("alice-w rotation 1", "alice-op-2", nil, "alice-rot-1", "alice-rot-2", "alice-op-2")
	k.r1h = r1("alice-w hard rotation 1", "alice-op-2", []string{"alice-op-1"}, "alice-rot-1", "alice-rot-2", "alice-op-2")
	k.r1k = r1("alice-w rotation 1 keeping alice-op-1", "alice-op-1", nil, "alice-rot-1", "alice-rot-2", "alice-op-1")
	k.r1b = g.rotate(k.inc, rot{label: "alice-w branch rotation 1", op: "alice-op-4", rots: names("alice-rot-", 10, 12),
		signers: []string{"alice-rot-2", "alice-rot-3", "alice-op-4"}})
	k.r2 = g.rotate(k.r1, rot{label: "alice-w rotation 2", op: "alice-op-3", rots: names("alice-rot-", 7, 9),
		signers: []string{"alice-rot-4", "alice-rot-5", "alice-op-3"}})
	k.r2h = g.rotate(k.r1, rot{label: "alice-w hard rotation 2", op: "alice-op-3", rots: names("alice-rot-", 7, 9),
		compromised: []string{"alice-op-1"}, signers: []string{"alice-rot-4", "alice-rot-5", "alice-op-3"}})
	k.r3t = g.rotate(k.r2h, rot{label: "alice-w terminal rotation 3", signers: []string{"alice-rot-7", "alice-rot-8"}})
	return k
}

// promoted holds the key events of a promotion, which K9 clause 3
// rejects (RFC-0002 §5.7, no promotion; ADR-0009, confirmation 11): an
// identity whose inception (op key alice-op-1) commits to alice-rot-1 and
// alice-rot-2 with threshold 1; rotation 1, signed by alice-rot-1 and
// alice-op-2, commits to alice-rot-4; rotation 2, signed by alice-rot-4
// and its new op key alice-rot-2, which the inception committed and no
// rotation revealed, commits to alice-rot-5 (E_KEL); and thief, a
// rotation 1 that alice-rot-2 alone (the threshold of the inception) and
// mallory-op sign, naming mallory-op and declaring alice-op-1
// compromised: a fork at sequence 1, authorized on its own.
type promoted struct {
	inc, r1, r2, thief kev
}

func (g *gen) promotion() promoted {
	var p promoted
	p.inc = g.incept("alice-w promotion inception", "alice-op-1", 1, "alice-rot-1", "alice-rot-2")
	p.r1 = g.rotate(p.inc, rot{label: "alice-w promotion rotation 1", op: "alice-op-2", m: 1, rots: []string{"alice-rot-4"},
		signers: []string{"alice-rot-1", "alice-op-2"}})
	p.r2 = g.rotate(p.r1, rot{label: "alice-w promotion rotation 2", op: "alice-rot-2", m: 1, rots: []string{"alice-rot-5"},
		signers: []string{"alice-rot-4", "alice-rot-2"}})
	p.thief = g.rotate(p.inc, rot{label: "alice-w promotion thief rotation 1", op: "mallory-op", m: 1, rots: []string{"mallory-rot-1"},
		compromised: []string{"alice-op-1"}, signers: []string{"alice-rot-2", "mallory-op"}})
	return p
}

// bob1 is a soft rotation 1 of bob-w naming op: signed by bob-rot-1,
// bob-rot-2 and op, committing to bob-rot-4..6.
func (g *gen) bob1(label, op string) kev {
	return g.rotate(g.incs["bob-w"], rot{label: label, op: op, rots: names("bob-rot-", 4, 6),
		signers: []string{"bob-rot-1", "bob-rot-2", op}})
}

// longChain is the inception of alice-w followed by n rotations, each
// keeping alice-op-1 and committing again to alice-rot-1..3 with a fresh
// nonce, signed by alice-rot-1, alice-rot-2 and alice-op-1 (RFC-0002
// §5.3: a rotation may keep its parent's op key).
func (g *gen) longChain(n int) []kev {
	out := []kev{g.incs["alice-w"]}
	for i := 1; i <= n; i++ {
		out = append(out, g.rotate(out[i-1], rot{label: "alice-w long chain " + strconv.Itoa(i), op: "alice-op-1",
			rots: names("alice-rot-", 1, 3), signers: []string{"alice-rot-1", "alice-rot-2", "alice-op-1"}}))
	}
	return out
}

// kenvs returns the envelopes of key events, in order.
func kenvs(ks ...kev) []canonical.Value {
	out := make([]canonical.Value, len(ks))
	for i, k := range ks {
		out[i] = k.env
	}
	return out
}

// report is the identity report (RFC-0002 §7.5) of the identity of tip,
// whose Tip is tip, with fork f (-1 for none) and the named compromised
// keys.
func (g *gen) report(tip kev, f int64, compromised ...string) idReport {
	t, seq, term := tip.id, tip.ev.Sequence, tip.ev.Key == ""
	r := idReport{Identity: tip.x(), Tip: &t, Sequence: &seq, Terminal: &term, Compromised: sortedIDs(g.didList(compromised))}
	if f >= 0 {
		r.Fork = &f
	}
	return r
}

// noReport is the report of an identity without a resolved inception:
// tip, sequence, terminal and fork null, compromised [].
func noReport(x string) idReport { return idReport{Identity: x, Compromised: []string{}} }

// reports sorts identity reports by identifier (RFC-0002 §7.5); never
// nil.
func reports(rs ...idReport) []idReport {
	out := append([]idReport{}, rs...)
	sort.Slice(out, func(i, j int) bool { return out[i].Identity < out[j].Identity })
	return out
}

// basis is the key_basis entry of actor (a did:warded test identity) and
// key (a test identity name).
func (g *gen) basis(actor, key, b string) basisEntry {
	return basisEntry{Actor: g.did(actor), Key: g.did(key), Basis: b}
}

// bases sorts key_basis entries by actor, key and basis (RFC-0002 §7.5);
// never nil.
func bases(bs ...basisEntry) []basisEntry {
	out := append([]basisEntry{}, bs...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Actor != b.Actor {
			return a.Actor < b.Actor
		}
		if a.Key != b.Key {
			return a.Key < b.Key
		}
		return a.Basis < b.Basis
	})
	return out
}

// withKeys returns the non-halted result e with key_revocation kr, the
// identity reports ids and the key_basis entries bs.
func withKeys(e expected, kr string, ids []idReport, bs ...basisEntry) expected {
	e.KeyRevocation = kr
	e.Identities = reports(ids...)
	e.KeyBasis = bases(bs...)
	return e
}

// sigObj is a signature object of a key event envelope.
func sigObj(alg, key, value string) canonical.Value {
	return canonical.Object(canonical.M("alg", S(alg)), canonical.M("key", S(key)), canonical.M("value", S(value)))
}

// sigsOf returns a copy of the signatures of a key event envelope.
func sigsOf(env canonical.Value) []canonical.Value {
	s, _ := env.Get("signatures")
	return append([]canonical.Value{}, s.Clone().Elems...)
}

// withSigs returns env with its signatures replaced.
func withSigs(env canonical.Value, sigs ...canonical.Value) canonical.Value {
	return set(env, "signatures", canonical.Array(sigs...))
}

// keySig returns the key of a signature object.
func keySig(sig canonical.Value) string {
	k, _ := sig.Get("key")
	return k.Str
}
