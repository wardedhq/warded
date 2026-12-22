// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"sort"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/request"
)

// witnessNames are the witness keys of M6 (testvectors/README.md, "Test
// identities"): did:key identities that sign witness checkpoints, and no
// key event except the rotation that names witness-1 as its op key
// (witnessed-k9-former-witness-plain and witnessed-k9-former-witness).
var witnessNames = []string{"witness-1", "witness-2", "witness-3", "witness-4"}

// witnessedNames are the witnessed did:warded identities of M6: alice-x
// (the keys of alice-w) and bob-x (the keys of bob-w), each witnessed from
// its inception by witness-1, witness-2 and witness-3 with threshold 2
// and max_age 86400 (stdW). Their inceptions have their own nonces, so
// they are other identities than alice-w and bob-w.
var witnessedNames = []wardedSpec{
	{"alice-x", "alice-op-1", 2, []string{"alice-rot-1", "alice-rot-2", "alice-rot-3"}},
	{"bob-x", "bob-op-1", 2, []string{"bob-rot-1", "bob-rot-2", "bob-rot-3"}},
}

// Checkpoint times of the witness vectors, within max_age (86400 s) of
// verifyAt (2026-12-08T12:00:00Z). With witness-1 at wT1 and witness-2
// at wT2, KeyFresh is fresh(wT1): the second greatest of the two.
const (
	wT1 = "2026-12-08T11:00:00Z"
	wT2 = "2026-12-08T11:30:00Z"
	wT3 = "2026-12-08T10:30:00Z"
)

// wit returns the witnesses member with the named witness keys (sorted by
// identifier, as RFC-0002 §5.10 requires), threshold t and max_age
// maxAge.
func (g *gen) wit(t, maxAge int64, ws ...string) *keylog.Witnesses {
	return &keylog.Witnesses{Threshold: t, Keys: sortedIDs(g.didList(ws)), MaxAge: maxAge}
}

// stdW is the witnesses member of alice-x and bob-x: witness-1 to
// witness-3, threshold 2, max_age 86400.
func (g *gen) stdW() *keylog.Witnesses {
	return g.wit(2, 86400, "witness-1", "witness-2", "witness-3")
}

// inceptW is the witnessed inception labelled label (RFC-0002 §5.10): as
// incept, with the witnesses member w.
func (g *gen) inceptW(label, op string, m int64, rots []string, w *keylog.Witnesses) kev {
	n := keyNonce(label)
	return g.keyEvent(keylog.Event{Kind: keylog.KindInception, Nonce: n, Key: g.did(op),
		Next: keylog.Commit(n, m, g.didList(rots)...), Witnesses: w}, op)
}

// addWitnessed registers a witnessed did:warded identity, as addWarded
// does for a plain one.
func (g *gen) addWitnessed(w wardedSpec, index int) {
	inc := g.inceptW(w.name+" inception", w.op, w.m, w.rots, g.stdW())
	a := &actor{name: w.name, sk: g.actors[w.op].sk, did: keylog.Identity(inc.payload), signedAt: signedAt(index)}
	g.actors[w.name] = a
	g.byDID[a.did] = a
	g.incs[w.name] = inc
}

// cpOf is the witness checkpoint (RFC-0002 §5.11) of the identity x
// naming head at sequence seq, by the named witness at issuedAt, signed
// with the witness's key.
func (g *gen) cpOf(x string, seq int64, head, witness, issuedAt string) canonical.Value {
	return keylog.SignCheckpoint(keylog.NewCheckpoint(x, seq, head, g.did(witness), issuedAt), g.actors[witness].sk)
}

// cp is the checkpoint of the key event tip: its identity, sequence and
// event_id.
func (g *gen) cp(tip kev, witness, issuedAt string) canonical.Value {
	return g.cpOf(tip.x(), tip.ev.Sequence, tip.id, witness, issuedAt)
}

// cpPayload returns the payload of a checkpoint envelope.
func cpPayload(env canonical.Value) canonical.Value {
	p, _ := env.Get("payload")
	return p
}

// freshEntry is a key_freshness entry (RFC-0002 §7.5): KeyFresh of a
// witnessed identity at the verification time.
type freshEntry struct {
	Identity    string  `json:"identity"`
	Freshness   string  `json:"freshness"`
	WitnessedAt *string `json:"witnessed_at"`
}

func freshE(x, t string) freshEntry {
	return freshEntry{Identity: x, Freshness: "fresh", WitnessedAt: ptr(t)}
}
func staleE(x string) freshEntry    { return freshEntry{Identity: x, Freshness: "stale"} }
func conflictE(x string) freshEntry { return freshEntry{Identity: x, Freshness: "conflict"} }

// freshList puts key_freshness entries in the order of identities, which
// is sorted by identifier (RFC-0002 §7.5); never nil.
func freshList(es ...freshEntry) []freshEntry {
	out := append([]freshEntry{}, es...)
	sort.Slice(out, func(i, j int) bool { return out[i].Identity < out[j].Identity })
	return out
}

// withFresh returns the non-halted result e with the key_freshness
// entries es.
func withFresh(e expected, es ...freshEntry) expected {
	e.KeyFreshness = freshList(es...)
	return e
}

// fresh returns the request result e with the key_freshness entries es.
func (e reqExpected) fresh(es ...freshEntry) reqExpected {
	e.KeyFreshness = freshList(es...)
	return e
}

// hasWitnessed reports whether the bytes of a bundle and of its supplied
// key history hold a key event of the witnessed type (RFC-0002 §5.10) or a
// snapshot record of one (§5.12, a witnesses member), at any depth.
func hasWitnessed(bundle []byte) bool {
	return bytes.Contains(bundle, []byte(`"`+keylog.TypeKeyEventWitnessed+`"`)) || bytes.Contains(bundle, []byte(`"witnesses":`))
}

// defaultFreshness writes the key_freshness of an expectation that leaves
// it unset while identities is set: []. That value is derived from the
// rule, not from the verifier: an identity is witnessed only when its tip
// is a witnessed key event (RFC-0002 §6.4), so a bundle without one
// judges no witnessed identity and its key_freshness is [] whenever
// identities is not null (§7.5). For a bundle that holds a witnessed key
// event the expectation must be written by hand; defaultFreshness panics
// if it is not.
func defaultFreshness(e *expected, bundle []byte, name string) {
	if e.Identities == nil || e.KeyFreshness != nil {
		return
	}
	if hasWitnessed(bundle) {
		panic(name + ": key_freshness must be written by hand for a bundle with witnessed key events")
	}
	e.KeyFreshness = []freshEntry{}
}

// defaultReqFreshness is defaultFreshness for a request result.
func defaultReqFreshness(e *reqExpected, bundle []byte, name string) {
	if e.Identities == nil || e.KeyFreshness != nil {
		return
	}
	if hasWitnessed(bundle) {
		panic(name + ": key_freshness must be written by hand for a bundle with witnessed key events")
	}
	e.KeyFreshness = []freshEntry{}
}

// cpSet returns n checkpoints of tip by witness-1, one second apart from
// 2026-12-08T10:00:00Z (the last at 10:00:00Z + n-1 s).
func (g *gen) cpSet(tip kev, n int) []canonical.Value {
	out := make([]canonical.Value, n)
	for i := range out {
		out[i] = g.cp(tip, "witness-1", formatSecs(canonical.Secs("2026-12-08T10:00:00Z")+int64(i)))
	}
	return out
}

// formatSecs is the RFC-0006 timestamp of s seconds since
// 0001-01-01T00:00:00Z (canonical.Secs).
func formatSecs(s int64) string {
	base := canonical.Secs("2026-12-08T00:00:00Z")
	d := s - base
	if d < 0 || d >= 86400 {
		panic("vectorgen: formatSecs outside 2026-12-08")
	}
	return fmt.Sprintf("2026-12-08T%02d:%02d:%02dZ", d/3600, d/60%60, d%60)
}

// ----------------------------------------------------------------------
// keys/ (RFC-0002 §5.10, K1, K2, K7, K9 clause 4)
// ----------------------------------------------------------------------

// witnessKeyVectors returns the witnessed key event vectors of M6
// (testvectors/README.md, "Required coverage for M6 witnesses", keys/).
// Every expected result is written by hand from RFC-0002 §5–§8; only
// identifiers are computed.
func (g *gen) witnessKeyVectors() []keyVector {
	var vs []keyVector
	add := func(name, category, desc string, log []byte, exp keyExpected) {
		vs = append(vs, keyVector{name: name, desc: desc, category: category, log: log, exp: exp})
	}
	rots := func(from, to int) []string { return names("alice-rot-", from, to) }
	sig := func(ks ...string) []string { return ks }
	ax := g.incs["alice-x"]
	aw := g.incs["alice-w"]
	sw := g.stdW()
	opSign := func(p canonical.Value) canonical.Value { return g.signKE(p, "alice-op-1") }
	keysOf := func(ns ...string) canonical.Value { return strVals(sortedIDs(g.didList(ns))) }
	w123 := "witness-1, witness-2 and witness-3"

	add("witnessed-inception", "valid",
		fmt.Sprintf("RFC-0002 §2.2, §5.10, §5.5: the witnessed inception of alice-x alone (op key alice-op-1, committing to alice-rot-1 to alice-rot-3 with threshold 2; witnesses %s, threshold 2, max_age 86400). Its payload is %s; its event_id is %s; the identifier of alice-x, derived as for any inception, is %s. VALID, one report: sequence 0, terminal false, fork null, compromised [].",
			w123, canonical.Encode(ax.payload), ax.id, g.did("alice-x")),
		keyLog(ax.env), keyValid(g.report(ax, -1)))
	awAdopt := g.rotate(aw, rot{label: "alice-w witnessed rotation 1", op: "alice-op-2", rots: rots(4, 6), witnesses: sw,
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	add("witnessed-adoption", "valid",
		"RFC-0002 §5.10 (mixed chains): the plain inception of alice-w, then a witnessed soft rotation 1 (alice-op-2, committing to alice-rot-4 to alice-rot-6, witnesses witness-1 to witness-3, threshold 2, max_age 86400), signed by alice-rot-1, alice-rot-2 and alice-op-2. An identity adopts witnesses with any rotation. VALID, sequence 1.",
		keyLog(aw.env, awAdopt.env), keyValid(g.report(awAdopt, -1)))
	xPlain := g.rotate(ax, rot{label: "alice-x plain rotation 1", op: "alice-op-2", rots: rots(4, 6),
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	add("witnessed-drop", "valid",
		"RFC-0002 §5.10 (mixed chains, no inheritance): the witnessed inception of alice-x, then a plain soft rotation 1 (alice-op-2). A rotation without witnesses drops them: Witnesses(alice-x) is none. VALID, sequence 1.",
		keyLog(ax.env, xPlain.env), keyValid(g.report(xPlain, -1)))
	xTerm := g.rotate(ax, rot{label: "alice-x witnessed terminal rotation 1", witnesses: sw, signers: sig("alice-rot-1", "alice-rot-2")})
	add("witnessed-terminal", "valid",
		"RFC-0002 §5.3, §5.10: the witnessed inception of alice-x, then a witnessed terminal rotation 1 (no key, no next; witnesses witness-1 to witness-3), signed by alice-rot-1 and alice-rot-2. VALID, sequence 1, terminal true.",
		keyLog(ax.env, xTerm.env), keyValid(g.report(xTerm, -1)))
	xHardSealed := g.rotate(ax, rot{label: "alice-x witnessed hard rotation 1 with a seal", op: "alice-op-2", rots: rots(4, 6),
		compromised: sig("alice-op-1"), seals: []string{fillerID("alice-x sealed statement")}, witnesses: sw,
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	add("witnessed-hard-rotation", "valid",
		"RFC-0002 §5.3, §5.10: the witnessed inception of alice-x, then a witnessed hard rotation 1 (alice-op-2) that declares alice-op-1 compromised and lists one seal. The members of the plain type keep their meaning in the witnessed type. VALID, sequence 1, compromised [alice-op-1].",
		keyLog(ax.env, xHardSealed.env), keyValid(g.report(xHardSealed, -1, "alice-op-1")))

	// K1: the schema of the witnessed type (RFC-0002 §5.10). Each payload
	// is a modified inception of alice-x, re-signed by alice-op-1.
	schema := func(name, desc string, p canonical.Value) {
		add(name, "invalid", "RFC-0002 K1, §5.10: "+desc+" (E_SCHEMA).", keyLog(opSign(p)), keyInvalid("E_SCHEMA"))
	}
	schema("witnessed-schema-no-witnesses", `the inception of alice-x with type "warded.key-event.witnessed" and no witnesses member`, del(ax.payload, "witnesses"))
	schema("witnessed-schema-plain-type", `the inception of alice-x with type "warded.key-event" and its witnesses member`, set(ax.payload, "type", S(keylog.TypeKeyEvent)))
	schema("witnessed-schema-extra-member", "the inception of alice-x whose witnesses object has a fourth member", set(ax.payload, "witnesses.extra", S("x")))
	schema("witnessed-schema-max-age-missing", "the inception of alice-x whose witnesses object has no max_age", del(ax.payload, "witnesses.max_age"))
	schema("witnessed-keys-empty", "the inception of alice-x with witnesses.keys [] (1 to 8 keys)", set(ax.payload, "witnesses.keys", canonical.Array()))
	nine := []string{"witness-1", "witness-2", "witness-3", "witness-4", "alice", "bob", "charlie", "dave", "mallory"}
	schema("witnessed-keys-9", "the inception of alice-x with nine witness keys (witness-1 to witness-4, alice, bob, charlie, dave and mallory, ascending)", set(ax.payload, "witnesses.keys", keysOf(nine...)))
	sorted := sortedIDs(g.didList(sig("witness-1", "witness-2", "witness-3")))
	schema("witnessed-keys-not-ascending", "the inception of alice-x with the keys of witness-1 to witness-3 in descending order", set(ax.payload, "witnesses.keys", strVals([]string{sorted[2], sorted[1], sorted[0]})))
	schema("witnessed-keys-duplicate", "the inception of alice-x whose witnesses.keys lists the first of its three keys twice", set(ax.payload, "witnesses.keys", strVals([]string{sorted[0], sorted[0], sorted[1]})))
	withWarded := sortedIDs([]string{g.did("alice-w"), sorted[0], sorted[1]})
	schema("witnessed-keys-warded", "the inception of alice-x whose witnesses.keys holds the did:warded identifier of alice-w beside the keys of witness-1 and witness-2 (did:key identifiers only)", set(ax.payload, "witnesses.keys", strVals(withWarded)))
	eight := g.inceptW("alice-x eight witnesses inception", "alice-op-1", 2, rots(1, 3), g.wit(2, 86400, "witness-1", "witness-2", "witness-3", "witness-4", "bob", "charlie", "dave", "mallory"))
	add("witnessed-keys-8", "valid",
		"RFC-0002 §5.10: a witnessed inception (op key alice-op-1, rotation keys alice-rot-1 to alice-rot-3) with eight witness keys, the maximum: witness-1 to witness-4, bob, charlie, dave and mallory, ascending, threshold 2. VALID, sequence 0.",
		keyLog(eight.env), keyValid(g.report(eight, -1)))
	schema("witnessed-threshold-0", "the inception of alice-x with witnesses.threshold 0", set(ax.payload, "witnesses.threshold", canonical.Int(0)))
	schema("witnessed-threshold-above-keys", "the inception of alice-x with witnesses.threshold 4 and three keys", set(ax.payload, "witnesses.threshold", canonical.Int(4)))
	schema("witnessed-max-age-59", "the inception of alice-x with witnesses.max_age 59 (60 to 31536000)", set(ax.payload, "witnesses.max_age", canonical.Int(59)))
	schema("witnessed-max-age-31536001", "the inception of alice-x with witnesses.max_age 31536001", set(ax.payload, "witnesses.max_age", canonical.Int(31536001)))
	for _, a := range []int64{60, 31536000} {
		inc := g.inceptW(fmt.Sprintf("alice-x max_age %d inception", a), "alice-op-1", 2, rots(1, 3), g.wit(2, a, "witness-1", "witness-2", "witness-3"))
		add(fmt.Sprintf("witnessed-max-age-%d", a), "valid",
			fmt.Sprintf("RFC-0002 §5.10: a witnessed inception (as alice-x's, with another nonce) whose witnesses.max_age is %d, a bound of the range. VALID, sequence 0.", a),
			keyLog(inc.env), keyValid(g.report(inc, -1)))
	}

	// K2: witness keys are keys (RFC-0006 §6.5).
	rejectedDID := identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0]))
	add("witnessed-key-rejected", "invalid",
		fmt.Sprintf("RFC-0002 K2: the inception of alice-x whose witnesses.keys holds %s (RFC-0006 §6.5 entry 1) beside the keys of witness-1 and witness-2, ascending, re-signed by alice-op-1 (E_KEY).", identity.RejectedEncodings[0]),
		keyLog(opSign(set(ax.payload, "witnesses.keys", strVals(sortedIDs([]string{rejectedDID, sorted[0], sorted[1]}))))), keyInvalid("E_KEY"))

	// K7: an inception's witnesses are neither its op key nor a key it
	// commits to.
	k7op := g.inceptW("alice-x witness op key inception", "alice-op-1", 2, rots(1, 3), g.wit(2, 86400, "alice-op-1", "witness-1", "witness-2"))
	add("witnessed-k7-op-key", "invalid",
		"RFC-0002 K7, §5.10: a witnessed inception (op key alice-op-1) whose witnesses are alice-op-1, witness-1 and witness-2: a witness is the op key (E_KEL).",
		keyLog(k7op.env), keyInvalid("E_KEL"))
	k7rot := g.inceptW("alice-x witness rotation key inception", "alice-op-1", 2, rots(1, 3), g.wit(2, 86400, "alice-rot-1", "witness-1", "witness-2"))
	add("witnessed-k7-committed", "invalid",
		"RFC-0002 K7, §5.10: a witnessed inception committing to alice-rot-1 to alice-rot-3 whose witnesses are alice-rot-1, witness-1 and witness-2: nextdigest(alice-rot-1, inception) is one of its next digests (E_KEL).",
		keyLog(k7rot.env), keyInvalid("E_KEL"))

	// K9 clause 4: a witnessed rotation's witnesses are not its op key,
	// the op key of an event of Anc(R), or a key it commits to.
	k9 := func(name, desc string, w *keylog.Witnesses) {
		r := g.rotate(ax, rot{label: "alice-x rotation 1 " + name, op: "alice-op-2", rots: rots(4, 6), witnesses: w,
			signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
		add(name, "invalid", "RFC-0002 K9 clause 4, §5.10: the witnessed inception of alice-x, then a witnessed rotation 1 (alice-op-2, committing to alice-rot-4 to alice-rot-6, signed by alice-rot-1, alice-rot-2 and alice-op-2) "+desc+" (E_KEL).",
			keyLog(ax.env, r.env), keyInvalid("E_KEL"))
	}
	k9("witnessed-k9-new-op-key", "whose witnesses are alice-op-2, witness-1 and witness-2: a witness is its own op key", g.wit(2, 86400, "alice-op-2", "witness-1", "witness-2"))
	k9("witnessed-k9-ancestor-op-key", "whose witnesses are alice-op-1, witness-1 and witness-2: a witness is the op key of the inception, in Anc(rotation 1)", g.wit(2, 86400, "alice-op-1", "witness-1", "witness-2"))
	k9("witnessed-k9-own-next", "whose witnesses are alice-rot-4, witness-1 and witness-2: nextdigest(alice-rot-4, rotation 1) is one of its own next digests", g.wit(2, 86400, "alice-rot-4", "witness-1", "witness-2"))
	xTermBad := g.rotate(ax, rot{label: "alice-x witnessed terminal rotation 1 naming alice-op-1", witnesses: g.wit(2, 86400, "alice-op-1", "witness-1", "witness-2"),
		signers: sig("alice-rot-1", "alice-rot-2")})
	add("witnessed-k9-terminal-ancestor-op-key", "invalid",
		"RFC-0002 K9 clause 4: the witnessed inception of alice-x, then a witnessed terminal rotation 1 (no key, no next) whose witnesses are alice-op-1, witness-1 and witness-2: a witness is the op key of the inception, in Anc(rotation 1), even without a key of its own (E_KEL).",
		keyLog(ax.env, xTermBad.env), keyInvalid("E_KEL"))
	xW1 := g.rotate(ax, rot{label: "alice-x plain rotation 1 naming witness-1", op: "witness-1", rots: rots(4, 6),
		signers: sig("alice-rot-1", "alice-rot-2", "witness-1")})
	add("witnessed-k9-former-witness-plain", "valid",
		"RFC-0002 K9, §5.10: the witnessed inception of alice-x, then a plain rotation 1 naming witness-1, a witness of the inception, as its op key (signed by alice-rot-1, alice-rot-2 and witness-1). Clause 4 applies to witnessed rotations only: VALID, sequence 1.",
		keyLog(ax.env, xW1.env), keyValid(g.report(xW1, -1)))
	xW2 := g.rotate(xW1, rot{label: "alice-x witnessed rotation 2 relisting witness-1", op: "alice-op-3", rots: rots(7, 9), witnesses: sw,
		signers: sig("alice-rot-4", "alice-rot-5", "alice-op-3")})
	add("witnessed-k9-former-witness", "invalid",
		"RFC-0002 K9 clause 4: witnessed-k9-former-witness-plain, then a witnessed rotation 2 (alice-op-3, signed by alice-rot-4, alice-rot-5 and alice-op-3) whose witnesses are witness-1 to witness-3: witness-1 is the op key of rotation 1, in Anc(rotation 2) (E_KEL).",
		keyLog(ax.env, xW1.env, xW2.env), keyInvalid("E_KEL"))
	xLow := g.rotate(ax, rot{label: "alice-x witnessed rotation 1 below the threshold", op: "alice-op-2", rots: rots(4, 6), witnesses: sw,
		signers: sig("alice-rot-1", "alice-op-2")})
	add("witnessed-below-threshold", "invalid",
		"RFC-0002 K9 clause 2: the witnessed inception of alice-x, then a witnessed rotation 1 signed by alice-rot-1 and alice-op-2 only (threshold 2 of the commitment). Witnesses change nothing in the authority rules: E_KEL_AUTHORITY.",
		keyLog(ax.env, xLow.env), keyInvalid("E_KEL_AUTHORITY"))
	add("witnessed-reserved-type-beside", "indeterminate",
		`RFC-0002 K1, §5.8: the witnessed inception of alice-x beside the element of reserved-type, whose payload.type "warded.key-event.witness" stays reserved. INDETERMINATE E_UNSUPPORTED_KEY_EVENT; alice-x's report is unaffected (sequence 0).`,
		keyLog(ax.env, g.witness()), keyIndet("E_UNSUPPORTED_KEY_EVENT", g.report(ax, -1)))
	xr1 := g.rotate(ax, rot{label: "alice-x rotation 1", op: "alice-op-2", rots: rots(4, 6), witnesses: sw,
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	xr1b := g.rotate(ax, rot{label: "alice-x branch rotation 1", op: "alice-op-4", rots: rots(10, 12), witnesses: sw,
		signers: sig("alice-rot-2", "alice-rot-3", "alice-op-4")})
	add("witnessed-fork", "indeterminate",
		"RFC-0002 §6.4, K8: the witnessed inception of alice-x and two witnessed rotations 1 (alice-op-2 signed by alice-rot-1 and alice-rot-2; alice-op-4 signed by alice-rot-2 and alice-rot-3), both authorized. INDETERMINATE E_KEL_DUPLICITY; fork 1, tip the inception.",
		keyLog(ax.env, xr1.env, xr1b.env), keyIndet("E_KEL_DUPLICITY", g.report(ax, 1)))

	// The order inside K7, and the reach of role separation (§5.10,
	// ADR-0012 clarification 8).
	add("witnessed-k7-signer-first", "invalid",
		"RFC-0002 K7: the inception of witnessed-k7-op-key, whose witness alice-op-1 is its op key (E_KEL), signed by alice-op-1 and also by mallory-op. K7 checks the signers before role separation: INVALID E_KEL_AUTHORITY.",
		keyLog(g.signKE(k7op.payload, "alice-op-1", "mallory-op")), keyInvalid("E_KEL_AUTHORITY"))
	xr2Old := g.rotate(xr1, rot{label: "alice-x witnessed rotation 2 naming alice-op-1", op: "alice-op-3", rots: rots(7, 9),
		witnesses: g.wit(2, 86400, "alice-op-1", "witness-1", "witness-2"), signers: sig("alice-rot-4", "alice-rot-5", "alice-op-3")})
	add("witnessed-k9-older-ancestor-op-key", "invalid",
		"RFC-0002 K9 clause 4: the witnessed inception of alice-x (alice-op-1), her witnessed rotation 1 (alice-op-2; witnesses witness-1 to witness-3) and a witnessed rotation 2 (alice-op-3, signed by alice-rot-4, alice-rot-5 and alice-op-3) whose witnesses are alice-op-1, witness-1 and witness-2: a witness is the op key of the inception, which is in Anc(rotation 2) although it is not its parent (E_KEL).",
		keyLog(ax.env, xr1.env, xr2Old.env), keyInvalid("E_KEL"))
	xParent := g.rotate(ax, rot{label: "alice-x witnessed rotation 1 naming rotation keys of the inception", op: "alice-op-2", rots: rots(4, 6),
		witnesses: g.wit(2, 86400, "alice-rot-1", "alice-rot-3", "witness-1"), signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	add("witnessed-k9-parent-rotation-keys", "valid",
		"RFC-0002 K9 clause 4, §5.10, ADR-0012 (clarification 8): the witnessed inception of alice-x, committing to alice-rot-1 to alice-rot-3, then a witnessed rotation 1 (alice-op-2, committing to alice-rot-4 to alice-rot-6, signed by alice-rot-1, alice-rot-2 and alice-op-2) whose witnesses are alice-rot-1, which it reveals, alice-rot-3, which only its parent committed to, and witness-1. Clause 4 reads the commitments of the rotation alone, not those of its ancestors; WO-8 forbids a witness to use such a key, and verifiers do not check it. VALID, sequence 1.",
		keyLog(ax.env, xParent.env), keyValid(g.report(xParent, -1)))
	xOwn := g.rotate(ax, rot{label: "alice-x rotation 1 witnessed-k9-new-op-key", op: "alice-op-2", rots: rots(4, 6),
		witnesses: g.wit(2, 86400, "alice-op-2", "witness-1", "witness-2"), signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2", "mallory-op")})
	add("witnessed-k9-signer-first", "invalid",
		"RFC-0002 K9 clause 2 before clause 4: the witnessed inception of alice-x and the rotation 1 of witnessed-k9-new-op-key, whose witness alice-op-2 is its own op key (E_KEL), also signed by mallory-op, which is neither a rotation key that it reveals nor its op key. Clause 2 checks the signers before clause 4 checks role separation: INVALID E_KEL_AUTHORITY.",
		keyLog(ax.env, xOwn.env), keyInvalid("E_KEL_AUTHORITY"))
	return vs
}

// ----------------------------------------------------------------------
// agreement/ (RFC-0004 B2, CP, C9b; RFC-0003 C15.2; RFC-0002 §7.5, §7.6)
// ----------------------------------------------------------------------

// witnessAgreementVectors returns the witness checkpoint vectors of M6 for
// agreements (testvectors/README.md, "Required coverage for M6
// witnesses"), then the carry-forward with witnessed participants (X6).
// Every expected result, key_freshness included, is written by hand from
// RFC-0004 §8–§9, RFC-0003 C15 and RFC-0002 §6.5–§7.6; only identifiers
// are computed.
func (g *gen) witnessAgreementVectors() []agrVector {
	var vs []agrVector
	addAt := func(name, category, at, desc string, bundle canonical.Value, exp expected) {
		vs = append(vs, agrVector{name: name, desc: desc, category: category, at: at, bundle: pretty(bundle), exp: exp})
	}
	add := func(name, category, desc string, bundle canonical.Value, exp expected) {
		addAt(name, category, verifyAt, desc, bundle, exp)
	}
	L := func(v ...canonical.Value) []canonical.Value { return v }
	rots := func(from, to int) []string { return names("alice-rot-", from, to) }
	sig := func(ks ...string) []string { return ks }
	ax, bx := g.did("alice-x"), g.did("bob-x")
	axInc, bxInc := g.incs["alice-x"], g.incs["bob-x"]
	sw := g.stdW()
	r0 := []idReport{g.report(axInc, -1)}
	one := func(r idReport) []idReport { return []idReport{r} }
	xr1 := g.rotate(axInc, rot{label: "alice-x rotation 1", op: "alice-op-2", rots: rots(4, 6), witnesses: sw,
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	xr1h := g.rotate(axInc, rot{label: "alice-x hard rotation 1", op: "alice-op-2", rots: rots(4, 6), compromised: sig("alice-op-1"), witnesses: sw,
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	// fresh2 are the checkpoints of tip by witness-1 at wT1 and witness-2
	// at wT2: KeyFresh is fresh(wT1).
	fresh2 := func(tip kev) []canonical.Value { return L(g.cp(tip, "witness-1", wT1), g.cp(tip, "witness-2", wT2)) }
	cat := func(lists ...[]canonical.Value) []canonical.Value {
		var out []canonical.Value
		for _, l := range lists {
			out = append(out, l...)
		}
		return out
	}

	// XA: alice-x (resource-owner) and bob (a did:key, counterparty).
	xa := g.wardedAgr("alice-x", "alice-x", "bob").Value()
	xaID := agreement.VersionID(xa)
	xaP := g.payload(xa, "alice-x", "resource-owner")
	xaBy := func(key string) canonical.Value { return g.signAs(xaP, key) }
	xaC := xaBy("alice-op-1")
	xaBob := g.consent(xa, "bob", "counterparty")
	xab := func(consents, dels, stats, cps []canonical.Value, kes ...kev) canonical.Value {
		b := agreement.Bundle(xa, consents...)
		if dels != nil || stats != nil {
			b = agreement.BundleWith(xa, consents, dels, stats)
		}
		b = agreement.WithKeyEvents(b, kenvs(kes...))
		if cps != nil {
			b = agreement.WithCheckpoints(b, cps)
		}
		return b
	}
	// xaSelf: both consents self-signed, alice-x's by key.
	xaSelf := func(key string, cps []canonical.Value, kes ...kev) canonical.Value {
		return xab(L(xaBy(key), xaBob), nil, nil, cps, kes...)
	}
	validXA := func(ids []idReport, fr []freshEntry, bs ...basisEntry) expected {
		return withFresh(withKeys(expValid(xaID, "WITHIN_VALIDITY"), keyRevocation, ids, bs...), fr...)
	}
	// outXA: INDETERMINATE, alice-x's consent not counted (bob's is, so
	// key_revocation stays "unsupported").
	outXA := func(code string, ids []idReport, fr []freshEntry, bs ...basisEntry) expected {
		return withFresh(withKeys(expIndet(code, xaID, []string{ax}), keyRevocation, ids, bs...), fr...)
	}

	// XX: alice-x (resource-owner) and bob-x (counterparty), both
	// witnessed; bob-x's consent self-signed by bob-op-1, his inception in
	// key_events after alice-x's events, and his checkpoints
	// (witness-1 at wT1, witness-2 at wT2) after hers.
	xx := g.wardedAgr("alice-x bob-x", "alice-x", "bob-x").Value()
	xxID := agreement.VersionID(xx)
	xxP := g.payload(xx, "alice-x", "resource-owner")
	xxBy := func(key string) canonical.Value { return g.signAs(xxP, key) }
	xxBob := g.consent(xx, "bob-x", "counterparty")
	xxbWith := func(aliceKey string, aCPs, bCPs []canonical.Value, kes ...kev) canonical.Value {
		b := agreement.Bundle(xx, xxBy(aliceKey), xxBob)
		b = agreement.WithKeyEvents(b, kenvs(append(append([]kev{}, kes...), bxInc)...))
		return agreement.WithCheckpoints(b, cat(aCPs, bCPs))
	}
	xxb := func(aliceKey string, aCPs []canonical.Value, kes ...kev) canonical.Value {
		return xxbWith(aliceKey, aCPs, fresh2(bxInc), kes...)
	}
	bobR := g.report(bxInc, -1)
	// validXX: VALID, key_revocation "fresh" (both counted participants
	// are witnessed and were found fresh).
	validXX := func(ids []idReport, fr []freshEntry, bs ...basisEntry) expected {
		return withFresh(withKeys(expValid(xxID, "WITHIN_VALIDITY"), "fresh", append(append([]idReport{}, ids...), bobR), bs...), fr...)
	}
	// outXX: INDETERMINATE, alice-x's consent not counted; bob-x's is,
	// and he is witnessed and fresh: key_revocation "fresh".
	outXX := func(code string, ids []idReport, fr []freshEntry, bs ...basisEntry) expected {
		return withFresh(withKeys(expIndet(code, xxID, []string{ax}), "fresh", append(append([]idReport{}, ids...), bobR), bs...), fr...)
	}
	bobF := freshE(bx, wT1)

	// ------------------------------------------------------------------
	// Fresh, stale, conflict (RFC-0002 §7.6, RFC-0004 C9b)
	// ------------------------------------------------------------------
	aw1 := fresh2(axInc)
	aw1P := cpPayload(aw1[0])
	add("witness-fresh", "valid",
		fmt.Sprintf("RFC-0002 §5.11, §7.6, RFC-0004 C9b, §9.3: participants alice-x and bob-x, both witnessed (witness-1 to witness-3, threshold 2, max_age 86400), each consent self-signed by the op key of the inception; witness_checkpoints holds, for each, a checkpoint of the inception by witness-1 at %s and one by witness-2 at %s. The first checkpoint payload is %s; its checkpoint_id, hashref(\"warded/v1/witness-checkpoint-id\", payload), is %s; its signature is over M(\"warded/v1/witness-checkpoint\", payload). KeyFresh is fresh(%s) for both (the second greatest of the per-witness times). VALID; key_revocation fresh; key_freshness [fresh at %s] for each.",
			wT1, wT2, canonical.Encode(aw1P), keylog.CheckpointID(aw1P), wT1, wT1),
		xxb("alice-op-1", aw1, axInc), validXX(r0, []freshEntry{freshE(ax, wT1), bobF}))
	at10 := "2026-12-10T12:00:00Z"
	quorum := L(g.cp(axInc, "witness-1", "2026-12-10T09:00:00Z"), g.cp(axInc, "witness-1", "2026-12-10T11:00:00Z"),
		g.cp(axInc, "witness-2", "2026-12-09T13:00:00Z"), g.cp(axInc, "witness-3", "2026-12-09T11:59:59Z"))
	bob10 := L(g.cp(bxInc, "witness-1", "2026-12-10T11:00:00Z"), g.cp(bxInc, "witness-2", "2026-12-10T11:30:00Z"))
	addAt("witness-quorum-time", "valid", at10,
		"RFC-0002 §7.6 KF4 (the worked example): verified at 2026-12-10T12:00:00Z; alice-x's checkpoints of her inception are by witness-1 at 09:00:00Z and 11:00:00Z (2026-12-10), witness-2 at 2026-12-09T13:00:00Z and witness-3 at 2026-12-09T11:59:59Z, one second older than max_age. Per witness, the latest in the window: witness-1 11:00:00Z, witness-2 2026-12-09T13:00:00Z; witness-3 has none. Two witnesses reach the threshold, and witnessed_at is the second greatest: 2026-12-09T13:00:00Z. bob-x's checkpoints are by witness-1 at 11:00:00Z and witness-2 at 11:30:00Z (2026-12-10): fresh(2026-12-10T11:00:00Z). VALID; key_revocation fresh.",
		xxbWith("alice-op-1", quorum, bob10, axInc), validXX(r0, []freshEntry{freshE(ax, "2026-12-09T13:00:00Z"), freshE(bx, "2026-12-10T11:00:00Z")}))
	add("witness-one-checkpoint", "indeterminate",
		"RFC-0002 §7.6 KF4, RFC-0004 C9b: participants alice-x and bob (a did:key); one checkpoint of alice-x's inception, by witness-1 at "+wT1+" (threshold 2). alice-x's consent passes C9a and is noted at C9b: INDETERMINATE E_KEY_STATE_STALE, state PROPOSED, missing [alice-x]; key_revocation unsupported (only bob's consent counted); key_freshness [{alice-x, stale, null}].",
		xaSelf("alice-op-1", L(g.cp(axInc, "witness-1", wT1)), axInc), outXA("E_KEY_STATE_STALE", r0, []freshEntry{staleE(ax)}))
	add("witness-same-witness-twice", "indeterminate",
		"RFC-0002 §7.6 KF4: two checkpoints of alice-x's inception, both by witness-1 (at "+wT1+" and "+wT2+"). A witness counts once: one witness, below the threshold. INDETERMINATE E_KEY_STATE_STALE, missing [alice-x].",
		xaSelf("alice-op-1", L(g.cp(axInc, "witness-1", wT1), g.cp(axInc, "witness-1", wT2)), axInc), outXA("E_KEY_STATE_STALE", r0, []freshEntry{staleE(ax)}))
	add("witness-undesignated-key", "indeterminate",
		"RFC-0002 §7.6 KF2: a checkpoint of alice-x's inception by witness-1 at "+wT1+", and a checkpoint for alice-x by witness-4, which Witnesses(alice-x) does not designate, naming at sequence 1 a head that no key event has. The second is not relevant: it is ignored, not a conflict. INDETERMINATE E_KEY_STATE_STALE, missing [alice-x].",
		xaSelf("alice-op-1", L(g.cp(axInc, "witness-1", wT1), g.cpOf(ax, 1, fillerID("alice-x head unknown to the key events"), "witness-4", wT2)), axInc),
		outXA("E_KEY_STATE_STALE", r0, []freshEntry{staleE(ax)}))
	add("witness-age-max-age", "valid",
		"RFC-0002 §7.6 KF4: checkpoints of alice-x's inception by witness-1 at 2026-12-07T12:00:00Z (exactly max_age, 86400 s, before the verification time: in the window, inclusive) and witness-2 at "+wT2+". VALID; key_revocation unsupported (bob is a did:key); key_freshness [{alice-x, fresh, 2026-12-07T12:00:00Z}].",
		xaSelf("alice-op-1", L(g.cp(axInc, "witness-1", "2026-12-07T12:00:00Z"), g.cp(axInc, "witness-2", wT2)), axInc),
		validXA(r0, []freshEntry{freshE(ax, "2026-12-07T12:00:00Z")}))
	add("witness-age-max-age-plus-1", "indeterminate",
		"RFC-0002 §7.6 KF4: as witness-age-max-age with witness-1's checkpoint at 2026-12-07T11:59:59Z, max_age + 1 s old: outside the window. INDETERMINATE E_KEY_STATE_STALE, missing [alice-x].",
		xaSelf("alice-op-1", L(g.cp(axInc, "witness-1", "2026-12-07T11:59:59Z"), g.cp(axInc, "witness-2", wT2)), axInc),
		outXA("E_KEY_STATE_STALE", r0, []freshEntry{staleE(ax)}))
	add("witness-issued-at-verification-time", "valid",
		"RFC-0002 §7.6 KF2: checkpoints of alice-x's inception by witness-1 at "+verifyAt+" (the verification time: relevant) and witness-2 at "+wT2+". VALID; key_freshness [{alice-x, fresh, "+wT2+"}] (the second greatest).",
		xaSelf("alice-op-1", L(g.cp(axInc, "witness-1", verifyAt), g.cp(axInc, "witness-2", wT2)), axInc),
		validXA(r0, []freshEntry{freshE(ax, wT2)}))
	add("witness-issued-after-verification-time", "indeterminate",
		"RFC-0002 §7.6 KF2: as witness-issued-at-verification-time with witness-1's checkpoint at 2026-12-08T12:00:01Z, one second after the verification time: not relevant, ignored. INDETERMINATE E_KEY_STATE_STALE, missing [alice-x].",
		xaSelf("alice-op-1", L(g.cp(axInc, "witness-1", "2026-12-08T12:00:01Z"), g.cp(axInc, "witness-2", wT2)), axInc),
		outXA("E_KEY_STATE_STALE", r0, []freshEntry{staleE(ax)}))
	add("witness-checkpoint-of-parent", "valid",
		"RFC-0002 §7.6 KF2, KF3: alice-x's witnessed soft rotation 1 (alice-op-2) is in key_events and signs her consent; the checkpoints (witness-1 at "+wT1+", witness-2 at "+wT2+") name the inception, the parent of the tip: a key event of alice-x at its sequence, so they are consistent and count. VALID; report sequence 1; key_basis []; key_freshness [{alice-x, fresh, "+wT1+"}].",
		xaSelf("alice-op-2", fresh2(axInc), axInc, xr1), validXA(one(g.report(xr1, -1)), []freshEntry{freshE(ax, wT1)}))
	add("witness-conflict-after-verification-time", "valid",
		"RFC-0002 §7.6 KF2, KF3: fresh checkpoints of alice-x's inception (witness-1 at "+wT1+", witness-2 at "+wT2+"), plus a checkpoint by witness-3 dated 2026-12-08T12:00:01Z naming at sequence 1 a head that no key event has. Dated after the verification time, it is not relevant: no conflict. VALID; key_freshness [{alice-x, fresh, "+wT1+"}].",
		xaSelf("alice-op-1", append(fresh2(axInc), g.cpOf(ax, 1, fillerID("alice-x head after the verification time"), "witness-3", "2026-12-08T12:00:01Z")), axInc),
		validXA(r0, []freshEntry{freshE(ax, wT1)}))
	add("witness-wrong-sequence", "indeterminate",
		"RFC-0002 §7.6 KF3: fresh checkpoints of alice-x's inception, plus one by witness-3 at "+wT3+" naming the inception's event_id at sequence 1. No key event of alice-x has that head at that sequence: a conflict, which outweighs the quorum. INDETERMINATE E_KEY_STATE_CONFLICT, missing [alice-x]; key_freshness [{alice-x, conflict, null}].",
		xaSelf("alice-op-1", append(fresh2(axInc), g.cpOf(ax, 1, axInc.id, "witness-3", wT3)), axInc),
		outXA("E_KEY_STATE_CONFLICT", r0, []freshEntry{conflictE(ax)}))
	add("witness-conflict-older-than-max-age", "indeterminate",
		"RFC-0002 §7.6 KF3 (no lower time bound): fresh checkpoints of alice-x's inception (witness-1 at "+wT1+", witness-2 at "+wT2+"), plus one by witness-3 at 2026-11-01T00:00:00Z, far older than max_age, naming at sequence 1 a head that no key event has. Too old to count for freshness (KF4), it still shows that an event is missing: INDETERMINATE E_KEY_STATE_CONFLICT, missing [alice-x]; key_freshness [{alice-x, conflict, null}].",
		xaSelf("alice-op-1", append(fresh2(axInc), g.cpOf(ax, 1, fillerID("alice-x head older than max_age"), "witness-3", "2026-11-01T00:00:00Z")), axInc),
		outXA("E_KEY_STATE_CONFLICT", r0, []freshEntry{conflictE(ax)}))
	add("witness-head-of-other-identity", "indeterminate",
		"RFC-0002 §7.6 KF2: participants alice-x and bob-x with fresh checkpoints of both inceptions, plus witness-3's checkpoint for bob-x at "+wT3+" naming at sequence 0 the event_id of alice-x's inception. The bundle holds that event, but it is no event of bob-x: a conflict for bob-x, and nothing for alice-x. INDETERMINATE E_KEY_STATE_CONFLICT, missing [bob-x]; key_revocation fresh (alice-x's consent counted, and she is fresh); key_freshness [{alice-x, fresh, "+wT1+"}, {bob-x, conflict, null}].",
		xxbWith("alice-op-1", fresh2(axInc), append(fresh2(bxInc), g.cpOf(bx, 0, axInc.id, "witness-3", wT3)), axInc),
		withFresh(withKeys(expIndet("E_KEY_STATE_CONFLICT", xxID, []string{bx}), "fresh", []idReport{g.report(axInc, -1), bobR}), freshE(ax, wT1), conflictE(bx)))
	xAge := g.rotate(axInc, rot{label: "alice-x rotation 1 with max_age 3600", op: "alice-op-2", rots: rots(4, 6),
		witnesses: g.wit(2, 3600, "witness-1", "witness-2", "witness-3"), signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	add("witness-tip-max-age", "indeterminate",
		"RFC-0002 §6.4 Witnesses(X), §7.6 KF4: alice-x's witnessed rotation 1 (alice-op-2) keeps witness-1 to witness-3 and lowers max_age from 86400 to 3600; alice-op-2 signs her consent; checkpoints of rotation 1 by witness-1 at 2026-12-08T11:00:00Z (exactly 3600 s old: in the window) and witness-2 at 2026-12-08T10:59:59Z (3601 s: outside). The configuration of the tip governs, not the inception's: INDETERMINATE E_KEY_STATE_STALE, missing [alice-x]; report sequence 1.",
		xaSelf("alice-op-2", L(g.cp(xAge, "witness-1", "2026-12-08T11:00:00Z"), g.cp(xAge, "witness-2", "2026-12-08T10:59:59Z")), axInc, xAge),
		outXA("E_KEY_STATE_STALE", one(g.report(xAge, -1)), []freshEntry{staleE(ax)}))
	addAt("witness-fresh-year-0001", "valid", "0001-01-01T00:01:00Z",
		"RFC-0006 §4.2, RFC-0002 §7.6 KF4: verified at 0001-01-01T00:01:00Z with checkpoints of alice-x's inception by witness-1 at 0001-01-01T00:00:00Z and witness-2 at 0001-01-01T00:00:30Z. secs(at) - max_age = 60 - 86400 is negative and compared as a signed integer: both are in the window. VALID, window BEFORE_VALIDITY; key_freshness [{alice-x, fresh, 0001-01-01T00:00:00Z}].",
		xaSelf("alice-op-1", L(g.cp(axInc, "witness-1", "0001-01-01T00:00:00Z"), g.cp(axInc, "witness-2", "0001-01-01T00:00:30Z")), axInc),
		withFresh(withKeys(expValid(xaID, "BEFORE_VALIDITY"), keyRevocation, r0), freshE(ax, "0001-01-01T00:00:00Z")))

	// ------------------------------------------------------------------
	// S4 with witnesses (ADR-0009 scenario S4, ADR-0012)
	// ------------------------------------------------------------------
	add("witness-s4-within-max-age", "adversarial",
		"ADR-0012, ADR-0009 scenario S4: alice-x's hard rotation 1 (alice-op-2, declaring alice-op-1 compromised, witnessed) is withheld; Mallory, who holds alice-op-1, signs alice-x's consent with it. The checkpoints name the inception (witness-1 at "+wT1+", witness-2 at "+wT2+"), within max_age. Witnesses bound the exposure to max_age; they do not close it: VALID; key_revocation fresh; key_freshness [{alice-x, fresh, "+wT1+"}, {bob-x, fresh, "+wT1+"}].",
		xxb("alice-op-1", fresh2(axInc), axInc), validXX(r0, []freshEntry{freshE(ax, wT1), bobF}))
	old2 := L(g.cp(axInc, "witness-1", "2026-12-07T11:00:00Z"), g.cp(axInc, "witness-2", "2026-12-07T11:30:00Z"))
	add("witness-s4-beyond-max-age", "adversarial",
		"ADR-0012, RFC-0004 C9b: as witness-s4-within-max-age with the inception's checkpoints dated 2026-12-07T11:00:00Z and 11:30:00Z, more than max_age before the verification time. INDETERMINATE E_KEY_STATE_STALE, missing [alice-x]; key_revocation fresh (bob-x's consent counted, and he is fresh).",
		xxb("alice-op-1", old2, axInc), outXX("E_KEY_STATE_STALE", r0, []freshEntry{staleE(ax), bobF}))
	s4c := append(fresh2(axInc), g.cp(xr1h, "witness-1", "2026-12-08T11:45:00Z"))
	add("witness-s4-conflict", "adversarial",
		"ADR-0012, RFC-0002 §7.6 KF3: as witness-s4-within-max-age plus witness-1's checkpoint of the withheld hard rotation 1 (sequence 1, its event_id) at 11:45:00Z. That head is in no presented key event: a conflict. INDETERMINATE E_KEY_STATE_CONFLICT, missing [alice-x]; key_freshness alice-x conflict.",
		xxb("alice-op-1", s4c, axInc), outXX("E_KEY_STATE_CONFLICT", r0, []freshEntry{conflictE(ax), bobF}))
	add("witness-s4-rotation-presented", "indeterminate",
		"RFC-0004 C9a, C9b: witness-s4-conflict with the hard rotation 1 added to key_events. C9a runs first: alice-op-1 is declared, E_KEY_COMPROMISED. Every checkpoint is now consistent; per witness, the latest is witness-1's 11:45:00Z and witness-2's "+wT2+": fresh("+wT2+"). INDETERMINATE E_KEY_COMPROMISED, missing [alice-x]; report sequence 1, compromised [alice-op-1]; key_freshness alice-x fresh at "+wT2+".",
		xxb("alice-op-1", s4c, axInc, xr1h), outXX("E_KEY_COMPROMISED", one(g.report(xr1h, -1, "alice-op-1")), []freshEntry{freshE(ax, wT2), bobF}))
	add("witness-compromised-and-stale", "indeterminate",
		"RFC-0004 C9a before C9b: alice-x's hard rotation 1 declaring alice-op-1 is presented, no checkpoints; her consent is signed by alice-op-1. INDETERMINATE E_KEY_COMPROMISED (C9a), missing [alice-x]; key_freshness [{alice-x, stale, null}].",
		xaSelf("alice-op-1", nil, axInc, xr1h), outXA("E_KEY_COMPROMISED", one(g.report(xr1h, -1, "alice-op-1")), []freshEntry{staleE(ax)}))

	// ------------------------------------------------------------------
	// Gaps, missing logs and withheld adoptions (RFC-0002 §6.4, §7.6 KF1
	// and KF2, §9.3)
	// ------------------------------------------------------------------
	xr2 := g.rotate(xr1, rot{label: "alice-x rotation 2", op: "alice-op-3", rots: rots(7, 9), witnesses: sw,
		signers: sig("alice-rot-4", "alice-rot-5", "alice-op-3")})
	add("witness-gap-fresh", "indeterminate",
		"RFC-0002 §7.1 KS2, §7.6, RFC-0004 C9a before C9b: alice-x's inception and witnessed rotation 2 without rotation 1 (a gap); fresh checkpoints of the inception (witness-1 at "+wT1+", witness-2 at "+wT2+"); her consent signed by alice-op-1. KeyFresh is fresh("+wT1+"), but KeyState notes the gap: INDETERMINATE E_KEL_MISSING, missing [alice-x]; report from the inception (sequence 0); key_freshness [{alice-x, fresh, "+wT1+"}].",
		xaSelf("alice-op-1", fresh2(axInc), axInc, xr2), outXA("E_KEL_MISSING", r0, []freshEntry{freshE(ax, wT1)}))
	add("witness-gap-dangling-head", "indeterminate",
		"RFC-0002 §6.4, §7.6 KF2, KF3: witness-gap-fresh plus witness-3's checkpoint of rotation 2 (sequence 2, its event_id) at "+wT3+". Rotation 2 is presented but dangling, so it is not in E(alice-x): the checkpoint conflicts. INDETERMINATE E_KEL_MISSING (C9a first), missing [alice-x]; key_freshness [{alice-x, conflict, null}].",
		xaSelf("alice-op-1", append(fresh2(axInc), g.cp(xr2, "witness-3", wT3)), axInc, xr2), outXA("E_KEL_MISSING", r0, []freshEntry{conflictE(ax)}))
	add("witness-log-missing", "indeterminate",
		"RFC-0002 §6.4 Witnesses(X), §7.5, §7.6 KF1: checkpoints of alice-x's inception (witness-1 at "+wT1+", witness-2 at "+wT2+") with key_events []. Without a resolved inception, Witnesses(alice-x) is none: she is unwitnessed, and the checkpoints have no effect. INDETERMINATE E_KEL_MISSING (KS1), missing [alice-x]; alice-x reported with tip, sequence, terminal and fork null; key_freshness [].",
		xaSelf("alice-op-1", fresh2(axInc)), outXA("E_KEL_MISSING", one(noReport(ax)), nil))
	awInc, bwInc := g.incs["alice-w"], g.incs["bob-w"]
	ww := g.wardedAgr("alice-w bob-w", "alice-w", "bob-w").Value()
	wwID := agreement.VersionID(ww)
	wwIDs := []idReport{g.report(awInc, -1), g.report(bwInc, -1)}
	wwb := func(key string) canonical.Value {
		return agreement.WithKeyEvents(agreement.Bundle(ww, g.signAs(g.payload(ww, "alice-w", "resource-owner"), key),
			g.consent(ww, "bob-w", "counterparty")), kenvs(awInc, bwInc))
	}
	adoption := g.rotate(awInc, rot{label: "alice-w witnessed rotation 1", op: "alice-op-2", rots: rots(4, 6), witnesses: sw,
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	wwValid := withFresh(withKeys(expValid(wwID, "WITHIN_VALIDITY"), "unchecked", wwIDs))
	add("witness-adoption-withheld", "adversarial",
		"ADR-0012 (R4), RFC-0002 §9.3: participants alice-w and bob-w, plain inceptions in key_events. alice-w adopted witnesses in a witnessed rotation 1 (alice-op-2), which is withheld, and her consent is signed by alice-op-1, her key before the adoption. The presented tip designates no witnesses and nothing shows the adoption: VALID; key_revocation unchecked, never fresh; key_freshness [].",
		wwb("alice-op-1"), wwValid)
	add("witness-adoption-withheld-checkpoint", "adversarial",
		"RFC-0002 §7.6 KF1, ADR-0012 (R4): witness-adoption-withheld plus witness-1's checkpoint of the withheld rotation 1 (sequence 1, its event_id) at "+wT1+". alice-w is unwitnessed in the presented key events: KF1 returns before any checkpoint is read, so a key that no presented tip designates shows no conflict. VALID; key_revocation unchecked; key_freshness [].",
		agreement.WithCheckpoints(wwb("alice-op-1"), L(g.cp(adoption, "witness-1", wT1))), wwValid)
	add("witness-adoption-withheld-new-key", "indeterminate",
		"RFC-0002 §7.1 KS3, §9.3: witness-adoption-withheld with alice-w's consent signed by alice-op-2, the op key that the withheld rotation 1 introduces. INDETERMINATE E_KEY_UNKNOWN, missing [alice-w]; key_revocation unchecked (bob-w's consent counted); key_freshness [].",
		wwb("alice-op-2"), withFresh(withKeys(expIndet("E_KEY_UNKNOWN", wwID, []string{g.did("alice-w")}), "unchecked", wwIDs)))

	// ------------------------------------------------------------------
	// Delegated consents and statuses (RFC-0003 C15.2, S8)
	// ------------------------------------------------------------------
	dRoot := g.dbase("alice-x", "agent-a", "alice-x root")
	dL := g.link(dRoot) // signed by alice-op-1
	dSt := g.status("alice-x", stAt, []string{dL.id}, nil)
	xaD := g.dconsent(xa, "alice-x", "resource-owner", "agent-a", dL.id)
	entry := authEntry{Participant: ax, Signer: g.did("agent-a"), Chain: []string{dL.id}, StatusTimes: times(stAt)}
	add("witness-delegated-fresh", "valid",
		"RFC-0003 C15.2, RFC-0004 §9.3: alice-x's consent given by agent-a through a one-link chain issued by alice-x (signed by alice-op-1), with her fresh status (signed by alice-op-1, issued at "+stAt+"); fresh checkpoints of her inception. VALID; delegation_revocation fresh; key_revocation unsupported (bob); key_freshness [{alice-x, fresh, "+wT1+"}].",
		xab(L(xaD, xaBob), L(dL.env), L(dSt), fresh2(axInc), axInc),
		withAuth(validXA(r0, []freshEntry{freshE(ax, wT1)}), "fresh", entry))
	add("witness-delegated-stale", "indeterminate",
		"RFC-0003 C15.2: witness-delegated-fresh without checkpoints. The root issuer alice-x is witnessed and stale: the chain is not counted. INDETERMINATE E_KEY_STATE_STALE, missing [alice-x], authority []; key_freshness [{alice-x, stale, null}].",
		xab(L(xaD, xaBob), L(dL.env), L(dSt), nil, axInc), outXA("E_KEY_STATE_STALE", r0, []freshEntry{staleE(ax)}))
	unknownHead := g.cpOf(ax, 1, fillerID("alice-x head unknown to the key events"), "witness-3", wT3)
	add("witness-delegated-conflict", "indeterminate",
		"RFC-0003 C15.2, RFC-0002 §7.6 KF3: witness-delegated-fresh plus witness-3's checkpoint at "+wT3+" naming at sequence 1 a head that no key event has. The root issuer alice-x conflicts: the chain is not counted. INDETERMINATE E_KEY_STATE_CONFLICT, missing [alice-x], authority []; key_freshness [{alice-x, conflict, null}].",
		xab(L(xaD, xaBob), L(dL.env), L(dSt), append(fresh2(axInc), unknownHead), axInc), outXA("E_KEY_STATE_CONFLICT", r0, []freshEntry{conflictE(ax)}))
	noneRoot := dRoot
	noneRoot.Nonce = nonce("delegation alice-x root check none")
	noneRoot.Check, noneRoot.NotAfter = authority.CheckNone, dNA24h
	noneL := g.link(noneRoot)
	add("witness-delegated-check-none-stale", "indeterminate",
		"RFC-0003 C15.2: alice-x's consent given by agent-a through a check=none root of alice-x (window 2026-12-08T00:00:00Z to 2026-12-09T00:00:00Z), without a status and without checkpoints. The key state of the root issuer is examined whatever the revocation.check of the links: INDETERMINATE E_KEY_STATE_STALE, missing [alice-x], authority []; key_freshness [{alice-x, stale, null}].",
		xab(L(g.dconsent(xa, "alice-x", "resource-owner", "agent-a", noneL.id), xaBob), L(noneL.env), nil, nil, axInc),
		outXA("E_KEY_STATE_STALE", r0, []freshEntry{staleE(ax)}))
	expRoot := dRoot
	expRoot.Nonce = nonce("delegation alice-x root expired")
	expRoot.NotAfter = "2026-12-08T11:00:00Z"
	expL := g.link(expRoot)
	add("witness-delegated-expired-and-stale", "indeterminate",
		"RFC-0003 C15 order: a root of alice-x whose window ends at 2026-12-08T11:00:00Z, before the verification time, its fresh status, and no checkpoints. C15.1 runs before C15.2: INDETERMINATE E_AUTHORITY_EXPIRED, missing [alice-x]; key_freshness alice-x stale.",
		xab(L(g.dconsent(xa, "alice-x", "resource-owner", "agent-a", expL.id), xaBob), L(expL.env), L(g.status("alice-x", stAt, []string{expL.id}, nil)), nil, axInc),
		outXA("E_AUTHORITY_EXPIRED", r0, []freshEntry{staleE(ax)}))
	add("witness-delegated-stale-and-status-stale", "indeterminate",
		"RFC-0003 C15 order: witness-delegated-stale with alice-x's status issued at 2026-12-07T09:00:00Z, older than the link's max_age (86400 s). C15.2 runs before the status freshness check: INDETERMINATE E_KEY_STATE_STALE, missing [alice-x].",
		xab(L(xaD, xaBob), L(dL.env), L(g.status("alice-x", "2026-12-07T09:00:00Z", []string{dL.id}, nil)), nil, axInc),
		outXA("E_KEY_STATE_STALE", r0, []freshEntry{staleE(ax)}))
	revoke := g.status("alice-x", stAt, nil, []string{dL.id})
	revBundle := xab(L(xaD, xaBob), L(dL.env), L(revoke), fresh2(axInc), axInc)
	add("witness-revoking-status-fresh", "invalid",
		"RFC-0003 C14, ADR-0012 (polarity): alice-x's status (signed by alice-op-1) lists her root in revoked; her checkpoints are fresh at the verification time. INVALID E_REVOKED.",
		revBundle, expInvalid("E_REVOKED"))
	addAt("witness-revoking-status-stale", "invalid", "2026-12-09T12:00:00Z",
		"RFC-0003 C14 before C15, ADR-0012 (polarity): the bundle of witness-revoking-status-fresh verified at 2026-12-09T12:00:00Z, when alice-x is stale (her checkpoints are more than max_age old). Staleness never weakens a revocation: INVALID E_REVOKED.",
		revBundle, expInvalid("E_REVOKED"))
	add("witness-revoking-status-conflict", "invalid",
		"RFC-0003 C14 before C15, ADR-0012 (polarity): witness-revoking-status-fresh plus witness-3's checkpoint at "+wT3+" naming at sequence 1 a head that no key event has, so that alice-x conflicts. A conflict never weakens a revocation either: INVALID E_REVOKED.",
		xab(L(xaD, xaBob), L(dL.env), L(revoke), append(fresh2(axInc), unknownHead), axInc), expInvalid("E_REVOKED"))
	// AW22: a stale witnessed identity that only issues a status.
	tp := g.twoParty().Value()
	tpID := agreement.VersionID(tp)
	add("witness-status-issuer-stale", "valid",
		"RFC-0004 S8, RFC-0002 §7.5: the reference two-party agreement (alice and bob, did:keys, self-signed) with one status of alice-x (signed by alice-op-1, nothing listed) and alice-x's inception, no checkpoints. S8 judges alice-x's key state; nothing she issued is relied on, so her staleness gates nothing. VALID; identities alice-x; key_freshness [{alice-x, stale, null}].",
		agreement.WithKeyEvents(agreement.BundleWith(tp, g.allConsents(tp), nil, L(g.status("alice-x", stAt, nil, nil))), kenvs(axInc)),
		withFresh(withKeys(expValid(tpID, "WITHIN_VALIDITY"), keyRevocation, r0), staleE(ax)))
	add("witness-unjudged-identity", "valid",
		"RFC-0002 §7.5: the reference two-party agreement (alice and bob, did:keys) with one checkpoint of alice-x's inception and no key events. A checkpoint for an identity the run does not judge has no effect. VALID; identities []; key_freshness [].",
		agreement.WithCheckpoints(g.fullBundle(tp), L(g.cp(axInc, "witness-1", wT1))),
		withFresh(expValid(tpID, "WITHIN_VALIDITY")))

	// ------------------------------------------------------------------
	// key_revocation, drops, forks, reconfigurations, terminal tips
	// ------------------------------------------------------------------
	add("witness-did-key-participant", "valid",
		"RFC-0002 §9.4: participants alice-x (fresh: checkpoints of her inception by witness-1 at "+wT1+" and witness-2 at "+wT2+") and bob (a did:key). VALID; key_revocation unsupported; key_freshness [{alice-x, fresh, "+wT1+"}].",
		xaSelf("alice-op-1", fresh2(axInc), axInc), validXA(r0, []freshEntry{freshE(ax, wT1)}))
	xw := g.wardedAgr("alice-x bob-w", "alice-x", "bob-w").Value()
	xwID := agreement.VersionID(xw)
	binc := g.incs["bob-w"]
	xwBob := g.consent(xw, "bob-w", "counterparty")
	add("witness-unwitnessed-participant", "valid",
		"RFC-0002 §9.4: participants alice-x (fresh) and bob-w (a plain did:warded), both self-signed. VALID; key_revocation unchecked (bob-w is unwitnessed); key_freshness [{alice-x, fresh, "+wT1+"}].",
		agreement.WithCheckpoints(agreement.WithKeyEvents(agreement.Bundle(xw, g.consent(xw, "alice-x", "resource-owner"), xwBob), kenvs(axInc, binc)), fresh2(axInc)),
		withFresh(withKeys(expValid(xwID, "WITHIN_VALIDITY"), "unchecked", []idReport{g.report(axInc, -1), g.report(binc, -1)}), freshE(ax, wT1)))
	xPlain := g.rotate(axInc, rot{label: "alice-x plain rotation 1", op: "alice-op-2", rots: rots(4, 6),
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	add("witness-dropped", "valid",
		"RFC-0002 §5.10, §6.4: participants alice-x and bob-w; alice-x's plain rotation 1 (alice-op-2) drops her witnesses, and alice-op-2 signs her consent; no checkpoints. Witnesses(alice-x) is none: C9b passes. VALID; key_revocation unchecked; key_freshness [].",
		agreement.WithKeyEvents(agreement.Bundle(xw, g.signAs(g.payload(xw, "alice-x", "resource-owner"), "alice-op-2"), xwBob), kenvs(axInc, xPlain, binc)),
		withFresh(withKeys(expValid(xwID, "WITHIN_VALIDITY"), "unchecked", []idReport{g.report(xPlain, -1), g.report(binc, -1)})))
	xr1b := g.rotate(axInc, rot{label: "alice-x branch rotation 1", op: "alice-op-4", rots: rots(10, 12), witnesses: sw,
		signers: sig("alice-rot-2", "alice-rot-3", "alice-op-4")})
	forkCPs := fresh2(xr1)
	add("witness-fork-superseded", "valid",
		"RFC-0002 §6.4, §7.1 KS6, §7.6: a fork of alice-x at sequence 1 (witnessed rotations naming alice-op-2 and alice-op-4); checkpoints of the first branch (witness-1 at "+wT1+", witness-2 at "+wT2+"), consistent since that rotation is presented; consent signed by alice-op-1, introduced before the fork. Witnesses(alice-x) are those of the last event of the prefix, the inception. VALID; report fork 1, tip the inception; key_basis [{alice-x, alice-op-1, superseded}]; key_freshness [{alice-x, fresh, "+wT1+"}].",
		xaSelf("alice-op-1", forkCPs, axInc, xr1, xr1b),
		validXA(one(g.report(axInc, 1)), []freshEntry{freshE(ax, wT1)}, g.basis("alice-x", "alice-op-1", "superseded")))
	add("witness-fork-duplicity", "indeterminate",
		"RFC-0002 §7.1 KS4, RFC-0004 C9a before C9b: witness-fork-superseded with the consent signed by alice-op-2, which only one branch introduces. INDETERMINATE E_KEL_DUPLICITY, missing [alice-x]; report fork 1; key_freshness [{alice-x, fresh, "+wT1+"}].",
		xaSelf("alice-op-2", forkCPs, axInc, xr1, xr1b),
		outXA("E_KEL_DUPLICITY", one(g.report(axInc, 1)), []freshEntry{freshE(ax, wT1)}))
	xRe := g.rotate(axInc, rot{label: "alice-x rotation 1 reconfiguring the witnesses", op: "alice-op-2", rots: rots(4, 6),
		witnesses: g.wit(2, 86400, "witness-2", "witness-3", "witness-4"), signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	reR := one(g.report(xRe, -1))
	add("witness-reconfigured-old-witness", "indeterminate",
		"RFC-0002 §6.4 Witnesses(X): alice-x's witnessed rotation 1 (alice-op-2) designates witness-2 to witness-4 (threshold 2) in place of witness-1 to witness-3, and signs her consent; checkpoints of rotation 1 by witness-1 at "+wT1+" and witness-2 at "+wT2+". witness-1 is no longer designated. INDETERMINATE E_KEY_STATE_STALE, missing [alice-x].",
		xaSelf("alice-op-2", fresh2(xRe), axInc, xRe), outXA("E_KEY_STATE_STALE", reR, []freshEntry{staleE(ax)}))
	add("witness-reconfigured", "valid",
		"RFC-0002 §6.4 Witnesses(X): as witness-reconfigured-old-witness with checkpoints of rotation 1 by witness-2 at "+wT2+" and witness-4 at "+wT1+". VALID; key_freshness [{alice-x, fresh, "+wT1+"}].",
		xaSelf("alice-op-2", L(g.cp(xRe, "witness-2", wT2), g.cp(xRe, "witness-4", wT1)), axInc, xRe), validXA(reR, []freshEntry{freshE(ax, wT1)}))
	add("witness-reconfiguration-withheld", "adversarial",
		"RFC-0002 §7.6 KF3: the reconfiguring rotation 1 of witness-reconfigured is withheld; alice-op-1 signs alice-x's consent; checkpoints of the inception by witness-2 at "+wT2+" and witness-3 at "+wT3+", plus witness-1's checkpoint of the withheld rotation 1 at "+wT1+". Witnesses(alice-x) are the inception's, which designate witness-1: its checkpoint is relevant and names a head no presented key event has. INDETERMINATE E_KEY_STATE_CONFLICT, missing [alice-x].",
		xaSelf("alice-op-1", L(g.cp(xRe, "witness-1", wT1), g.cp(axInc, "witness-2", wT2), g.cp(axInc, "witness-3", wT3)), axInc),
		outXA("E_KEY_STATE_CONFLICT", r0, []freshEntry{conflictE(ax)}))
	xTerm := g.rotate(axInc, rot{label: "alice-x witnessed terminal rotation 1", witnesses: sw, signers: sig("alice-rot-1", "alice-rot-2")})
	add("witness-terminal-tip", "valid",
		"RFC-0002 §5.3, §7.1 KS6, §7.6: alice-x's witnessed terminal rotation 1; her consent signed by alice-op-1; checkpoints of the terminal rotation by witness-1 at "+wT1+" and witness-2 at "+wT2+". VALID; key_revocation fresh; report sequence 1, terminal true; key_basis [{alice-x, alice-op-1, superseded}]; key_freshness alice-x fresh at "+wT1+".",
		xxb("alice-op-1", fresh2(xTerm), axInc, xTerm),
		validXX(one(g.report(xTerm, -1)), []freshEntry{freshE(ax, wT1), bobF}, g.basis("alice-x", "alice-op-1", "superseded")))

	// ------------------------------------------------------------------
	// CP1–CP7 (RFC-0002 §6.5) and B2
	// ------------------------------------------------------------------
	base := g.cp(axInc, "witness-3", wT3)
	baseP := cpPayload(base)
	cpBundle := func(bad ...canonical.Value) canonical.Value {
		return xaSelf("alice-op-1", cat(fresh2(axInc), bad), axInc)
	}
	cpInvalid := func(name, code, desc string, bad ...canonical.Value) {
		add(name, "invalid", "RFC-0002 §6.5 CP steps: alice-x's fresh checkpoints (witness-1, witness-2), then "+desc+" ("+code+").", cpBundle(bad...), expInvalid(code))
	}
	cpInvalid("witness-cp-extra-member", "E_SCHEMA", "witness-3's checkpoint of the inception with a seventh payload member", set(base, "payload.extra", S("x")))
	cpInvalid("witness-cp-spec-member", "E_SCHEMA", `witness-3's checkpoint with a spec member in its payload (checkpoints are version-free)`, set(base, "payload.spec", S(agreement.Spec)))
	cpInvalid("witness-cp-witness-warded", "E_SCHEMA", "witness-3's checkpoint whose payload.witness is the did:warded identifier of alice-w", set(base, "payload.witness", S(g.did("alice-w"))))
	cpInvalid("witness-cp-identity-did-key", "E_SCHEMA", "witness-3's checkpoint whose payload.identity is the did:key of alice", set(base, "payload.identity", S(g.did("alice"))))
	cpInvalid("witness-cp-sequence-65536", "E_SCHEMA", "witness-3's checkpoint whose payload.sequence is 65536", set(base, "payload.sequence", canonical.Int(65536)))
	cpInvalid("witness-cp-wrong-type", "E_SCHEMA", `witness-3's checkpoint whose payload.type is "warded.witness-checkpoints"`, set(base, "payload.type", S("warded.witness-checkpoints")))
	cpInvalid("witness-cp-bad-timestamp", "E_SCHEMA", `witness-3's checkpoint whose payload.issued_at is "2026-12-08T10:30:00+00:00"`, set(base, "payload.issued_at", S("2026-12-08T10:30:00+00:00")))
	cpInvalid("witness-cp-signature-key-warded", "E_SCHEMA", "witness-3's checkpoint whose signature.key is the did:warded identifier of alice-x", set(base, "signature.key", S(ax)))
	rejectedDID := identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0]))
	cpInvalid("witness-cp-key-rejected", "E_KEY",
		fmt.Sprintf("a checkpoint whose witness and signature.key are %s (RFC-0006 §6.5 entry 1)", identity.RejectedEncodings[0]),
		set(set(base, "payload.witness", S(rejectedDID)), "signature.key", S(rejectedDID)))
	cpInvalid("witness-cp-duplicate", "E_DUPLICATE_CHECKPOINT", "witness-3's checkpoint twice (one checkpoint_id)", base, base)
	cpInvalid("witness-cp-signer-mismatch", "E_SIGNER_MISMATCH", "witness-3's checkpoint payload signed by witness-1 (signature.key is not payload.witness)",
		keylog.SignCheckpoint(baseP, g.actors["witness-1"].sk))
	cpInvalid("witness-cp-signature-encoding", "E_SIGNATURE_ENCODING", "witness-3's checkpoint whose signature value decodes to 63 bytes", set(base, "signature.value", S(badEncoding)))
	forgedV := identity.EncodeB64URL(ed25519.Sign(g.actors["witness-3"].sk, []byte("warded test vector forged: witness-3 checkpoint")))
	cpInvalid("witness-cp-signature", "E_SIGNATURE", "witness-3's checkpoint whose signature value is witness-3's signature of another message", set(base, "signature.value", S(forgedV)))
	wrongTag := identity.EncodeB64URL(ed25519.Sign(g.actors["witness-3"].sk, agreement.SigningInput(authority.TagRevocationStatus, baseP)))
	cpInvalid("witness-cp-wrong-tag", "E_SIGNATURE", `witness-3's checkpoint signed over M("warded/v1/revocation-status", payload) instead of M("warded/v1/witness-checkpoint", payload)`, set(base, "signature.value", S(wrongTag)))
	forged3 := set(base, "signature.value", S(forgedV))
	algX3 := set(base, "signature.alg", S("X"))
	cpInvalid("witness-cp-element-order", "E_SIGNATURE", "two defective elements: witness-cp-signature's checkpoint (CP7), then witness-3's checkpoint at "+wT2+" with a seventh payload member (CP1). CP1 to CP7 run for one element before the next is examined, so the first defective element decides",
		forged3, set(g.cp(axInc, "witness-3", wT2), "payload.extra", S("x")))
	cpInvalid("witness-cp-duplicate-alg-unsupported", "E_DUPLICATE_CHECKPOINT", `witness-3's checkpoint, then the same payload with signature.alg "X". checkpoint_id covers the payload only, and CP3 runs before CP5`, base, algX3)
	cpInvalid("witness-cp-duplicate-of-unusable", "E_DUPLICATE_CHECKPOINT", `witness-3's checkpoint with signature.alg "X" (noted and marked unusable at CP5), then the same checkpoint with its good signature. CP3 compares with every earlier element, usable or not`, algX3, base)
	xLow := g.rotate(axInc, rot{label: "alice-x witnessed rotation 1 below the threshold", op: "alice-op-2", rots: rots(4, 6), witnesses: sw,
		signers: sig("alice-rot-1", "alice-op-2")})
	add("witness-step-order-key-event", "invalid",
		"RFC-0004 §8.1 (step order): alice-x's inception and a witnessed rotation 1 signed by alice-rot-1 and alice-op-2 only, below the threshold of 2 (E_KEL_AUTHORITY at K9), with the forged checkpoint of witness-cp-signature (E_SIGNATURE at CP7). K1 to K9 run before CP1 to CP7: INVALID E_KEL_AUTHORITY.",
		xaSelf("alice-op-1", append(fresh2(axInc), forged3), axInc, xLow), expInvalid("E_KEL_AUTHORITY"))
	add("witness-step-order-delegation", "invalid",
		"RFC-0004 §8.1 (step order): the forged checkpoint of witness-cp-signature (E_SIGNATURE at CP7) and a delegation of alice-x with an unknown payload member (E_SCHEMA at D1). CP1 to CP7 run before D1 to D9: INVALID E_SIGNATURE.",
		xab(L(xaC, xaBob), L(set(dL.env, "payload.extra", S("x"))), nil, append(fresh2(axInc), forged3), axInc), expInvalid("E_SIGNATURE"))
	algX := func(e expected) expected {
		e.Verdict, e.Error, e.State, e.MissingConsents, e.Window = "INDETERMINATE", ptr("E_UNSUPPORTED_ALG"), ptr("ACCEPTED"), []string{}, nil
		return e
	}
	add("witness-cp-alg-unsupported", "indeterminate",
		`RFC-0002 §6.5 CP5: alice-x's fresh checkpoints, then witness-3's checkpoint with signature.alg "X". CP5 notes E_UNSUPPORTED_ALG and the element is unusable; witness-1 and witness-2 still make alice-x fresh. INDETERMINATE E_UNSUPPORTED_ALG, state ACCEPTED, missing []; key_freshness [{alice-x, fresh, `+wT1+`}].`,
		cpBundle(algX3), algX(validXA(r0, []freshEntry{freshE(ax, wT1)})))
	limit := append(g.cpSet(axInc, 254), g.cp(axInc, "witness-2", wT2), g.cp(axInc, "witness-3", wT3))
	add("witness-cp-256", "valid",
		"RFC-0004 B2, §13: 256 checkpoints of alice-x's inception, the maximum: 254 by witness-1 one second apart from 2026-12-08T10:00:00Z to 10:04:13Z, witness-2's at "+wT2+" and witness-3's at "+wT3+". Per witness, the latest: 10:04:13Z, "+wT2+", "+wT3+". VALID; key_freshness [{alice-x, fresh, "+wT3+"}] (the second greatest).",
		xaSelf("alice-op-1", limit, axInc), validXA(r0, []freshEntry{freshE(ax, wT3)}))
	add("witness-cp-257", "invalid",
		"RFC-0004 B2, §13: witness-cp-256 plus a checkpoint by witness-1 at 10:04:14Z: 257 elements (E_SCHEMA).",
		xaSelf("alice-op-1", append(append([]canonical.Value{}, limit...), g.cp(axInc, "witness-1", "2026-12-08T10:04:14Z")), axInc), expInvalid("E_SCHEMA"))
	add("witness-cp-not-array", "invalid",
		"RFC-0004 B2: witness_checkpoints is one checkpoint object instead of an array (E_SCHEMA).",
		set(xaSelf("alice-op-1", nil, axInc), "witness_checkpoints", base), expInvalid("E_SCHEMA"))
	add("witness-cp-null", "invalid",
		"RFC-0004 B2: witness_checkpoints is null (E_SCHEMA).",
		set(xaSelf("alice-op-1", nil, axInc), "witness_checkpoints", canonical.Null()), expInvalid("E_SCHEMA"))
	add("witness-note-order-key-event", "indeterminate",
		`RFC-0004 §8, RFC-0002 §6.1: key_events holds alice-x's inception and the element of reserved-type (K1 notes E_UNSUPPORTED_KEY_EVENT); witness_checkpoints holds witness-1's checkpoint with signature.alg "X" (CP5 notes E_UNSUPPORTED_ALG) and witness-2's: alice-x is stale (C9b notes E_KEY_STATE_STALE). The first note is K1's: INDETERMINATE E_UNSUPPORTED_KEY_EVENT, missing [alice-x].`,
		agreement.WithCheckpoints(agreement.WithKeyEvents(agreement.Bundle(xa, xaC, xaBob), L(axInc.env, g.witness())),
			L(set(g.cp(axInc, "witness-1", wT1), "signature.alg", S("X")), g.cp(axInc, "witness-2", wT2))),
		outXA("E_UNSUPPORTED_KEY_EVENT", r0, []freshEntry{staleE(ax)}))
	add("witness-note-order-checkpoint", "indeterminate",
		"RFC-0004 §8: witness-note-order-key-event without the reserved element. The CP5 note precedes the C9b note: INDETERMINATE E_UNSUPPORTED_ALG, missing [alice-x].",
		xaSelf("alice-op-1", L(set(g.cp(axInc, "witness-1", wT1), "signature.alg", S("X")), g.cp(axInc, "witness-2", wT2)), axInc),
		outXA("E_UNSUPPORTED_ALG", r0, []freshEntry{staleE(ax)}))
	for _, spec := range []string{fixturesSpec, "warded/0.9"} {
		add("witness-bundle-spec-"+specSlug(spec), "indeterminate",
			fmt.Sprintf(`RFC-0004 B1: the bundle of witness-did-key-participant with bundle spec %q. B1 halts before any checkpoint is read: INDETERMINATE E_UNSUPPORTED_SPEC; every other member null.`, spec),
			set(xaSelf("alice-op-1", fresh2(axInc), axInc), "spec", S(spec)), expIndet("E_UNSUPPORTED_SPEC", "", nil))
	}

	vs = append(vs, g.witnessContinuityVectors()...)

	// ------------------------------------------------------------------
	// The configuration under a fork, equal times, and three orders of the
	// CP steps
	// ------------------------------------------------------------------
	xFa := g.rotate(axInc, rot{label: "alice-x branch rotation 1 designating witness-3 and witness-4", op: "alice-op-2", rots: rots(4, 6),
		witnesses: g.wit(2, 86400, "witness-3", "witness-4"), signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	xFb := g.rotate(axInc, rot{label: "alice-x plain branch rotation 1", op: "alice-op-4", rots: rots(10, 12),
		signers: sig("alice-rot-2", "alice-rot-3", "alice-op-4")})
	forkR, superseded := one(g.report(axInc, 1)), g.basis("alice-x", "alice-op-1", "superseded")
	add("witness-fork-configuration", "valid",
		"RFC-0002 §6.4 Witnesses(X), §7.6: a fork of alice-x at sequence 1 whose branches do not keep the witnesses of the inception (witness-1 to witness-3): one designates witness-3 and witness-4 (alice-op-2), the other is a plain rotation (alice-op-4); checkpoints of the inception by witness-1 at "+wT1+" and witness-2 at "+wT2+"; consent signed by alice-op-1, introduced before the fork. The configuration in effect is the one before the fork, whatever the branches say. VALID; report fork 1, tip the inception; key_basis [{alice-x, alice-op-1, superseded}]; key_freshness [{alice-x, fresh, "+wT1+"}].",
		xaSelf("alice-op-1", fresh2(axInc), axInc, xFa, xFb), validXA(forkR, []freshEntry{freshE(ax, wT1)}, superseded))
	add("witness-fork-branch-witnesses", "indeterminate",
		"RFC-0002 §6.4 Witnesses(X), §7.6 KF2, KF4: the key events of witness-fork-configuration with checkpoints of the first branch by the witnesses that it designates, witness-3 at "+wT1+" and witness-4 at "+wT2+". The inception designates witness-3, whose checkpoint names a presented event and counts, and not witness-4: one witness, below the threshold. INDETERMINATE E_KEY_STATE_STALE, missing [alice-x]; key_basis [{alice-x, alice-op-1, superseded}] (C9a comes first); key_freshness [{alice-x, stale, null}].",
		xaSelf("alice-op-1", L(g.cp(xFa, "witness-3", wT1), g.cp(xFa, "witness-4", wT2)), axInc, xFa, xFb),
		outXA("E_KEY_STATE_STALE", forkR, []freshEntry{staleE(ax)}, superseded))
	cpInvalid("witness-cp-head-not-hashref", "E_SCHEMA", "witness-3's checkpoint whose payload.head is the did:warded identifier of alice-x (an event_id is a hashref)", set(base, "payload.head", S(ax)))
	cpInvalid("witness-cp-duplicate-before-signer", "E_DUPLICATE_CHECKPOINT", "witness-3's checkpoint, then the same payload signed by witness-1 (E_SIGNER_MISMATCH at CP4). CP3 runs before CP4",
		base, keylog.SignCheckpoint(baseP, g.actors["witness-1"].sk))
	cpInvalid("witness-cp-signer-before-alg", "E_SIGNER_MISMATCH", `witness-3's checkpoint payload signed by witness-1, with signature.alg "X" (a note at CP5). CP4 runs before CP5`,
		set(keylog.SignCheckpoint(baseP, g.actors["witness-1"].sk), "signature.alg", S("X")))
	add("witness-equal-times", "valid",
		"RFC-0002 §7.6 KF4: checkpoints of alice-x's inception by witness-1 at "+wT1+" and by witness-2 and witness-3, both at "+wT2+". Equal times are counted separately: the second greatest of "+wT2+", "+wT2+" and "+wT1+" is "+wT2+". VALID; key_freshness [{alice-x, fresh, "+wT2+"}].",
		xaSelf("alice-op-1", L(g.cp(axInc, "witness-1", wT1), g.cp(axInc, "witness-2", wT2), g.cp(axInc, "witness-3", wT2)), axInc),
		validXA(r0, []freshEntry{freshE(ax, wT2)}))
	return vs
}

// specSlug turns a spec label into a vector name part: "warded/0.7" →
// "0-7".
func specSlug(spec string) string {
	out := []byte{}
	for _, c := range []byte(spec[len("warded/"):]) {
		if c == '.' {
			c = '-'
		}
		out = append(out, c)
	}
	return string(out)
}

// carriedF3 is the carry-forward of the warded/0.7 fixture F3 whose
// participants alice-w and bob-w adopt witnesses (X6): its version 2, the
// witnessed rotation 1 of each, the consents that their new op keys sign
// over the lineage [F3], and fresh checkpoints of both rotations. valid is
// its result with all of their key events.
type carriedF3 struct {
	v2             canonical.Value
	aliceR1, bobR1 kev
	consents, cps  []canonical.Value
	ids            []idReport
	valid          expected
}

func (g *gen) witnessedF3() carriedF3 {
	f3, sw := g.fx.F3, g.stdW()
	lineage := []canonical.Value{f3.value}
	c := carriedF3{v2: carry(f3.value, "f3 witnessed"),
		aliceR1: g.rotate(g.incs["alice-w"], rot{label: "alice-w witnessed rotation 1", op: "alice-op-2", rots: names("alice-rot-", 4, 6), witnesses: sw,
			signers: []string{"alice-rot-1", "alice-rot-2", "alice-op-2"}}),
		bobR1: g.rotate(g.incs["bob-w"], rot{label: "bob-w witnessed rotation 1", op: "bob-op-2", rots: names("bob-rot-", 4, 6), witnesses: sw,
			signers: []string{"bob-rot-1", "bob-rot-2", "bob-op-2"}})}
	c.consents = []canonical.Value{g.signAs(g.vpayload(c.v2, lineage, "alice-w", "resource-owner"), "alice-op-2"),
		g.signAs(g.vpayload(c.v2, lineage, "bob-w", "counterparty"), "bob-op-2")}
	c.cps = append(g.freshPair(c.aliceR1, wT1, wT2), g.freshPair(c.bobR1, wT1, wT2)...)
	c.ids = []idReport{g.report(c.aliceR1, -1), g.report(c.bobR1, -1)}
	c.valid = withFresh(withKeys(lineageOf(expValid(agreement.VersionID(c.v2), "WITHIN_VALIDITY"), f3.vid), "fresh", c.ids),
		freshE(g.did("alice-w"), wT1), freshE(g.did("bob-w"), wT1))
	return c
}

// witnessContinuityVectors are the carry-forwards of F3 with witnessed
// participants (carriedF3).
func (g *gen) witnessContinuityVectors() []agrVector {
	var vs []agrVector
	add := func(name, category, desc string, bundle canonical.Value, exp expected) {
		vs = append(vs, agrVector{name: name, desc: desc, category: category, at: verifyAt, bundle: pretty(bundle), exp: exp,
			fixture: fixtureRef("F3")})
	}
	fx, c := g.fx, g.witnessedF3()
	kes := append(append([]canonical.Value{}, fx.F3.keyEvents...), c.aliceR1.env, c.bobR1.env)
	b := agreement.WithKeyEvents(versionBundle(c.v2, []canonical.Value{fx.F3.value}, c.consents...), kes)
	aw, bw := g.did("alice-w"), g.did("bob-w")
	add("cont-carry-forward-f3-witnessed", "valid",
		"RFC-0004 §4.1, C9b, RFC-0002 §5.10 (X6): a warded/0.8 version 2 of the warded/0.7 fixture F3 (participants alice-w and bob-w), lineage [F3]; key_events are F3's key events, carried unchanged, then a witnessed rotation 1 of each (alice-op-2 and bob-op-2; witnesses witness-1 to witness-3, threshold 2, max_age 86400), whose new op keys sign the consents; witness_checkpoints holds, for each rotation, checkpoints by witness-1 at "+wT1+" and witness-2 at "+wT2+". VALID; agreement_id = vid(F3); key_revocation fresh; key_freshness both fresh at "+wT1+".",
		agreement.WithCheckpoints(b, c.cps), c.valid)
	stale := withKeys(lineageOf(expIndet("E_KEY_STATE_STALE", agreement.VersionID(c.v2), []string{aw, bw}), fx.F3.vid), keyRevocation, c.ids)
	add("cont-carry-forward-f3-witnessed-stale", "indeterminate",
		"RFC-0004 §4.1, C9b (X6): cont-carry-forward-f3-witnessed without witness_checkpoints. Both consents are noted at C9b: INDETERMINATE E_KEY_STATE_STALE, state PROPOSED, missing [alice-w, bob-w]; agreement_id = vid(F3); key_revocation unsupported (no consent counted); key_freshness both stale.",
		b, withFresh(stale, staleE(aw), staleE(bw)))
	return vs
}

// ----------------------------------------------------------------------
// request/ (RFC-0007 QB2, CP, QT.2)
// ----------------------------------------------------------------------

// witnesses adds the witness checkpoint vectors of M6 for requests
// (testvectors/README.md, "Required coverage for M6 witnesses"): a root
// issued by alice-x to agent-a, signed by alice-op-1, her status, her
// inception, and checkpoints dated on 2026-12-10.
func (r *reqBuilder) witnesses() {
	g := r.g
	ax := g.did("alice-x")
	axInc := g.incs["alice-x"]
	L := func(v ...canonical.Value) []canonical.Value { return v }
	d := g.rdel("alice-x", "agent-a", "alice-x owner")
	l := g.link(d)
	q := r.leafReq(l.id)
	s := r.with(q)
	s.dels, s.stats, s.kes = L(l.env), L(g.status("alice-x", rqNB, []string{l.id}, nil)), kenvs(axInc)
	t1, t2 := "2026-12-10T08:00:00Z", "2026-12-10T08:30:00Z"
	s.cps = L(g.cp(axInc, "witness-1", t1), g.cp(axInc, "witness-2", t2))
	r0 := []idReport{g.report(axInc, -1)}
	owned := reqOf(q.Value(), argsVerified).owned(ax, resR1, resR2)
	r.add("witness-owner", "valid",
		"RFC-0007 QT2, RFC-0003 C15.2, RFC-0002 §9.4: the root is issued by alice-x (witnessed) to agent-a and signed by alice-op-1; her status lists it as active; key_events holds her inception; witness_checkpoints holds checkpoints of it by witness-1 at "+t1+" and witness-2 at "+t2+". VALID; key_revocation fresh; key_freshness [{alice-x, fresh, "+t1+"}].",
		nil, s.bytes(), owned.counted("fresh", []string{l.id}, times(rqNB)).keys("fresh", r0).fresh(freshE(ax, t1)))
	st := s
	st.cps = nil
	r.add("witness-owner-stale", "indeterminate",
		"RFC-0007 QT2, RFC-0003 C15.2: witness-owner without checkpoints. INDETERMINATE E_KEY_STATE_STALE; owner alice-x; the chain is not counted (authority null, key_revocation unsupported); key_freshness [{alice-x, stale, null}].",
		nil, st.bytes(), owned.indet("E_KEY_STATE_STALE").keys(keyRevocation, r0).fresh(staleE(ax)))
	r.addAt("witness-owner-stale-request-expired", "indeterminate", t10("09:07:00"),
		"RFC-0007 QT1 before QT2: witness-owner-stale verified at expires_at (09:07:00Z). QT1 notes E_REQUEST_EXPIRED first, QT2 notes E_KEY_STATE_STALE: INDETERMINATE E_REQUEST_EXPIRED; owner alice-x; authority null.",
		nil, st.bytes(), owned.indet("E_REQUEST_EXPIRED").keys(keyRevocation, r0).fresh(staleE(ax)))
	sc := s
	sc.cps = L(g.cp(axInc, "witness-1", t1), g.cpOf(ax, 1, fillerID("alice-x request head"), "witness-2", t2))
	r.add("witness-owner-conflict", "indeterminate",
		"RFC-0007 QT2, RFC-0002 §7.6 KF3: witness-owner with witness-2's checkpoint naming at sequence 1 a head no key event has. INDETERMINATE E_KEY_STATE_CONFLICT; key_freshness [{alice-x, conflict, null}].",
		nil, sc.bytes(), owned.indet("E_KEY_STATE_CONFLICT").keys(keyRevocation, r0).fresh(conflictE(ax)))
	sb := s
	forged := identity.EncodeB64URL(ed25519.Sign(g.actors["witness-2"].sk, []byte("warded test vector forged: request checkpoint")))
	sb.cps = L(g.cp(axInc, "witness-1", t1), set(g.cp(axInc, "witness-2", t2), "signature.value", S(forged)))
	r.add("witness-request-cp-signature", "invalid",
		"RFC-0007 §8.5 CP steps (RFC-0002 CP7): witness-owner with witness-2's checkpoint carrying witness-2's signature of another message. INVALID E_SIGNATURE.",
		nil, sb.bytes(), expReqInvalid("E_SIGNATURE"))
	sl := s
	sl.cps = make([]canonical.Value, 0, 257)
	for i := 0; i < 257; i++ {
		sl.cps = append(sl.cps, g.cp(axInc, "witness-1", fmt.Sprintf("2026-12-10T08:%02d:%02dZ", i/60, i%60)))
	}
	r.add("witness-request-cp-257", "invalid",
		"RFC-0007 QB2, §13: witness-owner with 257 checkpoints by witness-1, one second apart from 08:00:00Z (E_SCHEMA).",
		nil, sl.bytes(), expReqInvalid("E_SCHEMA"))
	so := sb
	so.args = vp(sendArgs("Hello Bop"))
	r.add("witness-request-order-args", "invalid",
		"RFC-0007 §8.1 (step order): the forged checkpoint of witness-request-cp-signature (E_SIGNATURE at CP7) and a disclosed arguments mismatch (E_REQUEST_ARGS at Q5). Q1 to Q5 run before CP1 to CP7: INVALID E_REQUEST_ARGS.",
		nil, so.bytes(), expReqInvalid("E_REQUEST_ARGS"))
	so = sb
	so.dels = L(set(l.env, "payload.extra", S("x")))
	r.add("witness-request-order-delegation", "invalid",
		"RFC-0007 §8.1 (step order): the forged checkpoint of witness-request-cp-signature (E_SIGNATURE at CP7) and the root with an unknown payload member (E_SCHEMA at D1). CP1 to CP7 run before D1 to D9: INVALID E_SIGNATURE.",
		nil, so.bytes(), expReqInvalid("E_SIGNATURE"))

	// A request bound to a version Vx between alice-x and bob (a did:key).
	// Its embedded bundle holds both self-signed consents and alice-x's
	// inception. The two runs have their own checkpoints (RFC-0007 §5.1).
	vx := g.rqAgr("V alice-x bob", "alice-x", "bob", "", "").Value()
	vxID := agreement.VersionID(vx)
	bd := g.rdel("alice-x", "agent-a", "alice-x owner bound")
	bd.Agreements, bd.Counterparties = []string{vxID}, []string{r.bob}
	bl := g.link(bd)
	bq := r.req(func(q *request.Request) { q.Authority = bl.id; q.Agreement = vxID })
	noCPs := agreement.WithKeyEvents(g.fullBundle(vx), kenvs(axInc))
	b := r.with(bq)
	b.dels, b.stats, b.kes, b.cps = L(bl.env), L(g.status("alice-x", rqNB, []string{bl.id}, nil)), kenvs(axInc), s.cps
	b.agr = vp(agreement.WithCheckpoints(noCPs, s.cps))
	bOwned := reqOf(bq.Value(), argsVerified).owned(ax, resR1, resR2)
	bFresh := bOwned.counted("fresh", []string{bl.id}, times(rqNB)).keys("fresh", r0).fresh(freshE(ax, t1))
	r.add("witness-bound-fresh", "valid",
		"RFC-0007 QA, QT2, RFC-0004 C9b: the root of alice-x adds agreements [Vx] and counterparties [bob]; the request names Vx, a version between alice-x and bob; the embedded bundle of Vx holds both self-signed consents (alice-x's by alice-op-1) and alice-x's inception. Both the request bundle and the embedded bundle hold checkpoints of the inception by witness-1 at "+t1+" and witness-2 at "+t2+". VALID; key_revocation fresh; key_freshness [{alice-x, fresh, "+t1+"}]; agreement {VALID, null, Vx, WITHIN_VALIDITY}.",
		nil, b.bytes(), bFresh.bound(summary("VALID", "", vxID, "WITHIN_VALIDITY")))
	be := b
	be.agr = vp(noCPs)
	r.add("witness-bound-embedded-stale", "indeterminate",
		"RFC-0007 §5.1, QA step 6: witness-bound-fresh with no witness_checkpoints in the embedded bundle, whose run is INDETERMINATE E_KEY_STATE_STALE (alice-x's consent is noted at RFC-0004 C9b). The request bundle's checkpoints never apply to the embedded bundle: INDETERMINATE E_AGREEMENT_UNCONFIRMED; agreement {INDETERMINATE, E_KEY_STATE_STALE, Vx, null}; the chain is still counted (key_revocation fresh, alice-x fresh at "+t1+").",
		nil, be.bytes(), bFresh.indet("E_AGREEMENT_UNCONFIRMED").bound(summary("INDETERMINATE", "E_KEY_STATE_STALE", vxID, "")))
	bo := b
	bo.cps = nil
	r.add("witness-bound-request-stale", "indeterminate",
		"RFC-0007 §5.1, QT2: witness-bound-fresh with no witness_checkpoints in the request bundle. The embedded bundle's checkpoints never apply to the request's chain: QA passes (agreement {VALID, null, Vx, WITHIN_VALIDITY}) and QT2 notes INDETERMINATE E_KEY_STATE_STALE; authority null; key_revocation unsupported; key_freshness [{alice-x, stale, null}].",
		nil, bo.bytes(), bOwned.indet("E_KEY_STATE_STALE").keys(keyRevocation, r0).fresh(staleE(ax)).bound(summary("VALID", "", vxID, "WITHIN_VALIDITY")))
	su := s
	su.cps = append(append([]canonical.Value{}, s.cps...), set(g.cp(axInc, "witness-3", "2026-12-10T08:45:00Z"), "signature.alg", S("X")))
	r.add("witness-request-cp-alg-unsupported", "indeterminate",
		`RFC-0007 §8.5 CP steps (RFC-0002 CP5): witness-owner plus witness-3's checkpoint of the inception at 2026-12-10T08:45:00Z with signature.alg "X". CP5 notes E_UNSUPPORTED_ALG and the element is unusable; witness-1 and witness-2 still make alice-x fresh, so the chain is counted. INDETERMINATE E_UNSUPPORTED_ALG; authority set; delegation_revocation fresh; key_revocation fresh; key_freshness [{alice-x, fresh, `+t1+`}].`,
		nil, su.bytes(), owned.counted("fresh", []string{l.id}, times(rqNB)).keys("fresh", r0).fresh(freshE(ax, t1)).indet("E_UNSUPPORTED_ALG"))
}

// ----------------------------------------------------------------------
// negotiation/ (RFC-0005 §7.1, §9.8, §11.3)
// ----------------------------------------------------------------------

// witnessNegotiationVectors returns the witness checkpoint vectors of M6
// for negotiations (testvectors/README.md, "Required coverage for M6
// witnesses"): founders alice-x and bob-x join, and bob-x proposes Vx, a
// version 1 among them (resource-owner alice-x, counterparty bob-x)
// whose origin is AGR-001; their events are signed by the op keys of
// their inceptions, which the outer key_events holds.
func (g *gen) witnessNegotiationVectors() []negVector {
	var vs []negVector
	add := func(name, category, desc string, bundle []byte, exp negExpected) {
		vs = append(vs, negVector{name: name, desc: desc, category: category, at: verifyAt, bundle: bundle, exp: exp})
	}
	L := func(v ...canonical.Value) []canonical.Value { return v }
	ax, bx := g.did("alice-x"), g.did("bob-x")
	axInc, bxInc := g.incs["alice-x"], g.incs["bob-x"]
	v1 := agreement.VersionID(g.agr001().Value())
	a := g.agr003(v1, "witnessed")
	a.Participants = []agreement.Participant{{Actor: ax, Role: "resource-owner"}, {Actor: bx, Role: "counterparty"}}
	av := a.Value()
	vid := agreement.VersionID(av)
	gen := g.mvpGenesis(v1)
	gen.Nonce = nonce("negotiation alice-x bob-x")
	gen.Founders = []string{ax, bx}
	s := g.scenario(gen.Value())
	e1 := s.join("alice-x", tm(11), nil)
	e2 := s.join("bob-x", tm(12), nil)
	e3 := s.propose("bob-x", tm(13), vid, nil, e1, e2)
	events := []nev{e1, e2, e3}
	cps := L(g.cp(axInc, "witness-1", wT1), g.cp(axInc, "witness-2", wT2), g.cp(bxInc, "witness-1", wT1), g.cp(bxInc, "witness-2", wT2))
	embedded := agreement.WithKeyEvents(g.fullBundle(av), kenvs(axInc, bxInc))
	withCPs := agreement.WithCheckpoints(embedded, cps)
	outer := func(agr canonical.Value) canonical.Value {
		return agreement.WithKeyEvents(s.value(events, L(agr)), kenvs(axInc, bxInc))
	}
	ids := []idReport{g.report(axInc, -1), g.report(bxInc, -1)}
	ab := []string{"alice-x", "bob-x"}
	inner := withFresh(withKeys(expValid(vid, "WITHIN_VALIDITY"), "fresh", ids), freshE(ax, wT1), freshE(bx, wT1))
	acceptedC := g.cand(candSpec{v: vid, props: []nev{e3}, participants: ab, status: accepted, result: rp(inner)})
	add("witness-negotiation-fresh", "valid",
		"RFC-0005 §9.8, §11.3, RFC-0004 C9b: founders alice-x and bob-x (both witnessed) join and bob-x proposes Vx; the embedded bundle of Vx holds both self-signed consents, both inceptions and fresh checkpoints of each (witness-1 at "+wT1+", witness-2 at "+wT2+"). Outer VALID, RESOLVED; outer key_revocation unchecked (the outer record never reads checkpoints: never fresh); Vx ACCEPTED, its result VALID with key_revocation fresh and both key_freshness entries fresh at "+wT1+".",
		pretty(outer(withCPs)),
		withNegKeys(s.expect("", outcome{state: stResolved, members: ab, heads: []nev{e3}, cands: []candExp{acceptedC}}), "unchecked", ids))
	innerStale := withFresh(withKeys(expIndet("E_KEY_STATE_STALE", vid, []string{ax, bx}), keyRevocation, ids), staleE(ax), staleE(bx))
	pendingC := g.cand(candSpec{v: vid, props: []nev{e3}, participants: ab, status: pending, result: rp(innerStale)})
	add("witness-negotiation-stale", "valid",
		"RFC-0005 §9.8, RFC-0004 C9b: witness-negotiation-fresh with no witness_checkpoints in the embedded bundle. The run of Vx notes both consents at C9b: inner INDETERMINATE E_KEY_STATE_STALE, missing [alice-x, bob-x]; Vx is PENDING and the negotiation UNDER_DISCUSSION. The outer verdict does not change: VALID.",
		pretty(outer(embedded)),
		withNegKeys(s.expect("", outcome{state: stDiscussion, members: ab, heads: []nev{e3}, cands: []candExp{pendingC}}), "unchecked", ids))
	forged := identity.EncodeB64URL(ed25519.Sign(g.actors["witness-2"].sk, []byte("warded test vector forged: embedded checkpoint")))
	poisoned := agreement.WithCheckpoints(embedded, L(cps[0], set(cps[1], "signature.value", S(forged)), cps[2], cps[3]))
	poisonedC := g.cand(candSpec{v: vid, props: []nev{e3}, participants: ab, status: pending, result: rp(expInvalid("E_SIGNATURE"))})
	add("witness-negotiation-embedded-checkpoint-forged", "adversarial",
		"RFC-0005 §9.8 O4, §17 (poisoning), RFC-0002 CP7: witness-negotiation-fresh with witness-2's checkpoint of alice-x in the embedded bundle carrying witness-2's signature of another message. The run of Vx is INVALID E_SIGNATURE, so Vx is PENDING and the negotiation UNDER_DISCUSSION; the outer verdict does not change: VALID.",
		pretty(outer(poisoned)),
		withNegKeys(s.expect("", outcome{state: stDiscussion, members: ab, heads: []nev{e3}, cands: []candExp{poisonedC}}), "unchecked", ids))
	add("witness-negotiation-outer-checkpoints", "invalid",
		"RFC-0005 §7.1, B2: the negotiation bundle of witness-negotiation-fresh with a witness_checkpoints member (the checkpoints of the embedded bundle). The outer record has no such member: INVALID E_SCHEMA.",
		pretty(set(outer(withCPs), "witness_checkpoints", canonical.Array(cps...))), expNegInvalid("E_SCHEMA"))
	return vs
}
