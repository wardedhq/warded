// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"strings"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
)

func keyValid(rs ...idReport) keyExpected {
	return keyExpected{Verdict: "VALID", Identities: reports(rs...)}
}

func keyIndet(code string, rs ...idReport) keyExpected {
	return keyExpected{Verdict: "INDETERMINATE", Error: ptr(code), Identities: reports(rs...)}
}

func keyInvalid(code string) keyExpected {
	return keyExpected{Verdict: "INVALID", Error: ptr(code)}
}

// keyLog renders a key event log (RFC-0002 §8) with the given elements.
func keyLog(elems ...canonical.Value) []byte { return pretty(keylog.Log(elems...)) }

// forged returns the signature object sig with its value replaced by the
// signature, by the same key, of another message: well encoded, but it
// does not verify over the event (RFC-0006 §6.4 step 5).
func (g *gen) forged(sig canonical.Value, label string) canonical.Value {
	sk := g.byDID[keySig(sig)].sk
	v := identity.EncodeB64URL(ed25519.Sign(sk, []byte("warded test vector forged: "+label)))
	return set(sig, "value", S(v))
}

// badEncoding is a b64url signature value that decodes to 63 bytes
// (RFC-0006 §6.4 step 1).
var badEncoding = identity.EncodeB64URL(make([]byte, 63))

// keyVectors returns the key event log vectors (testvectors/README.md,
// "Required coverage for M2b", keys/). Every expected result is written
// by hand from RFC-0002 §5–§8; only identifiers are computed (event_id,
// did:warded identifiers, commitments and seals) and identity reports are
// put in the order RFC-0002 §7.5 defines.
func (g *gen) keyVectors() []keyVector {
	var vs []keyVector
	add := func(name, category, desc string, inv []string, log []byte, exp keyExpected) {
		vs = append(vs, keyVector{name: name, desc: desc, category: category, invariants: inv, log: log, exp: exp})
	}
	inv := func(ids ...string) []string { return ids }
	a := g.alice()
	aliceW, bobW := g.did("alice-w"), g.did("bob-w")
	binc := g.incs["bob-w"]
	b1 := g.bob1("bob-w rotation 1", "bob-op-2")
	rots := func(from, to int) []string { return names("alice-rot-", from, to) }
	sig := func(ks ...string) []string { return ks }

	// ------------------------------------------------------------------
	// Constructions (RFC-0002 §2.2, §5.5)
	// ------------------------------------------------------------------
	add("fixed-identity", "valid",
		fmt.Sprintf("RFC-0002 §2.2, §5.2, §5.5: the inception of alice-w alone. Its payload is %s; its event_id, hashref(\"warded/v1/key-event-id\", payload), is %s; the identifier of alice-w is %s. VALID, one report: sequence 0, tip that event_id, terminal false, fork null, compromised [].",
			canonical.Encode(a.inc.payload), a.inc.id, aliceW),
		inv("AN-008"), keyLog(a.inc.env), keyValid(g.report(a.inc, -1)))
	incNonce := identity.EncodeB64URL(keyNonce("alice-w inception"))
	rot1 := g.did("alice-rot-1")
	add("fixed-commitment", "valid",
		fmt.Sprintf("RFC-0002 §5.5, §5.7, K9: the inception of alice-w (nonce %s) commits to the rotation key alice-rot-1 = %s with the digest nextdigest(alice-rot-1, I) = hashref(\"warded/v1/next-key\", {\"key\": \"%s\", \"nonce\": \"%s\"}) = %s. Rotation 1, signed by alice-rot-1, alice-rot-2 and alice-op-2, reveals it; K9 clause 2 accepts it only because the digest matches. VALID, sequence 1.",
			incNonce, rot1, rot1, incNonce, keylog.NextDigest(rot1, incNonce)),
		inv("AN-008"), keyLog(a.inc.env, a.r1.env), keyValid(g.report(a.r1, -1)))
	inc2 := g.incept("alice-w second inception", "alice-op-1", 2, rots(1, 3)...)
	inc2Nonce := identity.EncodeB64URL(keyNonce("alice-w second inception"))
	add("salted-commitments", "valid",
		fmt.Sprintf("RFC-0002 §5.5, AN-008: alice-rot-1 committed by two inceptions with different nonces gives unrelated digests: with nonce %s, %s; with nonce %s, %s. The two inceptions (same op key and rotation keys) are two identities. VALID, two reports sorted by identifier.",
			incNonce, keylog.NextDigest(rot1, incNonce), inc2Nonce, keylog.NextDigest(rot1, inc2Nonce)),
		inv("AN-008"), keyLog(a.inc.env, inc2.env), keyValid(g.report(a.inc, -1), g.report(inc2, -1)))

	// ------------------------------------------------------------------
	// Valid logs (RFC-0002 §6, §8)
	// ------------------------------------------------------------------
	add("inception-alone", "valid",
		"RFC-0002 §5.2, §7.5, §8: the inception of bob-w alone. VALID, one report: sequence 0, tip its event_id, terminal false, fork null, compromised [].",
		inv(), keyLog(binc.env), keyValid(g.report(binc, -1)))
	add("life-cycle", "valid",
		"RFC-0002 §5.3, §9.6: inception, soft rotation 1 (alice-op-2), hard rotation 2 (alice-op-3) declaring alice-op-1, terminal rotation 3 (no key, no next, signed by alice-rot-7 and alice-rot-8). VALID: sequence 3, terminal true, compromised [alice-op-1].",
		inv(), keyLog(kenvs(a.inc, a.r1, a.r2h, a.r3t)...), keyValid(g.report(a.r3t, -1, "alice-op-1")))
	add("rotation-keeps-op-key", "valid",
		"RFC-0002 §5.3: rotation 1 keeps alice-op-1 as its op key (signed by alice-rot-1, alice-rot-2 and alice-op-1) and replaces only the rotation keys. VALID, sequence 1.",
		inv(), keyLog(a.inc.env, a.r1k.env), keyValid(g.report(a.r1k, -1)))
	r1all := g.rotate(a.inc, rot{label: "alice-w rotation 1 by three", op: "alice-op-2", rots: rots(4, 6),
		signers: sig("alice-rot-1", "alice-rot-2", "alice-rot-3", "alice-op-2")})
	add("rotation-all-rotation-keys", "valid",
		"RFC-0002 §5.7 rule 1: rotation 1 signed by all three rotation keys the inception committed to (threshold 2) and by alice-op-2. VALID, sequence 1.",
		inv(), keyLog(a.inc.env, r1all.env), keyValid(g.report(r1all, -1)))
	incT1 := g.incept("alice-w threshold one", "alice-op-1", 1, "alice-rot-1")
	r1T1 := g.rotate(incT1, rot{label: "alice-w threshold one rotation 1", op: "alice-op-2", m: 1, rots: rots(4, 4),
		signers: sig("alice-rot-1", "alice-op-2")})
	add("threshold-one", "valid",
		"RFC-0002 §5.4, §5.7: an inception committing to the single rotation key alice-rot-1 with threshold 1, and its rotation 1 signed by alice-rot-1 and alice-op-2 (committing to alice-rot-4 with threshold 1). VALID, sequence 1.",
		inv(), keyLog(incT1.env, r1T1.env), keyValid(g.report(r1T1, -1)))
	inc8 := g.incept("alice-w eight rotation keys", "alice-op-1", 8, rots(1, 8)...)
	r18 := g.rotate(inc8, rot{label: "alice-w eight rotation keys rotation 1", op: "alice-op-2", rots: rots(9, 11),
		signers: append(rots(1, 8), "alice-op-2")})
	add("nine-signatures", "valid",
		"RFC-0002 §5.4, §5.6: an inception committing to 8 rotation keys (alice-rot-1 to alice-rot-8, threshold 8) and its rotation 1 signed by all 8 and by alice-op-2: 9 signatures, the maximum. VALID, sequence 1.",
		inv(), keyLog(inc8.env, r18.env), keyValid(g.report(r18, -1)))
	two := []kev{a.inc, a.r1, binc}
	if aliceW < bobW {
		two = []kev{binc, a.r1, a.inc}
	}
	add("two-identities", "valid",
		"RFC-0002 §7.5, §8: the inception and rotation 1 of alice-w and the inception of bob-w, the identity with the greater identifier listed first. VALID, two reports sorted by identifier.",
		inv(), keyLog(kenvs(two...)...), keyValid(g.report(a.r1, -1), g.report(binc, -1)))
	add("empty-log", "valid",
		`RFC-0002 §8: "key_events": []. VALID, identities [].`,
		inv(), keyLog(), keyValid())
	add("rotation-before-parent", "valid",
		"RFC-0002 K8: rotation 1 listed before the inception, its parent. Resolution does not depend on order. VALID, sequence 1.",
		inv(), keyLog(a.r1.env, a.inc.env), keyValid(g.report(a.r1, -1)))
	several := []kev{a.inc, a.r1, a.r2, binc, b1}
	for i, perm := range [][]int{{0, 1, 2, 3, 4}, {4, 2, 3, 1, 0}, {1, 4, 0, 3, 2}} {
		add(fmt.Sprintf("twins-several-identities-%d", i+1), "valid",
			"RFC-0002 K8, §6.1, §8: permutation twins (three vectors) of a log holding alice-w (inception, rotations 1 and 2) and bob-w (inception, rotation 1 naming bob-op-2). Identical results: VALID, alice-w at sequence 2, bob-w at sequence 1.",
			inv(), keyLog(kenvs(permute(several, perm...)...)...), keyValid(g.report(a.r2, -1), g.report(b1, -1)))
	}
	forked := []kev{a.inc, a.r1, a.r1b, a.r2}
	for i, perm := range [][]int{{0, 1, 2, 3}, {3, 2, 1, 0}, {2, 0, 3, 1}} {
		add(fmt.Sprintf("twins-fork-%d", i+1), "indeterminate",
			"RFC-0002 K8, §6.4, §8: permutation twins (three vectors) of a log with a fork at sequence 1 (rotation 1 naming alice-op-2 and its rotation 2, and another rotation 1 signed by alice-rot-2 and alice-rot-3 naming alice-op-4). Identical results: INDETERMINATE E_KEL_DUPLICITY, fork 1, tip the inception (Prefix ends before the fork), sequence 0.",
			inv(), keyLog(kenvs(permute(forked, perm...)...)...), keyIndet("E_KEL_DUPLICITY", g.report(a.inc, 1)))
	}

	// ------------------------------------------------------------------
	// P1 and L1
	// ------------------------------------------------------------------
	add("json-malformed", "invalid", "RFC-0002 §8 P1: the log is not well-formed JSON (an unterminated array) (E_JSON).",
		inv(), []byte("{\"type\": \"warded.key-event-log\", \"key_events\": [\n"), keyInvalid("E_JSON"))
	add("json-duplicate-member", "invalid", "RFC-0002 §8 P1: the log has the member type twice (E_DUPLICATE_KEY).",
		inv(), []byte("{\"type\": \"warded.key-event-log\", \"type\": \"warded.key-event-log\", \"key_events\": []}\n"), keyInvalid("E_DUPLICATE_KEY"))
	logV := keylog.Log(a.inc.env)
	l1 := func(name, what string, v canonical.Value) {
		add(name, "invalid", "RFC-0002 §8 L1: a log "+what+" (E_SCHEMA).", inv(), pretty(v), keyInvalid("E_SCHEMA"))
	}
	l1("log-extra-member", "with an extra member extensions beside type and key_events", set(logV, "extensions", canonical.Object()))
	l1("log-spec-member", `with a spec member "warded/0.6" (a key event log has none, §5.8)`, set(logV, "spec", S("warded/0.6")))
	l1("log-wrong-type", `whose type is "warded.key-event"`, set(logV, "type", S(keylog.TypeKeyEvent)))
	l1("log-without-key-events", "without key_events", del(logV, "key_events"))
	l1("log-key-events-not-array", "whose key_events is an object", set(logV, "key_events", canonical.Object()))
	long := g.longChain(255)
	add("log-256-key-events", "valid",
		"RFC-0002 §8 L1: a log of 256 key events, the maximum: the inception of alice-w and 255 rotations, each keeping alice-op-1 and committing again to alice-rot-1 to alice-rot-3 with a fresh nonce, signed by alice-rot-1, alice-rot-2 and alice-op-1. VALID, sequence 255.",
		inv(), keyLog(kenvs(long...)...), keyValid(g.report(long[255], -1)))
	add("log-257-key-events", "invalid",
		"RFC-0002 §8 L1: the 256 key events of log-256-key-events and the inception of bob-w: 257 elements (E_SCHEMA).",
		inv(), keyLog(kenvs(append(append([]kev{}, long...), binc)...)...), keyInvalid("E_SCHEMA"))

	// ------------------------------------------------------------------
	// K1: E_SCHEMA
	// ------------------------------------------------------------------
	k1 := func(name, what string, elems ...canonical.Value) {
		add(name, "invalid", "RFC-0002 K1, §5.4, §5.6: "+what+" (E_SCHEMA).", inv(), keyLog(elems...), keyInvalid("E_SCHEMA"))
	}
	incP, r1P := a.inc.payload, a.r1.payload
	opSign := func(p canonical.Value) canonical.Value { return g.signKE(p, "alice-op-1") }
	r1Sign := func(p canonical.Value) canonical.Value {
		return g.signKE(p, "alice-rot-1", "alice-rot-2", "alice-op-2")
	}
	k1("element-not-object", "the inception of alice-w followed by an element that is the number 1", a.inc.env, canonical.Int(1))
	k1("event-spec-member", `the inception of alice-w with a spec member "warded/0.6" (key events carry no spec, §5.8), signed by alice-op-1`, opSign(set(incP, "spec", S("warded/0.6"))))
	k1("event-unknown-member", "the inception of alice-w with an unknown member extensions, signed by alice-op-1", opSign(set(incP, "extensions", canonical.Object())))
	k1("inception-with-identity", "an inception with an identity member (its own identifier), signed by alice-op-1", opSign(set(incP, "identity", S(aliceW))))
	k1("inception-with-prev", "an inception with a prev member, signed by alice-op-1", opSign(set(incP, "prev", S(fillerID("inception prev")))))
	k1("inception-with-compromised", "an inception with a compromised member [mallory-op], signed by alice-op-1", opSign(set(incP, "compromised", strVals([]string{g.did("mallory-op")}))))
	k1("inception-with-seals", "an inception with a seals member, signed by alice-op-1", opSign(set(incP, "seals", strVals([]string{fillerID("inception seal")}))))
	k1("rotation-key-without-next", "rotation 1 of alice-w with key and without next", a.inc.env, r1Sign(del(r1P, "next")))
	k1("rotation-next-without-key", "rotation 1 of alice-w with next and without key, signed by alice-rot-1 and alice-rot-2", a.inc.env, g.signKE(del(r1P, "key"), "alice-rot-1", "alice-rot-2"))
	k1("inception-sequence-1", "an inception with sequence 1", opSign(set(incP, "sequence", canonical.Int(1))))
	k1("rotation-sequence-0", "rotation 1 of alice-w with sequence 0", a.inc.env, r1Sign(set(r1P, "sequence", canonical.Int(0))))
	k1("rotation-sequence-65536", "rotation 1 of alice-w with sequence 65536", a.inc.env, r1Sign(set(r1P, "sequence", canonical.Int(65536))))
	k1("threshold-0", "an inception whose next.threshold is 0", opSign(set(incP, "next.threshold", canonical.Int(0))))
	k1("threshold-above-digests", "an inception whose next.threshold is 4 with 3 digests", opSign(set(incP, "next.threshold", canonical.Int(4))))
	n0 := keyNonce("alice-w inception")
	k1("digests-0", "an inception whose next.digests is [] (threshold 1)", opSign(set(set(incP, "next.threshold", canonical.Int(1)), "next.digests", canonical.Array())))
	nine := keylog.Commit(n0, 2, g.didList(rots(1, 9))...)
	k1("digests-9", "an inception committing to 9 rotation keys (alice-rot-1 to alice-rot-9)", opSign(set(incP, "next.digests", strVals(nine.Digests))))
	ds := a.inc.ev.Next.Digests
	k1("digests-unsorted", "an inception whose 3 digests are in descending order", opSign(set(incP, "next.digests", strVals([]string{ds[2], ds[1], ds[0]}))))
	k1("digests-duplicate", "an inception whose digests are [d1, d1, d2] (not strictly ascending)", opSign(set(incP, "next.digests", strVals([]string{ds[0], ds[0], ds[1]}))))
	r1hP := a.r1h.payload
	k1("compromised-empty", "hard rotation 1 of alice-w with compromised []", a.inc.env, r1Sign(set(r1hP, "compromised", canonical.Array())))
	two12 := sortedIDs(g.didList([]string{"alice-op-1", "alice-op-2"}))
	r2x := g.rotate(a.r1, rot{label: "alice-w hard rotation 2 declaring two", op: "alice-op-3", rots: rots(7, 9),
		compromised: []string{"alice-op-1", "alice-op-2"}, signers: sig("alice-rot-4", "alice-rot-5", "alice-op-3")})
	k1("compromised-unsorted", "hard rotation 2 of alice-w declaring alice-op-1 and alice-op-2 in descending order", a.inc.env, a.r1.env,
		g.signKE(set(r2x.payload, "compromised", strVals([]string{two12[1], two12[0]})), "alice-rot-4", "alice-rot-5", "alice-op-3"))
	var many []string
	for i := 0; i < 17; i++ {
		many = append(many, extraDID(fmt.Sprintf("compromised %02d", i)))
	}
	k1("compromised-17", "hard rotation 1 of alice-w declaring 17 keys (sorted)", a.inc.env, r1Sign(set(r1hP, "compromised", strVals(sortedIDs(many)))))
	k1("seals-empty", "rotation 1 of alice-w with seals []", a.inc.env, r1Sign(set(r1P, "seals", canonical.Array())))
	sl := sortedIDs(fillers("seal", 257))
	k1("seals-unsorted", "rotation 1 of alice-w with two seals in descending order", a.inc.env, r1Sign(set(r1P, "seals", strVals([]string{sl[1], sl[0]}))))
	k1("seals-257", "rotation 1 of alice-w with 257 seals (sorted)", a.inc.env, r1Sign(set(r1P, "seals", strVals(sl))))
	r1s256 := g.rotate(a.inc, rot{label: "alice-w rotation 1", op: "alice-op-2", rots: rots(4, 6), seals: sl[:256],
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	add("seals-256", "valid",
		"RFC-0002 §5.4: rotation 1 of alice-w with 256 seals (sorted), the maximum. VALID, sequence 1.",
		inv(), keyLog(a.inc.env, r1s256.env), keyValid(g.report(r1s256, -1)))
	k1("nonce-15-bytes", "an inception whose nonce decodes to 15 bytes", opSign(set(incP, "nonce", S(identity.EncodeB64URL(nonce("key nonce")[:15])))))
	k1("nonce-65-bytes", "an inception whose nonce decodes to 65 bytes", opSign(set(incP, "nonce", S(identity.EncodeB64URL(make([]byte, 65))))))
	k1("identity-uppercase", "rotation 1 of alice-w whose identity has uppercase hex digits (W1)", a.inc.env, r1Sign(set(r1P, "identity", S(identity.DIDWardedPrefix+strings.ToUpper(aliceW[len(identity.DIDWardedPrefix):])))))
	k1("identity-63-digits", "rotation 1 of alice-w whose identity has 63 hex digits (W1)", a.inc.env, r1Sign(set(r1P, "identity", S(aliceW[:len(aliceW)-1]))))
	k1("identity-did-key", `rotation 1 of alice-w whose identity is "did:warded:" followed by the did:key of alice-op-1 (W1)`, a.inc.env, r1Sign(set(r1P, "identity", S(identity.DIDWardedPrefix+g.did("alice-op-1")))))
	r1sigs := sigsOf(a.r1.env)
	k1("signatures-not-ascending", "rotation 1 of alice-w with its three signatures in descending key order", a.inc.env, withSigs(a.r1.env, reversed(r1sigs)...))
	k1("signatures-same-key", "rotation 1 of alice-w whose first signature appears twice (two signatures with the same key)", a.inc.env, withSigs(a.r1.env, r1sigs[0], r1sigs[0], r1sigs[1], r1sigs[2]))
	k1("signatures-0", "the inception of alice-w with signatures []", withSigs(a.inc.env))
	r1ten := g.signKE(r18.payload, append(rots(1, 8), "alice-op-2", "mallory-op")...)
	k1("signatures-10", "the rotation of nine-signatures signed also by mallory-op: 10 signatures", inc8.env, r1ten)
	k1("signature-key-warded", "the inception of alice-w whose signature key is the did:warded of alice-w", withSigs(a.inc.env, set(sigsOf(a.inc.env)[0], "key", S(aliceW))))
	k1("type-empty-suffix", `the inception of alice-w with type "warded.key-event." (an empty suffix is not a reserved type)`, opSign(set(incP, "type", S("warded.key-event."))))
	k1("type-uppercase-suffix", `the inception of alice-w with type "warded.key-event.Witness" (uppercase is not a reserved type)`, opSign(set(incP, "type", S("warded.key-event.Witness"))))
	k1("type-33-character-suffix", `the inception of alice-w with type "warded.key-event." followed by 33 lowercase characters (a reserved suffix has at most 32)`, opSign(set(incP, "type", S("warded.key-event."+strings.Repeat("w", 33)))))
	k1("type-key-event-log", `the inception of alice-w with type "warded.key-event-log"`, opSign(set(incP, "type", S(keylog.TypeLog))))

	// ------------------------------------------------------------------
	// K1: E_UNSUPPORTED_KEY_EVENT (pending note)
	// ------------------------------------------------------------------
	witness := g.witness()
	add("reserved-type", "indeterminate",
		`RFC-0002 K1, §5.8: beside the inception of alice-w, an element whose payload.type is "warded.key-event.witness" (a reserved key event type), with otherwise arbitrary members and no signatures member. INDETERMINATE E_UNSUPPORTED_KEY_EVENT; the element is unusable, alice-w's report is unaffected (sequence 0).`,
		inv(), keyLog(a.inc.env, witness), keyIndet("E_UNSUPPORTED_KEY_EVENT", g.report(a.inc, -1)))
	r1X := set(a.r1.env, "signatures.0.alg", S("X"))
	add("reserved-type-before-alg", "indeterminate",
		`RFC-0002 §6.1 pending notes: the inception of alice-w, the reserved element of reserved-type, then rotation 1 whose first signature has alg "X" (K4). INDETERMINATE E_UNSUPPORTED_KEY_EVENT (K1 notes before K4 notes); both elements unusable, sequence 0. Permutation twin of reserved-type-after-alg.`,
		inv(), keyLog(a.inc.env, witness, r1X), keyIndet("E_UNSUPPORTED_KEY_EVENT", g.report(a.inc, -1)))
	add("reserved-type-after-alg", "indeterminate",
		`RFC-0002 §6.1 pending notes: as reserved-type-before-alg with the alg "X" rotation listed before the reserved element. Still E_UNSUPPORTED_KEY_EVENT: the first note does not depend on the order of the key events.`,
		inv(), keyLog(a.inc.env, r1X, witness), keyIndet("E_UNSUPPORTED_KEY_EVENT", g.report(a.inc, -1)))
	add("reserved-type-then-schema", "invalid",
		`RFC-0002 K1, §6.1: the reserved element of reserved-type, then the inception of bob-w with a spec member. A note does not stop K1–K7: INVALID E_SCHEMA.`,
		inv(), keyLog(a.inc.env, witness, g.signKE(set(binc.payload, "spec", S("warded/0.6")), "bob-op-1")), keyInvalid("E_SCHEMA"))

	// ------------------------------------------------------------------
	// K2–K7
	// ------------------------------------------------------------------
	rejectedDID := identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0]))
	add("key-op-rejected", "invalid",
		fmt.Sprintf("RFC-0002 K2: an inception whose op key is %s (RFC-0006 §6.5 entry 1), signed by alice-op-1 (E_KEY).", identity.RejectedEncodings[0]),
		inv(), keyLog(opSign(set(incP, "key", S(rejectedDID)))), keyInvalid("E_KEY"))
	add("key-compromised-rejected", "invalid",
		fmt.Sprintf("RFC-0002 K2: hard rotation 1 of alice-w declaring the key %s (RFC-0006 §6.5 entry 1) (E_KEY).", identity.RejectedEncodings[0]),
		inv(), keyLog(a.inc.env, r1Sign(set(r1hP, "compromised", strVals([]string{rejectedDID})))), keyInvalid("E_KEY"))
	withRejected := append([]canonical.Value{}, r1sigs...)
	withRejected = append(withRejected, sigObj(keylog.AlgEd25519, rejectedDID, sigValueKE(r1sigs[0])))
	sortSigs(withRejected)
	add("key-signature-rejected", "invalid",
		fmt.Sprintf("RFC-0002 K2: rotation 1 of alice-w with a fourth signature object whose key is %s (RFC-0006 §6.5 entry 1), in ascending key order (E_KEY).", identity.RejectedEncodings[0]),
		inv(), keyLog(a.inc.env, withSigs(a.r1.env, withRejected...)), keyInvalid("E_KEY"))
	add("duplicate-event-identical", "invalid",
		"RFC-0002 K3: rotation 1 of alice-w twice, with identical signatures (E_DUPLICATE_KEY_EVENT).",
		inv(), keyLog(a.inc.env, a.r1.env, a.r1.env), keyInvalid("E_DUPLICATE_KEY_EVENT"))
	add("duplicate-event-other-signers", "invalid",
		"RFC-0002 K3, §5.9: rotation 1 of alice-w, then the same payload signed by alice-rot-1, alice-rot-3 and alice-op-2: same event_id (E_DUPLICATE_KEY_EVENT).",
		inv(), keyLog(a.inc.env, a.r1.env, g.signKE(r1P, "alice-rot-1", "alice-rot-3", "alice-op-2")), keyInvalid("E_DUPLICATE_KEY_EVENT"))
	add("alg-unsupported", "indeterminate",
		`RFC-0002 K4: rotation 1 of alice-w whose first signature has alg "X". INDETERMINATE E_UNSUPPORTED_ALG; the rotation is unusable and alice-w is reported as if it were absent (sequence 0).`,
		inv(), keyLog(a.inc.env, r1X), keyIndet("E_UNSUPPORTED_ALG", g.report(a.inc, -1)))
	add("alg-unsupported-with-child", "indeterminate",
		`RFC-0002 K4, K8, §8: the alg "X" rotation 1 of alg-unsupported followed by its usable child, rotation 2 (dangling: a gap as well). Still INDETERMINATE E_UNSUPPORTED_ALG (notes first); sequence 0.`,
		inv(), keyLog(a.inc.env, r1X, a.r2.env), keyIndet("E_UNSUPPORTED_ALG", g.report(a.inc, -1)))
	r2sigs := sigsOf(a.r2.env)
	add("alg-unsupported-then-invalid", "invalid",
		`RFC-0002 K4, K6: the alg "X" rotation 1 of alg-unsupported followed by rotation 2 whose first signature is forged. A note does not stop K1–K7: INVALID E_SIGNATURE.`,
		inv(), keyLog(a.inc.env, r1X, withSigs(a.r2.env, g.forged(r2sigs[0], "rotation 2"), r2sigs[1], r2sigs[2])), keyInvalid("E_SIGNATURE"))
	add("signature-encoding", "invalid",
		"RFC-0002 K5, RFC-0006 §6.4 step 1: rotation 1 of alice-w whose first signature value decodes to 63 bytes (E_SIGNATURE_ENCODING).",
		inv(), keyLog(a.inc.env, withSigs(a.r1.env, set(r1sigs[0], "value", S(badEncoding)), r1sigs[1], r1sigs[2])), keyInvalid("E_SIGNATURE_ENCODING"))
	add("signature-forged", "invalid",
		"RFC-0002 K6: rotation 1 of alice-w whose first signature is a signature by the same key of another message (E_SIGNATURE).",
		inv(), keyLog(a.inc.env, withSigs(a.r1.env, g.forged(r1sigs[0], "rotation 1"), r1sigs[1], r1sigs[2])), keyInvalid("E_SIGNATURE"))
	consentTag := ed25519.Sign(g.actors["alice-op-1"].sk, agreement.SigningInput(agreement.TagConsent, incP))
	add("signature-consent-tag", "invalid",
		`RFC-0002 K6, §5.6: the inception of alice-w signed by alice-op-1 over M("warded/v1/consent", payload) instead of M("warded/v1/key-event", payload) (E_SIGNATURE).`,
		inv(), keyLog(withSigs(a.inc.env, set(sigsOf(a.inc.env)[0], "value", S(identity.EncodeB64URL(consentTag))))), keyInvalid("E_SIGNATURE"))
	add("signature-forged-then-encoding", "invalid",
		"RFC-0002 K5, K6: rotation 1 of alice-w whose first signature is forged and whose second decodes to 63 bytes. K5 checks every signature before K6 verifies any (E_SIGNATURE_ENCODING).",
		inv(), keyLog(a.inc.env, withSigs(a.r1.env, g.forged(r1sigs[0], "rotation 1"), set(r1sigs[1], "value", S(badEncoding)), r1sigs[2])), keyInvalid("E_SIGNATURE_ENCODING"))
	add("inception-two-signers", "invalid",
		"RFC-0002 K7, §5.7: the inception of alice-w signed by alice-op-1 and by mallory-op (E_KEL_AUTHORITY).",
		inv(), keyLog(g.signKE(incP, "alice-op-1", "mallory-op")), keyInvalid("E_KEL_AUTHORITY"))
	add("inception-other-signer", "invalid",
		"RFC-0002 K7, §5.7: the inception of alice-w signed by mallory-op only (E_KEL_AUTHORITY).",
		inv(), keyLog(g.signKE(incP, "mallory-op")), keyInvalid("E_KEL_AUTHORITY"))
	selfInc := g.incept("alice-w self-commitment", "alice-op-1", 2, "alice-op-1", "alice-rot-1", "alice-rot-2")
	add("inception-self-commitment", "invalid",
		"RFC-0002 K7, §5.7 no self-commitment: an inception whose op key alice-op-1 is also one of the three rotation keys it commits to (E_KEL).",
		inv(), keyLog(selfInc.env), keyInvalid("E_KEL"))

	// ------------------------------------------------------------------
	// K9, one vector per clause
	// ------------------------------------------------------------------
	k9 := func(name, code, what string, elems ...canonical.Value) {
		add(name, "invalid", fmt.Sprintf("RFC-0002 K9, §5.7: %s (%s).", what, code), inv(), keyLog(elems...), keyInvalid(code))
	}
	k9("k9-identity-not-parent", "E_KEL", "clause 1: rotation 1 chained to the inception of alice-w, signed as rotation 1, whose identity is bob-w",
		a.inc.env, r1Sign(set(r1P, "identity", S(bobW))))
	k9("k9-sequence-not-parent-plus-one", "E_KEL", "clause 1: rotation 1 of alice-w with sequence 2 (its parent is the inception)",
		a.inc.env, r1Sign(set(r1P, "sequence", canonical.Int(2))))
	r1t := g.rotate(a.inc, rot{label: "alice-w terminal rotation 1", signers: sig("alice-rot-1", "alice-rot-2")})
	afterT := g.rotate(r1t, rot{label: "alice-w after terminal", op: "alice-op-3", rots: rots(7, 9), signers: sig("alice-rot-4", "alice-rot-5", "alice-op-3")})
	k9("k9-after-terminal", "E_KEL", "clause 1: a terminal rotation 1 of alice-w (signed by alice-rot-1 and alice-rot-2), then a rotation 2 whose prev is that terminal rotation",
		a.inc.env, r1t.env, afterT.env)
	k9("k9-threshold-not-met", "E_KEL_AUTHORITY", "clause 2, rule 1: rotation 1 of alice-w signed by alice-rot-1 and alice-op-2: one revealed rotation key where the inception requires two",
		a.inc.env, g.signKE(r1P, "alice-rot-1", "alice-op-2"))
	k9("k9-extra-signer", "E_KEL_AUTHORITY", "clause 2, rule 3: rotation 1 of alice-w also signed by mallory-op, neither a revealed rotation key nor the new op key",
		a.inc.env, g.signKE(r1P, "alice-rot-1", "alice-rot-2", "alice-op-2", "mallory-op"))
	k9("k9-op-key-not-signing", "E_KEL_AUTHORITY", "clause 2, rule 2: rotation 1 of alice-w signed by alice-rot-1 and alice-rot-2 only: its new op key alice-op-2 does not sign",
		a.inc.env, g.signKE(r1P, "alice-rot-1", "alice-rot-2"))
	opRevealed := g.rotate(a.inc, rot{label: "alice-w rotation 1 naming a rotation key", op: "alice-rot-3", rots: rots(4, 6),
		signers: sig("alice-rot-1", "alice-rot-2", "alice-rot-3")})
	k9("k9-op-key-revealed", "E_KEL_AUTHORITY", "clause 2, rule 2: rotation 1 of alice-w whose new op key is alice-rot-3, one of the rotation keys it reveals (signed by alice-rot-1, alice-rot-2 and alice-rot-3)",
		a.inc.env, opRevealed.env)
	again := g.rotate(a.inc, rot{label: "alice-w rotation 1 committing alice-op-1", op: "alice-op-2", rots: sig("alice-op-1", "alice-rot-4", "alice-rot-5"),
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	againR2 := g.rotate(again, rot{label: "alice-w rotation 2 revealing alice-op-1", op: "alice-op-3", rots: rots(7, 9),
		signers: sig("alice-op-1", "alice-rot-4", "alice-op-3")})
	k9("k9-revealed-ancestor-op-key", "E_KEL_AUTHORITY", "clause 2, rule 4: rotation 1 of alice-w commits again to alice-op-1, the op key of the inception, as a rotation key (with alice-rot-4 and alice-rot-5); rotation 2 is signed by alice-op-1 and alice-rot-4 as revealed rotation keys and by alice-op-3",
		a.inc.env, again.env, againR2.env)
	k9("k9-compromised-not-ancestor-key", "E_KEL", "clause 3: hard rotation 1 of alice-w declaring mallory-op, which is not the op key of an ancestor",
		a.inc.env, r1Sign(set(r1hP, "compromised", strVals([]string{g.did("mallory-op")}))))
	selfDeclared := g.rotate(a.inc, rot{label: "alice-w rotation 1 keeping a declared key", op: "alice-op-1", rots: rots(4, 6),
		compromised: sig("alice-op-1"), signers: sig("alice-rot-1", "alice-rot-2", "alice-op-1")})
	k9("k9-op-key-declared-by-itself", "E_KEL", "clause 3: rotation 1 of alice-w keeps alice-op-1 as its op key and declares alice-op-1 compromised",
		a.inc.env, selfDeclared.env)
	revived := g.rotate(a.r1h, rot{label: "alice-w rotation 2 reviving alice-op-1", op: "alice-op-1", rots: rots(7, 9),
		signers: sig("alice-rot-4", "alice-rot-5", "alice-op-1")})
	k9("k9-op-key-declared-by-ancestor", "E_KEL", "clause 3: hard rotation 1 of alice-w declares alice-op-1; rotation 2 names alice-op-1 again as its op key",
		a.inc.env, a.r1h.env, revived.env)
	selfCommit := g.rotate(a.inc, rot{label: "alice-w rotation 1 self-commitment", op: "alice-op-2", rots: sig("alice-op-2", "alice-rot-4", "alice-rot-5"),
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	k9("k9-rotation-self-commitment", "E_KEL", "clause 3: rotation 1 of alice-w commits to its own op key alice-op-2",
		a.inc.env, selfCommit.env)

	// ------------------------------------------------------------------
	// Order of checks
	// ------------------------------------------------------------------
	add("order-k1-before-k9", "invalid",
		"RFC-0002 §6.1, K9: rotation 1 of alice-w signed by alice-rot-1 and alice-op-2 only (it would fail K9 clause 2), listed before the inception of bob-w with a spec member, which fails K1. K9 starts only after K1–K7 have run for every element (E_SCHEMA).",
		inv(), keyLog(a.inc.env, g.signKE(r1P, "alice-rot-1", "alice-op-2"), g.signKE(set(binc.payload, "spec", S("warded/0.6")), "bob-op-1")), keyInvalid("E_SCHEMA"))
	seq2 := g.keyEvent(func() keylog.Event { e := a.r1.ev; e.Sequence = 2; return e }(), "alice-rot-1", "alice-rot-2", "alice-op-2")
	seq3 := g.rotate(seq2, rot{label: "alice-w rotation after sequence 2", op: "alice-op-3", rots: rots(7, 9), signers: sig("alice-rot-4", "alice-op-3")})
	add("order-k9-array-order", "invalid",
		"RFC-0002 K9: a rotation (sequence 3, signed by alice-rot-4 and alice-op-3 only: it fails clause 2) listed before its parent, rotation 1 of alice-w with sequence 2 (it fails clause 1). K9 follows array order, not sequence (E_KEL_AUTHORITY).",
		inv(), keyLog(a.inc.env, seq3.env, seq2.env), keyInvalid("E_KEL_AUTHORITY"))

	// ------------------------------------------------------------------
	// Missing events and forks
	// ------------------------------------------------------------------
	add("missing-parent", "indeterminate",
		"RFC-0002 K8, §6.4, §8: the inception and rotation 2 of alice-w without rotation 1: rotation 2 is dangling (a gap). INDETERMINATE E_KEL_MISSING, alice-w reported from her inception (sequence 0).",
		inv(), keyLog(a.inc.env, a.r2.env), keyIndet("E_KEL_MISSING", g.report(a.inc, -1)))
	add("missing-inception", "indeterminate",
		"RFC-0002 K8, §8: rotations 1 and 2 of alice-w without her inception: both dangling. INDETERMINATE E_KEL_MISSING, identities [] (only resolved inceptions are reported; ADR-0009, confirmation 2).",
		inv(), keyLog(a.r1.env, a.r2.env), keyIndet("E_KEL_MISSING"))
	f2a := a.r2h
	f2b := g.rotate(a.r1, rot{label: "alice-w branch rotation 2", op: "alice-op-4", rots: rots(10, 12),
		compromised: sig("alice-op-2"), signers: sig("alice-rot-5", "alice-rot-6", "alice-op-4")})
	add("fork", "indeterminate",
		"RFC-0002 §6.4, §8: two rotations 2 of alice-w with the same parent, rotation 1: one (signed by alice-rot-4 and alice-rot-5) declares alice-op-1, the other (signed by alice-rot-5 and alice-rot-6, naming alice-op-4) declares alice-op-2. INDETERMINATE E_KEL_DUPLICITY: fork 2, tip rotation 1 (sequence 1), compromised the union over both branches [alice-op-1, alice-op-2].",
		inv(), keyLog(kenvs(a.inc, a.r1, f2a, f2b)...), keyIndet("E_KEL_DUPLICITY", g.report(a.r1, 2, "alice-op-1", "alice-op-2")))
	r3dangling := g.rotate(a.r2, rot{label: "alice-w rotation 3", op: "alice-op-3", rots: rots(10, 12), signers: sig("alice-rot-7", "alice-rot-8", "alice-op-3")})
	add("gap-and-fork", "indeterminate",
		"RFC-0002 §8: a fork at sequence 1 (rotation 1 and the rotation 1 signed by alice-rot-2 and alice-rot-3) and a rotation 3 whose parent, rotation 2, is absent. INDETERMINATE E_KEL_MISSING (a gap before a fork); report fork 1, tip the inception.",
		inv(), keyLog(kenvs(a.inc, a.r1, a.r1b, r3dangling)...), keyIndet("E_KEL_MISSING", g.report(a.inc, 1)))

	// ------------------------------------------------------------------
	// Added after the first M2b review; appended so that no earlier
	// vector is renumbered.
	// ------------------------------------------------------------------
	// Two forks: Fork(X) is the smallest forking sequence (§6.4).
	twoForks := []kev{a.inc, a.r1, a.r1b, a.r2h, f2b}
	for i, perm := range [][]int{{0, 1, 2, 3, 4}, {4, 3, 2, 1, 0}} {
		add(fmt.Sprintf("twins-two-forks-%d", i+1), "indeterminate",
			"RFC-0002 §6.4, K8: permutation twins (two vectors, the second listing the fork at sequence 2 first) of a log with two forks: at sequence 1 (rotation 1 naming alice-op-2, and the rotation 1 signed by alice-rot-2 and alice-rot-3 naming alice-op-4) and at sequence 2 on the first branch (the two rotations 2 of fork: one declaring alice-op-1, the other alice-op-2). Fork(X) is the smallest forking sequence: INDETERMINATE E_KEL_DUPLICITY, fork 1, tip the inception (sequence 0), compromised the union over every branch [alice-op-1, alice-op-2].",
			inv(), keyLog(kenvs(permute(twoForks, perm...)...)...), keyIndet("E_KEL_DUPLICITY", g.report(a.inc, 1, "alice-op-1", "alice-op-2")))
	}
	k9("k9-terminal-extra-signer", "E_KEL_AUTHORITY", "clause 2, rule 3: the terminal rotation 1 of k9-after-terminal (no key, no next) signed by alice-rot-1 and alice-rot-2 and also by alice-op-1, the op key of its parent; a terminal rotation is signed by revealed rotation keys only",
		a.inc.env, g.signKE(r1t.payload, "alice-rot-1", "alice-rot-2", "alice-op-1"))
	r2afterH := g.rotate(a.r1h, rot{label: "alice-w rotation 2 after the hard rotation", op: "alice-op-3", rots: rots(7, 9),
		signers: sig("alice-rot-4", "alice-rot-5", "alice-op-3")})
	r3revived := g.rotate(r2afterH, rot{label: "alice-w rotation 3 reviving alice-op-1", op: "alice-op-1", rots: rots(10, 12),
		signers: sig("alice-rot-7", "alice-rot-8", "alice-op-1")})
	k9("k9-op-key-declared-by-grandparent", "E_KEL", "clause 3: hard rotation 1 of alice-w declares alice-op-1; rotation 2 (alice-op-3) declares nothing; rotation 3 names alice-op-1 again as its op key. The declaring event is an ancestor other than the parent",
		a.inc.env, a.r1h.env, r2afterH.env, r3revived.env)

	// Accepted bounds (RFC-0002 §5.4, §5.8, K1).
	n64 := bytes.Repeat(keyNonce("alice-w 64-byte nonce"), 4)
	inc64 := g.keyEvent(keylog.Event{Kind: keylog.KindInception, Nonce: n64, Key: g.did("alice-op-1"),
		Next: keylog.Commit(n64, 2, g.didList(rots(1, 3))...)}, "alice-op-1")
	add("nonce-64-bytes", "valid",
		"RFC-0002 §5.4: an inception (op key alice-op-1, alice-rot-1 to alice-rot-3 with threshold 2) whose nonce decodes to 64 bytes, the maximum. VALID, one report, sequence 0.",
		inv(), keyLog(inc64.env), keyValid(g.report(inc64, -1)))
	sixteen := names("alice-op-", 1, 16)
	chain16 := []kev{a.inc}
	for i := 2; i <= 16; i++ {
		chain16 = append(chain16, g.rotate(chain16[i-2], rot{label: fmt.Sprintf("alice-w sixteen op keys rotation %d", i-1),
			op: sixteen[i-1], rots: rots(1, 3), signers: sig("alice-rot-1", "alice-rot-2", sixteen[i-1])}))
	}
	end16 := g.rotate(chain16[15], rot{label: "alice-w sixteen op keys terminal rotation", compromised: sixteen,
		signers: sig("alice-rot-1", "alice-rot-2")})
	add("compromised-16", "valid",
		"RFC-0002 §5.4, K9 clause 3: the inception of alice-w, 15 rotations naming alice-op-2 to alice-op-16 in turn (each committing again to alice-rot-1 to alice-rot-3 with a fresh nonce, signed by alice-rot-1, alice-rot-2 and its new op key), then a terminal rotation 16 (signed by alice-rot-1 and alice-rot-2) declaring the 16 op keys of its ancestors, the maximum. VALID: sequence 16, terminal true, compromised [alice-op-1 to alice-op-16].",
		inv(), keyLog(kenvs(append(chain16, end16)...)...), keyValid(g.report(end16, -1, sixteen...)))
	reserved32 := set(witness, "payload.type", S("warded.key-event."+strings.Repeat("w", 32)))
	add("type-32-character-suffix", "indeterminate",
		`RFC-0002 K1, §5.8: beside the inception of alice-w, the element of reserved-type with payload.type "warded.key-event." followed by 32 lowercase characters, the longest reserved suffix. INDETERMINATE E_UNSUPPORTED_KEY_EVENT; alice-w's report unaffected (sequence 0).`,
		inv(), keyLog(a.inc.env, reserved32), keyIndet("E_UNSUPPORTED_KEY_EVENT", g.report(a.inc, -1)))
	n65535 := keyNonce("alice-w rotation 65535")
	seqMax := g.keyEvent(keylog.Event{Kind: keylog.KindRotation, Identity: aliceW, Sequence: keylog.MaxSequence,
		Prev: fillerID("alice-w rotation 65535 prev"), Nonce: n65535, Key: g.did("alice-op-3"),
		Next: keylog.Commit(n65535, 2, g.didList(rots(7, 9))...)}, "alice-rot-4", "alice-rot-5", "alice-op-3")
	add("rotation-sequence-65535", "indeterminate",
		"RFC-0002 K1, K8, §8: beside the inception of alice-w, a rotation naming alice-w with sequence 65535, the maximum, whose prev is the event_id of no key event (signed by alice-rot-4, alice-rot-5 and alice-op-3): it passes K1 and is dangling. INDETERMINATE E_KEL_MISSING, alice-w reported from her inception (sequence 0).",
		inv(), keyLog(a.inc.env, seqMax.env), keyIndet("E_KEL_MISSING", g.report(a.inc, -1)))

	// Promotion of a rotation key: rejected by K9 clause 3 (§5.7, no
	// promotion; ADR-0009, confirmation 11).
	p := g.promotion()
	add("promotion", "invalid",
		"RFC-0002 §5.7 (no promotion), K9 clause 3, ADR-0009 confirmation 11: an inception (op key alice-op-1) committing to alice-rot-1 and alice-rot-2 with threshold 1; rotation 1 signed by alice-rot-1 and alice-op-2, committing to alice-rot-4; rotation 2 signed by alice-rot-4 and by its new op key alice-rot-2, a rotation key that the inception, an ancestor other than the parent, committed and no rotation revealed, committing to alice-rot-5. Clause 2 passes (rule 2 looks only at the parent's commitments and rule 4 only at the op keys of ancestors); clause 3 rejects a new op key that an ancestor committed as a rotation key (E_KEL).",
		inv(), keyLog(kenvs(p.inc, p.r1, p.r2)...), keyInvalid("E_KEL"))
	add("promotion-thief-fork", "adversarial",
		"RFC-0002 §5.7, K9, §10 (Op key theft), ADR-0009 confirmation 11: the log of promotion with, listed before rotation 2, a rotation 1 signed by alice-rot-2, a rotation key of the inception that meets its threshold of 1, and by mallory-op, naming mallory-op and declaring alice-op-1 compromised. K9 examines that rotation first and accepts it: rule 4 looks only at the op keys of its ancestors, and alice-rot-2 is the op key of none. Rotation 2, which would make alice-rot-2 an op key that is still a rotation key of the inception, then fails clause 3: INVALID E_KEL. A thief of an op key alone can therefore never sign a rotation of its chain as a rotation key (rule 4 covers the states after the key), so it can neither fork the identity, declare a compromise nor terminate it.",
		inv(), keyLog(kenvs(p.inc, p.r1, p.thief, p.r2)...), keyInvalid("E_KEL"))
	// No promotion, through the commitment of an ancestor that is neither
	// the parent nor the inception, and of a rotation key never revealed,
	// three events up (ADR-0009, confirmation 11).
	promote3 := func(label, op string) kev {
		return g.rotate(a.r2, rot{label: label, op: op, rots: rots(10, 12), signers: sig("alice-rot-7", "alice-rot-8", op)})
	}
	k9("k9-promotion-non-parent-ancestor", "E_KEL", "clause 3, no promotion: the inception, rotation 1 (committing to alice-rot-4 to alice-rot-6) and rotation 2 (signed by alice-rot-4, alice-rot-5 and alice-op-3) of alice-w, then a rotation 3 signed by alice-rot-7 and alice-rot-8, rotation keys of its parent, and by its new op key alice-rot-4. Rotation 1, its grandparent, committed alice-rot-4 and rotation 2 revealed it: clause 2 passes (the parent did not commit it), clause 3 rejects it",
		kenvs(a.inc, a.r1, a.r2, promote3("alice-w rotation 3 promoting alice-rot-4", "alice-rot-4"))...)
	k9("k9-promotion-never-revealed", "E_KEL", "clause 3, no promotion: the inception and rotations 1 and 2 of alice-w, then a rotation 3 signed by alice-rot-7 and alice-rot-8 and by its new op key alice-rot-3. The inception, three events up, committed alice-rot-3 and no rotation revealed it (rotation 1 is signed by alice-rot-1 and alice-rot-2): the commitment alone decides",
		kenvs(a.inc, a.r1, a.r2, promote3("alice-w rotation 3 promoting alice-rot-3", "alice-rot-3"))...)
	// The scope of no promotion: only the commitments of Anc(R), the
	// other branches of a fork excluded, and every event of Anc(R) that
	// has a next, past a terminal rotation (RFC-0002 §5.7, §6.3).
	otherBranch := g.rotate(a.r1, rot{label: "alice-w rotation 2 naming a key of the other branch", op: "alice-rot-10", rots: rots(7, 9),
		signers: sig("alice-rot-4", "alice-rot-5", "alice-rot-10")})
	add("k9-promotion-other-branch", "indeterminate",
		"RFC-0002 K9, §5.7, §10 (Op key theft): K9 clause 3, no promotion, checks the commitments of Anc(R) only. A fork at sequence 1 of alice-w: rotation 1 (alice-op-2, committing to alice-rot-4 to alice-rot-6) and the rotation 1 of another branch (signed by alice-rot-2 and alice-rot-3, naming alice-op-4, committing to alice-rot-10 to alice-rot-12), then a rotation 2 of the first branch signed by alice-rot-4 and alice-rot-5 and by its new op key alice-rot-10. Only the other branch committed alice-rot-10, and no event of that branch is in Anc(rotation 2): K9 accepts every rotation. A verifier that also checked the commitments of other branches would report INVALID E_KEL. INDETERMINATE E_KEL_DUPLICITY, fork 1, tip the inception (sequence 0), compromised [].",
		inv(), keyLog(kenvs(a.inc, a.r1, a.r1b, otherBranch)...), keyIndet("E_KEL_DUPLICITY", g.report(a.inc, 1)))
	r4AfterT := g.rotate(a.r3t, rot{label: "alice-w rotation 4 after the terminal rotation 3", op: "alice-op-4", rots: rots(10, 12),
		signers: sig("alice-rot-7", "alice-rot-8", "alice-op-4")})
	r5PastT := g.rotate(r4AfterT, rot{label: "alice-w rotation 5 promoting alice-rot-9", op: "alice-rot-9", rots: rots(1, 3),
		signers: sig("alice-rot-10", "alice-rot-11", "alice-rot-9")})
	r3Unauth := g.rotate(a.r2h, rot{label: "alice-w unauthorized rotation 3", op: "alice-op-5", rots: rots(10, 12),
		signers: sig("alice-rot-7", "alice-op-5")})
	k9("k9-promotion-terminal-ancestor", "E_KEL", "clause 3, no promotion, skips an event of Anc(R) without next and looks past it: the inception, rotation 1, hard rotation 2 (committing to alice-rot-7 to alice-rot-9) and terminal rotation 3 (signed by alice-rot-7 and alice-rot-8) of alice-w, then, in this order: a rotation 5 signed by alice-rot-10 and alice-rot-11, rotation keys of its parent rotation 4, and by its new op key alice-rot-9, which rotation 2 committed and no rotation revealed; a rotation 3 of rotation 2 signed by alice-rot-7 and alice-op-5 only (it fails clause 2); and rotation 4, the child of the terminal rotation 3 (naming alice-op-4, committing to alice-rot-10 to alice-rot-12, signed by alice-rot-7, alice-rot-8 and alice-op-4; it fails clause 1). Rotation 5 is examined first: Anc(rotation 5) holds rotation 4, the terminal rotation 3, which has no next, and rotation 2 above it, which committed alice-rot-9. A verifier that stopped at the terminal rotation would accept rotation 5 and report E_KEL_AUTHORITY for the unauthorized rotation 3",
		kenvs(a.inc, a.r1, a.r2h, a.r3t, r5PastT, r3Unauth, r4AfterT)...)
	vs = append(vs, g.witnessKeyVectors()...)
	return vs
}

// sigValueKE returns the value of a key event signature object.
func sigValueKE(sig canonical.Value) string {
	v, _ := sig.Get("value")
	return v.Str
}

// sortSigs sorts signature objects by key, ascending.
func sortSigs(sigs []canonical.Value) {
	for i := 1; i < len(sigs); i++ {
		for j := i; j > 0 && keySig(sigs[j]) < keySig(sigs[j-1]); j-- {
			sigs[j], sigs[j-1] = sigs[j-1], sigs[j]
		}
	}
}
