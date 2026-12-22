// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"fmt"
	"path/filepath"
	"sort"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/negotiation"
	"github.com/wardedhq/warded/protocol/request"
)

// vecHistory is the supplied key history of a vector (RFC-0002 §1, §6.6):
// the bytes of the key event logs and of the key snapshots, in the order
// in which they are supplied. The zero value supplies none.
type vecHistory struct {
	logs      [][]byte
	snapshots [][]byte
}

// logs is a supplied key history of the given key event logs.
func logs(ls ...[]byte) vecHistory { return vecHistory{logs: ls} }

// snaps is a supplied key history of the given key snapshots.
func snaps(ss ...canonical.Value) vecHistory { return vecHistory{}.snaps(ss...) }

// snaps returns h with the key snapshots ss supplied too.
func (h vecHistory) snaps(ss ...canonical.Value) vecHistory {
	out := vecHistory{logs: h.logs, snapshots: append([][]byte{}, h.snapshots...)}
	for _, s := range ss {
		out.snapshots = append(out.snapshots, pretty(s))
	}
	return out
}

// input is the key history as the verifier takes it.
func (h vecHistory) input() keylog.History {
	return keylog.History{Logs: h.logs, Snapshots: h.snapshots}
}

// historyDesc holds the descriptor members of a supplied key history
// (testvectors/README.md, "Supplied key history").
type historyDesc struct {
	KeyHistory         *keyHistoryDesc `json:"key_history,omitempty"`
	ExpectedUsageError bool            `json:"expected_usage_error,omitempty"`
}

// keyHistoryDesc names the files of a supplied key history, in order.
type keyHistoryDesc struct {
	Logs      []string `json:"logs"`
	Snapshots []string `json:"snapshots"`
}

// desc returns the descriptor members for h.
func (h vecHistory) desc(usageError bool) historyDesc {
	d := historyDesc{ExpectedUsageError: usageError}
	if len(h.logs) == 0 && len(h.snapshots) == 0 {
		return d
	}
	d.KeyHistory = &keyHistoryDesc{Logs: []string{}, Snapshots: []string{}}
	for i := range h.logs {
		d.KeyHistory.Logs = append(d.KeyHistory.Logs, fmt.Sprintf("log-%d.json", i+1))
	}
	for i := range h.snapshots {
		d.KeyHistory.Snapshots = append(d.KeyHistory.Snapshots, fmt.Sprintf("snapshot-%d.json", i+1))
	}
	return d
}

// write writes the files of h beside the bundle of its vector.
func (h vecHistory) write(dir string) error {
	d := h.desc(false).KeyHistory
	if d == nil {
		return nil
	}
	for i, name := range d.Logs {
		if err := writeFile(filepath.Join(dir, name), h.logs[i]); err != nil {
			return err
		}
	}
	for i, name := range d.Snapshots {
		if err := writeFile(filepath.Join(dir, name), h.snapshots[i]); err != nil {
			return err
		}
	}
	return nil
}

// with returns the bytes of a bundle and of every file of h, one after the
// other, for the searches of defaultFreshness.
func (h vecHistory) with(bundle []byte) []byte {
	all := append([][]byte{bundle}, h.logs...)
	return bytes.Join(append(all, h.snapshots...), []byte("\n"))
}

// snapRecord is the record of the key event k in a key snapshot (RFC-0002
// §5.12): its event_id and the members of its payload that a record
// copies.
func snapRecord(k kev) keylog.Record {
	return keylog.Record{Event: k.id, Nonce: identity.EncodeB64URL(k.ev.Nonce), Key: k.ev.Key, Next: k.ev.Next,
		Compromised: k.ev.Compromised, Witnesses: k.ev.Witnesses}
}

// snapshotOf is the key snapshot of the identity of the inception ks[0]
// with one record per key event, in order. It is built from the events the
// generator made, not by the implementation under test.
func snapshotOf(ks ...kev) canonical.Value {
	s := keylog.Snapshot{Identity: ks[0].x()}
	for _, k := range ks {
		s.Records = append(s.Records, snapRecord(k))
	}
	return s.Value()
}

// snapIDs is the key_snapshots member of a result that reports the
// identity of each of the given key snapshots: their snapshot_ids, in byte
// order (RFC-0002 §7.5).
func snapIDs(ss ...canonical.Value) []string {
	out := []string{}
	for _, s := range ss {
		out = append(out, keylog.SnapshotID(s))
	}
	sort.Strings(out)
	return out
}

// withSnaps returns the non-halted result e with the key_snapshots of ss.
func withSnaps(e expected, ss ...canonical.Value) expected {
	e.KeySnapshots = snapIDs(ss...)
	return e
}

// snaps returns the request result e with the key_snapshots of ss.
func (e reqExpected) snaps(ss ...canonical.Value) reqExpected {
	e.KeySnapshots = snapIDs(ss...)
	return e
}

// snaps returns the agreement summary s with the key_snapshots of ss.
func (s agrSummary) snaps(ss ...canonical.Value) agrSummary {
	s.KeySnapshots = snapIDs(ss...)
	return s
}

// withNegSnaps returns the non-halted negotiation result e with the
// key_snapshots of ss.
func withNegSnaps(e negExpected, ss ...canonical.Value) negExpected {
	e.KeySnapshots = snapIDs(ss...)
	return e
}

// defaultSnapshots writes the key_snapshots of an expectation that leaves
// it unset while identities is set: [], which follows from the rule, not
// from the verifier, when no key snapshot is supplied (RFC-0002 §7.5).
// With a supplied key snapshot the expectation must be written by hand;
// defaultSnapshots panics if it is not.
func defaultSnapshots(dst *[]string, ids []idReport, h vecHistory, name string) {
	if ids == nil || *dst != nil {
		return
	}
	if len(h.snapshots) > 0 {
		panic(name + ": key_snapshots must be written by hand for a vector with supplied key snapshots")
	}
	*dst = []string{}
}

// defaultSummarySnapshots does the same for the agreement summary of a
// request result. The rule that it follows (RFC-0007 §9.2): null when the
// embedded run did not take place, or halted at RFC-0004 B1 or A7.1, which
// its error shows.
func defaultSummarySnapshots(e *reqExpected, h vecHistory, name string) {
	if e.Agreement == nil || e.Agreement.Verdict == nil || e.Agreement.KeySnapshots != nil {
		return
	}
	if c := e.Agreement.Error; c != nil && (*c == "E_UNSUPPORTED_SPEC" || *c == "E_LINEAGE_MISSING") {
		return
	}
	if len(h.snapshots) > 0 {
		panic(name + ": agreement.key_snapshots must be written by hand for a vector with supplied key snapshots")
	}
	s := e.Agreement.snaps()
	e.Agreement = &s
}

// reserved is a small element of the reserved key event type
// "warded.key-event.witness" (RFC-0002 §5.8), without signatures: K1 marks
// it.
func reserved() canonical.Value {
	return canonical.Object(canonical.M("payload", canonical.Object(canonical.M("type", S("warded.key-event.witness")))))
}

// reservedN returns n copies of reserved.
func reservedN(n int) []canonical.Value {
	out := make([]canonical.Value, n)
	for i := range out {
		out[i] = reserved()
	}
	return out
}

// takeover is a rotation 1 chained to the inception of the named identity
// that names mallory-op and is signed by mallory-op and mallory-rot-1, keys
// that the inception never committed to: K9 clause 2 rejects it.
func (g *gen) takeover(name string) kev {
	return g.rotate(g.incs[name], rot{label: name + " rotation 1 by mallory", op: "mallory-op", m: 1, rots: []string{"mallory-rot-1"},
		signers: []string{"mallory-op", "mallory-rot-1"}})
}

// atFar is a verification time years after every other time of the vectors.
const atFar = "2031-01-01T00:00:00Z"

// ----------------------------------------------------------------------
// agreement/ (RFC-0002 §5.12, §6, §6.6, §7; RFC-0004 §8.1, §9.3)
// ----------------------------------------------------------------------

// historyAgreementVectors returns the vectors of a supplied key history
// for agreements (testvectors/README.md, "Required coverage for M6 key
// snapshots"). Every expected result is written by hand from RFC-0002
// §5.12, §6 and §7 and RFC-0004 §8–§9; only identifiers are computed.
// Unless stated otherwise the agreement is W, between alice-w
// (resource-owner) and bob (a did:key, counterparty), both consents are
// self-signed and alice-w's is signed by alice-op-1.
func (g *gen) historyAgreementVectors() []agrVector {
	var vs []agrVector
	addAt := func(name, category, at, desc string, bundle []byte, h vecHistory, exp expected) {
		vs = append(vs, agrVector{name: name, desc: desc, category: category, at: at, bundle: bundle, history: h, exp: exp})
	}
	add := func(name, category, desc string, bundle []byte, h vecHistory, exp expected) {
		addAt(name, category, verifyAt, desc, bundle, h, exp)
	}
	L := func(v ...canonical.Value) []canonical.Value { return v }
	one := func(r idReport) []idReport { return []idReport{r} }
	sig := func(ks ...string) []string { return ks }
	rots := func(from, to int) []string { return names("alice-rot-", from, to) }
	none := vecHistory{}
	aw, bobW := g.did("alice-w"), g.did("bob-w")
	k := g.alice()
	binc := g.incs["bob-w"]
	takeover := g.takeover("alice-w")
	r0 := one(g.report(k.inc, -1))
	r1 := one(g.report(k.r1, -1))
	rH := one(g.report(k.r1h, -1, "alice-op-1"))
	rFork := one(g.report(k.inc, 1))
	nullA := one(noReport(aw))
	sup := g.basis("alice-w", "alice-op-1", "superseded")

	w := g.wardedAgr("alice-w", "alice-w", "bob").Value()
	wID := agreement.VersionID(w)
	awP := g.payload(w, "alice-w", "resource-owner")
	awBy := func(key string) canonical.Value { return g.signAs(awP, key) }
	bobC := g.consent(w, "bob", "counterparty")
	withKE := func(b canonical.Value, kes ...canonical.Value) []byte {
		if len(kes) > 0 {
			b = agreement.WithKeyEvents(b, kes)
		}
		return pretty(b)
	}
	// kb is the bundle of W with alice-w's consent signed by key and the
	// key events kes; without kes it has no key_events member.
	kb := func(key string, kes ...kev) []byte {
		return withKE(agreement.Bundle(w, awBy(key), bobC), kenvs(kes...)...)
	}
	base := kb("alice-op-1", k.inc) // the bundle of kel-baseline
	valid := func(ids []idReport, bs ...basisEntry) expected {
		return withKeys(expValid(wID, "WITHIN_VALIDITY"), keyRevocation, ids, bs...)
	}
	aliceOut := func(code string, ids []idReport, bs ...basisEntry) expected {
		return withKeys(expIndet(code, wID, []string{aw}), keyRevocation, ids, bs...)
	}
	counted := func(code string, ids []idReport, bs ...basisEntry) expected {
		e := expIndet(code, wID, []string{})
		e.State = ptr("ACCEPTED")
		return withKeys(e, keyRevocation, ids, bs...)
	}

	// Delegated: alice-w -> agent-a (counterparties [bob]), check=status,
	// as in kel-delegation.
	dP := g.dbase("alice-w", "agent-a", "alice-w root").Value()
	dID := authority.DelegationID(dP)
	dBy := func(key string) canonical.Value { return authority.SignDelegation(dP, g.actors[key].sk) }
	awD := g.dconsent(w, "alice-w", "resource-owner", "agent-a", dID)
	stP := func(at string, active, revoked []string) canonical.Value {
		return authority.Status{Issuer: aw, IssuedAt: at, Active: active, Revoked: revoked}.Value()
	}
	stBy := func(p canonical.Value, key string) canonical.Value { return authority.SignStatus(p, g.actors[key].sk) }
	freshP, revokeP := stP(stAt, []string{dID}, nil), stP(stOld, nil, []string{dID})
	entry := authEntry{Participant: aw, Signer: g.did("agent-a"), Chain: []string{dID}, StatusTimes: times(stAt)}
	kbw := func(dels, stats []canonical.Value, kes ...kev) []byte {
		return withKE(agreement.BundleWith(w, L(awD, bobC), dels, stats), kenvs(kes...)...)
	}

	// ------------------------------------------------------------------
	// Supplied key event logs (RFC-0002 §6, K3, §6.6)
	// ------------------------------------------------------------------
	add("kel-history-log-equals-inline", "valid",
		"RFC-0002 §6, §5.12 (E1): the bundle of kel-soft-rotation without its key_events; the same two key events, alice-w's inception and soft rotation 1 (alice-op-2), are supplied as one key event log. The result is that of kel-soft-rotation: VALID, key_basis [{alice-w, alice-op-1, superseded}], report sequence 1; key_snapshots [].",
		kb("alice-op-1"), logs(keyLog(k.inc.env, k.r1.env)), valid(r1, sup))
	add("kel-history-log-two-logs", "valid",
		"RFC-0002 §6, §6.4: as kel-history-log-equals-inline with the events in two logs, rotation 1 in the first and the inception in the second. How the events are divided and ordered changes no outcome.",
		kb("alice-op-1"), logs(keyLog(k.r1.env), keyLog(k.inc.env)), valid(r1, sup))
	add("kel-history-log-identical-copies", "valid",
		"RFC-0002 K3, §6.6 H4: key_events holds the inception; the first log holds the inception and rotation 1, the second rotation 1 again. An identical copy in another log is merged, and a supplied copy of an event of the bundle is merged into it: no E_DUPLICATE_KEY_EVENT. The result is that of kel-soft-rotation.",
		base, logs(keyLog(k.inc.env, k.r1.env), keyLog(k.r1.env)), valid(r1, sup))
	add("kel-history-log-own-duplicate", "invalid",
		"RFC-0002 K3: key_events holds the inception twice; the same inception is also supplied. Only a supplied copy is merged: two elements of the bundle with one event_id are INVALID E_DUPLICATE_KEY_EVENT, as without the history.",
		kb("alice-op-1", k.inc, k.inc), logs(keyLog(k.inc.env)), expInvalid("E_DUPLICATE_KEY_EVENT"))
	add("kel-history-log-declaration", "indeterminate",
		"RFC-0002 §7.1 KS5, §9.3: the bundle of kel-baseline (VALID), which withholds alice-w's hard rotation 1; the verifier holds it and supplies a log with the inception and that rotation, which declares alice-op-1 compromised. INDETERMINATE E_KEY_COMPROMISED, missing [alice-w]; report sequence 1, compromised [alice-op-1].",
		base, logs(keyLog(k.inc.env, k.r1h.env)), aliceOut("E_KEY_COMPROMISED", rH))
	add("kel-history-log-joint-authority", "invalid",
		"RFC-0002 §6.3, §5.12 (E1, F): the bundle of kel-baseline; the supplied log holds only a rotation 1 of alice-w signed by mallory-op and mallory-rot-1, keys that the inception never committed to. Alone it is dangling, which H6 allows; with the bundle's inception it resolves and K9 clause 2 fails, as if it were in the bundle: INVALID E_KEL_AUTHORITY.",
		base, logs(keyLog(takeover.env)), expInvalid("E_KEL_AUTHORITY"))
	addAt("kel-history-log-at-independent", "invalid", atFar,
		"RFC-0004 §8.1, §9.1: kel-history-log-joint-authority verified at "+atFar+". INVALID and its code depend on the bundle bytes and the supplied key history only, never on the verification time: INVALID E_KEL_AUTHORITY.",
		base, logs(keyLog(takeover.env)), expInvalid("E_KEL_AUTHORITY"))
	add("kel-history-log-own-copy-wins", "indeterminate",
		`RFC-0002 K3: key_events holds a copy of the inception whose signature alg is "X" (marked at K4: unusable); the supplied log holds the genuine copy. The copy of the bundle wins even when it is unusable, and the supplied copy is merged into it: INDETERMINATE E_UNSUPPORTED_ALG; alice-w has no resolved inception, so her consent is not counted (missing [alice-w]) and her report has tip, sequence, terminal and fork null.`,
		withKE(agreement.Bundle(w, awBy("alice-op-1"), bobC), k.inc.withAlgX()), logs(keyLog(k.inc.env)), aliceOut("E_UNSUPPORTED_ALG", nullA))
	add("kel-history-log-unusable-copy", "valid",
		`RFC-0002 K3, K4: the reverse of kel-history-log-own-copy-wins: key_events holds the genuine inception, the supplied log a copy of it whose signature alg is "X". The supplied copy is merged and adds no note: VALID, as kel-baseline.`,
		base, logs(keyLog(k.inc.withAlgX())), valid(r0))
	add("kel-history-log-unsupported-alg", "indeterminate",
		`RFC-0002 K4, §6.6 H4: the supplied log holds alice-w's rotation 1 with the first signature alg "X", an event the bundle does not have. K4 marks it (which H4 allows) and it adds its note: INDETERMINATE E_UNSUPPORTED_ALG; the consents are counted (state ACCEPTED); report sequence 0.`,
		base, logs(keyLog(k.r1.withAlgX())), counted("E_UNSUPPORTED_ALG", r0))
	add("kel-history-log-reserved-note", "indeterminate",
		"RFC-0002 §5.8, K1, §6.6 H4: the supplied log holds one element of the reserved type warded.key-event.witness. K1 marks it (which H4 allows) and it adds its note, as in the bundle: INDETERMINATE E_UNSUPPORTED_KEY_EVENT; the consents are counted (state ACCEPTED).",
		base, logs(keyLog(reserved())), counted("E_UNSUPPORTED_KEY_EVENT", r0))
	add("kel-history-log-gap-filled", "valid",
		"RFC-0002 §6.2, §6.4 (Gap), §9.3: key_events holds the inception and rotation 2, without rotation 1: a gap, INDETERMINATE E_KEL_MISSING on its own. The supplied log holds rotation 1. VALID; report sequence 2; key_basis [{alice-w, alice-op-1, superseded}].",
		kb("alice-op-1", k.inc, k.r2), logs(keyLog(k.r1.env)), valid(one(g.report(k.r2, -1)), sup))
	add("kel-history-log-dangling", "indeterminate",
		"RFC-0002 §6.6 H6, §7.1 KS2: the bundle of kel-baseline; the supplied log holds only rotation 2 of alice-w. A dangling rotation is no usage error; it tells the verifier that an event of alice-w is missing: INDETERMINATE E_KEL_MISSING, missing [alice-w]; report sequence 0.",
		base, logs(keyLog(k.r2.env)), aliceOut("E_KEL_MISSING", r0))
	add("kel-history-log-fork-evidence", "indeterminate",
		"RFC-0002 §7.1 KS4, §9.3: key_events holds the inception and rotation 1, and alice-w's consent is signed by alice-op-2, the current key there. The verifier holds and supplies the other branch: the inception and another rotation 1 (alice-op-4). INDETERMINATE E_KEL_DUPLICITY, missing [alice-w]; report sequence 0, fork 1.",
		kb("alice-op-2", k.inc, k.r1), logs(keyLog(k.inc.env, k.r1b.env)), aliceOut("E_KEL_DUPLICITY", rFork))
	add("kel-history-log-fork-alone", "valid",
		"RFC-0002 §6.6 H6, §7.1 KS4, KS6: no key_events; one supplied log holds the inception and both branches at sequence 1. A fork inside the supplied history is no usage error. alice-op-1 is an op key of sequence 0, before the fork: VALID, key_basis [{alice-w, alice-op-1, superseded}]; report sequence 0, fork 1.",
		kb("alice-op-1"), logs(keyLog(k.inc.env, k.r1.env, k.r1b.env)), valid(rFork, sup))
	events768 := func(extra int) vecHistory {
		return logs(keyLog(append(L(k.r1.env), reservedN(255)...)...), keyLog(append(L(k.r1.env), reservedN(255)...)...),
			keyLog(reservedN(256)...), keyLog(reservedN(1+extra)...))
	}
	add("kel-history-log-768-events", "indeterminate",
		"RFC-0002 §6.6 H5: four supplied logs of 256, 256, 256 and 1 elements: rotation 1 of alice-w in the first two (an identical copy, merged) and 767 elements of the reserved type warded.key-event.witness. After merging they are 768, the maximum: each element marked at K1 counts, equal or not. INDETERMINATE E_UNSUPPORTED_KEY_EVENT; the consents are counted (state ACCEPTED); report sequence 1; key_basis [{alice-w, alice-op-1, superseded}].",
		base, events768(0), counted("E_UNSUPPORTED_KEY_EVENT", r1, sup))

	// ------------------------------------------------------------------
	// Supplied key snapshots (RFC-0002 §5.12, K8a, KC, K9, §7)
	// ------------------------------------------------------------------
	s0, s1, s1h := snapshotOf(k.inc), snapshotOf(k.inc, k.r1), snapshotOf(k.inc, k.r1h)
	add("kel-history-snapshot-only", "valid",
		fmt.Sprintf("RFC-0002 §5.12, K8a, §7.5: the bundle of kel-baseline without key_events; the verifier supplies the key snapshot of alice-w with one record, her inception. The snapshot is %s; its snapshot_id, hashref(\"warded/v1/key-snapshot-id\", snapshot), is %s. The record is a node of the key event tree: alice-op-1 is the current key. VALID, as kel-baseline; key_snapshots [the snapshot_id].",
			canonical.Encode(s0), keylog.SnapshotID(s0)),
		kb("alice-op-1"), snaps(s0), withSnaps(valid(r0), s0))
	add("kel-history-snapshot-tail", "valid",
		"RFC-0002 §6.2 K8a, §6.3: key_events holds rotation 1 of alice-w alone; its parent, the inception, is the anchor of the supplied key snapshot. K9 checks the rotation against the record. alice-op-2, which signed the consent, is the current key: VALID, key_basis [], report sequence 1.",
		kb("alice-op-2", k.r1), snaps(s0), withSnaps(valid(r1), s0))
	add("kel-history-snapshot-superseded", "valid",
		"RFC-0002 §7.1 KS6: no key_events; the supplied key snapshot summarizes the inception and rotation 1 of alice-w. alice-op-1, which signed the consent, is an op key of record 0: VALID, key_basis [{alice-w, alice-op-1, superseded}], report sequence 1.",
		kb("alice-op-1"), snaps(s1), withSnaps(valid(r1, sup), s1))
	add("kel-history-snapshot-and-log", "valid",
		"RFC-0002 §6, §6.2: three sources of one chain: the supplied key snapshot summarizes the inception, a supplied log holds rotation 1, and key_events holds rotation 2 (alice-op-3), which declares alice-op-1. The consent is signed by alice-op-3, the current key: VALID; key_basis []; report sequence 2, compromised [alice-op-1].",
		kb("alice-op-3", k.r2h), logs(keyLog(k.r1.env)).snaps(s0), withSnaps(valid(one(g.report(k.r2h, -1, "alice-op-1"))), s0))
	add("kel-history-snapshot-covered", "valid",
		"RFC-0002 K8a, KC, §7.5: the bundle of kel-soft-rotation, whose key_events holds the inception; the supplied key snapshot has a record of the same inception. The element covers the record and agrees with it: the snapshot adds nothing. VALID, as kel-soft-rotation; key_snapshots lists it, because alice-w has a report.",
		kb("alice-op-1", k.inc, k.r1), snaps(s0), withSnaps(valid(r1, sup), s0))
	add("kel-history-snapshot-unusable-copy", "indeterminate",
		`RFC-0002 K4, K8a: key_events holds a copy of the inception whose signature alg is "X" (marked at K4: unusable). An unusable element covers no record, so the record of the supplied key snapshot stands for the event: alice-op-1 is current and her consent is counted. The note of K4 remains: INDETERMINATE E_UNSUPPORTED_ALG, state ACCEPTED; report sequence 0.`,
		withKE(agreement.Bundle(w, awBy("alice-op-1"), bobC), k.inc.withAlgX()), snaps(s0), withSnaps(counted("E_UNSUPPORTED_ALG", r0), s0))
	add("kel-history-snapshot-floor", "indeterminate",
		"RFC-0002 §7.1 KS5, §9.3: the bundle of kel-baseline, which withholds alice-w's hard rotation 1; the supplied key snapshot summarizes the inception and that rotation. Its record declares alice-op-1: INDETERMINATE E_KEY_COMPROMISED, missing [alice-w]; report sequence 1, compromised [alice-op-1]. A verifier's snapshot is a floor under the key events of the bundle.",
		base, snaps(s1h), withSnaps(aliceOut("E_KEY_COMPROMISED", rH), s1h))
	add("kel-history-snapshot-reach-back", "indeterminate",
		"RFC-0002 §6.3 K9 clause 3, §7.1 KS5: the supplied key snapshot summarizes the inception and rotation 1; key_events holds rotation 2, which declares alice-op-1, an op key of record 0 below the anchor. The declaration is accepted against the records: INDETERMINATE E_KEY_COMPROMISED, missing [alice-w]; report sequence 2, compromised [alice-op-1].",
		kb("alice-op-1", k.r2h), snaps(s1), withSnaps(aliceOut("E_KEY_COMPROMISED", one(g.report(k.r2h, -1, "alice-op-1"))), s1))
	s2 := snapshotOf(k.inc, k.r1, k.r2)
	add("kel-history-snapshot-fork-below-anchor", "indeterminate",
		"RFC-0002 §6.4 (Fork), §7.1 KS4: the supplied key snapshot summarizes the inception, rotation 1 (alice-op-2) and rotation 2; key_events holds another rotation 1 (alice-op-4), which K9 accepts against record 0. Records 1 and the element share a prev: a fork at sequence 1, below the anchor. The consent is signed by alice-op-2, introduced at the fork: INDETERMINATE E_KEL_DUPLICITY, missing [alice-w]; report sequence 0, tip the inception, fork 1.",
		kb("alice-op-2", k.r1b), snaps(s2), withSnaps(aliceOut("E_KEL_DUPLICITY", rFork), s2))
	add("kel-history-snapshot-fork-below-anchor-early-key", "valid",
		"RFC-0002 §7.1 KS4, KS6: kel-history-snapshot-fork-below-anchor with the consent signed by alice-op-1, the op key of record 0, before the fork: VALID, key_basis [{alice-w, alice-op-1, superseded}]; report sequence 0, fork 1.",
		kb("alice-op-1", k.r1b), snaps(s2), withSnaps(valid(rFork, sup), s2))

	// Conflicts: noted, never INVALID (RFC-0002 §6.3, §7.1 KS0).
	conflictA := func(ss ...canonical.Value) expected {
		return withSnaps(aliceOut("E_KEY_SNAPSHOT_CONFLICT", nullA), ss...)
	}
	add("kel-history-snapshot-forged-rotation", "adversarial",
		"RFC-0002 §6.3 K9 (anchored rotations), §7.1 KS0: key_events holds only a rotation 1 of alice-w signed by mallory-op and mallory-rot-1, keys that the inception never committed to; its parent is known only from the supplied key snapshot. K9 clause 2 fails against the record, which is a conflict, not a defect of the bundle: INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-w]; no state of alice-w is established: her report has tip, sequence, terminal and fork null and compromised []; key_snapshots still lists the snapshot.",
		kb("alice-op-1", takeover), snaps(s0), conflictA(s0))
	add("kel-history-snapshot-forged-rotation-inline", "invalid",
		"RFC-0002 §5.12 (E2): kel-history-snapshot-forged-rotation with the inception in key_events in place of the snapshot. The same rotation now fails K9 against an element: INVALID E_KEL_AUTHORITY.",
		kb("alice-op-1", k.inc, takeover), none, expInvalid("E_KEL_AUTHORITY"))
	add("kel-history-snapshot-forged-rotation-covered", "invalid",
		"RFC-0002 §6.2 (R0), §6.3: kel-history-snapshot-forged-rotation with the inception in key_events too. A rotation that reaches its inception through elements alone is judged as without the snapshot: INVALID E_KEL_AUTHORITY.",
		kb("alice-op-1", k.inc, takeover), snaps(s0), expInvalid("E_KEL_AUTHORITY"))
	p := g.promotion()
	pDID := p.inc.x()
	pa := g.twoParty()
	pa.Nonce = nonce("two-party alice-w promotion")
	pa.Participants = []agreement.Participant{{Actor: pDID, Role: "resource-owner"}, {Actor: g.did("bob"), Role: "counterparty"}}
	pw := pa.Value()
	pC := agreement.Sign(agreement.NewConsent(pw, pDID, "resource-owner", g.actors["alice-w"].signedAt).Value(), g.actors["alice-op-1"].sk)
	sp := snapshotOf(p.inc, p.r1)
	add("kel-history-snapshot-promotion", "adversarial",
		"RFC-0002 §5.7 (no promotion), §6.3 K9 clause 3, §7.1 KS0: the participants and consents of kel-promotion (INVALID E_KEL inline); the inception and rotation 1 are known only from the supplied key snapshot, and key_events holds rotation 2, whose op key alice-rot-2 is a rotation key that record 0 committed to. Clause 3 reads every record: INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [the identity]; its report in the null form.",
		withKE(agreement.Bundle(pw, pC, g.consent(pw, "bob", "counterparty")), p.r2.env), snaps(sp),
		withSnaps(withKeys(expIndet("E_KEY_SNAPSHOT_CONFLICT", agreement.VersionID(pw), []string{pDID}), keyRevocation, one(noReport(pDID))), sp))
	sKey := set(s1, "records.1.key", S(g.did("mallory-op")))
	add("kel-history-snapshot-kc-key", "adversarial",
		"RFC-0002 §6.3 KC: the bundle of kel-soft-rotation; the supplied key snapshot has a record of rotation 1 that names mallory-op in place of alice-op-2. An element that covers a record must agree with it: INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-w]; her report in the null form.",
		kb("alice-op-1", k.inc, k.r1), snaps(sKey), conflictA(sKey))
	sSilent := del(s1h, "records.1.compromised")
	add("kel-history-snapshot-kc-compromised", "adversarial",
		"RFC-0002 §6.3 KC (absent equals absent only): key_events holds the inception and hard rotation 1, which declares alice-op-1; the supplied key snapshot has a record of that rotation without compromised. The bundle shows that the snapshot hides a declaration: INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-w]; her report in the null form, compromised [].",
		kb("alice-op-1", k.inc, k.r1h), snaps(sSilent), conflictA(sSilent))
	sLoop := snapshotOf(k.inc, k.r2, k.r1)
	add("kel-history-snapshot-kc-loop", "adversarial",
		"RFC-0002 §6.2 K8a, §6.3 KC: a supplied key snapshot whose records are the inception, rotation 2 and rotation 1, in that order (well formed: CheckKeySnapshot cannot see it). key_events holds the inception and rotation 2, which covers record 1: its prev names record 2, whose prev names it, a loop. KC finds sequence 2 against record 1: INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-w]. A verifier must terminate on such an input.",
		kb("alice-op-1", k.inc, k.r2), snaps(sLoop), conflictA(sLoop))
	sTrusted := snapshotOf(k.inc, takeover)
	add("kel-history-snapshot-forged-trusted", "adversarial",
		"RFC-0002 §5.12, §10: a supplied key snapshot is a trust input. This one summarizes, after the inception, the rotation of kel-history-snapshot-forged-rotation, which no committed key signed; a snapshot carries no signatures, so nothing in the bundle or the snapshot shows it. The consent is signed by mallory-op: VALID. SnapshotKeyEvents never makes this snapshot (the log fails K9), and making it again from the log exposes it.",
		kb("mallory-op"), snaps(sTrusted), withSnaps(valid(one(g.report(takeover, -1))), sTrusted))

	// Seals on demand (RFC-0002 §5.12, §6.4).
	hardSeal := func(label string, seals ...string) kev {
		return g.rotate(k.inc, rot{label: label, op: "alice-op-2", rots: rots(4, 6), compromised: sig("alice-op-1"),
			seals: seals, signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	}
	r1Seal := hardSeal("alice-w hard rotation 1 sealing the consent", keylog.Seal(agreement.TagConsent, awP))
	rSeal := one(g.report(r1Seal, -1, "alice-op-1"))
	sSeal := snapshotOf(k.inc, r1Seal)
	add("kel-history-snapshot-seal-presented", "valid",
		"RFC-0002 §5.12 (seals on demand), §6.4 (Seals), §7.1 KS5: the supplied key snapshot summarizes the inception and hard rotation 1, which declares alice-op-1 and seals alice-w's consent; key_events holds that rotation. The element covers the record, and its seals count: VALID, key_basis [{alice-w, alice-op-1, sealed}]; report sequence 1, compromised [alice-op-1].",
		kb("alice-op-1", r1Seal), snaps(sSeal), withSnaps(valid(rSeal, g.basis("alice-w", "alice-op-1", "sealed")), sSeal))
	add("kel-history-snapshot-seal-missing", "indeterminate",
		"RFC-0002 §5.12 (seals on demand), §7.1 KS5: kel-history-snapshot-seal-presented without key_events. A record has no seals: INDETERMINATE E_KEY_COMPROMISED, missing [alice-w]; the same report. Presenting the sealing rotation resolves it.",
		kb("alice-op-1"), snaps(sSeal), withSnaps(aliceOut("E_KEY_COMPROMISED", rSeal), sSeal))

	// What a status revokes follows KeyState (RFC-0002 §7.4; RFC-0004 §9.1).
	widens := kbw(L(dBy("alice-op-1")), L(stBy(freshP, "alice-op-1"), stBy(revokeP, "alice-op-2")), k.inc)
	add("kel-history-snapshot-revoked-widens", "adversarial",
		"RFC-0004 §9.1, S8, C14, RFC-0002 §7.4: kel-delegation plus a status of alice-w signed by alice-op-2 that lists the link in revoked; key_events holds the inception only. The supplied key snapshot summarizes the inception and rotation 1, which names alice-op-2: the status is judged ok(current) and revokes: INVALID E_REVOKED, as if rotation 1 were in the bundle.",
		widens, snaps(s1), expInvalid("E_REVOKED"))
	addAt("kel-history-snapshot-at-independent", "adversarial", atFar,
		"RFC-0004 §8.1, §9.1: kel-history-snapshot-revoked-widens verified at "+atFar+": INVALID E_REVOKED, whatever the verification time.",
		widens, snaps(s1), expInvalid("E_REVOKED"))
	add("kel-history-snapshot-revoked-widens-without", "indeterminate",
		"RFC-0004 S8, RFC-0002 §7.1 KS3: the bundle of kel-history-snapshot-revoked-widens without the snapshot. alice-op-2 is in no key event of alice-w: S8 notes E_KEY_UNKNOWN and the status revokes nothing. INDETERMINATE E_KEY_UNKNOWN; the consents are counted (state ACCEPTED), delegation_revocation fresh.",
		widens, none, withAuth(counted("E_KEY_UNKNOWN", r0), "fresh", entry))
	r2Seal := g.rotate(k.r1h, rot{label: "alice-w rotation 2 sealing the revoking status", op: "alice-op-3", rots: rots(7, 9),
		seals: []string{keylog.Seal(authority.TagRevocationStatus, revokeP)}, signers: sig("alice-rot-4", "alice-rot-5", "alice-op-3")})
	narrowsStats := L(stBy(freshP, "alice-op-2"), stBy(revokeP, "alice-op-1"))
	sNarrow := snapshotOf(k.inc, k.r1h, r2Seal)
	add("kel-history-snapshot-seal-narrows", "adversarial",
		"RFC-0002 §5.12 (seals on demand), §7.4, RFC-0003 §8 RevokedSet: the delegation and the fresh status of kel-added-rotation-revokes (INVALID E_REVOKED inline), signed by alice-op-2, and the status signed by alice-op-1, which rotation 1 declares and rotation 2 seals, listing the link in revoked. The three key events are known only from the supplied key snapshot, without their seals: the status revokes only delegations signed by alice-op-1. VALID; key_basis [{alice-w, alice-op-2, superseded}]; report sequence 2, compromised [alice-op-1].",
		kbw(L(dBy("alice-op-2")), narrowsStats), snaps(sNarrow),
		withSnaps(withAuth(valid(one(g.report(r2Seal, -1, "alice-op-1")), g.basis("alice-w", "alice-op-2", "superseded")), "fresh", entry), sNarrow))
	add("kel-history-snapshot-seal-narrows-presented", "invalid",
		"RFC-0002 §5.12 (seals on demand), §7.4: kel-history-snapshot-seal-narrows with the sealing rotation 2 in key_events. It covers record 2 and its seal counts: the status is judged ok(sealed) and revokes every delegation of alice-w: INVALID E_REVOKED, as inline.",
		kbw(L(dBy("alice-op-2")), narrowsStats, r2Seal), snaps(sNarrow), expInvalid("E_REVOKED"))
	r1Agent := g.rotate(k.inc, rot{label: "alice-w rotation 1 naming agent-a", op: "agent-a", rots: rots(4, 6), signers: sig("alice-rot-1", "alice-rot-2", "agent-a")})
	sAgent := snapshotOf(k.inc, r1Agent)
	add("kel-history-snapshot-party-key", "adversarial",
		"RFC-0004 C14a, §9.1, RFC-0003 §7.7: the bundle of kel-delegation (VALID); the supplied key snapshot summarizes the inception and a rotation 1 whose op key is agent-a, the delegate. The op keys of a participant include those of the records: INDETERMINATE E_PARTY_KEY, missing [alice-w]; key_basis [{alice-w, alice-op-1, superseded}], as kel-party-key-promotion.",
		kbw(L(dBy("alice-op-1")), L(stBy(freshP, "alice-op-1")), k.inc), snaps(sAgent), withSnaps(aliceOut("E_PARTY_KEY", one(g.report(r1Agent, -1)), sup), sAgent))

	// key_snapshots (RFC-0002 §7.5).
	sBob := snapshotOf(binc)
	add("kel-history-snapshot-unjudged", "valid",
		"RFC-0002 §7.5: the bundle of kel-baseline with a supplied key snapshot of bob-w, a did:warded that the run never judges. It has no report, so key_snapshots is []: VALID, as kel-baseline.",
		base, snaps(sBob), withSnaps(valid(r0)))
	ww := g.wardedAgr("alice-w bob-w", "alice-w", "bob-w").Value()
	wwB := agreement.Bundle(ww, g.consent(ww, "alice-w", "resource-owner"), g.consent(ww, "bob-w", "counterparty"))
	wwID := agreement.VersionID(ww)
	pair := []canonical.Value{s0, sBob}
	if keylog.SnapshotID(s0) < keylog.SnapshotID(sBob) {
		pair = []canonical.Value{sBob, s0}
	}
	add("kel-history-snapshot-two", "valid",
		"RFC-0002 §7.5: participants alice-w and bob-w, no key_events; the verifier supplies a key snapshot of each inception, the greater snapshot_id first. VALID; key_revocation unchecked; key_snapshots lists both snapshot_ids in byte order, whatever the order in which they are supplied.",
		pretty(wwB), snaps(pair...), withSnaps(withKeys(expValid(wwID, "WITHIN_VALIDITY"), "unchecked", []idReport{g.report(k.inc, -1), g.report(binc, -1)}), s0, sBob))
	cn := keyNonce("bob-w rotation 1 below alice-w")
	cross := g.keyEvent(keylog.Event{Kind: keylog.KindRotation, Identity: bobW, Sequence: 1, Prev: k.inc.id, Nonce: cn, Key: g.did("bob-op-2"),
		Next: keylog.Commit(cn, 2, g.didList(names("bob-rot-", 4, 6))...)}, "bob-rot-1", "bob-rot-2", "bob-op-2")
	add("kel-history-snapshot-conflict-both-identities", "adversarial",
		"RFC-0002 §6.3 K9 clause 1 (anchored rotations), §7.1 KS0: participants alice-w and bob-w; key_events holds bob-w's inception and a rotation of bob-w whose prev is the event_id of alice-w's inception, known only from the supplied key snapshot of alice-w. Clause 1 fails; the conflict is marked for the rotation's identity and for its parent's: both consents are noted E_KEY_SNAPSHOT_CONFLICT, missing [alice-w, bob-w]; both reports in the null form; key_snapshots lists the one supplied snapshot.",
		withKE(wwB, binc.env, cross.env), snaps(s0),
		withSnaps(withKeys(expIndet("E_KEY_SNAPSHOT_CONFLICT", wwID, []string{aw, bobW}), keyRevocation, []idReport{noReport(aw), noReport(bobW)}), s0))
	add("kel-history-snapshot-conflict-delegation", "adversarial",
		"RFC-0004 D9, C10, RFC-0002 §7.1 KS0: kel-delegation with the rotation of kel-history-snapshot-forged-rotation as its only key event; alice-w's inception is known only from the supplied key snapshot. The link and the status are signed by alice-op-1, the op key of record 0. D9 records E_KEY_SNAPSHOT_CONFLICT, which C10 notes; at S8 the status is unusable without a note, because its key is in the chain. INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-w]; her report in the null form.",
		kbw(L(dBy("alice-op-1")), L(stBy(freshP, "alice-op-1")), takeover), snaps(s0), conflictA(s0))
	bTakeover := g.takeover("bob-w")
	bobSt := func(key string) canonical.Value {
		return authority.SignStatus(authority.Status{Issuer: bobW, IssuedAt: stAt, Revoked: []string{dID}}.Value(), g.actors[key].sk)
	}
	add("kel-history-snapshot-conflict-status", "adversarial",
		"RFC-0004 S8, RFC-0002 §7.1 KS0, §7.3: kel-delegation plus a status of bob-w, who is no participant, signed by mallory; key_events also holds a rotation 1 of bob-w that fails K9 against his inception, known only from the supplied key snapshot of bob-w. KeyState gives E_KEY_SNAPSHOT_CONFLICT and mallory is in no key event of bob-w: S8 notes it. INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, the consents counted, state ACCEPTED; bob-w's report in the null form; key_snapshots [the snapshot_id].",
		kbw(L(dBy("alice-op-1")), L(stBy(freshP, "alice-op-1"), bobSt("mallory")), k.inc, bTakeover), snaps(sBob),
		withSnaps(withAuth(counted("E_KEY_SNAPSHOT_CONFLICT", []idReport{g.report(k.inc, -1), noReport(bobW)}), "fresh", entry), sBob))
	add("kel-history-snapshot-conflict-status-in-chain", "adversarial",
		"RFC-0002 §6.4, §7.3 (InChain under a conflict), RFC-0004 S8: kel-history-snapshot-conflict-status with the status signed by mallory-op, the op key of the rotation that fails K9. That rotation is still a node of bob-w's key event tree, so its op key is in the chain: the status is unusable without a note and could revoke only delegations of bob-w signed by mallory-op. VALID; bob-w's report in the null form; key_snapshots [the snapshot_id].",
		kbw(L(dBy("alice-op-1")), L(stBy(freshP, "alice-op-1"), bobSt("mallory-op")), k.inc, bTakeover), snaps(sBob),
		withSnaps(withAuth(valid([]idReport{g.report(k.inc, -1), noReport(bobW)}), "fresh", entry), sBob))
	fillerSnap := func(i int) canonical.Value {
		return snapshotOf(g.incept(fmt.Sprintf("snapshot filler inception %d", i), "alice-op-1", 1, "alice-rot-1"))
	}
	fillersN := func(n int) []canonical.Value {
		out := make([]canonical.Value, n)
		for i := range out {
			out[i] = fillerSnap(i + 1)
		}
		return out
	}
	logsN := func(n int) vecHistory {
		out := make([][]byte, n)
		for i := range out {
			out[i] = keyLog(k.inc.env)
		}
		return logs(out...)
	}
	add("kel-history-limits", "valid",
		"RFC-0002 §6.6 H1: the bundle of kel-baseline with 16 supplied logs, each holding alice-w's inception, and 16 supplied key snapshots of 16 other identities: the maximum of each. VALID, as kel-baseline; key_snapshots [] (none of the 16 identities is judged).",
		base, logsN(16).snaps(fillersN(16)...), withSnaps(valid(r0)))
	add("kel-history-halted", "indeterminate",
		`RFC-0004 B1, §9.3: the bundle of kel-baseline with spec "warded/0.9" and a supplied key snapshot of alice-w. The run halts at B1: INDETERMINATE E_UNSUPPORTED_SPEC; key_snapshots is null, as identities is.`,
		pretty(set(agreement.WithKeyEvents(agreement.Bundle(w, awBy("alice-op-1"), bobC), kenvs(k.inc)), "spec", S("warded/0.9"))), snaps(s0), expIndet("E_UNSUPPORTED_SPEC", "", nil))

	// A key history is never read from a bundle (RFC-0002 §1).
	add("kel-key-snapshot-element", "invalid",
		"RFC-0002 §5.12, K1: the bundle of kel-baseline with a second element of key_events, an envelope whose payload is the key snapshot of alice-w and whose signatures are those of her inception. The type warded.key-snapshot is outside the reserved family warded.key-event.*: INVALID E_SCHEMA, not a note.",
		withKE(agreement.Bundle(w, awBy("alice-op-1"), bobC), k.inc.env, set(k.inc.env, "payload", s0)), none, expInvalid("E_SCHEMA"))
	add("kel-key-snapshots-member", "invalid",
		"RFC-0004 B2, RFC-0002 §1: the bundle of kel-baseline with a member key_snapshots that holds the key snapshot of alice-w. A snapshot is an input of the verifier, never a part of a bundle: INVALID E_SCHEMA.",
		pretty(set(agreement.WithKeyEvents(agreement.Bundle(w, awBy("alice-op-1"), bobC), kenvs(k.inc)), "key_snapshots", canonical.Array(s0))), none, expInvalid("E_SCHEMA"))

	vs = append(vs, g.historyWitnessVectors()...)

	// ------------------------------------------------------------------
	// Usage errors (RFC-0002 §6.6 H1–H6): no result
	// ------------------------------------------------------------------
	usageWith := func(name, desc string, bundle []byte, h vecHistory) {
		vs = append(vs, agrVector{name: name, desc: desc, category: categoryUsage, at: verifyAt, bundle: bundle, history: h, usageError: true})
	}
	usage := func(name, desc string, h vecHistory) {
		usageWith(name, desc+" The bundle is that of kel-baseline (VALID); the history is a usage error: no result.", base, h)
	}
	usage("history-usage-17-logs", "RFC-0002 §6.6 H1: 17 supplied logs, each holding alice-w's inception; at most 16.", logsN(17))
	usage("history-usage-17-snapshots", "RFC-0002 §6.6 H1: 17 supplied key snapshots of 17 identities; at most 16.", snaps(fillersN(17)...))
	usage("history-usage-not-a-log", "RFC-0002 §6.6 H2: the supplied log is a bare array of key events, not a key event log object (L1).",
		logs(pretty(canonical.Array(k.inc.env))))
	usage("history-usage-snapshot-as-log", "RFC-0002 §6.6 H2: the supplied log is the key snapshot of alice-w, not a key event log (L1).", logs(pretty(s0)))
	usage("history-usage-log-duplicate-member", "RFC-0002 §6.6 H2: the supplied log, otherwise that of alice-w's inception, has two type members (P1).",
		logs(replaceOnce(keyLog(k.inc.env), `"type": "warded.key-event-log",`, `"type": "warded.key-event-log", "type": "warded.key-event-log",`)))
	usage("history-usage-log-257-elements", "RFC-0002 §6.6 H2: one supplied log of 257 elements of the reserved type warded.key-event.witness; a key event log holds at most 256 (L1).",
		logs(keyLog(reservedN(257)...)))
	usage("history-usage-snapshot-malformed", "RFC-0002 §6.6 H3: the supplied key snapshot of alice-w has an unknown member (CheckKeySnapshot: E_SCHEMA).",
		snaps(set(s0, "anchor", S(k.inc.id))))
	usage("history-usage-two-snapshots-one-identity", "RFC-0002 §6.6 H3: two supplied key snapshots of alice-w, of her inception and of her inception and rotation 1. One extends the other, but a verifier supplies one snapshot per identity.",
		snaps(s0, s1))
	sShared := canonicalSnapshot(bobW, snapRecord(binc), snapRecord(k.r1))
	usage("history-usage-event-in-two-snapshots", "RFC-0002 §6.6 H3: two supplied key snapshots, of alice-w and of bob-w, that both have a record of alice-w's rotation 1.",
		snaps(s1, sShared))
	usage("history-usage-log-schema", "RFC-0002 §6.6 H4: the supplied log holds alice-w's inception with an unknown payload member (K1: E_SCHEMA).",
		logs(keyLog(set(k.inc.env, "payload.extra", S("x")))))
	r1Sigs := sigsOf(k.r1.env)
	usage("history-usage-log-signature", "RFC-0002 §6.6 H4: the supplied log holds alice-w's rotation 1 with a signature over another message (K6: E_SIGNATURE). Its parent is not supplied: every element is checked on its own.",
		logs(keyLog(withSigs(k.r1.env, g.forged(r1Sigs[0], "history rotation 1"), r1Sigs[1], r1Sigs[2]))))
	other := g.rotate(k.inc, rot{label: "alice-w rotation 1", op: "alice-op-2", rots: rots(4, 6), signers: sig("alice-rot-1", "alice-rot-3", "alice-op-2")})
	if other.id != k.r1.id || bytes.Equal(canonical.Encode(other.env), canonical.Encode(k.r1.env)) {
		panic("vectorgen: history-usage-copies-differ needs two signed copies of one event")
	}
	usage("history-usage-copies-differ", "RFC-0002 §6.6 H4: two supplied logs hold alice-w's rotation 1 with different signatures: by alice-rot-1, alice-rot-2 and alice-op-2, and by alice-rot-1, alice-rot-3 and alice-op-2. Both copies are authentic and have one event_id; the relying party keeps one (keys merge does).",
		logs(keyLog(k.inc.env, k.r1.env), keyLog(k.inc.env, other.env)))
	usage("history-usage-769-events", "RFC-0002 §6.6 H5: kel-history-log-768-events with one more element of the reserved type: 769 supplied key events after merging; at most 768.",
		events768(1))
	usage("history-usage-log-invalid", "RFC-0002 §6.6 H6: the supplied log holds alice-w's inception and the rotation of kel-history-log-joint-authority, which K9 clause 2 rejects (E_KEL_AUTHORITY).",
		logs(keyLog(k.inc.env, takeover.env)))
	usage("history-usage-joint-material", "RFC-0002 §6.6 H6: the events of history-usage-log-invalid in two logs, each acceptable alone; the history run reads them together.",
		logs(keyLog(k.inc.env), keyLog(takeover.env)))
	usage("history-usage-snapshot-log-conflict", "RFC-0002 §6.6 H6: a supplied key snapshot of alice-w's inception, and a log with the rotation of kel-history-log-joint-authority, which fails K9 against the record: a conflict inside the history.",
		logs(keyLog(takeover.env)).snaps(s0))
	usage("history-usage-snapshot-log-kc", "RFC-0002 §6.6 H6: a supplied log with alice-w's inception and rotation 1, and the key snapshot of kel-history-snapshot-kc-key, whose record of rotation 1 names another op key (KC).",
		logs(keyLog(k.inc.env, k.r1.env)).snaps(sKey))
	usageWith("history-usage-invalid-bundle", "RFC-0004 §8.1, RFC-0002 §6.6: the bundle of kel-key-snapshots-member (INVALID E_SCHEMA) with the history of history-usage-log-invalid. H1 to H6 run before P1: a usage error, no result.",
		pretty(set(agreement.WithKeyEvents(agreement.Bundle(w, awBy("alice-op-1"), bobC), kenvs(k.inc)), "key_snapshots", canonical.Array(s0))),
		logs(keyLog(k.inc.env, takeover.env)))

	// ------------------------------------------------------------------
	// Rules on which the two verifiers agreed while no vector showed them
	// (ADR-0013, clarification 19); appended, so that no vector is
	// renumbered
	// ------------------------------------------------------------------
	add("kel-history-log-copy-encoding", "valid",
		"RFC-0002 §6.6 H4: kel-history-log-identical-copies, where the second log holds rotation 1 with the members of its payload in reverse order. Two copies are compared by their warded-jcs-v1 bytes, not by those of the logs: they are identical, one is dropped, and the result is that of kel-soft-rotation.",
		base, logs(keyLog(k.inc.env, k.r1.env), keyLog(reordered(k.r1.env))), valid(r1, sup))
	oneRot := g.rotate(k.inc, rot{label: "alice-w rotation 1", op: "alice-op-2", rots: rots(4, 6), signers: sig("alice-rot-1", "alice-op-2")})
	if oneRot.id != k.r1.id {
		panic("vectorgen: kel-history-log-own-copy-signers needs two copies of one event")
	}
	add("kel-history-log-own-copy-signers", "invalid",
		"RFC-0002 K3, §6.3 K9 clause 2: key_events holds the inception and a copy of rotation 1 signed by alice-rot-1 and alice-op-2 only, one rotation key where the inception asks for two; the supplied log holds the inception and the genuine copy, with the same event_id, which passes H6. The copy of the bundle is the one that is judged, and K9 has not checked it yet: INVALID E_KEL_AUTHORITY, as without the history.",
		kb("alice-op-1", k.inc, oneRot), logs(keyLog(k.inc.env, k.r1.env)), expInvalid("E_KEL_AUTHORITY"))
	sNonce := set(s1, "records.1.nonce", S(identity.EncodeB64URL(keyNonce("alice-w rotation 1, another nonce"))))
	add("kel-history-snapshot-kc-nonce", "adversarial",
		"RFC-0002 §6.3 KC: the bundle of kel-soft-rotation; the supplied key snapshot has a record of rotation 1 with another nonce, and nothing else differs. A false nonce would change which rotation keys the event committed to: INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-w]; her report in the null form.",
		kb("alice-op-1", k.inc, k.r1), snaps(sNonce), conflictA(sNonce))
	sPrev := set(snapshotOf(k.inc, k.r1, k.r2), "records.1.event", S(fillerID("snapshot made-up rotation 1")))
	add("kel-history-snapshot-kc-prev", "adversarial",
		"RFC-0002 §6.3 KC: key_events holds the inception and rotations 1 and 2; the supplied key snapshot summarizes the three, but its record 1 names a made-up event. Rotation 2 agrees with record 2 in everything but prev, which is not the event of record 1: INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-w]; her report in the null form. Without this comparison, record 1 would pass for a fork at sequence 1 and the result would be VALID.",
		kb("alice-op-1", k.inc, k.r1, k.r2), snaps(sPrev), conflictA(sPrev))
	add("kel-history-snapshot-kc-dangling", "adversarial",
		"RFC-0002 §6.2, §6.3 KC, §7.1 KS0: kel-history-snapshot-kc-prev without rotation 1 in key_events: rotation 2 is dangling. It covers record 2 all the same, and KC compares the two: a conflict and a gap, of which KS0 is the first rule. INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, not E_KEL_MISSING; missing [alice-w]; her report in the null form.",
		kb("alice-op-1", k.inc, k.r2), snaps(sPrev), conflictA(sPrev))
	b1 := g.bob1("bob-w rotation 1", "bob-op-2")
	sOther := canonicalSnapshot(aw, snapRecord(k.inc), snapRecord(b1))
	add("kel-history-snapshot-kc-other-identity", "adversarial",
		"RFC-0002 §6.3 KC: participants alice-w and bob-w; key_events holds bob-w's inception and his rotation 1; the supplied key snapshot of alice-w has a record of her inception, then one of that rotation of bob-w. The event is genuine and proves the record false: the conflict is alice-w's, whose key snapshot it is, and not bob-w's, whose event it is. INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-w]; bob-w's consent counts: key_revocation unchecked, key_basis [{bob-w, bob-op-1, superseded}], his report at sequence 1.",
		withKE(wwB, binc.env, b1.env), snaps(sOther),
		withSnaps(withKeys(expIndet("E_KEY_SNAPSHOT_CONFLICT", wwID, []string{aw}), "unchecked", []idReport{noReport(aw), g.report(b1, -1)}, g.basis("bob-w", "bob-op-1", "superseded")), sOther))
	// rDID is no identity: its digits are the event_id of a rotation.
	rDID := keylog.Identity(k.r1.payload)
	ra := g.twoParty()
	ra.Nonce = nonce("two-party rotation 1 of alice-w")
	ra.Participants = []agreement.Participant{{Actor: rDID, Role: "resource-owner"}, {Actor: g.did("bob"), Role: "counterparty"}}
	rw := ra.Value()
	rC := agreement.Sign(agreement.NewConsent(rw, rDID, "resource-owner", g.actors["alice-w"].signedAt).Value(), g.actors["alice-op-2"].sk)
	sRot := canonicalSnapshot(rDID, snapRecord(k.r1))
	add("kel-history-snapshot-names-rotation", "adversarial",
		"RFC-0002 §6.3 KC, §7.1 KS0: a participant whose identifier has the digits of the event_id of alice-w's rotation 1, not of an inception, and a supplied key snapshot of it whose only record is that rotation (well formed: record 0 binds to the identifier). key_events holds alice-w's inception and rotation 1, which covers the record and belongs to alice-w: a conflict of the participant, of which no event is left. KS0 comes before KS1: INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, not E_KEL_MISSING; missing [the participant]; its report in the null form. SnapshotKeyEvents gives E_KEL_MISSING on the same material (snapshots/snapshot-base-names-rotation).",
		withKE(agreement.Bundle(rw, rC, g.consent(rw, "bob", "counterparty")), k.inc.env, k.r1.env), snaps(sRot),
		withSnaps(withKeys(expIndet("E_KEY_SNAPSHOT_CONFLICT", agreement.VersionID(rw), []string{rDID}), keyRevocation, one(noReport(rDID))), sRot))
	bBad := g.rotate(binc, rot{label: "bob-w rotation 1 declaring mallory-op", op: "bob-op-2", rots: names("bob-rot-", 4, 6), compromised: sig("mallory-op"),
		signers: sig("bob-rot-1", "bob-rot-2", "bob-op-2")})
	add("kel-history-snapshot-conflict-then-invalid", "invalid",
		"RFC-0002 §6.3 K9: kel-history-snapshot-forged-rotation with two more key events, bob-w's inception and a rotation 1 of bob-w that declares mallory-op, no op key of his chain. The first rotation fails clause 2 against a record: a conflict of alice-w, and K9 goes on. The second is resolved without any record and fails clause 3: INVALID E_KEL, not E_KEL_AUTHORITY, which nothing reports, and not INDETERMINATE.",
		kb("alice-op-1", takeover, binc, bBad), snaps(s0), expInvalid("E_KEL"))
	bAgent := g.rotate(binc, rot{label: "bob-w rotation 1 naming agent-a", op: "agent-a", rots: names("bob-rot-", 4, 6), signers: sig("bob-rot-1", "bob-rot-2", "agent-a")})
	sBobAgent := snapshotOf(binc, bAgent)
	d2 := g.dbase("alice-w", "agent-a", "alice-w root for bob-w")
	d2.Counterparties = []string{bobW}
	d2P := d2.Value()
	d2ID := authority.DelegationID(d2P)
	add("kel-history-snapshot-conflict-party-key", "adversarial",
		"RFC-0003 C14a, RFC-0002 §6.4 (OpKeys under a conflict): participants alice-w and bob-w; alice-w consents through agent-a, bob-w signs himself. The supplied key snapshot of bob-w summarizes his inception and a rotation 1 whose op key is agent-a; key_events holds alice-w's inception and a rotation 1 of bob-w that fails K9 against his record 0. bob-w is in conflict, but his op keys stay known: C14a notes E_PARTY_KEY for alice-w's consent, then C9a E_KEY_SNAPSHOT_CONFLICT for bob-w's. INDETERMINATE E_PARTY_KEY, missing [alice-w, bob-w]; bob-w's report in the null form.",
		withKE(agreement.BundleWith(ww, L(g.dconsent(ww, "alice-w", "resource-owner", "agent-a", d2ID), g.consent(ww, "bob-w", "counterparty")),
			L(authority.SignDelegation(d2P, g.actors["alice-op-1"].sk)), L(stBy(stP(stAt, []string{d2ID}, nil), "alice-op-1"))), k.inc.env, bTakeover.env), snaps(sBobAgent),
		withSnaps(withKeys(expIndet("E_PARTY_KEY", wwID, []string{aw, bobW}), keyRevocation, []idReport{g.report(k.inc, -1), noReport(bobW)}), sBobAgent))
	sVouch := set(s0, "records.0.next", keylog.Commit(k.inc.ev.Nonce, 1, g.did("mallory-rot-1")).Value())
	add("kel-history-snapshot-false-record-joint-authority", "invalid",
		"RFC-0002 §6.4 (bounds), §5.12 (E1), §10 (Poisoning): the bundle and the log of kel-history-log-joint-authority, and a key snapshot of alice-w whose record of her inception commits to mallory-rot-1. The history passes H6, since the false record authorizes the rotation of the log. In the run, the inception of the bundle covers the record and contradicts it (KC), and the rotation is now chained to a presented event, which does not authorize it: K9 is checked again and fails. INVALID E_KEL_AUTHORITY, as without the key snapshot.",
		base, logs(keyLog(takeover.env)).snaps(sVouch), expInvalid("E_KEL_AUTHORITY"))
	return vs
}

// categoryUsage is the category of the vectors whose supplied key history
// is a usage error (testvectors/README.md, "Supplied key history").
const categoryUsage = "usage"

// canonicalSnapshot is the key snapshot of the identity x with the given
// records.
func canonicalSnapshot(x string, rs ...keylog.Record) canonical.Value {
	return keylog.Snapshot{Identity: x, Records: rs}.Value()
}

// historyWitnessVectors returns the vectors of a supplied key history with
// witnessed identities (RFC-0002 §5.10, §6.4, §7.6). Unless stated
// otherwise the agreement is XX, between alice-x and bob-x (both
// witnessed), with both consents self-signed by the op keys of their
// inceptions, bob-x's inception in key_events and his checkpoints (by
// witness-1 at wT1 and witness-2 at wT2).
func (g *gen) historyWitnessVectors() []agrVector {
	var vs []agrVector
	add := func(name, category, desc string, bundle canonical.Value, h vecHistory, exp expected) {
		vs = append(vs, agrVector{name: name, desc: desc, category: category, at: verifyAt, bundle: pretty(bundle), history: h, exp: exp})
	}
	L := func(v ...canonical.Value) []canonical.Value { return v }
	one := func(r idReport) []idReport { return []idReport{r} }
	rots := func(from, to int) []string { return names("alice-rot-", from, to) }
	sig := func(ks ...string) []string { return ks }
	ax, bx := g.did("alice-x"), g.did("bob-x")
	axInc, bxInc := g.incs["alice-x"], g.incs["bob-x"]
	sw := g.stdW()
	xr1 := g.rotate(axInc, rot{label: "alice-x rotation 1", op: "alice-op-2", rots: rots(4, 6), witnesses: sw,
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	xPlain := g.rotate(axInc, rot{label: "alice-x plain rotation 1", op: "alice-op-2", rots: rots(4, 6),
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	fresh2 := func(tip kev) []canonical.Value { return L(g.cp(tip, "witness-1", wT1), g.cp(tip, "witness-2", wT2)) }

	xx := g.wardedAgr("alice-x bob-x", "alice-x", "bob-x").Value()
	xxID := agreement.VersionID(xx)
	xxC := agreement.Bundle(xx, g.signAs(g.payload(xx, "alice-x", "resource-owner"), "alice-op-1"), g.consent(xx, "bob-x", "counterparty"))
	xxb := func(aCPs []canonical.Value, kes ...kev) canonical.Value {
		b := agreement.WithKeyEvents(xxC, kenvs(append(append([]kev{}, kes...), bxInc)...))
		return agreement.WithCheckpoints(b, append(append([]canonical.Value{}, aCPs...), fresh2(bxInc)...))
	}
	bobR, bobF := g.report(bxInc, -1), freshE(bx, wT1)
	ids := func(a idReport) []idReport { return []idReport{a, bobR} }
	valid := func(kr string, a idReport, fr []freshEntry, bs ...basisEntry) expected {
		return withFresh(withKeys(expValid(xxID, "WITHIN_VALIDITY"), kr, ids(a), bs...), append(append([]freshEntry{}, fr...), bobF)...)
	}
	// out: INDETERMINATE, alice-x's consent not counted; bob-x's is, and he
	// is witnessed and fresh: key_revocation "fresh".
	out := func(code string, a idReport, fr []freshEntry, bs ...basisEntry) expected {
		return withFresh(withKeys(expIndet(code, xxID, []string{ax}), "fresh", ids(a), bs...), append(append([]freshEntry{}, fr...), bobF)...)
	}
	fr := func(es ...freshEntry) []freshEntry { return es }
	supX := g.basis("alice-x", "alice-op-1", "superseded")
	x0, x1 := snapshotOf(axInc), snapshotOf(axInc, xr1)

	add("kel-history-snapshot-witnessed", "valid",
		"RFC-0002 §5.12, §6.4 (Witnesses), §7.6: participants alice-x and bob-x, both witnessed; alice-x's inception is known only from the supplied key snapshot, whose record carries its witnesses, and witness_checkpoints names it (witness-1 at "+wT1+", witness-2 at "+wT2+"). The anchor is the tip and gives the witness configuration: VALID; key_revocation fresh; key_freshness both fresh at "+wT1+"; key_snapshots [the snapshot_id].",
		xxb(fresh2(axInc)), snaps(x0), withSnaps(valid("fresh", g.report(axInc, -1), fr(freshE(ax, wT1))), x0))
	add("kel-history-snapshot-witnessed-stale", "indeterminate",
		"RFC-0004 C9b, RFC-0002 §7.6: kel-history-snapshot-witnessed without checkpoints of alice-x. A summarized identity is as witnessed as a presented one: INDETERMINATE E_KEY_STATE_STALE, missing [alice-x]; key_freshness alice-x stale, bob-x fresh.",
		xxb(nil), snaps(x0), withSnaps(out("E_KEY_STATE_STALE", g.report(axInc, -1), fr(staleE(ax))), x0))
	add("kel-history-snapshot-checkpoint-names-record", "valid",
		"RFC-0002 §7.6 KF2, KF4: the supplied key snapshot summarizes alice-x's witnessed inception and witnessed rotation 1; the checkpoints of alice-x name the inception (witness-3 at "+wT3+") and rotation 1 (witness-1 at "+wT1+", witness-2 at "+wT2+"). Each head matches a record: no conflict, and the two that name the anchor make alice-x fresh at "+wT1+". VALID; key_basis [{alice-x, alice-op-1, superseded}]; report sequence 1.",
		xxb(append(L(g.cp(axInc, "witness-3", wT3)), fresh2(xr1)...)), snaps(x1),
		withSnaps(valid("fresh", g.report(xr1, -1), fr(freshE(ax, wT1)), supX), x1))
	xThreshold := set(x0, "records.0.witnesses.threshold", canonical.Int(1))
	xNone := del(x0, "records.0.witnesses")
	add("kel-history-snapshot-kc-witnesses", "adversarial",
		"RFC-0002 §6.3 KC, §7.1 KS0, §6.4 (Witnesses): key_events holds alice-x's inception; the supplied key snapshot has a record of it with witness threshold 1 in place of 2, and witness_checkpoints would make alice-x fresh. INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-x]; her report in the null form, and no state of hers is established: key_freshness has no entry for her (bob-x's only).",
		xxb(fresh2(axInc), axInc), snaps(xThreshold), withSnaps(out("E_KEY_SNAPSHOT_CONFLICT", noReport(ax), nil), xThreshold))
	add("kel-history-snapshot-kc-witnesses-absent", "adversarial",
		"RFC-0002 §6.3 KC (absent equals absent only): as kel-history-snapshot-kc-witnesses with a record that has no witnesses, as if the inception were of the plain type. INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, missing [alice-x].",
		xxb(fresh2(axInc), axInc), snaps(xNone), withSnaps(out("E_KEY_SNAPSHOT_CONFLICT", noReport(ax), nil), xNone))
	add("kel-history-log-checkpoint-head", "valid",
		"RFC-0002 §7.6 KF2, KF3: key_events holds alice-x's inception; two fresh checkpoints name her witnessed rotation 1, which the bundle does not have. The supplied log holds that rotation: the head matches and is the tip. VALID; key_revocation fresh; key_basis [{alice-x, alice-op-1, superseded}]; report sequence 1.",
		xxb(fresh2(xr1), axInc), logs(keyLog(xr1.env)), valid("fresh", g.report(xr1, -1), fr(freshE(ax, wT1)), supX))
	add("kel-history-log-checkpoint-head-without", "indeterminate",
		"RFC-0002 §7.6 KF3: the bundle of kel-history-log-checkpoint-head without the log. The checkpoints name a head that no key event has: INDETERMINATE E_KEY_STATE_CONFLICT, missing [alice-x]; report sequence 0.",
		xxb(fresh2(xr1), axInc), vecHistory{}, out("E_KEY_STATE_CONFLICT", g.report(axInc, -1), fr(conflictE(ax))))
	add("kel-history-log-newer-tip", "valid",
		"RFC-0002 §6.4, §7.6 KF2 (matching against E(X)): key_events holds alice-x's inception, which witness-1 (at "+wT1+") and witness-2 (at "+wT2+") name; the supplied log holds her witnessed rotation 1, with the same witnesses. The head of the checkpoints is still an event of alice-x: a newer authentic event that keeps the witnesses costs no freshness. VALID; key_revocation fresh; key_basis [{alice-x, alice-op-1, superseded}]; report sequence 1.",
		xxb(fresh2(axInc), axInc), logs(keyLog(xr1.env)), valid("fresh", g.report(xr1, -1), fr(freshE(ax, wT1)), supX))
	xOther := g.rotate(axInc, rot{label: "alice-x rotation 1 to witness-4", op: "alice-op-2", rots: rots(4, 6), witnesses: g.wit(1, 86400, "witness-4"),
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	add("kel-history-log-newer-tip-other-witnesses", "indeterminate",
		"RFC-0002 §6.4, §7.6 KF1, KF4: as kel-history-log-newer-tip with a rotation 1 that designates witness-4 alone (threshold 1). The newest tip that the verifier knows governs, and the checkpoints are by witnesses that it no longer designates: INDETERMINATE E_KEY_STATE_STALE, missing [alice-x]; key_basis [{alice-x, alice-op-1, superseded}] (C9a judged her key before C9b); report sequence 1.",
		xxb(fresh2(axInc), axInc), logs(keyLog(xOther.env)), out("E_KEY_STATE_STALE", g.report(xOther, -1), fr(staleE(ax)), supX))
	add("kel-history-log-newer-tip-plain", "valid",
		"RFC-0002 §5.10 (no inheritance), §6.4, RFC-0004 §9.3: as kel-history-log-newer-tip with a plain rotation 1 in the supplied log, which drops the witnesses. alice-x is not witnessed at her tip: her consent needs no checkpoint and key_freshness has no entry for her. VALID; key_revocation unchecked (alice-x was not found fresh); key_basis [{alice-x, alice-op-1, superseded}]; report sequence 1.",
		xxb(fresh2(axInc), axInc), logs(keyLog(xPlain.env)), valid("unchecked", g.report(xPlain, -1), nil, supX))

	// alice-w, plain in the bundle, adopts witnesses in a supplied rotation.
	aw := g.did("alice-w")
	awInc := g.incs["alice-w"]
	awAdopt := g.rotate(awInc, rot{label: "alice-w witnessed rotation 1", op: "alice-op-2", rots: rots(4, 6), witnesses: sw,
		signers: sig("alice-rot-1", "alice-rot-2", "alice-op-2")})
	w := g.wardedAgr("alice-w", "alice-w", "bob").Value()
	wb := agreement.WithKeyEvents(agreement.Bundle(w, g.signAs(g.payload(w, "alice-w", "resource-owner"), "alice-op-1"), g.consent(w, "bob", "counterparty")), kenvs(awInc))
	add("kel-history-log-adopts-witnesses", "indeterminate",
		"RFC-0002 §5.10, §6.4, RFC-0004 C9b: the bundle of kel-baseline (alice-w's plain inception, VALID); the supplied log holds her rotation 1, of the witnessed type. She is witnessed at her tip and the bundle has no checkpoint: INDETERMINATE E_KEY_STATE_STALE, missing [alice-w]; key_freshness [{alice-w, stale, null}]; key_basis [{alice-w, alice-op-1, superseded}] (C9a judged her key before C9b); report sequence 1.",
		wb, logs(keyLog(awAdopt.env)),
		withFresh(withKeys(expIndet("E_KEY_STATE_STALE", agreement.VersionID(w), []string{aw}), keyRevocation, one(g.report(awAdopt, -1)),
			g.basis("alice-w", "alice-op-1", "superseded")), staleE(aw)))
	return vs
}

// ----------------------------------------------------------------------
// negotiation/ (RFC-0005 §3 P-d, §7.2, §9.1, §9.8, §11.3)
// ----------------------------------------------------------------------

// historyNegotiationVectors returns the vectors of a supplied key history
// for negotiations (testvectors/README.md, "Required coverage for M6 key
// snapshots"). The scenario is the MVP with alice-w in place of alice, as
// in kelNegVectors, with its own genesis: e1 join(alice-w), e2 join(bob),
// e3 propose(bob, V2), e4 invite(alice-w, charlie), e5 join(charlie).
// alice-w's events and her consent on V2 are signed by alice-op-1.
func (g *gen) historyNegotiationVectors() []negVector {
	var vs []negVector
	add := func(name, category, desc string, bundle []byte, h vecHistory, exp negExpected) {
		vs = append(vs, negVector{name: name, desc: desc, category: category, at: verifyAt, bundle: bundle, history: h, exp: exp})
	}
	L := func(v ...canonical.Value) []canonical.Value { return v }
	one := func(r idReport) []idReport { return []idReport{r} }
	aw := g.did("alice-w")
	k := g.alice()
	r0 := one(g.report(k.inc, -1))
	rH := one(g.report(k.r1h, -1, "alice-op-1"))
	s0 := snapshotOf(k.inc)
	takeover := g.takeover("alice-w")

	a1 := g.agr001()
	a1.Nonce = nonce("agr-001 alice-w")
	a1.Participants[0].Actor = aw
	v1 := agreement.VersionID(a1.Value())
	a2A := g.agr002(v1)
	a2A.Nonce = nonce("agr-002 alice-w")
	a2A.Participants[0].Actor = aw
	a2 := a2A.Value()
	v2 := agreement.VersionID(a2)
	gen := g.mvpGenesis(v1)
	gen.Founders = []string{aw, g.did("bob")}
	gen.Nonce = nonce("negotiation mvp alice-w key history")
	s := g.scenario(gen.Value())
	e1 := s.join("alice-w", tm(11), nil)
	e2 := s.join("bob", tm(12), nil)
	e3 := s.propose("bob", tm(13), v2, nil, e1, e2)
	e4 := s.invite("alice-w", tm(14), "charlie", e3, e3)
	e5 := s.join("charlie", tm(15), &e4, e4)
	mvp := []nev{e1, e2, e3, e4, e5}
	abc := []string{"alice-w", "bob", "charlie"}
	bare := g.fullBundle(a2) // the bundle of V2 without key_events
	nb := func(embedded canonical.Value, kes ...kev) []byte {
		b := s.value(mvp, L(embedded))
		if len(kes) > 0 {
			b = agreement.WithKeyEvents(b, kenvs(kes...))
		}
		return pretty(b)
	}
	v2Cand := func(status string, result expected, unadmitted []string) candExp {
		return g.cand(candSpec{v: v2, props: []nev{e3}, participants: abc, unadmitted: unadmitted, status: status, result: rp(result)})
	}
	v2Valid := withKeys(expValid(v2, "WITHIN_VALIDITY"), keyRevocation, r0)
	resolved := func(r expected) outcome {
		return outcome{state: stResolved, members: abc, heads: []nev{e5}, cands: []candExp{v2Cand(accepted, r, nil)}}
	}
	pendingV2 := func(r expected) outcome {
		return outcome{state: stDiscussion, members: abc, heads: []nev{e5}, cands: []candExp{v2Cand(pending, r, nil)}}
	}
	missing := withKeys(expIndet("E_KEL_MISSING", v2, []string{aw}), keyRevocation, one(noReport(aw)))

	add("kel-history-log-embedded", "valid",
		"RFC-0005 §9.8 O4, RFC-0002 §6: the MVP with alice-w; neither the outer record nor V2's bundle has key_events; alice-w's inception is supplied as a key event log. The supplied history applies to the outer record and to every embedded run: VALID, RESOLVED, V2 ACCEPTED; outer and inner identities report alice-w (sequence 0).",
		nb(bare), logs(keyLog(k.inc.env)), withNegKeys(s.expect("", resolved(v2Valid)), keyRevocation, r0))
	add("kel-history-snapshot-embedded", "valid",
		"RFC-0005 §9.8 O4, §11.3, RFC-0002 §7.5: as kel-history-log-embedded with the key snapshot of alice-w's inception in place of the log. VALID, RESOLVED, V2 ACCEPTED; key_snapshots [the snapshot_id] in the outer result and in V2's result.",
		nb(bare), snaps(s0), withNegSnaps(withNegKeys(s.expect("", resolved(withSnaps(v2Valid, s0))), keyRevocation, r0), s0))
	add("kel-history-outer-events-still-excluded", "indeterminate",
		"RFC-0005 §7.2, ADR-0009 confirmation 9: as kel-history-snapshot-embedded without a supplied history and with alice-w's inception in the outer key_events only. Key events of the outer record never reach an embedded bundle; only the verifier's own history does: outer VALID, inner INDETERMINATE E_KEL_MISSING (missing [alice-w]), V2 PENDING, UNDER_DISCUSSION.",
		nb(bare, k.inc), vecHistory{}, withNegKeys(s.expect("", pendingV2(missing)), keyRevocation, r0))
	bob := g.incs["bob-w"]
	sBob := snapshotOf(bob)
	add("kel-history-outer-events-excluded-with-history", "indeterminate",
		"RFC-0005 §7.2, §9.8 O4: the bundle of kel-history-outer-events-still-excluded with a supplied key snapshot of bob-w, who acts nowhere. Supplying a history does not let the outer key_events reach V2: inner INDETERMINATE E_KEL_MISSING; key_snapshots [] in both results.",
		nb(bare, k.inc), snaps(sBob), withNegSnaps(withNegKeys(s.expect("", pendingV2(withSnaps(missing))), keyRevocation, r0)))
	inner := agreement.WithKeyEvents(bare, kenvs(k.inc))
	compromised := withKeys(expIndet("E_KEY_COMPROMISED", v2, []string{aw}), keyRevocation, rH)
	by := func(e nev, key string) nev { return e.withEnv(negotiation.Sign(e.payload, g.actors[key].sk)) }
	op2 := []nev{by(e1, "alice-op-2"), e2, e3, by(e4, "alice-op-2"), e5}
	add("kel-history-log-embedded-declaration", "indeterminate",
		"RFC-0005 §9.8 O4, §10.2, RFC-0002 §7.1 KS5: alice-w's inception is in the outer key_events and in V2's bundle, where her consent is signed by alice-op-1; her events of the record are signed by alice-op-2. The supplied log holds her hard rotation 1, which names alice-op-2 and declares alice-op-1. The declaration reaches the candidate: outer VALID, inner INDETERMINATE E_KEY_COMPROMISED (missing [alice-w]), V2 PENDING, UNDER_DISCUSSION; both reports sequence 1, compromised [alice-op-1].",
		pretty(agreement.WithKeyEvents(s.value(op2, L(inner)), kenvs(k.inc))), logs(keyLog(k.r1h.env)),
		withNegKeys(s.expect("", pendingV2(compromised)), keyRevocation, rH))
	// The events of alice-w are not established: she is not a member, her
	// invite is neither admitted nor inert, charlie's join is inert.
	conflictV2 := withSnaps(withKeys(expIndet("E_KEY_SNAPSHOT_CONFLICT", v2, []string{aw}), keyRevocation, one(noReport(aw))), s0)
	add("kel-history-snapshot-v9-conflict", "adversarial",
		"RFC-0005 §9.5 V9, RFC-0002 §7.1 KS0: the outer key_events and V2's bundle each hold only a rotation 1 of alice-w signed by keys her inception never committed to; the inception is known only from the supplied key snapshot. V9 notes E_KEY_SNAPSHOT_CONFLICT for both of alice-w's events, which are not established: outer INDETERMINATE E_KEY_SNAPSHOT_CONFLICT; she is not a member, charlie's join is inert (E_NOT_INVITED); V2's result is INDETERMINATE E_KEY_SNAPSHOT_CONFLICT, so V2 is PENDING; all reports of alice-w in the null form; key_snapshots [the snapshot_id] in both results.",
		nb(agreement.WithKeyEvents(bare, kenvs(takeover)), takeover), snaps(s0),
		withNegSnaps(withNegKeys(s.expect("E_KEY_SNAPSHOT_CONFLICT", outcome{state: stDiscussion, members: []string{"bob"}, heads: []nev{e5},
			inert: []inertSpec{{e5, "E_NOT_INVITED"}},
			cands: []candExp{v2Cand(pending, conflictV2, []string{"alice-w", "charlie"})}}), keyRevocation, one(noReport(aw))), s0))
	add("kel-history-log-joint-invalid", "invalid",
		"RFC-0005 §8, RFC-0002 §6.3: the MVP with alice-w's inception in the outer key_events; the supplied log holds only the rotation 1 of kel-history-snapshot-v9-conflict, dangling on its own. With the outer inception it fails K9: INVALID E_KEL_AUTHORITY.",
		nb(inner, k.inc), logs(keyLog(takeover.env)), expNegInvalid("E_KEL_AUTHORITY"))
	add("kel-history-log-each-run", "indeterminate",
		"RFC-0005 §9.8 O4: the MVP with alice-w's inception in V2's bundle only; the supplied log holds her genuine rotation 1, without the inception, and the outer record has no key event of hers. The outer run has a dangling rotation and no inception: E_KEL_MISSING at V9. V2's run has the inception too: VALID, key_basis [{alice-w, alice-op-1, superseded}]. Each run reads its own key events and the same history.",
		nb(inner), logs(keyLog(k.r1.env)),
		withNegKeys(s.expect("E_KEL_MISSING", outcome{state: stDiscussion, members: []string{"bob"}, heads: []nev{e5},
			inert: []inertSpec{{e5, "E_NOT_INVITED"}},
			cands: []candExp{v2Cand(unattributed, withKeys(expValid(v2, "WITHIN_VALIDITY"), keyRevocation, one(g.report(k.r1, -1)), g.basis("alice-w", "alice-op-1", "superseded")),
				[]string{"alice-w", "charlie"})}}), keyRevocation, one(noReport(aw))))
	vs = append(vs, negVector{name: "history-usage-negotiation", category: categoryUsage, at: verifyAt, bundle: nb(inner, k.inc),
		desc:    "RFC-0005 §9.1, RFC-0002 §6.6 H6: a VALID negotiation bundle with a supplied log that K9 rejects (alice-w's inception and the rotation of kel-history-snapshot-v9-conflict): a usage error, no result.",
		history: logs(keyLog(k.inc.env, takeover.env)), usageError: true})
	return vs
}

// ----------------------------------------------------------------------
// request/ (RFC-0007 §5.1, §8.1, §8.7, §9.2)
// ----------------------------------------------------------------------

// histories adds the vectors of a supplied key history for requests
// (testvectors/README.md, "Required coverage for M6 key snapshots"): the
// root of warded-owner, issued by alice-w to agent-a, with her status.
func (r *reqBuilder) histories() {
	g := r.g
	L := func(v ...canonical.Value) []canonical.Value { return v }
	one := func(rep idReport) []idReport { return []idReport{rep} }
	add := func(name, category, desc string, bundle []byte, h vecHistory, exp reqExpected) {
		r.add(name, category, desc, nil, bundle, exp)
		r.vs[len(r.vs)-1].history = h
	}
	k := g.alice()
	aw := g.did("alice-w")
	takeover := g.takeover("alice-w")
	d := g.rdel("alice-w", "agent-a", "alice-w owner")
	stBy := func(id, key string) canonical.Value {
		return authority.SignStatus(authority.Status{Issuer: aw, IssuedAt: rqNB, Active: []string{id}}.Value(), g.actors[key].sk)
	}
	l := g.link(d)
	q := r.leafReq(l.id)
	s := r.with(q)
	s.dels, s.stats = L(l.env), L(stBy(l.id, "alice-op-1"))
	r0, r1 := one(g.report(k.inc, -1)), one(g.report(k.r1, -1))
	unresolved := reqOf(q.Value(), argsVerified)
	counted := unresolved.owned(aw, resR1, resR2).counted("fresh", []string{l.id}, times(rqNB))
	sup := g.basis("alice-w", "alice-op-1", "superseded")
	s0 := snapshotOf(k.inc)

	add("kel-history-owner-log", "valid",
		"RFC-0007 §5.1, §8.1, RFC-0002 §6: the bundle of warded-owner without key_events; alice-w's inception is supplied as a key event log. The result is that of warded-owner: VALID; key_revocation unchecked; report sequence 0; key_snapshots [].",
		s.bytes(), logs(keyLog(k.inc.env)), counted.keys("unchecked", r0))
	add("kel-history-owner-missing", "indeterminate",
		"RFC-0007 C10, RFC-0002 §7.1 KS1: the bundle of kel-history-owner-log without the log. INDETERMINATE E_KEL_MISSING; owner null (the chain is not resolved); alice-w's report in the null form.",
		s.bytes(), vecHistory{}, unresolved.indet("E_KEL_MISSING").keys(keyRevocation, one(noReport(aw))))
	st := s
	st.stats, st.kes = L(stBy(l.id, "alice-op-2")), kenvs(k.r1)
	add("kel-history-owner-snapshot-tail", "valid",
		"RFC-0007 §8.1, RFC-0002 K8a, §7.5: the root is signed by alice-op-1 and the status by alice-op-2; key_events holds alice-w's rotation 1 alone, and the supplied key snapshot summarizes her inception. VALID; key_basis [{alice-w, alice-op-1, superseded}]; report sequence 1; key_snapshots [the snapshot_id].",
		st.bytes(), snaps(s0), counted.keys("unchecked", r1, sup).snaps(s0))
	sc := s
	sc.kes = kenvs(takeover)
	add("kel-history-owner-conflict", "adversarial",
		"RFC-0007 C10, RFC-0002 §7.1 KS0: key_events holds a rotation 1 of alice-w signed by keys that her inception never committed to; the inception is known only from the supplied key snapshot. D9 records E_KEY_SNAPSHOT_CONFLICT, which C10 notes: INDETERMINATE E_KEY_SNAPSHOT_CONFLICT; owner null; report in the null form; key_snapshots [the snapshot_id].",
		sc.bytes(), snaps(s0), unresolved.indet("E_KEY_SNAPSHOT_CONFLICT").keys(keyRevocation, one(noReport(aw))).snaps(s0))
	// The baseline of alice with a status of bob-w, whose key events
	// conflict with his snapshot.
	bw := g.did("bob-w")
	sBob, sb := snapshotOf(g.incs["bob-w"]), r.base
	sb.stats = L(r.sh.resSt, authority.SignStatus(authority.Status{Issuer: bw, IssuedAt: rqNB}.Value(), g.actors["mallory"].sk))
	sb.kes = kenvs(g.takeover("bob-w"))
	add("kel-history-status-conflict", "adversarial",
		"RFC-0004 S8, RFC-0007 §8.1, RFC-0002 §7.1 KS0: the baseline plus a status of bob-w signed by mallory; key_events holds a rotation 1 of bob-w that fails K9 against his inception, known only from the supplied key snapshot. mallory is in no key event of bob-w: S8 notes E_KEY_SNAPSHOT_CONFLICT. INDETERMINATE E_KEY_SNAPSHOT_CONFLICT; the chain counted; bob-w's report in the null form; key_snapshots [the snapshot_id].",
		sb.bytes(), snaps(sBob), r.valid(r.p, argsVerified).indet("E_KEY_SNAPSHOT_CONFLICT").keys(keyRevocation, one(noReport(bw))).snaps(sBob))
	s1h := snapshotOf(k.inc, k.r1h)
	sf := s
	sf.stats, sf.kes = L(stBy(l.id, "alice-op-2")), kenvs(k.inc)
	add("kel-history-owner-floor", "indeterminate",
		"RFC-0007 C10, §11.1, RFC-0002 §7.1 KS5: key_events holds alice-w's inception only, and the root is signed by alice-op-1; the relying party's key snapshot summarizes her hard rotation 1, which declares that key and names alice-op-2, the signer of the status. INDETERMINATE E_KEY_COMPROMISED; owner null; report sequence 1, compromised [alice-op-1].",
		sf.bytes(), snaps(s1h), unresolved.indet("E_KEY_COMPROMISED").keys(keyRevocation, one(g.report(k.r1h, -1, "alice-op-1"))).snaps(s1h))

	// A request bound to Vw, a version between alice-w and bob, both
	// consents self-signed (RFC-0007 §8.7 QA step 2: the embedded run has
	// the same supplied history).
	vw := g.rqAgr("V alice-w bob history", "alice-w", "bob", "", "").Value()
	vid := agreement.VersionID(vw)
	bd := g.rdel("alice-w", "agent-a", "alice-w owner bound history")
	bd.Agreements, bd.Counterparties = []string{vid}, []string{r.bob}
	bl := g.link(bd)
	bq := r.req(func(q *request.Request) { q.Authority = bl.id; q.Agreement = vid })
	b := r.with(bq)
	b.dels, b.stats = L(bl.env), L(stBy(bl.id, "alice-op-1"))
	b.agr = vp(g.fullBundle(vw))
	bCounted := reqOf(bq.Value(), argsVerified).owned(aw, resR1, resR2).counted("fresh", []string{bl.id}, times(rqNB))
	boundOK := summary("VALID", "", vid, "WITHIN_VALIDITY")
	add("kel-history-bound-snapshot", "valid",
		"RFC-0007 §5.1, §8.7 QA step 2, §9.2: the root of alice-w names Vw, a version between alice-w and bob, and the request binds to it; neither the request bundle nor the embedded bundle has key_events. The key snapshot of alice-w's inception, supplied once, applies to both runs: VALID; agreement {VALID, null, Vw, WITHIN_VALIDITY}; key_snapshots and agreement.key_snapshots [the snapshot_id].",
		b.bytes(), snaps(s0), bCounted.keys("unchecked", r0).snaps(s0).bound(boundOK.snaps(s0)))
	bo := b
	bo.kes = kenvs(k.inc)
	add("kel-history-bound-request-events-excluded", "indeterminate",
		"RFC-0007 §5.1, QA step 6: the bundle of kel-history-bound-snapshot with alice-w's inception in the key_events of the request bundle and no supplied history. The key events of the request bundle never apply to the embedded bundle, whose run is INDETERMINATE E_KEL_MISSING: INDETERMINATE E_AGREEMENT_UNCONFIRMED; the chain is counted (key_revocation unchecked).",
		bo.bytes(), vecHistory{}, bCounted.indet("E_AGREEMENT_UNCONFIRMED").keys("unchecked", r0).bound(summary("INDETERMINATE", "E_KEL_MISSING", vid, "")))
	vj := g.rqAgr("V alice-w bob-w history", "alice-w", "bob-w", "", "").Value()
	jd := g.rdel("alice-w", "agent-a", "alice-w owner bound bob-w history")
	jd.Agreements, jd.Counterparties = []string{agreement.VersionID(vj)}, []string{g.did("bob-w")}
	jl := g.link(jd)
	j := r.with(r.req(func(q *request.Request) { q.Authority = jl.id; q.Agreement = agreement.VersionID(vj) }))
	j.dels, j.stats, j.kes = L(jl.env), L(stBy(jl.id, "alice-op-1")), kenvs(k.inc)
	j.agr = vp(agreement.WithKeyEvents(g.fullBundle(vj), kenvs(k.inc, g.incs["bob-w"])))
	bTakeover := g.takeover("bob-w")
	add("kel-history-bound-joint-invalid", "invalid",
		"RFC-0007 §8.7 QA step 3, RFC-0002 §6.3: the request binds to a version between alice-w and bob-w; the request bundle holds alice-w's inception, the embedded bundle both inceptions. The supplied log holds a rotation 1 of bob-w signed by keys that his inception never committed to: dangling on its own and in the request's run, which resolves the chain of alice-w. In the embedded run it resolves and fails K9, so the embedded result is INVALID E_KEL_AUTHORITY: INVALID E_AGREEMENT.",
		j.bytes(), logs(keyLog(bTakeover.env)), expReqInvalid("E_AGREEMENT"))

	// Checkpoints are not shared; the history is (RFC-0007 §5.1, §8.7).
	ax := g.did("alice-x")
	axInc := g.incs["alice-x"]
	t1, t2 := "2026-12-10T08:00:00Z", "2026-12-10T08:30:00Z"
	cps := L(g.cp(axInc, "witness-1", t1), g.cp(axInc, "witness-2", t2))
	vx := g.rqAgr("V alice-x bob", "alice-x", "bob", "", "").Value()
	vxID := agreement.VersionID(vx)
	xd := g.rdel("alice-x", "agent-a", "alice-x owner bound")
	xd.Agreements, xd.Counterparties = []string{vxID}, []string{r.bob}
	xl := g.link(xd)
	xq := r.req(func(q *request.Request) { q.Authority = xl.id; q.Agreement = vxID })
	x := r.with(xq)
	x.dels, x.stats, x.cps = L(xl.env), L(g.status("alice-x", rqNB, []string{xl.id}, nil)), cps
	x.agr = vp(agreement.WithCheckpoints(g.fullBundle(vx), cps))
	sx := snapshotOf(axInc)
	xr0 := one(g.report(axInc, -1))
	xCounted := reqOf(xq.Value(), argsVerified).owned(ax, resR1, resR2).counted("fresh", []string{xl.id}, times(rqNB)).
		keys("fresh", xr0).fresh(freshE(ax, t1)).snaps(sx)
	add("kel-history-bound-witnessed", "valid",
		"RFC-0007 §5.1, §8.7 QA, QT2: the request of witness-bound-fresh without key_events in either bundle; the supplied key snapshot summarizes alice-x's witnessed inception, and each bundle holds its own checkpoints of it (witness-1 at "+t1+", witness-2 at "+t2+"). VALID; key_revocation fresh; key_freshness [{alice-x, fresh, "+t1+"}]; agreement {VALID, null, Vx, WITHIN_VALIDITY}; key_snapshots and agreement.key_snapshots [the snapshot_id].",
		x.bytes(), snaps(sx), xCounted.bound(summary("VALID", "", vxID, "WITHIN_VALIDITY").snaps(sx)))
	xe := x
	xe.agr = vp(g.fullBundle(vx))
	add("kel-history-bound-witnessed-embedded-stale", "indeterminate",
		"RFC-0007 §5.1, QA step 6: kel-history-bound-witnessed with no witness_checkpoints in the embedded bundle. The supplied history is shared by both runs, the checkpoints of the request bundle are not: the embedded run is INDETERMINATE E_KEY_STATE_STALE and the result INDETERMINATE E_AGREEMENT_UNCONFIRMED; the chain is still counted; agreement.key_snapshots [the snapshot_id].",
		xe.bytes(), snaps(sx), xCounted.indet("E_AGREEMENT_UNCONFIRMED").bound(summary("INDETERMINATE", "E_KEY_STATE_STALE", vxID, "").snaps(sx)))

	r.vs = append(r.vs, reqVector{name: "history-usage-request", category: categoryUsage, at: r.vs[len(r.vs)-1].at, bundle: s.bytes(),
		desc:    "RFC-0007 §8.1, RFC-0002 §6.6 H6: the bundle of kel-history-owner-log with a supplied log that K9 rejects (alice-w's inception and a rotation 1 signed by keys it never committed to): a usage error, no result.",
		history: logs(keyLog(k.inc.env, takeover.env)), usageError: true})
}
