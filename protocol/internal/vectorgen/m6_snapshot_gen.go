// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"fmt"
	"path/filepath"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
)

// The entry points of the snapshots/ vectors (testvectors/README.md,
// "snapshots/").
const (
	entryCheckSnapshot = "check-snapshot" // CheckKeySnapshot (RFC-0002 §8.1)
	entrySnapshot      = "snapshot"       // SnapshotKeyEvents (RFC-0002 §8.2)
)

// snapVector is one vector of snapshots/. An entryCheckSnapshot vector has
// snapshot and check; an entrySnapshot vector has log, identity, anchor
// ("" for the tip), base (nil for none), made, and out, the bytes of the
// snapshot made (nil for an error).
type snapVector struct {
	name     string
	desc     string
	category string
	entry    string

	snapshot []byte
	check    snapCheckExpected

	log      []byte
	identity string
	anchor   string
	base     []byte
	made     snapMadeExpected
	out      []byte
}

// snapCheckExpected is the result of CheckKeySnapshot (RFC-0002 §8.1).
type snapCheckExpected struct {
	Verdict    string  `json:"verdict"`
	Error      *string `json:"error"`
	SnapshotID *string `json:"snapshot_id"`
}

// snapMadeExpected is the result of SnapshotKeyEvents (RFC-0002 §8.2),
// without the snapshot.
type snapMadeExpected struct {
	Error      *string `json:"error"`
	SnapshotID *string `json:"snapshot_id"`
	Sequence   *int64  `json:"sequence"`
}

// write writes the files and the descriptor of v in dir.
func (v snapVector) write(dir, id string) error {
	if v.entry == entryCheckSnapshot {
		if err := writeFile(filepath.Join(dir, "key-snapshot.json"), v.snapshot); err != nil {
			return err
		}
		return writeJSON(filepath.Join(dir, "vector.json"), struct {
			ID          string            `json:"id"`
			Description string            `json:"description"`
			Category    string            `json:"category"`
			Invariants  []string          `json:"invariants"`
			Entry       string            `json:"entry"`
			Expected    snapCheckExpected `json:"expected"`
		}{id, v.desc, v.category, []string{}, v.entry, v.check})
	}
	d := struct {
		ID               string           `json:"id"`
		Description      string           `json:"description"`
		Category         string           `json:"category"`
		Invariants       []string         `json:"invariants"`
		Entry            string           `json:"entry"`
		Identity         string           `json:"identity"`
		Anchor           *string          `json:"anchor"`
		Base             *string          `json:"base"`
		Expected         snapMadeExpected `json:"expected"`
		ExpectedSnapshot *string          `json:"expected_snapshot"`
	}{ID: id, Description: v.desc, Category: v.category, Invariants: []string{}, Entry: v.entry, Identity: v.identity, Expected: v.made}
	if err := writeFile(filepath.Join(dir, "key-event-log.json"), v.log); err != nil {
		return err
	}
	if v.anchor != "" {
		d.Anchor = &v.anchor
	}
	if v.base != nil {
		d.Base = ptr("base-snapshot.json")
		if err := writeFile(filepath.Join(dir, *d.Base), v.base); err != nil {
			return err
		}
	}
	if v.out != nil {
		d.ExpectedSnapshot = ptr("expected-snapshot.json")
		if err := writeFile(filepath.Join(dir, *d.ExpectedSnapshot), v.out); err != nil {
			return err
		}
	}
	return writeJSON(filepath.Join(dir, "vector.json"), d)
}

// snapshotVectors returns the vectors of snapshots/ (testvectors/README.md,
// "Required coverage for M6 key snapshots"). Every expected result is
// written by hand from RFC-0002 §5.12, §8.1 and §8.2: the expected
// snapshot of a log is built by snapshotOf from the key events that the
// vector names, and only identifiers are computed.
func (g *gen) snapshotVectors() []snapVector {
	return append(g.checkSnapshotVectors(), g.makeSnapshotVectors()...)
}

// checkSnapshotVectors returns the vectors of CheckKeySnapshot.
func (g *gen) checkSnapshotVectors() []snapVector {
	var vs []snapVector
	addBytes := func(name, category, desc string, data []byte, exp snapCheckExpected) {
		vs = append(vs, snapVector{name: name, desc: desc, category: category, entry: entryCheckSnapshot, snapshot: data, check: exp})
	}
	valid := func(name, desc string, s canonical.Value) {
		addBytes(name, "valid", desc, pretty(s), snapCheckExpected{Verdict: "VALID", SnapshotID: ptr(keylog.SnapshotID(s))})
	}
	bad := func(name, code, desc string, s canonical.Value) {
		addBytes(name, "invalid", desc, pretty(s), snapCheckExpected{Verdict: "INVALID", Error: ptr(code)})
	}
	k := g.alice()
	aw := g.did("alice-w")
	axInc := g.incs["alice-x"]
	sw := g.stdW()
	rots := func(from, to int) []string { return names("alice-rot-", from, to) }
	s0 := snapshotOf(k.inc)
	life := snapshotOf(k.inc, k.r1, k.r2h, k.r3t)
	x0 := snapshotOf(axInc)

	// ------------------------------------------------------------------
	// VALID
	// ------------------------------------------------------------------
	valid("inception-only",
		fmt.Sprintf("RFC-0002 §5.12, §8.1: the key snapshot of alice-w whose anchor is her inception: one record, with event, nonce, key and next. Its warded-jcs-v1 form is %s; its snapshot_id, hashref(\"warded/v1/key-snapshot-id\", snapshot), is %s. VALID.",
			canonical.Encode(s0), keylog.SnapshotID(s0)), s0)
	valid("life-cycle-terminal",
		"RFC-0002 §5.12: the key snapshot of the log of keys/005-life-cycle: the inception, soft rotation 1, hard rotation 2 (compromised [alice-op-1]) and terminal rotation 3, whose record has only event and nonce. VALID.", life)
	xr1 := g.rotate(axInc, rot{label: "alice-x rotation 1", op: "alice-op-2", rots: rots(4, 6), witnesses: sw,
		signers: []string{"alice-rot-1", "alice-rot-2", "alice-op-2"}})
	xr2 := g.rotate(xr1, rot{label: "alice-x plain rotation 2", op: "alice-op-3", rots: rots(7, 9),
		signers: []string{"alice-rot-4", "alice-rot-5", "alice-op-3"}})
	xr3 := g.rotate(xr2, rot{label: "alice-x witnessed terminal rotation 3", witnesses: sw, signers: []string{"alice-rot-7", "alice-rot-8"}})
	mixed := snapshotOf(axInc, xr1, xr2, xr3)
	valid("witnessed-chain",
		"RFC-0002 §5.10, §5.12: the key snapshot of a mixed chain of alice-x: a witnessed inception, a witnessed rotation 1, a plain rotation 2 (its record has no witnesses) and a witnessed terminal rotation 3, whose record has event, nonce and witnesses. VALID.", mixed)
	addBytes("noncanonical-encoding", "valid",
		"RFC-0002 §5.12, RFC-0006 §5: the key snapshot of life-cycle-terminal with the members of the snapshot in reverse order, one escaped character and extra whitespace. The snapshot_id is over the parsed value: VALID, with the snapshot_id of life-cycle-terminal.",
		noncanonical(life), snapCheckExpected{Verdict: "VALID", SnapshotID: ptr(keylog.SnapshotID(life))})

	// ------------------------------------------------------------------
	// P1 and S1: E_SCHEMA (closed objects)
	// ------------------------------------------------------------------
	addBytes("duplicate-member", "invalid", "RFC-0002 §8.1 P1: the snapshot of inception-only with two identity members (E_DUPLICATE_KEY).",
		replaceOnce(pretty(s0), `"identity":`, `"identity": "did:warded:0", "identity":`), snapCheckExpected{Verdict: "INVALID", Error: ptr("E_DUPLICATE_KEY")})
	schema := func(name, desc string, s canonical.Value) { bad(name, "E_SCHEMA", desc+" (E_SCHEMA).", s) }
	schema("schema-type-reserved-name", "RFC-0002 §8.1 S1: inception-only with type warded.key-event.snapshot. The reserved family of §5.8 has no rule here", set(s0, "type", S("warded.key-event.snapshot")))
	schema("schema-identity-did-key", "RFC-0002 §8.1 S1: inception-only whose identity is alice-op-1, a did:key", set(s0, "identity", S(g.did("alice-op-1"))))
	schema("schema-spec-member", "RFC-0002 §5.8, §8.1 S1: inception-only with a spec member; a key snapshot carries none", set(s0, "spec", S("warded/0.8")))
	schema("schema-records-empty", "RFC-0002 §8.1 S1: a snapshot of alice-w with records []", canonicalSnapshot(aw))
	schema("schema-record-seals", "RFC-0002 §5.12, §8.1 S1: life-cycle-terminal whose record 1 has a seals member; a record summarizes no seals", set(life, "records.1.seals", canonical.Array(S(fillerID("snapshot seal")))))
	schema("schema-record-sequence", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 1 has a sequence member; the position gives it", set(life, "records.1.sequence", canonical.Int(1)))
	schema("schema-record-without-nonce", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 1 has no nonce", del(life, "records.1.nonce"))
	schema("schema-record-0-terminal", "RFC-0002 §8.1 S1: inception-only whose record has neither key nor next; an inception has both", del(del(s0, "records.0.key"), "records.0.next"))
	schema("schema-record-0-compromised", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 0 has compromised [alice-op-2]; an inception declares nothing", set(life, "records.0.compromised", strVals(g.didList([]string{"alice-op-2"}))))
	schema("schema-terminal-not-last", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 1 has neither key nor next; only the last record may be terminal", del(del(life, "records.1.key"), "records.1.next"))
	schema("schema-key-without-next", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 1 has key and no next", del(life, "records.1.next"))
	schema("schema-next-without-key", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 1 has next and no key", del(life, "records.1.key"))
	schema("schema-event-uppercase", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 1 names its event with an uppercase hex digit", set(life, "records.1.event", S("sha256:A"+k.r1.id[len("sha256:")+1:])))
	schema("schema-nonce-15-bytes", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 1 has a nonce of 15 bytes; 16 to 64 are allowed", set(life, "records.1.nonce", S(identity.EncodeB64URL(k.r1.ev.Nonce[:15]))))
	schema("schema-nonce-65-bytes", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 1 has a nonce of 65 bytes; 16 to 64 are allowed", set(life, "records.1.nonce", S(identity.EncodeB64URL(rqNonce("snapshot nonce", 65)))))
	digests, _ := snapRecord(k.r1).Next.Value().Get("digests")
	schema("schema-digests-unsorted", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 1 lists its next digests in descending order", set(life, "records.1.next.digests", canonical.Array(digests.Elems[2], digests.Elems[1], digests.Elems[0])))
	schema("schema-threshold-over-digests", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 1 has next.threshold 4 and three digests", set(life, "records.1.next.threshold", canonical.Int(4)))
	schema("schema-compromised-empty", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 2 has compromised []; the member is absent when nothing is declared", set(life, "records.2.compromised", canonical.Array()))
	schema("schema-compromised-unsorted", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 2 declares alice-op-1 and alice-op-2 in descending order", set(life, "records.2.compromised", strVals(descending(g.didList([]string{"alice-op-1", "alice-op-2"})))))
	schema("schema-compromised-17", "RFC-0002 §8.1 S1: life-cycle-terminal whose record 2 declares 17 keys; at most 16", set(life, "records.2.compromised", strVals(sortedIDs(g.didList(append(names("alice-op-", 1, 16), "bob-op-1"))))))
	schema("schema-witnesses-null", "RFC-0002 §8.1 S1: the snapshot of alice-x's witnessed inception with witnesses null; an absent member is absent, never null", set(x0, "records.0.witnesses", canonical.Null()))
	schema("schema-witnesses-threshold-0", "RFC-0002 §5.10, §8.1 S1: the snapshot of alice-x's witnessed inception with witnesses.threshold 0", set(x0, "records.0.witnesses.threshold", canonical.Int(0)))
	schema("schema-witnesses-threshold-over-keys", "RFC-0002 §5.10, §8.1 S1: the same with witnesses.threshold 4 and three keys", set(x0, "records.0.witnesses.threshold", canonical.Int(4)))
	schema("schema-witnesses-unsorted", "RFC-0002 §5.10, §8.1 S1: the same with witnesses.keys in descending order", set(x0, "records.0.witnesses.keys", strVals(descending(sw.Keys))))
	schema("schema-witnesses-9-keys", "RFC-0002 §5.10, §8.1 S1: the same with nine witness keys; at most 8", set(x0, "records.0.witnesses.keys", strVals(sortedIDs(g.didList(append(append([]string{}, witnessNames...), names("alice-op-", 2, 6)...))))))
	schema("schema-witnesses-max-age-59", "RFC-0002 §5.10, §8.1 S1: the same with witnesses.max_age 59; at least 60", set(x0, "records.0.witnesses.max_age", canonical.Int(59)))
	schema("schema-witnesses-max-age-over", "RFC-0002 §5.10, §8.1 S1: the same with witnesses.max_age 31536001; at most 31536000", set(x0, "records.0.witnesses.max_age", canonical.Int(31536001)))
	small := func(i int) keylog.Record {
		return keylog.Record{Event: fillerID(fmt.Sprintf("snapshot record %d", i)), Nonce: identity.EncodeB64URL(nonce("snapshot record")[:16]),
			Key: g.did("alice-op-1"), Next: &keylog.Next{Threshold: 1, Digests: []string{fillerID("snapshot digest")}}}
	}
	over := []keylog.Record{snapRecord(k.inc)}
	for i := 1; i <= 1024; i++ {
		over = append(over, small(i))
	}
	addBytes("schema-records-1025", "invalid", "RFC-0002 §8.1 S1, §9.7: a snapshot of alice-w with 1025 records, her inception and 1024 made-up records; at most 1024 (E_SCHEMA).",
		canonical.Encode(canonicalSnapshot(aw, over...)), snapCheckExpected{Verdict: "INVALID", Error: ptr("E_SCHEMA")})
	made := canonicalSnapshot(aw, over[:1024]...)
	addBytes("records-1024", "valid", "RFC-0002 §8.1, §10: the snapshot of schema-records-1025 without its last record: 1024 records, the maximum. CheckKeySnapshot says that a snapshot is well formed, not that it is true: VALID, although no key event has the made-up event_ids.",
		canonical.Encode(made), snapCheckExpected{Verdict: "VALID", SnapshotID: ptr(keylog.SnapshotID(made))})

	// ------------------------------------------------------------------
	// S2: E_KEY; S3 and S4: E_KEY_SNAPSHOT; the order of the steps
	// ------------------------------------------------------------------
	rejected := identity.EncodeDIDKey(mustHex(identity.RejectedEncodings[0]))
	badKey := set(life, "records.1.key", S(rejected))
	bad("key-rejected", "E_KEY", fmt.Sprintf("RFC-0002 §8.1 S2: life-cycle-terminal whose record 1 has the key %s (RFC-0006 §6.5 entry 1) (E_KEY).", identity.RejectedEncodings[0]), badKey)
	bad("key-compromised-rejected", "E_KEY", "RFC-0002 §8.1 S2: life-cycle-terminal whose record 2 declares the key of key-rejected (E_KEY).",
		set(life, "records.2.compromised", strVals([]string{rejected})))
	bad("key-witness-rejected", "E_KEY", "RFC-0002 §8.1 S2: the snapshot of alice-x's witnessed inception with the key of key-rejected in place of a witness (E_KEY).",
		set(x0, "records.0.witnesses.keys", strVals(sortedIDs([]string{rejected, g.did("witness-1"), g.did("witness-2")}))))
	unbound := set(s0, "identity", S(g.did("bob-w")))
	bad("binding-mismatch", "E_KEY_SNAPSHOT", "RFC-0002 §8.1 S3: inception-only with bob-w's identifier: record 0 does not name the inception that the identity is derived from (E_KEY_SNAPSHOT).", unbound)
	bad("duplicate-event", "E_KEY_SNAPSHOT", "RFC-0002 §8.1 S4: life-cycle-terminal whose record 2 names the event of record 1 (E_KEY_SNAPSHOT).", set(life, "records.2.event", S(k.r1.id)))
	bad("order-schema-before-key", "E_SCHEMA", "RFC-0002 §8.1: key-rejected with a seals member in the last record. S1 checks every record before S2 checks any key (E_SCHEMA).",
		set(badKey, "records.3.seals", canonical.Array(S(fillerID("snapshot seal")))))
	bad("order-key-before-binding", "E_KEY", "RFC-0002 §8.1: key-rejected with bob-w's identifier: S2 runs before S3 (E_KEY).", set(badKey, "identity", S(g.did("bob-w"))))
	return vs
}

// noncanonical is another encoding of the key snapshot s: the members of
// the object in reverse order, the first character of its type escaped,
// and extra whitespace. It parses to the same value.
func noncanonical(s canonical.Value) []byte {
	r := s.Clone()
	for i, j := 0, len(r.Members)-1; i < j; i, j = i+1, j-1 {
		r.Members[i], r.Members[j] = r.Members[j], r.Members[i]
	}
	b := replaceOnce(pretty(r), `"warded.key-snapshot"`, `"\u0077arded.key-snapshot"`)
	return append([]byte(" \t\r\n"), append(b, "\r\n\t "...)...)
}

// descending returns the strings of list in descending byte order.
func descending(list []string) []string {
	s := sortedIDs(list)
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
	return s
}

// makeSnapshotVectors returns the vectors of SnapshotKeyEvents. Unless
// stated otherwise the identity is alice-w and the anchor is null (the
// tip).
func (g *gen) makeSnapshotVectors() []snapVector {
	var vs []snapVector
	k := g.alice()
	aw := g.did("alice-w")
	add := func(name, category, desc string, v snapVector) {
		v.name, v.category, v.desc, v.entry = name, category, desc, entrySnapshot
		if v.identity == "" {
			v.identity = aw
		}
		vs = append(vs, v)
	}
	// ok: the snapshot of the key events ks, in chain order.
	ok := func(name, desc string, v snapVector, ks ...kev) {
		s := snapshotOf(ks...)
		seq := int64(len(ks) - 1)
		v.made = snapMadeExpected{SnapshotID: ptr(keylog.SnapshotID(s)), Sequence: &seq}
		v.out = canonical.Encode(s)
		add(name, "valid", desc, v)
	}
	bad := func(name, category, code, desc string, v snapVector) {
		v.made = snapMadeExpected{Error: ptr(code)}
		add(name, category, desc+" ("+code+").", v)
	}
	rots := func(from, to int) []string { return names("alice-rot-", from, to) }
	log := func(ks ...kev) []byte { return keyLog(kenvs(ks...)...) }
	// at is the snapshot of ks as SnapshotKeyEvents writes it.
	at := func(ks ...kev) []byte { return canonical.Encode(snapshotOf(ks...)) }

	// ------------------------------------------------------------------
	// A snapshot is made
	// ------------------------------------------------------------------
	life := []kev{k.inc, k.r1, k.r2h, k.r3t}
	ok("snapshot-tip", "RFC-0002 §8.2: the log of keys/005-life-cycle: the inception, rotation 1, hard rotation 2 and terminal rotation 3. No anchor: the snapshot goes to the tip, sequence 3. Its bytes are the warded-jcs-v1 form of snapshots/life-cycle-terminal.",
		snapVector{log: log(life...)}, life...)
	ok("snapshot-log-order", "RFC-0002 §8.2, §6.4: the events of snapshot-tip in reverse order, with bob-w's inception between them. The same bytes: neither the order of the log nor another identity's events matter.",
		snapVector{log: log(k.r3t, k.r2h, g.incs["bob-w"], k.r1, k.inc)}, life...)
	ok("snapshot-anchor-middle", "RFC-0002 §8.2 N4: the log of snapshot-tip with the anchor rotation 1: records 0 and 1, sequence 1.",
		snapVector{log: log(life...), anchor: k.r1.id}, k.inc, k.r1)
	ok("snapshot-rolling-overlap", "RFC-0002 §8.2 (rolling): the base is the snapshot of the inception and rotation 1; the log holds rotations 1, 2 and 3, so that rotation 1 covers its record. The same bytes as snapshot-tip.",
		snapVector{log: log(k.r1, k.r2h, k.r3t), base: at(k.inc, k.r1)}, life...)
	ok("snapshot-rolling-adjacent", "RFC-0002 §8.2 (rolling): the base is the snapshot of the inception and rotation 1; the log holds rotations 2 and 3 only. The same bytes as snapshot-tip.",
		snapVector{log: log(k.r2h, k.r3t), base: at(k.inc, k.r1)}, life...)
	ok("snapshot-older-log-keeps-base", "RFC-0002 §8.2 (monotone): the base goes to rotation 2; the log holds only the inception and rotation 1. No anchor: the snapshot is the base again, sequence 2; it never goes back.",
		snapVector{log: log(k.inc, k.r1), base: at(k.inc, k.r1, k.r2h)}, k.inc, k.r1, k.r2h)
	ok("snapshot-empty-log-keeps-base", "RFC-0002 §8.2, §8 (L1): the base goes to rotation 1 and the log has no event. The snapshot is the base again.",
		snapVector{log: keyLog(), base: at(k.inc, k.r1)}, k.inc, k.r1)
	ok("snapshot-anchor-below-base", "RFC-0002 §8.2 N4: the base goes to rotation 2, the log is empty and the anchor is the inception, an event that only a record of the base gives: one record, sequence 0.",
		snapVector{log: keyLog(), base: at(k.inc, k.r1, k.r2h), anchor: k.inc.id}, k.inc)
	b1 := g.bob1("bob-w rotation 1", "bob-op-2")
	b2 := g.rotate(b1, rot{label: "bob-w rotation 2", op: "bob-op-1", rots: names("bob-rot-", 1, 3), signers: []string{"bob-rot-4", "bob-rot-5", "bob-op-1"}})
	ok("snapshot-other-identity-gap", "RFC-0002 §8.2 N3: the log holds alice-w's inception and rotation 1, and rotation 2 of bob-w without its parent. The gap is bob-w's, not alice-w's: records 0 and 1.",
		snapVector{log: log(k.inc, b2, k.r1)}, k.inc, k.r1)
	axInc := g.incs["alice-x"]
	sw := g.stdW()
	xr1 := g.rotate(axInc, rot{label: "alice-x rotation 1", op: "alice-op-2", rots: rots(4, 6), witnesses: sw,
		signers: []string{"alice-rot-1", "alice-rot-2", "alice-op-2"}})
	xr2 := g.rotate(xr1, rot{label: "alice-x plain rotation 2", op: "alice-op-3", rots: rots(7, 9),
		signers: []string{"alice-rot-4", "alice-rot-5", "alice-op-3"}})
	ax := g.did("alice-x")
	ok("snapshot-witnessed-log", "RFC-0002 §5.10, §5.12, §8.2: the log of alice-x: a witnessed inception, a witnessed rotation 1 and a plain rotation 2. Records 0 and 1 have the witnesses of their events, record 2 none.",
		snapVector{identity: ax, log: log(axInc, xr1, xr2)}, axInc, xr1, xr2)
	ok("snapshot-witnessed-rolling", "RFC-0002 §8.2 (rolling), §6.3 KC: the base is the snapshot of alice-x's witnessed inception; the log holds the inception again, the witnessed rotation 1 and the plain rotation 2. The same bytes as snapshot-witnessed-log.",
		snapVector{identity: ax, log: log(axInc, xr1, xr2), base: at(axInc)}, axInc, xr1, xr2)

	// ------------------------------------------------------------------
	// N0 and N1
	// ------------------------------------------------------------------
	takeover := g.takeover("alice-w")
	bad("snapshot-base-other-identity", "invalid", "E_KEY_SNAPSHOT", "RFC-0002 §8.2 N0: the base is a key snapshot of bob-w",
		snapVector{log: log(k.inc), base: at(g.incs["bob-w"])})
	bad("snapshot-base-malformed", "invalid", "E_KEY_SNAPSHOT", "RFC-0002 §8.2 N0: the base is the snapshot of alice-w's inception with a spec member, which CheckKeySnapshot rejects with E_SCHEMA. Every failure of N0 has this one code, and N0 runs before the log is read: the log is not JSON",
		snapVector{log: []byte("not a key event log"), base: pretty(set(snapshotOf(k.inc), "spec", S("warded/0.8")))})
	bad("snapshot-log-not-json", "invalid", "E_JSON", "RFC-0002 §8.2 N1 (P1): the log is not JSON", snapVector{log: []byte("not a key event log")})
	bad("snapshot-not-a-log", "invalid", "E_SCHEMA", "RFC-0002 §8.2 N1 (L1): the log is the key snapshot of alice-w's inception", snapVector{log: pretty(snapshotOf(k.inc))})
	bad("snapshot-invalid-log", "invalid", "E_KEL_AUTHORITY", "RFC-0002 §8.2 N1, §6.3: the log holds alice-w's inception and a rotation 1 signed by keys that it never committed to",
		snapVector{log: log(k.inc, takeover)})
	bTakeover := g.rotate(g.incs["bob-w"], rot{label: "bob-w rotation 1 by mallory", op: "mallory-op", m: 1, rots: []string{"mallory-rot-1"},
		signers: []string{"mallory-op", "mallory-rot-1"}})
	bad("snapshot-invalid-other-identity", "invalid", "E_KEL_AUTHORITY", "RFC-0002 §8.2 N1: alice-w's inception, and bob-w's inception with a rotation 1 signed by keys that it never committed to. A log that fails the key event steps for one identity makes no snapshot of another",
		snapVector{log: log(k.inc, g.incs["bob-w"], bTakeover)})
	bad("snapshot-duplicate-event", "invalid", "E_DUPLICATE_KEY_EVENT", "RFC-0002 §8.2 N1 (K3): the log holds alice-w's inception twice; its elements are own elements and none is merged",
		snapVector{log: log(k.inc, k.inc)})
	bad("snapshot-reserved-element", "indeterminate", "E_UNSUPPORTED_KEY_EVENT", "RFC-0002 §8.2 N1 (K1): alice-w's inception, and an element of the reserved type warded.key-event.witness, which may be an event of any identity",
		snapVector{log: keyLog(k.inc.env, reserved())})
	bad("snapshot-unsupported-alg", "indeterminate", "E_UNSUPPORTED_ALG", `RFC-0002 §8.2 N1 (K4): alice-w's inception, and her rotation 1 with the first signature alg "X"`,
		snapVector{log: keyLog(k.inc.env, k.r1.withAlgX())})
	bad("snapshot-marks-order", "indeterminate", "E_UNSUPPORTED_KEY_EVENT", "RFC-0002 §8.2 N1: the log of snapshot-unsupported-alg followed by a reserved element. A mark of K1 is reported before a mark of K4, whatever the order of the elements",
		snapVector{log: keyLog(k.inc.env, k.r1.withAlgX(), reserved())})

	// ------------------------------------------------------------------
	// N2 to N5
	// ------------------------------------------------------------------
	bad("snapshot-no-inception", "indeterminate", "E_KEL_MISSING", "RFC-0002 §8.2 N2: the log holds alice-w's rotation 1 without her inception, and there is no base",
		snapVector{log: log(k.r1)})
	bad("snapshot-gap", "indeterminate", "E_KEL_MISSING", "RFC-0002 §8.2 N3 (Gap): alice-w's inception and rotation 2, without rotation 1; the anchor is the inception, which resolves, but an event of alice-w is missing",
		snapVector{log: log(k.inc, k.r2), anchor: k.inc.id})
	bad("snapshot-fork", "indeterminate", "E_KEL_DUPLICITY", "RFC-0002 §8.2 N3 (Fork): alice-w's inception and two rotations 1; the anchor is the inception, before the fork. An identity with a fork is not summarized",
		snapVector{log: log(k.inc, k.r1, k.r1b), anchor: k.inc.id})
	bad("snapshot-fork-with-base", "indeterminate", "E_KEL_DUPLICITY", "RFC-0002 §8.2 N3 (Fork): the base is the snapshot of the inception and rotation 1; the log holds the other rotation 1 alone. The fork is found against the record",
		snapVector{log: log(k.r1b), base: at(k.inc, k.r1)})
	forged := set(snapshotOf(k.inc, k.r1), "records.1.next.digests", strVals(sortedIDs([]string{fillerID("forged digest 1"), fillerID("forged digest 2"), fillerID("forged digest 3")})))
	bad("snapshot-forged-base", "adversarial", "E_KEY_SNAPSHOT_CONFLICT", "RFC-0002 §8.2 N3 (Conflict), §6.3: the base has a record of rotation 1 with made-up next digests; the log holds rotation 2, which reveals the genuine ones and so fails K9 clause 2 against the record",
		snapVector{log: log(k.r2), base: canonical.Encode(forged)})
	bad("snapshot-forged-base-covered", "adversarial", "E_KEY_SNAPSHOT_CONFLICT", "RFC-0002 §8.2 N3 (Conflict before Gap and Fork), §6.3 KC: the base of snapshot-forged-base; the log holds rotation 1, which contradicts its record, the other rotation 1 and a rotation 3 whose parent is missing",
		snapVector{log: log(k.r1, k.r1b, k.r3t), base: canonical.Encode(forged)})
	bad("snapshot-anchor-unknown", "indeterminate", "E_KEL_MISSING", "RFC-0002 §8.2 N4: alice-w's inception and rotation 1; the anchor is the event_id of rotation 2, which the log does not hold",
		snapVector{log: log(k.inc, k.r1), anchor: k.r2.id})
	bad("snapshot-anchor-other-identity", "indeterminate", "E_KEL_MISSING", "RFC-0002 §8.2 N4: the inceptions of alice-w and bob-w; the anchor is bob-w's",
		snapVector{log: log(k.inc, g.incs["bob-w"]), anchor: g.incs["bob-w"].id})
	long := g.longChain(1024)
	bad("snapshot-limit-1025", "invalid", "E_KEY_SNAPSHOT_LIMIT", "RFC-0002 §8.2 N5, §9.7: the base has 1024 records, the maximum: alice-w's inception and 1023 rotations that keep alice-op-1; the log holds rotation 1024. The chain has 1025 events",
		snapVector{log: log(long[1024]), base: at(long[:1024]...)})
	seq := int64(1023)
	full := snapshotOf(long[:1024]...)
	add("snapshot-limit-1024", "valid", "RFC-0002 §8.2 N5: the base has 1023 records and the log holds rotation 1023: a snapshot of 1024 records, the maximum.",
		snapVector{log: log(long[1023]), base: at(long[:1023]...), made: snapMadeExpected{SnapshotID: ptr(keylog.SnapshotID(full)), Sequence: &seq}, out: canonical.Encode(full)})

	// ------------------------------------------------------------------
	// Rules on which the two verifiers agreed while no vector showed them
	// (ADR-0013, clarification 19); appended, so that no vector is
	// renumbered
	// ------------------------------------------------------------------
	rDID := keylog.Identity(k.r1.payload) // no identity: the digits are the event_id of a rotation
	bad("snapshot-base-names-rotation", "adversarial", "E_KEL_MISSING", "RFC-0002 §8.2 N2 (before N3): the identity has the digits of the event_id of alice-w's rotation 1, not of an inception; the only record of the base is that rotation, and the log holds alice-w's inception and rotation 1. The element covers the record and belongs to alice-w (KC marks a conflict), so that no event of the identity is left: its absence is reported, not the conflict",
		snapVector{identity: rDID, log: log(k.inc, k.r1), base: canonical.Encode(canonicalSnapshot(rDID, snapRecord(k.r1)))})
	bad("snapshot-gap-before-fork", "indeterminate", "E_KEL_MISSING", "RFC-0002 §8.2 N3 (Gap before Fork): alice-w's inception, two rotations 1, and a rotation 3 whose parent is missing. A gap is reported before a fork",
		snapVector{log: log(k.inc, k.r1, k.r1b, k.r3t)})
	base, end := g.sizedSnapshot(1 << 20)
	sized := canonicalSnapshot(aw, append(append([]keylog.Record{}, base...), snapRecord(end))...)
	last := int64(len(base))
	add("snapshot-size-1048576", "valid", fmt.Sprintf("RFC-0002 §8.2 N5: the base has alice-w's inception and %d made-up records, nearly all as large as the rules allow; the log holds a terminal rotation signed by the rotation keys that the last of them commits to. The key snapshot has exactly 1 MiB (1048576 bytes) in its warded-jcs-v1 form, the maximum.", len(base)-1),
		snapVector{log: log(end), base: canonical.Encode(canonicalSnapshot(aw, base...)), made: snapMadeExpected{SnapshotID: ptr(keylog.SnapshotID(sized)), Sequence: &last}, out: canonical.Encode(sized)})
	base, end = g.sizedSnapshot(1<<20 + 1)
	bad("snapshot-size-1048577", "invalid", "E_KEY_SNAPSHOT_LIMIT", "RFC-0002 §8.2 N5: snapshot-size-1048576 with one more byte in the base. The base is still a key snapshot, and the chain has far fewer than 1024 events, but the key snapshot would have 1048577 bytes, more than any verifier reads",
		snapVector{log: log(end), base: canonical.Encode(canonicalSnapshot(aw, base...))})

	// ------------------------------------------------------------------
	// The order of N1 to N5, and what they do not read; added when the whole
	// of warded/0.8 was reviewed (m6_review_gen.go)
	// ------------------------------------------------------------------
	bad("snapshot-reserved-element-no-inception", "indeterminate", "E_UNSUPPORTED_KEY_EVENT", "RFC-0002 §8.2 N1 before N2: alice-w's rotation 1 without her inception, and an element of the reserved type warded.key-event.witness. A mark of K1 is reported before anything is said of the chain, since the element may be the event that is missing",
		snapVector{log: keyLog(k.r1.env, reserved())})
	b1b := g.rotate(g.incs["bob-w"], rot{label: "bob-w branch rotation 1", op: "bob-op-1", rots: names("bob-rot-", 4, 6), signers: []string{"bob-rot-2", "bob-rot-3", "bob-op-1"}})
	ok("snapshot-other-identity-fork", "RFC-0002 §8.2 N3 (Other identities): the log holds alice-w's inception and rotation 1, and bob-w's inception and two rotations 1. The fork is bob-w's, not alice-w's: records 0 and 1.",
		snapVector{log: log(k.inc, k.r1, g.incs["bob-w"], b1, b1b)}, k.inc, k.r1)
	ok("snapshot-limit-anchor-below", "RFC-0002 §8.2 N5: the log and the base of snapshot-limit-1025, a chain of 1025 events, with rotation 1 as anchor. The limit counts the events from the inception to the anchor, not to the tip: records 0 and 1.",
		snapVector{log: log(long[1024]), base: at(long[:1024]...), anchor: long[1].id}, long[:2]...)
	bad("snapshot-limit-anchor-unknown", "indeterminate", "E_KEL_MISSING", "RFC-0002 §8.2 N4 before N5: the log and the base of snapshot-limit-1025, with the event_id of rotation 1 of keys/005-life-cycle as anchor, which is no event of this chain. The anchor is looked up before the limits are checked",
		snapVector{log: log(long[1024]), base: at(long[:1024]...), anchor: k.r1.id})
	return vs
}

// sizedSnapshot returns the records of a base of alice-w, her inception and
// made-up records, and a terminal rotation chained to the last of them, so
// that the key snapshot of the base and the rotation has exactly size bytes
// in its warded-jcs-v1 form. The made-up records are as large as RFC-0002
// §5.12 allows, but for the digits of max_age in the first ones, which make
// the size exact. They differ in their events and in max_age only.
func (g *gen) sizedSnapshot(size int) ([]keylog.Record, kev) {
	n64 := rqNonce("snapshot large record", 64)
	witnesses := sortedIDs(g.didList(append(append([]string{}, witnessNames...), names("alice-rot-", 9, 12)...)))
	large := func(i int, maxAge int64) keylog.Record {
		return keylog.Record{Event: fillerID(fmt.Sprintf("snapshot large record %d", i)), Nonce: identity.EncodeB64URL(n64), Key: g.did("alice-op-1"),
			Next: keylog.Commit(n64, 2, g.didList(names("alice-rot-", 1, 8))...), Compromised: sortedIDs(g.didList(names("alice-op-", 1, 16))),
			Witnesses: &keylog.Witnesses{Threshold: 8, Keys: witnesses, MaxAge: maxAge}}
	}
	// ages[c] has c digits fewer than the greatest max_age.
	ages := []int64{31536000, 1000000, 100000, 10000, 1000, 100, 60}
	const most = 6
	// build makes n made-up records, cut bytes shorter in all than they can
	// be, and the terminal rotation, and measures the key snapshot of all.
	build := func(n, cut int) ([]keylog.Record, kev, int) {
		rs := []keylog.Record{snapRecord(g.incs["alice-w"])}
		for i := 1; i <= n; i++ {
			c := min(cut, most)
			cut -= c
			rs = append(rs, large(i, ages[c]))
		}
		end := g.keyEvent(keylog.Event{Kind: keylog.KindRotation, Identity: g.did("alice-w"), Sequence: int64(n + 1), Prev: rs[n].Event,
			Nonce: keyNonce("alice-w terminal rotation after large records")}, "alice-rot-1", "alice-rot-2")
		return rs, end, len(canonical.Encode(canonicalSnapshot(g.did("alice-w"), append(append([]keylog.Record{}, rs...), snapRecord(end))...)))
	}
	_, _, none := build(0, 0)
	_, _, one := build(1, 0)
	n := (size - none + one - none - 1) / (one - none) // the fewest records that reach size
	rs, end, got := build(n, none+n*(one-none)-size)
	if got != size {
		panic(fmt.Sprintf("vectorgen: a key snapshot of %d bytes, not %d", got, size))
	}
	return rs, end
}
