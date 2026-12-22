// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"math/big"
	"strings"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// agreementVectors returns the verification vectors. Every expected
// result is written by hand from RFC-0004 §8–§9; only identifiers are
// computed (agreement.VersionID).
func (g *gen) agreementVectors() []agrVector {
	var vs []agrVector
	addAt := func(name, category, at, desc string, inv []string, bundle []byte, exp expected) {
		vs = append(vs, agrVector{name: name, desc: desc, category: category, invariants: inv, at: at, bundle: bundle, exp: exp})
	}
	add := func(name, category, desc string, inv []string, bundle []byte, exp expected) {
		addAt(name, category, verifyAt, desc, inv, bundle, exp)
	}
	inv := func(ids ...string) []string { return ids }

	alice, bob, agentA, charlie, mallory := g.did("alice"), g.did("bob"), g.did("agent-a"), g.did("charlie"), g.did("mallory")

	tp := g.twoParty().Value()
	tpID := agreement.VersionID(tp)
	aliceC := g.consent(tp, "alice", "resource-owner")
	bobC := g.consent(tp, "bob", "counterparty")
	tpBundle := agreement.Bundle(tp, aliceC, bobC)
	tpPretty := pretty(tpBundle)

	// withBob returns the two-party bundle with Bob's consent replaced.
	withBob := func(b canonical.Value) []byte { return pretty(agreement.Bundle(tp, aliceC, b)) }
	// resigned builds a bundle of a modified agreement with fresh
	// consents of the named participants, so that only the agreement
	// change matters.
	resigned := func(agr canonical.Value) []byte { return pretty(g.fullBundle(agr)) }
	// withAgreement re-signs the two-party consents over agr (Alice and
	// Bob keep their roles).
	withAgreement := func(agr canonical.Value) []byte {
		return pretty(agreement.Bundle(agr, g.consent(agr, "alice", "resource-owner"), g.consent(agr, "bob", "counterparty")))
	}

	// ------------------------------------------------------------------
	// VALID
	// ------------------------------------------------------------------
	add("valid-two-party", "valid",
		"RFC-0004 §8: two participants, both consents present and valid, verified inside the validity period.",
		inv("AN-003", "NEG-002", "NEG-009", "NEG-010"), tpPretty, expValid(tpID, "WITHIN_VALIDITY"))

	mvp := g.mvp().Value()
	add("valid-mvp-four-actors", "valid",
		"RFC-0004 §8, R2: the 4-actor MVP cast (Alice, Agent A, Bob, Charlie); every participant consents.",
		inv("AN-003", "AN-004", "NEG-002"), resigned(mvp), expValid(agreement.VersionID(mvp), "WITHIN_VALIDITY"))

	add("valid-consents-reversed-order", "valid",
		"RFC-0004 §8.7: consents may appear in any order relative to participants.",
		inv("AN-003"), pretty(agreement.Bundle(tp, bobC, aliceC)), expValid(tpID, "WITHIN_VALIDITY"))

	minimal := agreement.Agreement{
		Version: 1, Nonce: nonce("minimal"), CreatedAt: createdAt, Title: "Minimal agreement",
		Participants: []agreement.Participant{{Actor: alice, Role: "resource-owner"}, {Actor: bob, Role: "counterparty"}},
		ConsentRule:  agreement.RuleUnanimous,
	}
	minV := minimal.Value()
	add("valid-minimal-no-optional-members", "valid",
		"RFC-0004 §4: no intent, no validity, no origin and an empty commitments array; R4 gives WITHIN_VALIDITY when validity is absent.",
		inv(), resigned(minV), expValid(agreement.VersionID(minV), "WITHIN_VALIDITY"))

	agr2 := agreement.Agreement{
		Version: 1, Nonce: nonce("agr-002"), CreatedAt: "2026-12-08T11:00:00Z", Title: "Joint availability",
		Intent: "Alice, Bob and Charlie share free/busy information.",
		Participants: []agreement.Participant{
			{Actor: alice, Role: "resource-owner"}, {Actor: bob, Role: "counterparty"}, {Actor: charlie, Role: "participant"},
		},
		Commitments: []agreement.Commitment{{ID: "share-1", By: charlie, Text: "Charlie publishes free/busy weekly."}},
		ConsentRule: agreement.RuleUnanimous,
		Validity:    &agreement.Validity{NotBefore: notBefore, NotAfter: notAfter},
		Origin:      []string{agreement.VersionID(mvp)},
	}
	agr2V := agr2.Value()
	agr2ID := agreement.VersionID(agr2V)
	add("valid-with-origin", "valid",
		"RFC-0004 §10: origin names the MVP agreement as provenance only; it is not resolved and does not change the verdict.",
		inv("AN-001", "NEG-004"), resigned(agr2V), expValid(agr2ID, "WITHIN_VALIDITY"))

	addAt("valid-before-validity", "valid", "2026-12-07T23:59:59Z",
		"RFC-0004 R4: at < not_before gives BEFORE_VALIDITY (the verdict is still VALID).",
		inv("AN-007"), tpPretty, expValid(tpID, "BEFORE_VALIDITY"))
	addAt("valid-at-not-before", "valid", notBefore,
		"RFC-0004 §4, R4: not_before is inclusive (at = not_before gives WITHIN_VALIDITY).",
		inv(), tpPretty, expValid(tpID, "WITHIN_VALIDITY"))
	addAt("valid-at-not-after", "valid", notAfter,
		"RFC-0004 §4, R4: not_after is exclusive (at = not_after gives AFTER_VALIDITY).",
		inv(), tpPretty, expValid(tpID, "AFTER_VALIDITY"))
	addAt("valid-after-validity", "valid", "2028-01-01T00:00:00Z",
		"RFC-0004 R4: at > not_after gives AFTER_VALIDITY.",
		inv(), tpPretty, expValid(tpID, "AFTER_VALIDITY"))

	onlyNB := set(tp, "validity", canonical.Object(canonical.M("not_before", S("2027-01-01T00:00:00Z"))))
	add("valid-only-not-before", "valid",
		"RFC-0004 §4: validity with only not_before; at < not_before gives BEFORE_VALIDITY.",
		inv(), withAgreement(onlyNB), expValid(agreement.VersionID(onlyNB), "BEFORE_VALIDITY"))
	onlyNA := set(tp, "validity", canonical.Object(canonical.M("not_after", S("2026-12-08T11:00:00Z"))))
	add("valid-only-not-after", "valid",
		"RFC-0004 §4: validity with only not_after; at >= not_after gives AFTER_VALIDITY.",
		inv(), withAgreement(onlyNA), expValid(agreement.VersionID(onlyNA), "AFTER_VALIDITY"))

	add("valid-canonical-compact-bundle", "valid",
		"RFC-0004 §7: bundle formatting is irrelevant; the same bundle in canonical compact form is VALID.",
		inv(), canonical.Encode(tpBundle), expValid(tpID, "WITHIN_VALIDITY"))
	add("valid-escaped-strings-in-transport", "valid",
		"RFC-0006 §2.3, RFC-0004 §7: \"\\u0043alendar\" decodes to \"Calendar\"; identifiers and signatures cover the decoded canonical form.",
		inv(), replaceOnce(tpPretty, `"Calendar coordination"`, "\"\\u0043alendar coordination\""), expValid(tpID, "WITHIN_VALIDITY"))

	title256 := set(tp, "title", S(strings.Repeat("\U000000E9", 128)))
	add("valid-title-256-bytes", "valid",
		"RFC-0004 §3-§4: title of 128 x U+00E9 is 256 UTF-8 bytes (the maximum), counted after escape decoding.",
		inv(), withAgreement(title256), expValid(agreement.VersionID(title256), "WITHIN_VALIDITY"))

	// ------------------------------------------------------------------
	// P1: warded-json-v1 failures inside a bundle
	// ------------------------------------------------------------------
	oversize := append(bytes.Clone(tpPretty), bytes.Repeat([]byte(" "), canonical.MaxSize+1-len(tpPretty))...)
	add("p1-size", "invalid",
		"RFC-0004 P1 / RFC-0006 §2.1 rule 1: a valid bundle padded with whitespace to 1,048,577 bytes is E_SIZE.",
		inv(), oversize, expInvalid("E_SIZE"))
	add("p1-utf8", "invalid",
		"RFC-0004 P1 / RFC-0006 §2.1 rule 2: an FF byte inside the title is E_UTF8.",
		inv(), replaceOnce(tpPretty, `"Calendar coordination"`, "\"Calendar\xffcoordination\""), expInvalid("E_UTF8"))
	add("p1-json", "invalid",
		"RFC-0004 P1 / RFC-0006 §2.1 rule 3: a doubled comma is E_JSON.",
		inv(), replaceOnce(tpPretty, `"type": "warded.bundle",`, `"type": "warded.bundle",,`), expInvalid("E_JSON"))
	add("p1-string", "invalid",
		"RFC-0004 P1 / RFC-0006 §2.1: a lone surrogate \\ud800 in the title is E_STRING.",
		inv(), replaceOnce(tpPretty, `"Calendar coordination"`, "\"Calendar \\ud800coordination\""), expInvalid("E_STRING"))
	add("p1-number", "invalid",
		"RFC-0004 P1 / RFC-0006 §2.2: version 1.0 is E_NUMBER (integral fractions are not permitted).",
		inv(), replaceOnce(tpPretty, `"version": 1,`, `"version": 1.0,`), expInvalid("E_NUMBER"))
	add("p1-duplicate-key", "invalid",
		"RFC-0004 P1 / RFC-0006 §2.1: the agreement repeats its title member (E_DUPLICATE_KEY).",
		inv(), replaceOnce(tpPretty, `"title": "Calendar coordination",`, "\"title\": \"Calendar coordination\",\n    \"title\": \"Other\","), expInvalid("E_DUPLICATE_KEY"))
	add("p1-depth", "invalid",
		"RFC-0004 P1 / RFC-0006 §2.1: an extra bundle member nests arrays to depth 33 (E_DEPTH, checked before the schema).",
		inv(), replaceOnce(tpPretty, `"type": "warded.bundle",`, `"type": "warded.bundle", "x": `+strings.Repeat("[", 32)+strings.Repeat("]", 32)+`,`), expInvalid("E_DEPTH"))
	add("p1-before-spec", "adversarial",
		"RFC-0004 P1 precedes B1: a bundle declaring the unsupported spec warded/0.9 that contains 1e3 is E_NUMBER, not INDETERMINATE.",
		inv(), []byte(`{"spec":"warded/0.9","n":1e3}`), expInvalid("E_NUMBER"))

	// ------------------------------------------------------------------
	// B1 / B2
	// ------------------------------------------------------------------
	add("schema-bundle-not-object", "invalid",
		"RFC-0004 B1: the top-level value is an array, not an object (E_SCHEMA).",
		inv(), append(append([]byte("[\n"), tpPretty...), ']', '\n'), expInvalid("E_SCHEMA"))
	add("schema-bundle-spec-missing", "invalid",
		"RFC-0004 B1: the bundle has no spec member (E_SCHEMA).",
		inv(), pretty(del(tpBundle, "spec")), expInvalid("E_SCHEMA"))
	add("schema-bundle-spec-not-string", "invalid",
		"RFC-0004 B1: the bundle spec is the number 1 (E_SCHEMA).",
		inv(), pretty(set(tpBundle, "spec", canonical.Int(1))), expInvalid("E_SCHEMA"))
	add("schema-bundle-spec-null", "invalid",
		"RFC-0004 B1, §3: the bundle spec is null (E_SCHEMA).",
		inv(), pretty(set(tpBundle, "spec", canonical.Null())), expInvalid("E_SCHEMA"))
	add("schema-bundle-wrong-type", "invalid",
		`RFC-0004 B2: bundle type "warded.bundles" (E_SCHEMA).`,
		inv(), pretty(set(tpBundle, "type", S("warded.bundles"))), expInvalid("E_SCHEMA"))
	add("schema-bundle-unknown-member", "invalid",
		"RFC-0004 B2, §3: objects are closed; an unknown bundle member is E_SCHEMA.",
		inv(), pretty(set(tpBundle, "note", S("x"))), expInvalid("E_SCHEMA"))
	add("schema-bundle-missing-consents", "invalid",
		"RFC-0004 B2: the consents member is missing (E_SCHEMA).",
		inv(), pretty(del(tpBundle, "consents")), expInvalid("E_SCHEMA"))
	add("schema-bundle-consents-not-array", "invalid",
		"RFC-0004 B2: consents is an object (E_SCHEMA).",
		inv(), pretty(set(tpBundle, "consents", canonical.Object())), expInvalid("E_SCHEMA"))
	add("schema-bundle-agreement-not-object", "invalid",
		"RFC-0004 B2: agreement is a string (E_SCHEMA).",
		inv(), pretty(set(tpBundle, "agreement", S(tpID))), expInvalid("E_SCHEMA"))
	many := make([]canonical.Value, 33)
	for i := range many {
		if i%2 == 0 {
			many[i] = aliceC
		} else {
			many[i] = bobC
		}
	}
	add("schema-consents-33-elements", "invalid",
		"RFC-0004 B2: consents has 33 elements, above the maximum of 32 (E_SCHEMA before any consent is examined).",
		inv(), pretty(agreement.Bundle(tp, many...)), expInvalid("E_SCHEMA"))

	// ------------------------------------------------------------------
	// A1: agreement schema
	// ------------------------------------------------------------------
	a1 := func(name, desc string, agr canonical.Value) {
		add(name, "invalid", "RFC-0004 A1: "+desc+" (E_SCHEMA).", inv(), withAgreement(agr), expInvalid("E_SCHEMA"))
	}
	a1("schema-agreement-unknown-member", "objects are closed; an unknown agreement member", set(tp, "extensions", canonical.Object()))
	a1("schema-agreement-missing-member", "the required member title is missing", del(tp, "title"))
	a1("schema-agreement-wrong-type", `agreement type "warded.consent"`, set(tp, "type", S("warded.consent")))
	a1("schema-agreement-wrong-spec", `agreement spec "warded/0.1" inside a warded/0.8 bundle`, set(tp, "spec", S("warded/0.1")))
	a1("schema-agreement-null-value", "intent is null (null is never valid)", set(tp, "intent", canonical.Null()))
	a1("schema-version-zero", "version 0 (must be an integer >= 1)", set(tp, "version", canonical.Int(0)))
	a1("schema-version-negative", "version -1", set(tp, "version", canonical.Int(-1)))
	a1("schema-version-string", `version "1" is a string`, set(tp, "version", S("1")))
	a1("schema-consent-rule-uppercase", `consent.rule "Unanimous" does not match ^[a-z][a-z0-9-]{0,62}$`, set(tp, "consent.rule", S("Unanimous")))
	a1("schema-consent-rule-extra-member", "consent has a member other than rule", set(tp, "consent.threshold", canonical.Int(2)))
	a1("schema-validity-empty", "validity is an empty object (at least one bound is required)", set(tp, "validity", canonical.Object()))
	a1("schema-validity-unknown-member", "validity has an unknown member", set(tp, "validity.until", S(notAfter)))
	a1("schema-duplicate-commitment-id", "two commitments share the id c1",
		set(tp, "commitments", canonical.Array(
			canonical.Object(canonical.M("id", S("c1")), canonical.M("by", S(bob)), canonical.M("text", S("First."))),
			canonical.Object(canonical.M("id", S("c1")), canonical.M("by", S(alice)), canonical.M("text", S("Second."))))))
	a1("schema-nonce-15-bytes", "nonce decodes to 15 bytes (minimum 16)", set(tp, "nonce", S(identity.EncodeB64URL(nonce("short")[:15]))))
	n65 := bytes.Repeat(nonce("long"), 5)[:65]
	a1("schema-nonce-65-bytes", "nonce decodes to 65 bytes (maximum 64)", set(tp, "nonce", S(identity.EncodeB64URL(n65))))
	nb := identity.EncodeB64URL(nonce("two-party"))
	a1("schema-nonce-padding", "nonce carries '=' padding (b64url has none)", set(tp, "nonce", S(nb+"==")))
	a1("schema-nonce-nonzero-trailing-bits", "nonce has non-zero unused trailing bits (RFC-0006 §4.1)", set(tp, "nonce", S(nb[:21]+bumpLastChar(nb[21:]))))
	a1("schema-timestamp-feb-29-2026", "created_at 2026-02-29 is not a valid date (2026 is not a leap year)", set(tp, "created_at", S("2026-02-29T10:00:00Z")))
	a1("schema-timestamp-hour-24", "created_at with hour 24", set(tp, "created_at", S("2026-12-08T24:00:00Z")))
	a1("schema-timestamp-offset", "created_at with a +01:00 offset (UTC Z only)", set(tp, "created_at", S("2026-12-08T10:00:00+01:00")))
	a1("schema-timestamp-fraction", "created_at with fractional seconds", set(tp, "created_at", S("2026-12-08T10:00:00.5Z")))
	a1("schema-timestamp-leap-second", "validity.not_after with second 60", set(tp, "validity.not_after", S("2026-12-31T23:59:60Z")))
	a1("schema-role-trailing-newline", `participant role "counterparty\n" (patterns are full-string matches, RFC-0006 §4.0)`, set(tp, "participants.1.role", S("counterparty\n")))
	a1("schema-commitment-id-trailing-newline", `commitment id "c1\n"`, set(tp, "commitments.0.id", S("c1\n")))
	origin := set(tp, "origin", canonical.Array(S(agreement.VersionID(mvp)+"\n")))
	a1("schema-hashref-trailing-newline", `origin hashref with a trailing "\n"`, origin)
	a1("schema-hashref-uppercase", "origin hashref with uppercase hex", set(tp, "origin", canonical.Array(S(strings.ToUpper(agreement.VersionID(mvp)[7:])))))
	a1("schema-origin-empty", "origin is an empty array (1-16 required)", set(tp, "origin", canonical.Array()))
	a1("schema-origin-duplicate", "origin repeats a hashref (must be unique)", set(tp, "origin", canonical.Array(S(agreement.VersionID(mvp)), S(agreement.VersionID(mvp)))))
	a1("schema-title-empty", "title is empty (1-256 bytes)", set(tp, "title", S("")))
	a1("schema-title-257-bytes", "title of 128 x U+00E9 plus one byte is 257 UTF-8 bytes", set(tp, "title", S(strings.Repeat("\U000000E9", 128)+"x")))
	a1("schema-intent-empty", "intent is present but empty", set(tp, "intent", S("")))
	a1("schema-participant-extra-member", "a participant has a member other than actor and role", set(tp, "participants.0.name", S("Alice")))
	a1("schema-participants-one", "a single participant (2-32 required)",
		set(set(tp, "participants", canonical.Array(canonical.Object(canonical.M("actor", S(bob)), canonical.M("role", S("counterparty"))))), "commitments", canonical.Array()))

	// did:key syntax (RFC-0002 §3 rules 1-4)
	a1("schema-did-key-55-chars", "participant actor is a did:key of 55 characters (RFC-0002 rule 1)", set(tp, "participants.0.actor", S(alice[:55])))
	a1("schema-did-key-57-chars", "participant actor is a did:key of 57 characters (RFC-0002 rule 1)", set(tp, "participants.0.actor", S(alice+"z")))
	longDID := identity.DIDKeyPrefix + strings.Repeat("6Mk", (100000-len(identity.DIDKeyPrefix))/3+1)
	longDID = longDID[:100000]
	a1("schema-did-key-100000-chars", "participant actor is a did:key of 100,000 characters (rule 1 is checked before decoding)", set(tp, "participants.0.actor", S(longDID)))
	a1("schema-did-key-invalid-character", "participant actor contains 'l', outside the base58btc alphabet (RFC-0002 rule 1)", set(tp, "participants.0.actor", S(alice[:20]+"l"+alice[21:])))
	x25519 := append([]byte{0xEC, 0x01}, g.actors["alice"].sk.Public().(ed25519.PublicKey)...)
	xDID := didFromBytes(x25519)
	mustLen(xDID, 56)
	a1("schema-did-key-x25519-multicodec", "participant actor uses multicodec 0xec01 (x25519-pub), not ed25519-pub (RFC-0002 rule 3)", set(tp, "participants.0.actor", S(xDID)))
	lead1 := g.leadingOneDID()
	a1("schema-did-key-leading-one", "participant actor is a non-canonical 'did:key:z1...' form: the leading '1' decodes to a zero byte, so the 34 bytes do not start with ed01 (RFC-0002 rule 3; with the fixed 47-digit length every non-canonical base58 string has a leading '1')", set(tp, "participants.0.actor", S(lead1)))

	// ------------------------------------------------------------------
	// A2-A6
	// ------------------------------------------------------------------
	dupP := set(tp, "participants", canonical.Array(
		canonical.Object(canonical.M("actor", S(alice)), canonical.M("role", S("resource-owner"))),
		canonical.Object(canonical.M("actor", S(bob)), canonical.M("role", S("counterparty"))),
		canonical.Object(canonical.M("actor", S(alice)), canonical.M("role", S("agent")))))
	add("duplicate-participant", "invalid",
		"RFC-0004 A2: Alice is listed twice with different roles (E_DUPLICATE_PARTICIPANT).",
		inv(), withAgreement(dupP), expInvalid("E_DUPLICATE_PARTICIPANT"))

	// A3: participant key validity.
	keyVec := func(name, desc string, key []byte) {
		d := identity.EncodeDIDKey(key)
		mustLen(d, 56)
		agr := set(tp, "participants.0.actor", S(d))
		add(name, "invalid", desc, inv(), pretty(agreement.Bundle(agr, g.consent(agr, "bob", "counterparty"))), expInvalid("E_KEY"))
	}
	for i, h := range identity.RejectedEncodings {
		keyVec(fmt.Sprintf("key-rejected-encoding-%02d", i+1),
			fmt.Sprintf("RFC-0002 §3 rule 6, RFC-0004 A3: participant key %s (RFC-0006 §6.5 entry %d) is E_KEY.", h, i+1),
			mustHex(h))
	}
	keyVec("key-noncanonical-y-equals-p",
		"RFC-0002 §3 rule 5, RFC-0004 A3: participant key encodes y = p (non-canonical), E_KEY.",
		le32(edP))
	keyVec("key-noncanonical-y-max",
		"RFC-0002 §3 rule 5, RFC-0004 A3: participant key ff..ff (y = 2^255-1 with sign bit) is non-canonical, E_KEY.",
		bytes.Repeat([]byte{0xff}, 32))

	add("unknown-commitment-author", "invalid",
		"RFC-0004 A4: commitment c1 is by Mallory, who is not a participant (E_UNKNOWN_PARTICIPANT).",
		inv("NEG-003"), withAgreement(set(tp, "commitments.0.by", S(mallory))), expInvalid("E_UNKNOWN_PARTICIPANT"))
	add("validity-equal-bounds", "invalid",
		"RFC-0004 A5: not_before = not_after (must be strictly before), E_VALIDITY.",
		inv(), withAgreement(set(tp, "validity.not_after", S(notBefore))), expInvalid("E_VALIDITY"))
	add("validity-reversed", "invalid",
		"RFC-0004 A5: not_before > not_after, E_VALIDITY.",
		inv(), withAgreement(set(set(tp, "validity.not_before", S(notAfter)), "validity.not_after", S(notBefore))), expInvalid("E_VALIDITY"))

	// ------------------------------------------------------------------
	// INDETERMINATE
	// ------------------------------------------------------------------
	add("unsupported-spec", "indeterminate",
		`RFC-0004 B1: bundle spec "warded/0.9" with arbitrary content halts with E_UNSUPPORTED_SPEC.`,
		inv(), []byte("{\n  \"type\": \"warded.bundle\",\n  \"spec\": \"warded/0.9\",\n  \"agreement\": \"opaque\",\n  \"proofs\": [1, 2, 3]\n}\n"),
		expIndet("E_UNSUPPORTED_SPEC", "", nil))
	add("unsupported-spec-only-member", "indeterminate",
		`RFC-0004 B1: {"spec":"warded/1.0"} halts with E_UNSUPPORTED_SPEC; nothing else is checked.`,
		inv(), []byte(`{"spec":"warded/1.0"}`), expIndet("E_UNSUPPORTED_SPEC", "", nil))
	// A version 2 of the two-party agreement (base = its version_id) whose
	// bundle has no lineage. These three vectors replace the warded/0.4
	// E_UNSUPPORTED_VERSION vectors (RFC-0004 §14.4), at the same
	// positions.
	// withoutLineage is the bundle of a version 2 of the two-party
	// agreement with both consents (agreement_id = the two-party
	// version_id), but without its lineage member.
	withoutLineage := func(agr canonical.Value) []byte {
		l := []canonical.Value{tp}
		return pretty(agreement.Bundle(agr, g.vconsent(agr, l, "alice", "resource-owner"), g.vconsent(agr, l, "bob", "counterparty")))
	}
	v2 := set(set(tp, "version", canonical.Int(2)), "base", S(tpID))
	add("lineage-missing", "indeterminate",
		"RFC-0004 A7.1, §9.3: version 2 with a valid base and validity period, both consents, but no lineage (|L| = 0 < n - 1) halts with E_LINEAGE_MISSING; version_id is set (A6), agreement_id, lineage, depends_on, delegation_revocation and authority are null (consents are not examined).",
		inv(), withoutLineage(v2), expLineageMissing(agreement.VersionID(v2)))
	add("lineage-missing-bad-validity", "invalid",
		"RFC-0004 A5 precedes A7: version 2 with a base, no lineage and not_before >= not_after is INVALID E_VALIDITY.",
		inv(), withoutLineage(set(v2, "validity.not_before", S(notAfter))), expInvalid("E_VALIDITY"))
	add("lineage-missing-unknown-member", "invalid",
		"RFC-0004 §3, A1 precedes A7: version 2 with a base, no lineage and an unknown member amends does not fit the warded/0.8 schema (E_SCHEMA).",
		inv(), withoutLineage(set(v2, "amends", S(tpID))), expInvalid("E_SCHEMA"))

	maj := set(tp, "consent.rule", S("majority"))
	majID := agreement.VersionID(maj)
	add("unsupported-consent-rule", "indeterminate",
		`RFC-0004 A8, R1: consent.rule "majority" notes E_UNSUPPORTED_CONSENT_RULE; consents are still checked, state is unknown (null).`,
		inv(), withAgreement(maj), expIndet("E_UNSUPPORTED_CONSENT_RULE", majID, nil))
	majAlice := g.consent(maj, "alice", "resource-owner")
	majBobAlgX := agreement.Envelope(g.payload(maj, "bob", "counterparty"), "X", bob, sigValue(g.consent(maj, "bob", "counterparty")))
	add("unsupported-consent-rule-then-alg", "indeterminate",
		"RFC-0004 §8.9, §9.3: E_UNSUPPORTED_CONSENT_RULE (A8) is noted before E_UNSUPPORTED_ALG (C7); the first noted reason is reported.",
		inv(), pretty(agreement.Bundle(maj, majAlice, majBobAlgX)), expIndet("E_UNSUPPORTED_CONSENT_RULE", majID, nil))
	majBad := g.signAs(g.payload(maj, "bob", "counterparty"), "bob")
	majBad = set(majBad, "payload.signed_at", S("2026-12-08T11:11:11Z"))
	add("unsupported-consent-rule-then-bad-signature", "adversarial",
		"RFC-0004 §8.1: a note does not stop the algorithm; a bad signature after E_UNSUPPORTED_CONSENT_RULE is INVALID E_SIGNATURE.",
		inv(), pretty(agreement.Bundle(maj, majAlice, majBad)), expInvalid("E_SIGNATURE"))

	bobAlgX := agreement.Envelope(g.payload(tp, "bob", "counterparty"), "X", bob, sigValue(bobC))
	add("unsupported-alg", "indeterminate",
		`RFC-0004 C7, R3: Bob's consent uses alg "X": noted E_UNSUPPORTED_ALG, not counted, so Bob is missing (PROPOSED).`,
		inv("NEG-002"), withBob(bobAlgX), expIndet("E_UNSUPPORTED_ALG", tpID, []string{bob}))
	bobES := agreement.Envelope(g.payload(tp, "bob", "counterparty"), "ES256", bob, "A")
	add("unsupported-alg-short-value", "indeterminate",
		`RFC-0004 C7 precedes C8: alg "ES256" with value "A" is not decoded (E_UNSUPPORTED_ALG, not E_SIGNATURE_ENCODING).`,
		inv(), withBob(bobES), expIndet("E_UNSUPPORTED_ALG", tpID, []string{bob}))
	aliceMod := set(aliceC, "payload.signed_at", S("2026-12-08T11:11:11Z"))
	add("unsupported-alg-then-invalid", "adversarial",
		"RFC-0004 §8.1, §8.7: an E_UNSUPPORTED_ALG consent followed by a consent whose payload was modified after signing is INVALID E_SIGNATURE.",
		inv("NEG-009"), pretty(agreement.Bundle(tp, bobAlgX, aliceMod)), expInvalid("E_SIGNATURE"))
	add("unsupported-alg-then-duplicate", "adversarial",
		"RFC-0004 C5: a valid Ed25519 consent by Bob after his alg \"X\" consent is a duplicate (E_DUPLICATE_CONSENT).",
		inv(), pretty(agreement.Bundle(tp, aliceC, bobAlgX, bobC)), expInvalid("E_DUPLICATE_CONSENT"))

	add("consent-missing", "indeterminate",
		"RFC-0004 R2-R3: Bob has not consented; state PROPOSED, E_CONSENT_MISSING, missing_consents [Bob].",
		inv("NEG-002", "AN-003"), pretty(agreement.Bundle(tp, aliceC)), expIndet("E_CONSENT_MISSING", tpID, []string{bob}))
	add("zero-consents", "indeterminate",
		"RFC-0004 R2-R3: no consents; every participant is missing, in participants order.",
		inv("NEG-002"), pretty(agreement.Bundle(tp)), expIndet("E_CONSENT_MISSING", tpID, []string{alice, bob}))
	mvpID := agreement.VersionID(mvp)
	add("mvp-two-missing", "indeterminate",
		"RFC-0004 R2: Charlie and Alice consent (in that order); Agent A and Bob are missing, listed in participants order.",
		inv("NEG-002", "AN-004"), pretty(agreement.Bundle(mvp, g.consent(mvp, "charlie", "participant"), g.consent(mvp, "alice", "resource-owner"))),
		expIndet("E_CONSENT_MISSING", mvpID, []string{agentA, bob}))

	// ------------------------------------------------------------------
	// C1: consent schema
	// ------------------------------------------------------------------
	bobP := g.payload(tp, "bob", "counterparty")
	c1 := func(name, desc string, env canonical.Value) {
		add(name, "invalid", "RFC-0004 C1: "+desc+" (E_SCHEMA).", inv(), withBob(env), expInvalid("E_SCHEMA"))
	}
	c1p := func(name, desc string, p canonical.Value) { c1(name, desc, g.signAs(p, "bob")) }
	add("schema-consent-not-object", "invalid",
		"RFC-0004 C1: a consents element is the number 42, not an object (E_SCHEMA).",
		inv(), pretty(agreement.Bundle(tp, aliceC, canonical.Int(42))), expInvalid("E_SCHEMA"))
	c1p("schema-consent-unknown-member", "the payload has an unknown member", set(bobP, "comment", S("ok")))
	c1p("schema-consent-wrong-spec", `payload spec "warded/0.1" inside a warded/0.8 bundle`, set(bobP, "spec", S("warded/0.1")))
	c1p("schema-consent-wrong-type", `payload type "warded.agreement"`, set(bobP, "type", S("warded.agreement")))
	c1p("schema-consent-decision-reject", `decision "reject" (only "accept" exists in warded/0.8)`, set(bobP, "decision", S("reject")))
	c1p("schema-consent-null-member", "signed_at is null", set(bobP, "signed_at", canonical.Null()))
	c1p("schema-consent-timestamp-trailing-newline", `signed_at with a trailing "\n"`, set(bobP, "signed_at", S(g.actors["bob"].signedAt+"\n")))
	c1p("schema-consent-hashref-uppercase", "version_id with uppercase hex", set(bobP, "version_id", S("sha256:"+strings.ToUpper(tpID[7:]))))
	c1p("schema-consent-hashref-trailing-newline", `agreement_id with a trailing "\n"`, set(bobP, "agreement_id", S(tpID+"\n")))
	c1p("schema-consent-participant-55-chars", "payload participant is a did:key of 55 characters", set(bobP, "participant", S(bob[:55])))
	c1("schema-consent-missing-signature", "the envelope has no signature member", del(bobC, "signature"))
	c1("schema-signature-extra-member", "signature has a member kid", set(bobC, "signature.kid", S("1")))
	c1("schema-alg-trailing-newline", `signature.alg "Ed25519\n"`, set(bobC, "signature.alg", S("Ed25519\n")))
	c1("schema-alg-33-chars", "signature.alg of 33 characters (max 32)", set(bobC, "signature.alg", S(strings.Repeat("A", 33))))
	c1("schema-alg-empty", "signature.alg is empty", set(bobC, "signature.alg", S("")))
	c1("schema-signature-key-x25519", "signature.key uses the x25519-pub multicodec: a key of another type does not fit the envelope (ADR-0004)",
		set(bobC, "signature.key", S(xDID)))
	c1("schema-signature-key-57-chars", "signature.key is a did:key of 57 characters", set(bobC, "signature.key", S(bob+"z")))
	bobSig := sigValue(bobC)
	c1("sig-value-padding", "signature.value with '=' padding does not match ^[A-Za-z0-9_-]{1,128}$", set(bobC, "signature.value", S(bobSig+"==")))
	c1("sig-value-standard-base64", "signature.value uses '+' (standard base64 alphabet)", set(bobC, "signature.value", S("+"+bobSig[1:])))
	c1("sig-value-empty", "signature.value is empty", set(bobC, "signature.value", S("")))
	c1("sig-value-129-chars", "signature.value of 129 characters (max 128)", set(bobC, "signature.value", S(bobSig+strings.Repeat("A", 43))))

	// ------------------------------------------------------------------
	// C2-C6
	// ------------------------------------------------------------------
	add("consent-for-other-agreement", "adversarial",
		"RFC-0004 C2: Bob's valid consent to the MVP agreement is placed in the two-party bundle (E_WRONG_AGREEMENT).",
		inv("NEG-009", "AN-006"), withBob(g.consent(mvp, "bob", "counterparty")), expInvalid("E_WRONG_AGREEMENT"))
	tpTitle := set(tp, "title", S("Calendar coordinatioN"))
	add("consent-for-other-version", "adversarial",
		"RFC-0004 C2, §10: one byte of the title changed after both parties signed; their consents name the old version_id (E_WRONG_AGREEMENT).",
		inv("NEG-006", "NEG-009", "AN-006"), pretty(agreement.Bundle(tpTitle, aliceC, bobC)), expInvalid("E_WRONG_AGREEMENT"))
	replay := g.twoParty()
	replay.Nonce = nonce("two-party-replay")
	replayV := replay.Value()
	add("consent-replayed-from-other-agreement", "adversarial",
		"RFC-0004 §13 replay: Bob's valid consent from an agreement identical except for its nonce is replayed (E_WRONG_AGREEMENT).",
		inv("NEG-009"), pretty(agreement.Bundle(replayV, g.consent(replayV, "alice", "resource-owner"), bobC)), expInvalid("E_WRONG_AGREEMENT"))
	add("consent-version-id-mismatch", "adversarial",
		"RFC-0004 C2: Bob's signed payload has the right agreement_id but another version_id (E_WRONG_AGREEMENT).",
		inv("NEG-009"), withBob(g.signAs(set(bobP, "version_id", S(mvpID)), "bob")), expInvalid("E_WRONG_AGREEMENT"))
	add("consent-by-non-participant", "adversarial",
		"RFC-0004 C3: Mallory signs her own consent but is not a participant (E_NOT_PARTICIPANT); the extra element poisons an otherwise VALID bundle.",
		inv("NEG-002", "NEG-003"), pretty(agreement.Bundle(tp, aliceC, bobC, g.consent(tp, "mallory", "counterparty"))), expInvalid("E_NOT_PARTICIPANT"))
	add("role-mismatch", "adversarial",
		"RFC-0004 C4: Bob consents as resource-owner while his role is counterparty (E_ROLE_MISMATCH).",
		inv(), withBob(g.consent(tp, "bob", "resource-owner")), expInvalid("E_ROLE_MISMATCH"))
	unsigned := agreement.Envelope(bobP, agreement.AlgEd25519, bob, strings.Repeat("A", 86))
	add("duplicate-consent-unsigned-copy", "adversarial",
		"RFC-0004 C5, §13 bundle poisoning: an unsigned copy (all-zero signature) of Bob's consent after the valid one is E_DUPLICATE_CONSENT (C5 precedes C8).",
		inv(), pretty(agreement.Bundle(tp, aliceC, bobC, unsigned)), expInvalid("E_DUPLICATE_CONSENT"))
	add("duplicate-consent-exact-copy", "adversarial",
		"RFC-0004 C5: Bob's valid consent appears twice (E_DUPLICATE_CONSENT).",
		inv(), pretty(agreement.Bundle(tp, aliceC, bobC, bobC)), expInvalid("E_DUPLICATE_CONSENT"))
	add("signer-mismatch", "adversarial",
		"RFC-0004 C6: a payload naming Bob is signed by Mallory with signature.key = Mallory (E_SIGNER_MISMATCH).",
		inv("NEG-003"), withBob(g.signAs(bobP, "mallory")), expInvalid("E_SIGNER_MISMATCH"))
	mismatchX := agreement.Envelope(bobP, "X", mallory, bobSig)
	add("signer-mismatch-before-alg", "adversarial",
		`RFC-0004 C6 precedes C7: signature.key = Mallory with alg "X" is E_SIGNER_MISMATCH, not INDETERMINATE.`,
		inv("NEG-003"), withBob(mismatchX), expInvalid("E_SIGNER_MISMATCH"))

	// ------------------------------------------------------------------
	// C9: signatures that do not verify
	// ------------------------------------------------------------------
	forged := set(g.signAs(bobP, "mallory"), "signature.key", S(bob))
	add("forged-signature-by-mallory", "adversarial",
		"RFC-0004 C9: Mallory signs Bob's payload but labels the signature with Bob's key (E_SIGNATURE).",
		inv("NEG-003"), withBob(forged), expInvalid("E_SIGNATURE"))
	add("payload-modified-after-signing", "adversarial",
		"RFC-0004 C9, NEG-009: Bob's signed_at was changed after signing (E_SIGNATURE).",
		inv("NEG-009"), withBob(set(bobC, "payload.signed_at", S("2026-12-08T10:59:00Z"))), expInvalid("E_SIGNATURE"))
	sigOver := func(msg []byte) string {
		return identity.EncodeB64URL(ed25519.Sign(g.actors["bob"].sk, msg))
	}
	add("signature-over-noncanonical-payload", "adversarial",
		"RFC-0006 §6.2: Bob signed the tag and his payload in pretty-printed (non-canonical) form instead of C(payload) (E_SIGNATURE).",
		inv("NEG-009"), withBob(agreement.Envelope(bobP, agreement.AlgEd25519, bob, sigOver(agreement.SigningInputBytes(agreement.TagConsent, pretty(bobP))))), expInvalid("E_SIGNATURE"))
	add("signature-wrong-domain-tag", "adversarial",
		`RFC-0006 §6.2, ADR-0004: Bob signed C(payload) under tag "warded/v1/agreement-version" instead of "warded/v1/consent" (E_SIGNATURE).`,
		inv("NEG-009"), withBob(agreement.Envelope(bobP, agreement.AlgEd25519, bob, sigOver(agreement.SigningInput(agreement.TagAgreementVersion, bobP)))), expInvalid("E_SIGNATURE"))
	add("signature-without-domain-tag", "adversarial",
		"RFC-0006 §6.2: Bob signed C(payload) alone, without the tag and 0x00 separator (E_SIGNATURE).",
		inv("NEG-009"), withBob(agreement.Envelope(bobP, agreement.AlgEd25519, bob, sigOver(canonical.Encode(bobP)))), expInvalid("E_SIGNATURE"))

	// ------------------------------------------------------------------
	// Signature edge cases (RFC-0006 §6.4-§6.5)
	// ------------------------------------------------------------------
	rawSig, _ := identity.DecodeB64URL(bobSig)
	R, Sb := rawSig[:32], rawSig[32:]
	edge := func(name, desc string, sig []byte, code string) {
		env := set(bobC, "signature.value", S(identity.EncodeB64URL(sig)))
		add(name, "adversarial", desc, inv(), withBob(env), expInvalid(code))
	}
	cat := func(a, b []byte) []byte { return append(append([]byte{}, a...), b...) }
	edge("sig-s-equals-l", "RFC-0006 §6.4 step 2: S = L is not reduced (E_SIGNATURE_ENCODING).", cat(R, le32(edL)), "E_SIGNATURE_ENCODING")
	sPlusL := new(big.Int).Add(leInt(Sb), edL)
	edge("sig-s-plus-l", "RFC-0006 §6.4 step 2: S_valid + L (a malleated S that some libraries reduce) is E_SIGNATURE_ENCODING.", cat(R, le32(sPlusL)), "E_SIGNATURE_ENCODING")
	edge("sig-r-y-equals-p", "RFC-0006 §6.4 step 3: R encodes y = p (non-canonical), E_SIGNATURE_ENCODING.", cat(le32(edP), Sb), "E_SIGNATURE_ENCODING")
	pp1 := le32(new(big.Int).Add(edP, big.NewInt(1)))
	pp1[31] |= 0x80
	edge("sig-r-y-p-plus-1-sign-bit", "RFC-0006 §6.4 step 3: R encodes y = p + 1 with the sign bit set (non-canonical), E_SIGNATURE_ENCODING.", cat(pp1, Sb), "E_SIGNATURE_ENCODING")
	ymax := le32(new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(1)))
	edge("sig-r-y-2pow255-minus-1", "RFC-0006 §6.4 step 3: R encodes y = 2^255 - 1 (non-canonical), E_SIGNATURE_ENCODING.", cat(ymax, Sb), "E_SIGNATURE_ENCODING")
	for i, h := range identity.RejectedEncodings {
		edge(fmt.Sprintf("sig-r-rejected-encoding-%02d", i+1),
			fmt.Sprintf("RFC-0006 §6.4 step 4: R = %s (§6.5 entry %d) is E_SIGNATURE_ENCODING.", h, i+1),
			cat(mustHex(h), Sb), "E_SIGNATURE_ENCODING")
	}
	sv := func(name, desc, value, code string) {
		add(name, "adversarial", desc, inv(), withBob(set(bobC, "signature.value", S(value))), expInvalid(code))
	}
	sv("sig-value-85-chars", "RFC-0004 C8, RFC-0006 §4.1: an 85-character value matches the C1 pattern but its length modulo 4 is 1 (E_SIGNATURE_ENCODING).",
		bobSig[:85], "E_SIGNATURE_ENCODING")
	sv("sig-value-87-chars", "RFC-0004 C8, RFC-0006 §6.4 step 1: an 87-character value decodes to 65 bytes (E_SIGNATURE_ENCODING).",
		bobSig+"A", "E_SIGNATURE_ENCODING")
	sv("sig-value-nonzero-trailing-bits", "RFC-0004 C8, RFC-0006 §4.1: the last character carries non-zero unused bits, so re-encoding differs (E_SIGNATURE_ENCODING).",
		bobSig[:85]+bumpLastChar(bobSig[85:]), "E_SIGNATURE_ENCODING")
	sv("sig-value-4-chars", "RFC-0004 C8, RFC-0006 §6.4 step 1: \"AAAA\" decodes to 3 bytes, not 64 (E_SIGNATURE_ENCODING).",
		"AAAA", "E_SIGNATURE_ENCODING")

	// Participant key canonical but not a curve point.
	np := notOnCurveKey()
	npDID := identity.EncodeDIDKey(np)
	npAgr := set(tp, "participants.0.actor", S(npDID))
	npPayload := agreement.NewConsent(npAgr, npDID, "resource-owner", g.actors["alice"].signedAt).Value()
	npSig := ed25519.Sign(g.actors["alice"].sk, agreement.SigningInput(agreement.TagConsent, npPayload))
	add("key-not-on-curve", "adversarial",
		fmt.Sprintf("RFC-0002 §3, RFC-0006 §6.4 step 5: Alice's key is replaced by %x, canonical and not rejected (passes A3) but not a curve point; her consent (a well-encoded signature) fails verification (E_SIGNATURE).", np),
		inv(), pretty(agreement.Bundle(npAgr, g.consent(npAgr, "bob", "counterparty"),
			agreement.Envelope(npPayload, agreement.AlgEd25519, npDID, identity.EncodeB64URL(npSig)))), expInvalid("E_SIGNATURE"))

	// Mixed-order key A = [a]B + T8.
	mo := g.mixedOrder()
	add("mixed-order-key-k-multiple-of-8", "valid",
		fmt.Sprintf("RFC-0006 §6.4 step 5: the counterparty key is A = [a]B + T8 (mixed order); its signature has k mod 8 = %d, so [S]B - [k]A = R - [k]T8 = R and both cofactorless and cofactored verifiers accept.", mo.validKMod8),
		inv(), pretty(mo.validBundle), expValid(mo.id, "WITHIN_VALIDITY"))
	add("mixed-order-key-k-not-multiple-of-8", "adversarial",
		fmt.Sprintf("RFC-0006 §6.4 step 5: same mixed-order key, signature with k mod 8 = %d: cofactored verifiers accept, the cofactorless equation rejects (E_SIGNATURE).", mo.badKMod8),
		inv(), pretty(mo.badBundle), expInvalid("E_SIGNATURE"))

	// R' = R + T8.
	rt := g.rPlusT8(bobP)
	add("sig-r-plus-t8", "adversarial",
		fmt.Sprintf("RFC-0006 §6.4 step 5: Bob's signature uses R' = [r]B + T8 and S = r + k'a with k' = H(R'||A||M), k' mod 8 = %d: cofactored verifiers accept, the cofactorless equation gives [r]B != R' (E_SIGNATURE).", rt.kMod8),
		inv(), withBob(agreement.Envelope(bobP, agreement.AlgEd25519, bob, identity.EncodeB64URL(rt.discriminating))), expInvalid("E_SIGNATURE"))
	add("sig-r-plus-t8-s-unchanged", "adversarial",
		"RFC-0006 §6.4 step 5: Bob's valid signature with R replaced by R + T8 and S unchanged (E_SIGNATURE).",
		inv(), withBob(agreement.Envelope(bobP, agreement.AlgEd25519, bob, identity.EncodeB64URL(rt.literal))), expInvalid("E_SIGNATURE"))

	m2, m2v05, m2v06, m2v07 := g.m2Vectors()
	m4, m4v05, m4v06 := g.m4Vectors()
	vs = append(vs, m2...)
	vs = append(vs, m4...)
	// Added by warded/0.6, after every earlier vector so that their
	// numbering is unchanged: the warded/0.5 variants of the version-shift
	// rules (RFC-0004 §14.3), then the M2b vectors.
	vs = append(vs, m2v05...)
	vs = append(vs, m4v05...)
	vs = append(vs, g.kelVectors()...)
	// Added by warded/0.7, after every earlier vector: the warded/0.6
	// variants of the version-shift rules (RFC-0004 §14.2), then the M5
	// vectors on kinds in agreement bundles.
	vs = append(vs, m2v06...)
	vs = append(vs, m4v06...)
	vs = append(vs, g.m5AgreementVectors()...)
	// Added by warded/0.8, after every earlier vector: the warded/0.7
	// variants of the version-shift rules (RFC-0004 §14.1), then the
	// continuity vectors (RFC-0004 §4.1).
	vs = append(vs, m2v07...)
	vs = append(vs, g.continuityAgreementVectors()...)
	// warded/0.8 witness checkpoint vectors (RFC-0002 §5.10–§7.6,
	// RFC-0004 C9b, RFC-0003 C15.2), then the key_freshness of every
	// expectation that leaves it to the default.
	vs = append(vs, g.witnessAgreementVectors()...)
	// warded/0.8 supplied key history and key snapshot vectors (RFC-0002
	// §5.12, §6.6, RFC-0004 §8.1), then the key_snapshots of every
	// expectation that leaves it to the default.
	vs = append(vs, g.historyAgreementVectors()...)
	vs = append(vs, g.crossAgreementVectors()...)
	vs = append(vs, g.reviewAgreementVectors()...)
	for i := range vs {
		if !vs[i].usageError {
			defaultFreshness(&vs[i].exp, vs[i].history.with(vs[i].bundle), "agreement "+vs[i].name)
			defaultSnapshots(&vs[i].exp.KeySnapshots, vs[i].exp.Identities, vs[i].history, "agreement "+vs[i].name)
		}
	}
	return vs
}

// sigValue returns signature.value of an envelope.
func sigValue(env canonical.Value) string {
	s, _ := env.Get("signature")
	v, _ := s.Get("value")
	return v.Str
}

// bumpLastChar returns the next b64url character, which differs from c
// only in its unused low bits when c's low bits are zero.
func bumpLastChar(c string) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(alpha, c[0])
	if i%16 != 0 {
		panic("vectorgen: last character already has non-zero unused bits")
	}
	return string(alpha[i+1])
}

func mustLen(s string, n int) {
	if len(s) != n {
		panic(fmt.Sprintf("vectorgen: %q has length %d, want %d", s, len(s), n))
	}
}

// leadingOneDID builds a 56-character did:key whose base58 part starts
// with '1': it decodes to 34 bytes beginning with 0x00.
func (g *gen) leadingOneDID() string {
	pub := g.actors["alice"].sk.Public().(ed25519.PublicKey)
	raw := append([]byte{0x00, 0xED, 0x01}, pub[:31]...)
	d := didFromBytes(raw)
	mustLen(d, 56)
	if !strings.HasPrefix(d, "did:key:z1") {
		panic("vectorgen: leading-one did")
	}
	return d
}

// notOnCurveKey returns the smallest canonical y >= 2 (sign bit clear)
// for which no x exists on the curve.
func notOnCurveKey() []byte {
	for y := int64(2); ; y++ {
		yb := big.NewInt(y)
		if !hasX(yb) {
			k := le32(yb)
			if identity.IsRejectedEncoding(k) || !identity.IsCanonicalY(k) {
				continue
			}
			if _, ok := decodePoint(k); ok {
				panic("vectorgen: not-on-curve key decodes")
			}
			return k
		}
	}
}

type mixedOrderVectors struct {
	id                   string
	validBundle          canonical.Value
	badBundle            canonical.Value
	validKMod8, badKMod8 int64
}

// mixedOrder builds the two bundles of the mixed-order key A = [a]B + T8:
// Alice (resource-owner) and the mixed-order key (counterparty).
func (g *gen) mixedOrder() mixedOrderVectors {
	seed := g.actors["mixed-order"].seed
	a := secretScalar(seed)
	aB := scalarMult(a, edB)
	pub := g.actors["mixed-order"].sk.Public().(ed25519.PublicKey)
	if !bytes.Equal(aB.encode(), pub) {
		panic("vectorgen: point arithmetic disagrees with crypto/ed25519")
	}
	A := add(aB, edT8)
	aEnc := A.encode()
	if identity.IsRejectedEncoding(aEnc) || !identity.IsCanonicalY(aEnc) {
		panic("vectorgen: mixed-order key encoding")
	}
	moDID := identity.EncodeDIDKey(aEnc)
	agr := agreement.Agreement{
		Version: 1, Nonce: nonce("mixed-order"), CreatedAt: createdAt, Title: "Mixed-order key",
		Participants: []agreement.Participant{{Actor: g.did("alice"), Role: "resource-owner"}, {Actor: moDID, Role: "counterparty"}},
		Commitments:  []agreement.Commitment{{ID: "c1", By: g.did("alice"), Text: "Alice shares her calendar."}},
		ConsentRule:  agreement.RuleUnanimous,
		Validity:     &agreement.Validity{NotBefore: notBefore, NotAfter: notAfter},
	}
	av := agr.Value()
	aliceC := g.consent(av, "alice", "resource-owner")

	// sign grinds signed_at (10:MM:SS) until k mod 8 satisfies want.
	sign := func(want func(int64) bool) (canonical.Value, int64) {
		for m := 10; m < 60; m++ {
			for s := 0; s < 60; s++ {
				signedAt := fmt.Sprintf("2026-12-08T10:%02d:%02dZ", m, s)
				p := agreement.NewConsent(av, moDID, "counterparty", signedAt).Value()
				msg := agreement.SigningInput(agreement.TagConsent, p)
				r := scalarFromLabel("mixed-order r " + signedAt)
				R := scalarMult(r, edB)
				k := challenge(R.encode(), aEnc, msg)
				km8 := new(big.Int).Mod(k, big.NewInt(8)).Int64()
				if !want(km8) {
					continue
				}
				S := new(big.Int).Mod(new(big.Int).Add(r, new(big.Int).Mul(k, a)), edL)
				sig := append(R.encode(), le32(S)...)
				ok := ed25519.Verify(ed25519.PublicKey(aEnc), msg, sig)
				if ok != (km8 == 0) {
					panic("vectorgen: mixed-order signature does not behave as designed")
				}
				if !cofactoredAccepts(A, R, S, k) {
					panic("vectorgen: cofactored equation rejects mixed-order signature")
				}
				return agreement.Envelope(p, agreement.AlgEd25519, moDID, identity.EncodeB64URL(sig)), km8
			}
		}
		panic("vectorgen: grinding failed")
	}
	good, gk := sign(func(k int64) bool { return k == 0 })
	bad, bk := sign(func(k int64) bool { return k != 0 })
	return mixedOrderVectors{
		id:          agreement.VersionID(av),
		validBundle: agreement.Bundle(av, aliceC, good),
		badBundle:   agreement.Bundle(av, aliceC, bad),
		validKMod8:  gk,
		badKMod8:    bk,
	}
}

type rPlusT8Sigs struct {
	discriminating []byte // R' = [r]B + T8, S = r + H(R'||A||M) a
	literal        []byte // a valid signature with R replaced by R + T8
	kMod8          int64
}

// rPlusT8 builds the R + T8 signatures over Bob's payload p.
func (g *gen) rPlusT8(p canonical.Value) rPlusT8Sigs {
	bobA := g.actors["bob"]
	a := secretScalar(bobA.seed)
	pub := bobA.sk.Public().(ed25519.PublicKey)
	A, ok := decodePoint(pub)
	if !ok || !bytes.Equal(scalarMult(a, edB).encode(), pub) {
		panic("vectorgen: bob key")
	}
	msg := agreement.SigningInput(agreement.TagConsent, p)
	var out rPlusT8Sigs
	for i := 0; ; i++ {
		r := scalarFromLabel(fmt.Sprintf("r-plus-t8 %d", i))
		R1 := add(scalarMult(r, edB), edT8)
		k := challenge(R1.encode(), pub, msg)
		km8 := new(big.Int).Mod(k, big.NewInt(8)).Int64()
		if km8 == 0 {
			continue
		}
		S := new(big.Int).Mod(new(big.Int).Add(r, new(big.Int).Mul(k, a)), edL)
		sig := append(R1.encode(), le32(S)...)
		if ed25519.Verify(pub, msg, sig) || !cofactoredAccepts(A, R1, S, k) {
			panic("vectorgen: R + T8 signature does not discriminate")
		}
		out.discriminating, out.kMod8 = sig, km8
		break
	}
	valid := ed25519.Sign(bobA.sk, msg)
	R, ok := decodePoint(valid[:32])
	if !ok {
		panic("vectorgen: R")
	}
	lit := append(add(R, edT8).encode(), valid[32:]...)
	if ed25519.Verify(pub, msg, lit) {
		panic("vectorgen: literal R + T8 verifies")
	}
	out.literal = lit
	return out
}
