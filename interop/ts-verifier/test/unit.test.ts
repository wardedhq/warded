// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Unit tests derived from the examples and rules of RFC-0006, RFC-0002 and
// RFC-0004 (M1 behaviour, under warded/0.8). They do not depend on
// testvectors/. Delegation and revocation tests are in m2.test.ts;
// amendments, dependencies and resolutions (M4) in m4.test.ts.

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { canonicalize, parse, serialize, utf8Encode } from "../src/canonical.ts";
import {
  b64urlDecode,
  b64urlEncode,
  base58Encode,
  checkSignatureEncoding,
  didKeyFromPublicKey,
  isHashref,
  isTimestamp,
  isValidKey,
  parseDidKey,
} from "../src/identity.ts";
import { SPEC, resultToJson, UsageError, verifyBundle } from "../src/verify.ts";
import type { Result } from "../src/verify.ts";
import { ascii, bytesOf, hex, makeAgreement, makeBundle, makeConsent, testKey } from "./helpers.ts";

function err(input: string | Uint8Array): string | null {
  const r = parse(typeof input === "string" ? ascii(input) : input);
  return r.ok ? null : r.error;
}

function canon(input: string | Uint8Array): string {
  const r = canonicalize(typeof input === "string" ? utf8Encode(input) : input);
  if (!r.ok) throw new Error("unexpected " + r.error);
  return new TextDecoderLite().decode(r.bytes);
}

// Minimal UTF-8 decoder for test assertions (inputs are known-valid).
class TextDecoderLite {
  decode(b: Uint8Array): string {
    let s = "";
    for (let i = 0; i < b.length; ) {
      const c = b[i]!;
      let cp: number;
      let len: number;
      if (c < 0x80) [cp, len] = [c, 1];
      else if (c < 0xe0) [cp, len] = [c & 0x1f, 2];
      else if (c < 0xf0) [cp, len] = [c & 0x0f, 3];
      else [cp, len] = [c & 0x07, 4];
      for (let k = 1; k < len; k++) cp = (cp << 6) | (b[i + k]! & 0x3f);
      s += String.fromCodePoint(cp);
      i += len;
    }
    return s;
  }
}

// ---------------------------------------------------------------------------
describe("RFC-0006 §2.2 numbers", () => {
  const cases: [string, string | null][] = [
    ["[1.0]", "E_NUMBER"],
    ["[1e3]", "E_NUMBER"],
    ["[1e007]", "E_NUMBER"],
    ["[1E+05]", "E_NUMBER"],
    ["[0e0]", "E_NUMBER"],
    ["[-0]", "E_NUMBER"],
    ["[9007199254740992]", "E_NUMBER"],
    ["[-9007199254740992]", "E_NUMBER"],
    ["[100000000000000000000]", "E_NUMBER"],
    ["[-01]", "E_NUMBER"],
    ["[-00]", "E_NUMBER"],
    ["[1.5.3]", "E_NUMBER"],
    ["[1.0-]", "E_NUMBER"],
    ["[1e5e5]", "E_NUMBER"],
    ["[01]", "E_JSON"],
    ["[00]", "E_JSON"],
    ["[0-1]", "E_JSON"],
    ["[1.]", "E_JSON"],
    ["[1.0e]", "E_JSON"],
    ["[1e+]", "E_JSON"],
    ["[-]", "E_JSON"],
    ["[.5]", "E_JSON"],
    ["[+1]", "E_JSON"],
    ["[-a]", "E_JSON"],
    ["[9007199254740991]", null],
    ["[-9007199254740991]", null],
    ["[0]", null],
    ["-", "E_JSON"],
    ["1", null],
    ["-1", null],
    ["1.", "E_JSON"],
  ];
  for (const [input, expected] of cases) {
    test(`${input} -> ${expected ?? "valid"}`, () => assert.equal(err(input), expected));
  }
  test("safe-integer bounds are emitted unchanged", () => {
    assert.equal(canon("[9007199254740991, -9007199254740991, 0, -1]"), "[9007199254740991,-9007199254740991,0,-1]");
  });
});

describe("RFC-0006 §2.1 detection points", () => {
  const cases: [string, string][] = [
    ['{"a":1 "a":2}', "E_JSON"],
    [String.raw`["x" "\uD800"]`, "E_JSON"],
    ["[1 1.0]", "E_JSON"],
    ["{1.0:2}", "E_JSON"],
    [String.raw`{} "\uDFFF"`, "E_JSON"],
    ["[1.0x]", "E_NUMBER"],
    ["[1.0", "E_NUMBER"],
    ['{"a":1,"a"', "E_DUPLICATE_KEY"],
    // own additions
    [String.raw`{"\uD800":1,"\uD800":2}`, "E_STRING"],
    [String.raw`["\uD800`, "E_JSON"],
    [String.raw`["\uD800\x"]`, "E_JSON"],
    [String.raw`["\uD800"`, "E_STRING"],
    ['{"a":1,"a":2}', "E_DUPLICATE_KEY"],
    ['{"a":1,"a" 2}', "E_DUPLICATE_KEY"],
    ["[1,]", "E_JSON"],
    ['{"a":1,}', "E_JSON"],
    ["", "E_JSON"],
    ["   ", "E_JSON"],
    ["[tru", "E_JSON"],
    ["[trux]", "E_JSON"],
    ["[null] x", "E_JSON"],
  ];
  for (const [input, expected] of cases) {
    test(`${input} -> ${expected}`, () => assert.equal(err(input), expected));
  }
  test("offsets", () => {
    const r1 = parse(ascii("[1.0x]"));
    assert.ok(!r1.ok);
    assert.equal(r1.offset, 3);
    const r2 = parse(ascii('{"a":1,"a"'));
    assert.ok(!r2.ok);
    assert.equal(r2.offset, 9);
    const r3 = parse(ascii("[1.0"));
    assert.ok(!r3.ok);
    assert.equal(r3.offset, 3);
    const r4 = parse(ascii("[1."));
    assert.ok(!r4.ok);
    assert.equal(r4.offset, 3);
  });
  test("depth: E_DEPTH at opening of depth 33 wins over later errors", () => {
    assert.equal(err("[".repeat(33) + "1.0"), "E_DEPTH");
    assert.equal(err("[".repeat(32) + "1.0"), "E_NUMBER");
  });
});

describe("RFC-0006 §2.1 size and UTF-8", () => {
  test("E_SIZE at 1,048,577 bytes, accepted at 1,048,576", () => {
    const ok = ascii('"' + "a".repeat(1048574) + '"');
    assert.equal(ok.length, 1048576);
    assert.equal(err(ok), null);
    const big = ascii('"' + "a".repeat(1048575) + '"');
    assert.equal(err(big), "E_SIZE");
    // size wins over everything else
    assert.equal(err(new Uint8Array(1048577).fill(0xff)), "E_SIZE");
  });
  const bad: [string, number[]][] = [
    ["overlong", [0x22, 0xc0, 0x80, 0x22]],
    ["overlong 3-byte", [0x22, 0xe0, 0x80, 0xaf, 0x22]],
    ["encoded surrogate", [0x22, 0xed, 0xa0, 0x80, 0x22]],
    ["truncated", [0x22, 0xe2, 0x82, 0x22]],
    ["truncated at end", [0x22, 0xe2, 0x82]],
    ["above U+10FFFF", [0x22, 0xf4, 0x90, 0x80, 0x80, 0x22]],
    ["F5 lead", [0x22, 0xf5, 0x80, 0x80, 0x80, 0x22]],
    ["lone continuation", [0x22, 0x80, 0x22]],
  ];
  for (const [name, bytes] of bad) {
    test(`E_UTF8: ${name}`, () => assert.equal(err(Uint8Array.from(bytes)), "E_UTF8"));
  }
  test("UTF-8 check covers the whole input before parsing", () => {
    assert.equal(err(Uint8Array.from([0x5b, 0x2c, 0xc0, 0x80])), "E_UTF8");
  });
  test("BOM is not stripped: E_JSON", () => {
    assert.equal(err(Uint8Array.from([0xef, 0xbb, 0xbf, 0x7b, 0x7d])), "E_JSON");
  });
  test("U+FEFF inside a string is fine", () => {
    assert.equal(err(Uint8Array.from([0x22, 0xef, 0xbb, 0xbf, 0x22])), null);
  });
  test("max code point U+10FFFF raw is a noncharacter → E_STRING", () => {
    assert.equal(err(Uint8Array.from([0x22, 0xf4, 0x8f, 0xbf, 0xbf, 0x22])), "E_STRING");
  });
});

describe("RFC-0006 §2.1/§2.3 strings", () => {
  const cases: [string | Uint8Array, string | null][] = [
    [String.raw`["\uD800"]`, "E_STRING"],
    [String.raw`["\uDC00"]`, "E_STRING"],
    [String.raw`["\uDC00\uD800"]`, "E_STRING"],
    [String.raw`["\uD83D\uDE00"]`, null],
    [String.raw`["\uD83Dx"]`, "E_STRING"],
    [String.raw`["\uFFFE"]`, "E_STRING"],
    [String.raw`["\uFFFF"]`, "E_STRING"],
    [String.raw`["\uFDD0"]`, "E_STRING"],
    [String.raw`["\uFDEF"]`, "E_STRING"],
    [String.raw`["\uFDCF"]`, null],
    [String.raw`["\uFDF0"]`, null],
    [String.raw`["\uD83F\uDFFF"]`, "E_STRING"], // U+1FFFF
    [Uint8Array.from([0x5b, 0x22, 0xef, 0xbf, 0xbe, 0x22, 0x5d]), "E_STRING"], // raw U+FFFE
    [Uint8Array.from([0x5b, 0x22, 0xef, 0xb7, 0x90, 0x22, 0x5d]), "E_STRING"], // raw U+FDD0
    [Uint8Array.from([0x5b, 0x22, 0xf0, 0x9f, 0xbf, 0xbf, 0x22, 0x5d]), "E_STRING"], // raw U+1FFFF
    [String.raw`{"\uFFFE":1}`, "E_STRING"],
    ['["a\tb"]', "E_JSON"], // raw control character
    [Uint8Array.from([0x22, 0x00, 0x22]), "E_JSON"],
    [String.raw`["\x"]`, "E_JSON"],
    [String.raw`["\u12G4"]`, "E_JSON"],
    [String.raw`["\U0041"]`, "E_JSON"],
    ["[\"\x7f\"]", null],
  ];
  for (const [input, expected] of cases) {
    test(`${typeof input === "string" ? input : "bytes"} -> ${expected ?? "valid"}`, () =>
      assert.equal(err(input), expected));
  }
  test("duplicate revealed only after escape decoding", () => {
    assert.equal(err(String.raw`{"a":1,"\u0061":2}`), "E_DUPLICATE_KEY");
    assert.equal(err(String.raw`{"\u00e9":1,"é":2}`), "E_DUPLICATE_KEY");
  });
  test("duplicates are per object", () => {
    assert.equal(err('{"a":{"a":1},"b":{"a":2}}'), null);
  });
  test("__proto__ is an ordinary member name", () => {
    assert.equal(canon('{"__proto__":1,"a":2}'), '{"__proto__":1,"a":2}');
    assert.equal(err('{"__proto__":1,"__proto__":2}'), "E_DUPLICATE_KEY");
  });
});

describe("RFC-0006 §3 canonical serialization", () => {
  test("escape forms", () => {
    assert.equal(
      canon(String.raw`["\b\t\n\f\r\u0000\u0001\u001f\u000B\"\\"]`),
      String.raw`["\b\t\n\f\r\u0000\u0001\u001f\u000b\"\\"]`,
    );
  });
  test("U+007F, U+2028, U+2029 and / left raw; escaped input re-emitted raw", () => {
    assert.equal(canon(String.raw`["\u007f\u2028\u2029\/","\u00e9"]`), "[\"\x7f\u2028\u2029/\",\"é\"]");
  });
  test("no normalization: U+00E9 vs U+0065 U+0301 are distinct keys", () => {
    assert.equal(canon(String.raw`{"\u0065\u0301":2,"\u00e9":1}`), "{\"e\u0301\":2,\"é\":1}");
  });
  test("key order by UTF-16 code units: supplementary < U+E000..U+FFFF", () => {
    // U+1F600 is D83D DE00 in UTF-16; U+E000 sorts after it by code units
    // although it is smaller by code point.
    assert.equal(canon(String.raw`{"\ue000":1,"\ud83d\ude00":2}`), "{\"\u{1F600}\":2,\"\uE000\":1}");
  });
  test("prefix sorts first; nested objects and arrays", () => {
    assert.equal(
      canon('{ "ab": [ {"b":1, "a":[true,false,null]} ], "a" : {} , "":"x"}'),
      '{"":"x","a":{},"ab":[{"a":[true,false,null],"b":1}]}',
    );
  });
  test("whitespace stripped; idempotence", () => {
    const once = canon(' \t\r\n{ "z" : 1 ,\n "y":[ 1 , 2 ] } \n');
    assert.equal(once, '{"y":[1,2],"z":1}');
    assert.equal(canon(once), once);
  });
  test("depth 32 accepted, 33 rejected", () => {
    assert.equal(err("[".repeat(32) + "]".repeat(32)), null);
    assert.equal(err("[".repeat(33) + "]".repeat(33)), "E_DEPTH");
    assert.equal(err('{"a":'.repeat(32) + "1" + "}".repeat(32)), null);
    assert.equal(err('{"a":'.repeat(33) + "1" + "}".repeat(33)), "E_DEPTH");
  });
  test("serialize output is UTF-8", () => {
    assert.deepEqual([...serialize("é")], [0x22, 0xc3, 0xa9, 0x22]);
  });
});

// ---------------------------------------------------------------------------
describe("RFC-0006 §4 encodings", () => {
  test("b64url strictness", () => {
    assert.deepEqual(b64urlDecode(""), new Uint8Array(0));
    assert.deepEqual(b64urlDecode("AA"), Uint8Array.from([0]));
    assert.equal(b64urlDecode("A"), null); // length mod 4 = 1
    assert.equal(b64urlDecode("AAAAA"), null);
    assert.equal(b64urlDecode("AB"), null); // non-zero unused bits
    assert.equal(b64urlDecode("AAB"), null);
    assert.equal(b64urlDecode("AA=="), null); // padding
    assert.equal(b64urlDecode("A+A/"), null); // standard alphabet
    assert.equal(b64urlDecode("AA\n"), null);
    assert.deepEqual(b64urlDecode("_-8"), Uint8Array.from([0xff, 0xef]));
    const nonce = b64urlDecode("3q2-7wAAAAAAAAAAAAAAAA");
    assert.ok(nonce !== null && nonce.length === 16);
    for (let n = 0; n < 70; n++) {
      const b = new Uint8Array(n).map((_, i) => (i * 37 + 11) & 0xff);
      assert.deepEqual(b64urlDecode(b64urlEncode(b)), b);
    }
  });
  test("hashref", () => {
    assert.ok(isHashref("sha256:" + "0".repeat(64)));
    assert.ok(!isHashref("sha256:" + "A".repeat(64)));
    assert.ok(!isHashref("sha256:" + "0".repeat(63)));
    assert.ok(!isHashref("sha256:" + "0".repeat(64) + "\n"));
  });
  test("timestamps", () => {
    const ok = ["2026-12-08T10:00:00Z", "2024-02-29T00:00:00Z", "2000-02-29T23:59:59Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z"];
    const bad = [
      "2026-02-29T00:00:00Z",
      "1900-02-29T00:00:00Z",
      "2026-12-08T24:00:00Z",
      "2026-12-08T23:60:00Z",
      "2026-12-08T23:59:60Z",
      "2026-12-08T10:00:00+01:00",
      "2026-12-08T10:00:00.5Z",
      "2026-12-08T10:00:00z",
      "2026-12-08 10:00:00Z",
      "2026-12-08T10:00:00Z\n",
      "0000-01-01T00:00:00Z",
      "2026-13-01T00:00:00Z",
      "2026-00-01T00:00:00Z",
      "2026-04-31T00:00:00Z",
      "2026-01-00T00:00:00Z",
      "２026-01-01T00:00:00Z",
    ];
    for (const t of ok) assert.ok(isTimestamp(t), t);
    for (const t of bad) assert.ok(!isTimestamp(t), t);
  });
});

describe("RFC-0002 did:key", () => {
  const alice = testKey("alice");
  test("generated identifiers are 56 chars and start with did:key:z6Mk", () => {
    assert.equal(alice.did.length, 56);
    assert.ok(alice.did.startsWith("did:key:z6Mk"));
    assert.deepEqual(parseDidKey(alice.did), alice.publicKey);
    assert.ok(isValidKey(alice.publicKey));
  });
  test("length rule: 55, 57, 100000 characters", () => {
    assert.equal(parseDidKey(alice.did.slice(0, 55)), null);
    assert.equal(parseDidKey(alice.did + "1"), null);
    assert.equal(parseDidKey(alice.did + "z".repeat(100000 - 56)), null);
    assert.equal(parseDidKey(alice.did + "\n"), null);
  });
  test("alphabet: 0 O I l rejected", () => {
    for (const c of ["0", "O", "I", "l"]) assert.equal(parseDidKey(alice.did.slice(0, 55) + c), null);
  });
  test("non-Ed25519 multicodec rejected", () => {
    const raw = new Uint8Array(34);
    raw[0] = 0xec;
    raw[1] = 0x01;
    raw.set(alice.publicKey, 2);
    const s = "did:key:z" + base58Encode(raw);
    assert.equal(s.length, 56);
    assert.equal(parseDidKey(s), null);
  });
  test("values decoding to more than 34 bytes rejected", () => {
    assert.equal(parseDidKey("did:key:z" + "z".repeat(47)), null);
  });
  test("leading '1' rejected (prefix byte 0x00)", () => {
    assert.equal(parseDidKey("did:key:z1" + alice.did.slice(10)), null);
  });
  test("rejected encodings and non-canonical keys fail rules 5–6", () => {
    const rejected = [
      "0100000000000000000000000000000000000000000000000000000000000000",
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "0000000000000000000000000000000000000000000000000000000000000000",
      "0000000000000000000000000000000000000000000000000000000000000080",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
      "0100000000000000000000000000000000000000000000000000000000000080",
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ];
    for (const h of rejected) {
      const a = hex(h);
      assert.ok(!isValidKey(a), h);
      assert.notEqual(parseDidKey(didKeyFromPublicKey(a)), null); // syntax is fine
    }
    // y = p (non-canonical), y = 2^255 - 1, y = p with sign bit
    assert.ok(!isValidKey(hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")));
    assert.ok(!isValidKey(hex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")));
    assert.ok(!isValidKey(hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")));
    // p - 1 is canonical
    assert.ok(isValidKey(hex("ebffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")));
  });
});

describe("RFC-0006 §6.4 signature encoding", () => {
  const good = new Uint8Array(64);
  good[0] = 0x58; // arbitrary canonical R
  const enc = (b: Uint8Array) => b64urlEncode(b);
  test("a canonical value passes steps 1–4", () => {
    assert.equal(enc(good).length, 86);
    assert.notEqual(checkSignatureEncoding(enc(good)), null);
  });
  test("S = L and S = L + 1 rejected, S = L - 1 accepted", () => {
    const L = hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    const s = new Uint8Array(good);
    s.set(L, 32);
    assert.equal(checkSignatureEncoding(enc(s)), null);
    s[32] = 0xee;
    assert.equal(checkSignatureEncoding(enc(s)), null);
    s[32] = 0xec;
    assert.notEqual(checkSignatureEncoding(enc(s)), null);
    s.set(new Uint8Array(32).fill(0xff), 32);
    assert.equal(checkSignatureEncoding(enc(s)), null);
  });
  test("R with y >= p rejected", () => {
    for (const r of [
      "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ]) {
      const s = new Uint8Array(good);
      s.set(hex(r), 0);
      assert.equal(checkSignatureEncoding(enc(s)), null, r);
    }
  });
  test("R in the rejected list rejected", () => {
    const s = new Uint8Array(good);
    s.set(hex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"), 0);
    assert.equal(checkSignatureEncoding(enc(s)), null);
  });
  test("85 and 87 characters, non-zero trailing bits", () => {
    const v = enc(good);
    assert.equal(checkSignatureEncoding(v.slice(0, 85)), null);
    assert.equal(checkSignatureEncoding(v + "A"), null);
    assert.equal(checkSignatureEncoding(v.slice(0, 85) + "B"), null);
  });
});

// ---------------------------------------------------------------------------
describe("RFC-0004 §8 verification", () => {
  const AT = "2026-12-08T12:00:00Z";
  const alice = testKey("alice");
  const bob = testKey("bob");
  const agent = testKey("agent-a");
  const charlie = testKey("charlie");
  const mallory = testKey("mallory");
  const parts = [
    { key: alice, role: "resource-owner" },
    { key: bob, role: "counterparty" },
  ];
  const ag = makeAgreement(parts);
  const cA = makeConsent(ag, alice, "resource-owner");
  const cB = makeConsent(ag, bob, "counterparty");

  function run(bundle: Parameters<typeof bytesOf>[0], at = AT): Result {
    return verifyBundle(bytesOf(bundle), at);
  }
  function expectError(r: Result, verdict: string, error: string | null): void {
    assert.equal(r.verdict, verdict, resultToJson(r));
    assert.equal(r.error, error, resultToJson(r));
  }

  test("VALID two-party bundle; result shape", () => {
    const r = run(makeBundle(ag, [cA, cB]));
    expectError(r, "VALID", null);
    assert.equal(r.state, "ACCEPTED");
    assert.deepEqual(r.missing_consents, []);
    assert.equal(r.window, "WITHIN_VALIDITY");
    assert.equal(r.key_revocation, "unsupported");
    assert.equal(r.delegation_revocation, "none");
    assert.deepEqual(r.authority, []);
    assert.match(r.agreement_id!, /^sha256:[0-9a-f]{64}$/);
    assert.equal(r.agreement_id, r.version_id);
    assert.equal(
      resultToJson(r).slice(0, 40),
      '{"verdict":"VALID","error":null,"agreeme',
    );
  });

  test("consents in any order; non-canonical bundle formatting is irrelevant", () => {
    const b = makeBundle(ag, [cB, cA]);
    expectError(run(b), "VALID", null);
    const pretty = ascii(' {\n "consents": ' + new TextDecoderLite().decode(bytesOf(b.consents!)) + ', "type":"warded.bundle","spec":"' + SPEC + '","agreement":' + new TextDecoderLite().decode(bytesOf(ag)) + "}\n");
    expectError(verifyBundle(pretty, AT), "VALID", null);
  });

  test("4-actor cast with commitments, intent, validity, origin", () => {
    const four = makeAgreement(
      [
        { key: alice, role: "resource-owner" },
        { key: agent, role: "agent" },
        { key: bob, role: "counterparty" },
        { key: charlie, role: "observer" },
      ],
      {
        intent: "Agent A schedules meetings between Alice and Bob.",
        commitments: [{ id: "c1", by: bob.did, text: "Bob answers within 2 business days." }],
        validity: { not_before: "2026-12-08T00:00:00Z", not_after: "2027-12-08T00:00:00Z" },
        origin: ["sha256:" + "ab".repeat(32)],
      },
    );
    const cs = [
      makeConsent(four, charlie, "observer"),
      makeConsent(four, alice, "resource-owner"),
      makeConsent(four, agent, "agent"),
      makeConsent(four, bob, "counterparty"),
    ];
    const b = makeBundle(four, cs);
    expectError(run(b), "VALID", null);
    assert.equal(run(b, "2026-12-07T23:59:59Z").window, "BEFORE_VALIDITY");
    assert.equal(run(b, "2026-12-08T00:00:00Z").window, "WITHIN_VALIDITY");
    assert.equal(run(b, "2027-12-08T00:00:00Z").window, "AFTER_VALIDITY");
    const r = run(makeBundle(four, cs.slice(1, 3)));
    expectError(r, "INDETERMINATE", "E_CONSENT_MISSING");
    assert.deepEqual(r.missing_consents, [bob.did, charlie.did]);
    assert.equal(r.state, "PROPOSED");
    assert.equal(r.window, null);
    assert.notEqual(r.agreement_id, null);
  });

  test("usage error on invalid `at`", () => {
    assert.throws(() => verifyBundle(bytesOf(makeBundle(ag, [cA, cB])), "2026-02-29T00:00:00Z"));
    try {
      verifyBundle(ascii("garbage"), "nope");
      assert.fail("expected throw");
    } catch (e) {
      assert.ok(e instanceof UsageError);
    }
  });

  test("P1 errors are INVALID with null fields", () => {
    const r = verifyBundle(ascii("{"), AT);
    assert.deepEqual(JSON.parse(resultToJson(r)), {
      verdict: "INVALID",
      error: "E_JSON",
      agreement_id: null,
      version_id: null,
      lineage: null,
      depends_on: null,
      state: null,
      missing_consents: null,
      window: null,
      key_revocation: "unsupported",
      identities: null,
      key_basis: null,
      key_freshness: null,
      key_snapshots: null,
      delegation_revocation: null,
      authority: null,
      dependency_check: "unsupported",
      supersession: "unchecked",
    });
  });

  test("indeterminate: missing, zero consents, spec, version, rule, alg", () => {
    let r = run(makeBundle(ag, [cA]));
    expectError(r, "INDETERMINATE", "E_CONSENT_MISSING");
    assert.deepEqual(r.missing_consents, [bob.did]);
    r = run(makeBundle(ag, []));
    expectError(r, "INDETERMINATE", "E_CONSENT_MISSING");
    assert.deepEqual(r.missing_consents, [alice.did, bob.did]);

    r = run({ spec: "warded/0.9", anything: [1, 2, { x: null }] });
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_SPEC");
    r = run({ spec: "warded/0.7", anything: [1, 2, { x: null }] });
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_SPEC");
    r = run({ spec: "warded/0.6", anything: [1, 2, { x: null }] });
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_SPEC");
    r = run({ spec: "warded/0.5", anything: [1, 2, { x: null }] });
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_SPEC");
    assert.equal(r.key_revocation, "unsupported");
    assert.equal(r.identities, null);
    assert.equal(r.key_basis, null);
    assert.equal(r.key_freshness, null);
    assert.equal(r.delegation_revocation, null);
    assert.equal(r.authority, null);
    assert.equal(r.agreement_id, null);
    assert.equal(r.version_id, null);
    assert.equal(r.lineage, null);
    assert.equal(r.depends_on, null);
    assert.equal(r.state, null);
    assert.equal(r.missing_consents, null);
    assert.equal(r.dependency_check, "unsupported");
    assert.equal(r.supersession, "unchecked");

    // A version 2 with a valid `base` and no lineage halts at A7.1
    // (E_UNSUPPORTED_VERSION is retired, RFC-0004 §11, §14.3).
    const base = "sha256:" + "ab".repeat(32);
    const v2 = { ...ag, version: 2, base, validity: { not_before: "2026-01-01T00:00:00Z", not_after: "2027-01-01T00:00:00Z" } };
    r = run(makeBundle(v2, []));
    expectError(r, "INDETERMINATE", "E_LINEAGE_MISSING");
    assert.match(r.version_id!, /^sha256:[0-9a-f]{64}$/);
    assert.equal(r.agreement_id, null);
    assert.equal(r.lineage, null);
    assert.equal(r.depends_on, null);
    assert.equal(r.state, null);
    assert.equal(r.missing_consents, null);
    assert.equal(r.delegation_revocation, null);
    assert.equal(r.authority, null);
    // Inverted validity: A5 precedes A7. Without `base`: E_SCHEMA at A1.
    const v2bad = { ...ag, version: 2, base, validity: { not_before: "2027-01-01T00:00:00Z", not_after: "2027-01-01T00:00:00Z" } };
    expectError(run(makeBundle(v2bad, [])), "INVALID", "E_VALIDITY");
    const { base: _b, ...v2noBase } = v2bad;
    expectError(run(makeBundle(v2noBase, [])), "INVALID", "E_SCHEMA");

    const maj = { ...ag, consent: { rule: "majority" } };
    r = run(makeBundle(maj, [makeConsent(maj, alice, "resource-owner"), makeConsent(maj, bob, "counterparty")]));
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_CONSENT_RULE");
    assert.notEqual(r.agreement_id, null);
    assert.equal(r.state, null);
    assert.equal(r.missing_consents, null);
    assert.equal(r.delegation_revocation, "none");
    assert.deepEqual(r.authority, []);

    const cX = makeConsent(ag, bob, "counterparty", { alg: "X" });
    r = run(makeBundle(ag, [cA, cX]));
    expectError(r, "INDETERMINATE", "E_UNSUPPORTED_ALG");
    assert.deepEqual(r.missing_consents, [bob.did]);
    assert.equal(r.state, "PROPOSED");

    // E_UNSUPPORTED_ALG followed by an INVALID consent → INVALID
    const bad = { ...cA, signature: { ...cA.signature, value: cB.signature.value } };
    expectError(run(makeBundle(ag, [cX, bad])), "INVALID", "E_SIGNATURE");
  });

  test("E_SCHEMA cases", () => {
    const cases: [string, unknown][] = [
      ["unknown bundle member", { ...makeBundle(ag, [cA, cB]), extra: 1 }],
      ["bundle spec not a string", { ...makeBundle(ag, []), spec: 1 }],
      ["bundle is an array", [1]],
      ["bundle wrong type", { ...makeBundle(ag, []), type: "warded.Bundle" }],
      ["unknown agreement member", makeBundle({ ...ag, extra: true }, [])],
      ["missing title", makeBundle((({ title: _t, ...rest }) => rest)(ag), [])],
      ["agreement wrong type", makeBundle({ ...ag, type: "warded.agreemen" }, [])],
      ["agreement wrong spec", makeBundle({ ...ag, spec: "warded/0.1" }, [])],
      ["null intent", makeBundle({ ...ag, intent: null }, [])],
      ["version 0", makeBundle({ ...ag, version: 0 }, [])],
      ["version 33", makeBundle({ ...ag, version: 33, base: "sha256:" + "ab".repeat(32) }, [])],
      ["version string", makeBundle({ ...ag, version: "1" }, [])],
      ["version 1 with base", makeBundle({ ...ag, base: "sha256:" + "ab".repeat(32) }, [])],
      ["version 2 without base", makeBundle({ ...ag, version: 2 }, [])],
      ["lineage not an array", { ...makeBundle(ag, []), lineage: {} }],
      ["lineage of 32 elements", { ...makeBundle(ag, []), lineage: new Array(32).fill(ag) }],
      ["rule Unanimous", makeBundle({ ...ag, consent: { rule: "Unanimous" } }, [])],
      ["empty validity", makeBundle({ ...ag, validity: {} }, [])],
      ["validity extra member", makeBundle({ ...ag, validity: { not_before: "2026-01-01T00:00:00Z", x: 1 } }, [])],
      ["nonce 15 bytes", makeBundle({ ...ag, nonce: b64urlEncode(new Uint8Array(15)) }, [])],
      ["nonce 65 bytes", makeBundle({ ...ag, nonce: b64urlEncode(new Uint8Array(65)) }, [])],
      ["created_at 2026-02-29", makeBundle({ ...ag, created_at: "2026-02-29T10:00:00Z" }, [])],
      ["created_at 24:00:00", makeBundle({ ...ag, created_at: "2026-12-08T24:00:00Z" }, [])],
      ["created_at offset", makeBundle({ ...ag, created_at: "2026-12-08T10:00:00+00:00" }, [])],
      ["empty title", makeBundle({ ...ag, title: "" }, [])],
      ["title 257 bytes", makeBundle({ ...ag, title: "é".repeat(128) + "a" }, [])],
      ["one participant", makeBundle({ ...ag, participants: [{ actor: alice.did, role: "a" }] }, [])],
      ["role with trailing newline", makeBundle({ ...ag, participants: [{ actor: alice.did, role: "a\n" }, { actor: bob.did, role: "b" }] }, [])],
      ["duplicate commitment id", makeBundle({ ...ag, commitments: [{ id: "c1", by: alice.did, text: "x" }, { id: "c1", by: bob.did, text: "y" }] }, [])],
      ["commitment id trailing newline", makeBundle({ ...ag, commitments: [{ id: "c1\n", by: alice.did, text: "x" }] }, [])],
      ["did:key 55", makeBundle({ ...ag, participants: [{ actor: alice.did.slice(0, 55), role: "a" }, { actor: bob.did, role: "b" }] }, [])],
      ["origin empty", makeBundle({ ...ag, origin: [] }, [])],
      ["origin duplicate", makeBundle({ ...ag, origin: ["sha256:" + "a".repeat(64), "sha256:" + "a".repeat(64)] }, [])],
      ["origin hashref with newline", makeBundle({ ...ag, origin: ["sha256:" + "a".repeat(64) + "\n"] }, [])],
      ["33 consents", makeBundle(ag, new Array(33).fill(cA))],
      ["non-object consent", makeBundle(ag, [cA, 1])],
      ["consent wrong spec", makeBundle(ag, [{ ...cA, payload: { ...cA.payload, spec: "warded/0.1" } }])],
      ["consent alg trailing newline", makeBundle(ag, [{ ...cA, signature: { ...cA.signature, alg: "Ed25519\n" } }])],
      ["consent signed_at trailing newline", makeBundle(ag, [{ ...cA, payload: { ...cA.payload, signed_at: "2026-12-08T10:05:00Z\n" } }])],
      ["consent hashref uppercase", makeBundle(ag, [{ ...cA, payload: { ...cA.payload, version_id: String(cA.payload.version_id).toUpperCase() } }])],
      ["consent decision reject", makeBundle(ag, [{ ...cA, payload: { ...cA.payload, decision: "reject" } }])],
      ["signature value padded", makeBundle(ag, [{ ...cA, signature: { ...cA.signature, value: cA.signature.value + "==" } }])],
      ["signature value 129 chars", makeBundle(ag, [{ ...cA, signature: { ...cA.signature, value: "A".repeat(129) } }])],
      ["signature extra member", makeBundle(ag, [{ ...cA, signature: { ...cA.signature, kid: "x" } }])],
    ];
    for (const [name, b] of cases) {
      expectError(run(b as Parameters<typeof bytesOf>[0]), "INVALID", "E_SCHEMA");
      void name;
    }
  });

  test("agreement-level INVALID codes", () => {
    expectError(run(makeBundle({ ...ag, participants: [{ actor: alice.did, role: "a" }, { actor: alice.did, role: "b" }] }, [])), "INVALID", "E_DUPLICATE_PARTICIPANT");
    const smallOrder = didKeyFromPublicKey(hex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"));
    expectError(run(makeBundle({ ...ag, participants: [{ actor: alice.did, role: "a" }, { actor: smallOrder, role: "b" }] }, [])), "INVALID", "E_KEY");
    expectError(run(makeBundle({ ...ag, commitments: [{ id: "c1", by: mallory.did, text: "x" }] }, [])), "INVALID", "E_UNKNOWN_PARTICIPANT");
    expectError(run(makeBundle({ ...ag, validity: { not_before: "2027-01-01T00:00:00Z", not_after: "2026-01-01T00:00:00Z" } }, [])), "INVALID", "E_VALIDITY");
  });

  test("adversarial consents", () => {
    const other = makeAgreement(parts, { nonce: "AAAAAAAAAAAAAAAAAAAAAA" });
    expectError(run(makeBundle(ag, [cA, makeConsent(other, bob, "counterparty")])), "INVALID", "E_WRONG_AGREEMENT");
    const changed = { ...ag, title: "Calendar coordinatioN" };
    expectError(run(makeBundle(ag, [cA, makeConsent(changed, bob, "counterparty")])), "INVALID", "E_WRONG_AGREEMENT");
    expectError(run(makeBundle(ag, [cA, makeConsent(ag, mallory, "counterparty")])), "INVALID", "E_NOT_PARTICIPANT");
    expectError(run(makeBundle(ag, [cA, makeConsent(ag, bob, "agent")])), "INVALID", "E_ROLE_MISMATCH");
    const unsignedCopy = { ...cA, signature: { ...cA.signature, value: "AAAA" } };
    expectError(run(makeBundle(ag, [cA, unsignedCopy])), "INVALID", "E_DUPLICATE_CONSENT");
    expectError(run(makeBundle(ag, [cA, makeConsent(ag, bob, "counterparty", { signer: mallory })])), "INVALID", "E_SIGNER_MISMATCH");
    const modified = { ...cB, payload: { ...cB.payload, signed_at: "2026-12-08T10:06:00Z" } };
    expectError(run(makeBundle(ag, [cA, modified])), "INVALID", "E_SIGNATURE");
    expectError(run(makeBundle(ag, [cA, makeConsent(ag, bob, "counterparty", { tag: "warded/v1/consenT" })])), "INVALID", "E_SIGNATURE");
    expectError(run(makeBundle(ag, [cA, { ...cB, signature: { ...cB.signature, value: "A".repeat(85) } }])), "INVALID", "E_SIGNATURE_ENCODING");
    expectError(run(makeBundle(ag, [cA, { ...cB, signature: { ...cB.signature, value: "A".repeat(87) } }])), "INVALID", "E_SIGNATURE_ENCODING");
    expectError(run(makeBundle(ag, [cA, { ...cB, signature: { ...cB.signature, value: "A" } }])), "INVALID", "E_SIGNATURE_ENCODING");
  });

  test("participant key canonical but not a curve point → E_SIGNATURE", () => {
    // y = 2 is canonical; x^2 = (y^2-1)/(d y^2+1) has no square root for y = 2.
    const notPoint = new Uint8Array(32);
    notPoint[0] = 2;
    const fake = { name: "fake", did: didKeyFromPublicKey(notPoint), publicKey: notPoint, privateKey: bob.privateKey };
    const ag2 = makeAgreement([{ key: alice, role: "a" }, { key: fake, role: "b" }]);
    const c = makeConsent(ag2, fake, "b");
    const r = run(makeBundle(ag2, [makeConsent(ag2, alice, "a"), c]));
    // Whether y = 2 is on the curve or not, a signature by bob's key cannot
    // verify under it: the outcome must be E_SIGNATURE, never an exception.
    expectError(r, "INVALID", "E_SIGNATURE");
  });
});
