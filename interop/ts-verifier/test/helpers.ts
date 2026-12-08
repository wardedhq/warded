// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Test-only helpers: deterministic Ed25519 test identities and bundle
// construction. Not used by the verifier itself.

import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { hashref, serialize, sha256, taggedInput, utf8Encode } from "../src/canonical.ts";
import type { JsonValue } from "../src/canonical.ts";
import { b64urlDecode, b64urlEncode, didKeyFromPublicKey } from "../src/identity.ts";
import { TAG_AGREEMENT_VERSION, TAG_CONSENT } from "../src/verify.ts";

export interface TestKey {
  name: string;
  did: string;
  publicKey: Uint8Array;
  privateKey: KeyObject;
}

const PKCS8_ED25519_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

/** seed = SHA-256("warded test vector key: " || name), as in testvectors/README.md. */
export function testKey(name: string): TestKey {
  const seed = sha256(utf8Encode("warded test vector key: " + name));
  const der = new Uint8Array(PKCS8_ED25519_PREFIX.length + 32);
  der.set(PKCS8_ED25519_PREFIX, 0);
  der.set(seed, PKCS8_ED25519_PREFIX.length);
  const privateKey = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const jwk = createPublicKey(privateKey).export({ format: "jwk" });
  const publicKey = b64urlDecode(jwk.x!)!;
  return { name, did: didKeyFromPublicKey(publicKey), publicKey, privateKey };
}

type Plain = null | boolean | number | string | Plain[] | { [k: string]: Plain };

/** Converts a plain JS value into the parser's representation (Maps). */
export function toJson(v: Plain): JsonValue {
  if (v === null || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map(toJson);
  const m = new Map<string, JsonValue>();
  for (const k of Object.keys(v)) m.set(k, toJson(v[k]!));
  return m;
}

export function bytesOf(v: Plain): Uint8Array {
  return serialize(toJson(v));
}

export function agreementVersionId(agreement: Plain): string {
  return hashref(TAG_AGREEMENT_VERSION, toJson(agreement));
}

export function signConsent(key: TestKey, payload: Plain, tag: string = TAG_CONSENT): string {
  return b64urlEncode(sign(null, taggedInput(tag, toJson(payload)), key.privateKey));
}

export function makeAgreement(parts: { key: TestKey; role: string }[], extra: { [k: string]: Plain } = {}): {
  [k: string]: Plain;
} {
  return {
    type: "warded.agreement",
    spec: "warded/0.1",
    version: 1,
    nonce: "3q2-7wAAAAAAAAAAAAAAAA",
    created_at: "2026-12-08T10:00:00Z",
    title: "Calendar coordination",
    participants: parts.map((p) => ({ actor: p.key.did, role: p.role })),
    commitments: [],
    consent: { rule: "unanimous" },
    ...extra,
  };
}

export function makeConsent(
  agreement: Plain,
  key: TestKey,
  role: string,
  opts: { alg?: string; signer?: TestKey; tag?: string } = {},
): { payload: { [k: string]: Plain }; signature: { alg: string; key: string; value: string } } {
  const id = agreementVersionId(agreement);
  const payload = {
    type: "warded.consent",
    spec: "warded/0.1",
    agreement_id: id,
    version_id: id,
    participant: key.did,
    role,
    decision: "accept",
    signed_at: "2026-12-08T10:05:00Z",
  };
  const signer = opts.signer ?? key;
  return {
    payload,
    signature: {
      alg: opts.alg ?? "Ed25519",
      key: signer.did,
      value: signConsent(signer, payload, opts.tag),
    },
  };
}

export function makeBundle(agreement: Plain, consents: Plain[]): { [k: string]: Plain } {
  return { type: "warded.bundle", spec: "warded/0.1", agreement, consents };
}

export function hex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function ascii(s: string): Uint8Array {
  return utf8Encode(s);
}
