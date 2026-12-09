// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// did:key Ed25519 identifiers and did:warded syntax (RFC-0002 §2–§3),
// strict b64url (RFC-0006 §4.1),
// formats of RFC-0006 §4, and the strict Ed25519 verification profile
// (RFC-0006 §6.4–§6.5). Curve arithmetic is left to node:crypto (OpenSSL).

import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { toHex } from "./canonical.ts";

// ---------------------------------------------------------------------------
// Patterns (RFC-0006 §4.0). JS regexes without the `m` flag anchor `$` at the
// very end of the string (never before a trailing line feed), so `^...$` is a
// full-string match. Classes are written with ASCII ranges only.

export function fullMatch(re: RegExp, s: string): boolean {
  return re.test(s);
}

const TIMESTAMP_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const HASHREF_RE = /^sha256:[0-9a-f]{64}$/;
const B64URL_RE = /^[A-Za-z0-9_-]*$/;
const DID_KEY_RE = /^did:key:z[1-9A-HJ-NP-Za-km-z]{47}$/;
const DID_WARDED_RE = /^did:warded:[0-9a-f]{64}$/;

/** RFC-0006 §4.1 `timestamp`, including calendar validation. */
export function isTimestamp(s: string): boolean {
  if (!fullMatch(TIMESTAMP_RE, s)) return false;
  const year = Number(s.slice(0, 4));
  const month = Number(s.slice(5, 7));
  const day = Number(s.slice(8, 10));
  const hour = Number(s.slice(11, 13));
  const minute = Number(s.slice(14, 16));
  const second = Number(s.slice(17, 19));
  if (year < 1 || year > 9999) return false;
  if (month < 1 || month > 12) return false;
  const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1]!;
  if (day < 1 || day > days) return false;
  if (hour > 23 || minute > 59 || second > 59) return false;
  return true;
}

const CUM = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];

/**
 * RFC-0006 §4.2 integer time arithmetic: seconds since 0001-01-01T00:00:00Z
 * in the proleptic Gregorian calendar, no leap seconds. Computed with integer
 * arithmetic only (no platform date library). Every value and intermediate
 * value is a non-negative integer below 2^53, hence exact as a Number.
 * Throws if `t` is not a valid timestamp (callers pass validated values).
 */
export function secs(t: string): number {
  if (!isTimestamp(t)) throw new Error("secs: invalid timestamp " + JSON.stringify(t));
  const Y = Number(t.slice(0, 4));
  const M = Number(t.slice(5, 7));
  const D = Number(t.slice(8, 10));
  const h = Number(t.slice(11, 13));
  const mi = Number(t.slice(14, 16));
  const s = Number(t.slice(17, 19));
  const leap = (Y % 4 === 0 && Y % 100 !== 0) || Y % 400 === 0;
  const y = Y - 1; // >= 0: floor equals truncating division
  const days =
    365 * y + Math.floor(y / 4) - Math.floor(y / 100) + Math.floor(y / 400) + CUM[M - 1]! + (M > 2 && leap ? 1 : 0) + (D - 1);
  return days * 86400 + h * 3600 + mi * 60 + s;
}

/** RFC-0006 §4.1 `hashref`. */
export function isHashref(s: string): boolean {
  return fullMatch(HASHREF_RE, s);
}

// ---------------------------------------------------------------------------
// b64url (RFC 4648 §5, no padding, canonical)

const B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

export function b64urlEncode(b: Uint8Array): string {
  let s = "";
  let i = 0;
  for (; i + 3 <= b.length; i += 3) {
    const v = (b[i]! << 16) | (b[i + 1]! << 8) | b[i + 2]!;
    s += B64URL_ALPHABET[(v >> 18) & 63]! + B64URL_ALPHABET[(v >> 12) & 63]! + B64URL_ALPHABET[(v >> 6) & 63]! + B64URL_ALPHABET[v & 63]!;
  }
  const rest = b.length - i;
  if (rest === 1) {
    const v = b[i]! << 16;
    s += B64URL_ALPHABET[(v >> 18) & 63]! + B64URL_ALPHABET[(v >> 12) & 63]!;
  } else if (rest === 2) {
    const v = (b[i]! << 16) | (b[i + 1]! << 8);
    s += B64URL_ALPHABET[(v >> 18) & 63]! + B64URL_ALPHABET[(v >> 12) & 63]! + B64URL_ALPHABET[(v >> 6) & 63]!;
  }
  return s;
}

/**
 * Strict b64url decoding (RFC-0006 §4.1): alphabet pattern, length mod 4 not
 * 1, and decode-then-re-encode equality (unused trailing bits zero). Returns
 * null when `s` is not a valid b64url string.
 */
export function b64urlDecode(s: string): Uint8Array | null {
  if (!fullMatch(B64URL_RE, s)) return null;
  if (s.length % 4 === 1) return null;
  const out = new Uint8Array(Math.floor((s.length * 6) / 8));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < s.length; i++) {
    acc = ((acc << 6) | B64URL_ALPHABET.indexOf(s[i]!)) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  if (b64urlEncode(out) !== s) return null;
  return out;
}

// ---------------------------------------------------------------------------
// base58btc (Bitcoin alphabet)

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export function base58Encode(b: Uint8Array): string {
  let zeros = 0;
  while (zeros < b.length && b[zeros] === 0) zeros++;
  let n = 0n;
  for (let i = zeros; i < b.length; i++) n = (n << 8n) | BigInt(b[i]!);
  let s = "";
  while (n > 0n) {
    s = B58_ALPHABET[Number(n % 58n)]! + s;
    n /= 58n;
  }
  return "1".repeat(zeros) + s;
}

/** Decodes base58btc; returns null on a character outside the alphabet. */
export function base58Decode(s: string): Uint8Array | null {
  let zeros = 0;
  while (zeros < s.length && s[zeros] === "1") zeros++;
  let n = 0n;
  for (let i = zeros; i < s.length; i++) {
    const d = B58_ALPHABET.indexOf(s[i]!);
    if (d < 0) return null;
    n = n * 58n + BigInt(d);
  }
  const body: number[] = [];
  while (n > 0n) {
    body.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  const out = new Uint8Array(zeros + body.length);
  out.set(body, zeros);
  return out;
}

// ---------------------------------------------------------------------------
// Ed25519 encodings (RFC-0006 §6.4–§6.5)

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;

const REJECTED_ENCODINGS = new Set<string>([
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
]);

function littleEndian(b: Uint8Array): bigint {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]!);
  return n;
}

/** Little-endian integer with bit 255 cleared is < p (a byte check only). */
export function hasCanonicalY(enc: Uint8Array): boolean {
  if (enc.length !== 32) return false;
  const y = littleEndian(enc) & ((1n << 255n) - 1n);
  return y < P;
}

export function isRejectedEncoding(enc: Uint8Array): boolean {
  return REJECTED_ENCODINGS.has(toHex(enc));
}

// ---------------------------------------------------------------------------
// did:key (RFC-0002 §3)

/**
 * Syntax rules 1–4 of RFC-0002 §3. Returns the 32-byte public key `A`, or
 * null on the first failed rule. Rule 1 (pattern and length) is checked
 * before any base58btc decoding.
 */
export function parseDidKey(s: string): Uint8Array | null {
  if (!fullMatch(DID_KEY_RE, s)) return null; // rule 1
  const raw = base58Decode(s.slice(9));
  if (raw === null || raw.length !== 34) return null; // rule 2
  if (raw[0] !== 0xed || raw[1] !== 0x01) return null; // rule 3
  if ("did:key:z" + base58Encode(raw) !== s) return null; // rule 4
  return raw.slice(2);
}

/**
 * Rule W1 of RFC-0002 §3.2: `did:warded:` followed by 64 lowercase hex
 * digits (75 characters). A syntax rule only: there is no key validity rule
 * for a `did:warded`.
 */
export function isDidWarded(s: string): boolean {
  return fullMatch(DID_WARDED_RE, s);
}

/** True for a string that starts like a `did:warded` (the form of an actor that passed the syntax rules). */
export function isWardedActor(s: string): boolean {
  return s.startsWith("did:warded:");
}

/** Key validity rules 5–6 of RFC-0002 §3. */
export function isValidKey(a: Uint8Array): boolean {
  return hasCanonicalY(a) && !isRejectedEncoding(a);
}

/** Builds the did:key identifier of a 32-byte Ed25519 public key. */
export function didKeyFromPublicKey(a: Uint8Array): string {
  const raw = new Uint8Array(34);
  raw[0] = 0xed;
  raw[1] = 0x01;
  raw.set(a, 2);
  return "did:key:z" + base58Encode(raw);
}

// ---------------------------------------------------------------------------
// Strict signature verification (RFC-0006 §6.4)

/**
 * Steps 1–4: b64url decoding to exactly 64 bytes, S < L, canonical R, R not
 * a rejected encoding. Returns the signature bytes or null
 * (E_SIGNATURE_ENCODING).
 */
export function checkSignatureEncoding(value: string): Uint8Array | null {
  const sig = b64urlDecode(value);
  if (sig === null || sig.length !== 64) return null; // step 1
  const r = sig.subarray(0, 32);
  const s = sig.subarray(32, 64);
  if (littleEndian(s) >= L) return null; // step 2
  if (!hasCanonicalY(r)) return null; // step 3
  if (isRejectedEncoding(r)) return null; // step 4
  return sig;
}

/**
 * Step 5: cofactorless Ed25519 verification by OpenSSL (via node:crypto).
 * Any exception while importing the key or verifying counts as failure
 * (E_SIGNATURE).
 */
export function ed25519Verify(publicKey: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
  try {
    const key = createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: b64urlEncode(publicKey) },
      format: "jwk",
    });
    return cryptoVerify(null, message, key, sig) === true;
  } catch {
    return false;
  }
}
