// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// warded-json-v1 strict parser and warded-jcs-v1 canonical serializer
// (RFC-0006 §2 and §3), plus the domain-separated hash helper (RFC-0006 §5).
//
// The parser works on raw bytes so that every error has a byte-offset
// detection point (RFC-0006 §2.1). JSON.parse is never used: it accepts
// duplicate keys, lone surrogates and arbitrary numbers.

import { createHash } from "node:crypto";

export type JsonValue = null | boolean | number | string | JsonValue[] | JsonObject;
// Members are kept in a Map (never a plain object) so that names such as
// "__proto__" are ordinary keys.
export interface JsonObject extends Map<string, JsonValue> {}

export type CanonicalError =
  | "E_SIZE"
  | "E_UTF8"
  | "E_JSON"
  | "E_STRING"
  | "E_NUMBER"
  | "E_DUPLICATE_KEY"
  | "E_DEPTH";

export type ParseResult =
  | { ok: true; value: JsonValue }
  | { ok: false; error: CanonicalError; offset: number };

export const MAX_INPUT_BYTES = 1048576;
export const MAX_DEPTH = 32;
const MAX_SAFE_DIGITS = "9007199254740991";

// ---------------------------------------------------------------------------
// UTF-8

/**
 * Returns -1 if `b` is well-formed UTF-8 (RFC 3629), otherwise the offset of
 * the first byte of the first ill-formed sequence. A leading BOM is NOT
 * stripped: it is valid UTF-8 and is rejected later by the grammar.
 */
export function firstInvalidUtf8(b: Uint8Array): number {
  const n = b.length;
  let i = 0;
  while (i < n) {
    const c = b[i]!;
    if (c < 0x80) {
      i++;
      continue;
    }
    let need: number;
    let lo = 0x80;
    let hi = 0xbf;
    if (c >= 0xc2 && c <= 0xdf) {
      need = 1;
    } else if (c === 0xe0) {
      need = 2;
      lo = 0xa0;
    } else if ((c >= 0xe1 && c <= 0xec) || c === 0xee || c === 0xef) {
      need = 2;
    } else if (c === 0xed) {
      need = 2;
      hi = 0x9f; // excludes encoded surrogates
    } else if (c === 0xf0) {
      need = 3;
      lo = 0x90; // excludes overlong
    } else if (c >= 0xf1 && c <= 0xf3) {
      need = 3;
    } else if (c === 0xf4) {
      need = 3;
      hi = 0x8f; // nothing above U+10FFFF
    } else {
      return i;
    }
    for (let k = 1; k <= need; k++) {
      if (i + k >= n) return i;
      const t = b[i + k]!;
      const tlo = k === 1 ? lo : 0x80;
      const thi = k === 1 ? hi : 0xbf;
      if (t < tlo || t > thi) return i;
    }
    i += need + 1;
  }
  return -1;
}

/** UTF-8 encodes a JS string. Throws on a lone surrogate. */
export function utf8Encode(s: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    let cp = s.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff) {
      const lo = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (lo < 0xdc00 || lo > 0xdfff) throw new Error("lone surrogate");
      cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
      i++;
    } else if (cp >= 0xdc00 && cp <= 0xdfff) {
      throw new Error("lone surrogate");
    }
    if (cp < 0x80) out.push(cp);
    else if (cp < 0x800) out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else
      out.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f),
      );
  }
  return Uint8Array.from(out);
}

/** Number of UTF-8 bytes of a string without lone surrogates. */
export function utf8Length(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff) {
      n += 4;
      i++;
    } else n += 3;
  }
  return n;
}

function isNoncharacter(cp: number): boolean {
  return (cp >= 0xfdd0 && cp <= 0xfdef) || (cp & 0xfffe) === 0xfffe;
}

// ---------------------------------------------------------------------------
// Parser

class Failure {
  error: CanonicalError;
  offset: number;
  constructor(error: CanonicalError, offset: number) {
    this.error = error;
    this.offset = offset;
  }
}

function isWs(c: number): boolean {
  return c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d;
}
function isDigit(c: number): boolean {
  return c >= 0x30 && c <= 0x39;
}
function hexValue(c: number): number {
  if (c >= 0x30 && c <= 0x39) return c - 0x30;
  if (c >= 0x61 && c <= 0x66) return c - 0x61 + 10;
  if (c >= 0x41 && c <= 0x46) return c - 0x41 + 10;
  return -1;
}

const LIT_TRUE = [0x74, 0x72, 0x75, 0x65];
const LIT_FALSE = [0x66, 0x61, 0x6c, 0x73, 0x65];
const LIT_NULL = [0x6e, 0x75, 0x6c, 0x6c];

function unitsToString(units: number[]): string {
  let s = "";
  for (let k = 0; k < units.length; k += 8192) {
    s += String.fromCharCode(...units.slice(k, k + 8192));
  }
  return s;
}

// A streaming recognizer: grammar violations are reported at the first byte
// that cannot continue a valid JSON text; content checks run when a token
// completes, at the token's own detection point, which always precedes any
// later byte. The first failure met is therefore the one with the smallest
// detection point, with ties resolved E_JSON first (grammar is checked
// before content at the same byte).
class Parser {
  b: Uint8Array;
  n: number;
  i: number;
  constructor(b: Uint8Array) {
    this.b = b;
    this.n = b.length;
    this.i = 0;
  }

  fail(error: CanonicalError, offset: number): never {
    throw new Failure(error, offset);
  }

  ws(): void {
    while (this.i < this.n && isWs(this.b[this.i]!)) this.i++;
  }

  // `depth` is the depth a container opened at this position would have.
  value(depth: number): JsonValue {
    if (this.i >= this.n) this.fail("E_JSON", this.n);
    const c = this.b[this.i]!;
    if (c === 0x7b) return this.object(depth);
    if (c === 0x5b) return this.array(depth);
    if (c === 0x22) return this.string();
    if (c === 0x74) return this.literal(LIT_TRUE, true);
    if (c === 0x66) return this.literal(LIT_FALSE, false);
    if (c === 0x6e) return this.literal(LIT_NULL, null);
    if (c === 0x2d || isDigit(c)) return this.number();
    return this.fail("E_JSON", this.i);
  }

  literal<T extends JsonValue>(lit: number[], v: T): T {
    for (let k = 0; k < lit.length; k++) {
      if (this.i >= this.n) this.fail("E_JSON", this.n);
      if (this.b[this.i] !== lit[k]) this.fail("E_JSON", this.i);
      this.i++;
    }
    return v;
  }

  object(depth: number): JsonObject {
    if (depth > MAX_DEPTH) this.fail("E_DEPTH", this.i);
    this.i++; // '{'
    const m: JsonObject = new Map();
    this.ws();
    if (this.i >= this.n) this.fail("E_JSON", this.n);
    if (this.b[this.i] === 0x7d) {
      this.i++;
      return m;
    }
    for (;;) {
      if (this.i >= this.n) this.fail("E_JSON", this.n);
      if (this.b[this.i] !== 0x22) this.fail("E_JSON", this.i);
      const key = this.string();
      if (m.has(key)) this.fail("E_DUPLICATE_KEY", this.i - 1);
      this.ws();
      if (this.i >= this.n) this.fail("E_JSON", this.n);
      if (this.b[this.i] !== 0x3a) this.fail("E_JSON", this.i);
      this.i++;
      this.ws();
      const v = this.value(depth + 1);
      m.set(key, v);
      this.ws();
      if (this.i >= this.n) this.fail("E_JSON", this.n);
      const c = this.b[this.i];
      if (c === 0x2c) {
        this.i++;
        this.ws();
        continue;
      }
      if (c === 0x7d) {
        this.i++;
        return m;
      }
      this.fail("E_JSON", this.i);
    }
  }

  array(depth: number): JsonValue[] {
    if (depth > MAX_DEPTH) this.fail("E_DEPTH", this.i);
    this.i++; // '['
    const a: JsonValue[] = [];
    this.ws();
    if (this.i >= this.n) this.fail("E_JSON", this.n);
    if (this.b[this.i] === 0x5d) {
      this.i++;
      return a;
    }
    for (;;) {
      a.push(this.value(depth + 1));
      this.ws();
      if (this.i >= this.n) this.fail("E_JSON", this.n);
      const c = this.b[this.i];
      if (c === 0x2c) {
        this.i++;
        this.ws();
        continue;
      }
      if (c === 0x5d) {
        this.i++;
        return a;
      }
      this.fail("E_JSON", this.i);
    }
  }

  string(): string {
    const b = this.b;
    const n = this.n;
    this.i++; // opening quote
    const units: number[] = [];
    for (;;) {
      if (this.i >= n) this.fail("E_JSON", n);
      const c = b[this.i]!;
      if (c === 0x22) break;
      if (c === 0x5c) {
        this.i++;
        if (this.i >= n) this.fail("E_JSON", n);
        const e = b[this.i]!;
        switch (e) {
          case 0x22:
            units.push(0x22);
            break;
          case 0x5c:
            units.push(0x5c);
            break;
          case 0x2f:
            units.push(0x2f);
            break;
          case 0x62:
            units.push(0x08);
            break;
          case 0x66:
            units.push(0x0c);
            break;
          case 0x6e:
            units.push(0x0a);
            break;
          case 0x72:
            units.push(0x0d);
            break;
          case 0x74:
            units.push(0x09);
            break;
          case 0x75: {
            let cu = 0;
            for (let k = 1; k <= 4; k++) {
              if (this.i + k >= n) this.fail("E_JSON", n);
              const h = hexValue(b[this.i + k]!);
              if (h < 0) this.fail("E_JSON", this.i + k);
              cu = cu * 16 + h;
            }
            units.push(cu);
            this.i += 4;
            break;
          }
          default:
            this.fail("E_JSON", this.i);
        }
        this.i++;
        continue;
      }
      if (c < 0x20) this.fail("E_JSON", this.i);
      if (c < 0x80) {
        units.push(c);
        this.i++;
        continue;
      }
      // Multi-byte sequence, already validated as well-formed UTF-8.
      let cp: number;
      let len: number;
      if (c < 0xe0) {
        cp = c & 0x1f;
        len = 2;
      } else if (c < 0xf0) {
        cp = c & 0x0f;
        len = 3;
      } else {
        cp = c & 0x07;
        len = 4;
      }
      for (let k = 1; k < len; k++) cp = (cp << 6) | (b[this.i + k]! & 0x3f);
      if (cp >= 0x10000) {
        const v = cp - 0x10000;
        units.push(0xd800 + (v >> 10), 0xdc00 + (v & 0x3ff));
      } else {
        units.push(cp);
      }
      this.i += len;
    }
    const close = this.i;
    this.i++;
    // Content checks, detected at the closing quote (RFC-0006 §2.1).
    for (let k = 0; k < units.length; k++) {
      const u = units[k]!;
      let cp = u;
      if (u >= 0xd800 && u <= 0xdbff) {
        const next = k + 1 < units.length ? units[k + 1]! : -1;
        if (next < 0xdc00 || next > 0xdfff) this.fail("E_STRING", close);
        cp = 0x10000 + ((u - 0xd800) << 10) + (next - 0xdc00);
        k++;
      } else if (u >= 0xdc00 && u <= 0xdfff) {
        this.fail("E_STRING", close);
      }
      if (isNoncharacter(cp)) this.fail("E_STRING", close);
    }
    return unitsToString(units);
  }

  number(): number {
    const b = this.b;
    const n = this.n;
    const start = this.i;
    let integral = true;
    if (b[this.i] === 0x2d) this.i++;
    if (this.i >= n) this.fail("E_JSON", n);
    const c = b[this.i]!;
    if (c === 0x30) {
      this.i++;
    } else if (c >= 0x31 && c <= 0x39) {
      this.i++;
      while (this.i < n && isDigit(b[this.i]!)) this.i++;
    } else {
      this.fail("E_JSON", this.i);
    }
    if (this.i < n && b[this.i] === 0x2e) {
      integral = false;
      this.i++;
      if (this.i >= n) this.fail("E_JSON", n);
      if (!isDigit(b[this.i]!)) this.fail("E_JSON", this.i);
      while (this.i < n && isDigit(b[this.i]!)) this.i++;
    }
    if (this.i < n && (b[this.i] === 0x65 || b[this.i] === 0x45)) {
      integral = false;
      this.i++;
      if (this.i < n && (b[this.i] === 0x2b || b[this.i] === 0x2d)) this.i++;
      if (this.i >= n) this.fail("E_JSON", n);
      if (!isDigit(b[this.i]!)) this.fail("E_JSON", this.i);
      while (this.i < n && isDigit(b[this.i]!)) this.i++;
    }
    const last = this.i - 1;
    let token = "";
    for (let k = start; k < this.i; k++) token += String.fromCharCode(b[k]!);
    if (!integral || token === "-0") this.fail("E_NUMBER", last);
    const digits = token[0] === "-" ? token.slice(1) : token;
    if (
      digits.length > MAX_SAFE_DIGITS.length ||
      (digits.length === MAX_SAFE_DIGITS.length && digits > MAX_SAFE_DIGITS)
    ) {
      this.fail("E_NUMBER", last);
    }
    return Number(token);
  }
}

/** Applies every warded-json-v1 check of RFC-0006 §2.1, in order. */
export function parse(input: Uint8Array): ParseResult {
  if (input.length > MAX_INPUT_BYTES) return { ok: false, error: "E_SIZE", offset: MAX_INPUT_BYTES };
  const bad = firstInvalidUtf8(input);
  if (bad >= 0) return { ok: false, error: "E_UTF8", offset: bad };
  const p = new Parser(input);
  try {
    p.ws();
    const v = p.value(1);
    p.ws();
    if (p.i < p.n) p.fail("E_JSON", p.i);
    return { ok: true, value: v };
  } catch (e) {
    if (e instanceof Failure) return { ok: false, error: e.error, offset: e.offset };
    throw e;
  }
}

// ---------------------------------------------------------------------------
// Serializer

function compareUtf16(a: string, b: string): number {
  // JS string comparison is lexicographic over UTF-16 code units, with a
  // proper prefix sorting first: exactly RFC 8785 §3.2.3.
  return a < b ? -1 : a > b ? 1 : 0;
}

function serializeString(s: string, out: string[]): void {
  let r = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x22) r += '\\"';
    else if (c === 0x5c) r += "\\\\";
    else if (c < 0x20) {
      if (c === 0x08) r += "\\b";
      else if (c === 0x09) r += "\\t";
      else if (c === 0x0a) r += "\\n";
      else if (c === 0x0c) r += "\\f";
      else if (c === 0x0d) r += "\\r";
      else r += "\\u00" + (c < 0x10 ? "0" : "") + c.toString(16);
    } else r += s[i];
  }
  out.push(r + '"');
}

function serializeValue(v: JsonValue, out: string[]): void {
  if (v === null) out.push("null");
  else if (v === true) out.push("true");
  else if (v === false) out.push("false");
  else if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || Object.is(v, -0)) throw new Error("number outside warded-json-v1");
    out.push(String(v));
  } else if (typeof v === "string") serializeString(v, out);
  else if (Array.isArray(v)) {
    out.push("[");
    for (let k = 0; k < v.length; k++) {
      if (k > 0) out.push(",");
      serializeValue(v[k]!, out);
    }
    out.push("]");
  } else {
    const keys = [...v.keys()].sort(compareUtf16);
    out.push("{");
    for (let k = 0; k < keys.length; k++) {
      if (k > 0) out.push(",");
      serializeString(keys[k]!, out);
      out.push(":");
      serializeValue(v.get(keys[k]!)!, out);
    }
    out.push("}");
  }
}

/** C(v): warded-jcs-v1 canonical bytes of a parsed value (RFC-0006 §3). */
export function serialize(v: JsonValue): Uint8Array {
  const out: string[] = [];
  serializeValue(v, out);
  return utf8Encode(out.join(""));
}

export type CanonicalizeResult =
  | { ok: true; bytes: Uint8Array }
  | { ok: false; error: CanonicalError; offset: number };

/** Parses raw bytes under warded-json-v1 and returns their canonical bytes. */
export function canonicalize(input: Uint8Array): CanonicalizeResult {
  const r = parse(input);
  if (!r.ok) return r;
  return { ok: true, bytes: serialize(r.value) };
}

// ---------------------------------------------------------------------------
// Hashing (RFC-0006 §5) and signing input (RFC-0006 §6.2)

/** UTF8(tag) || 0x00 || C(v) */
export function taggedInput(tag: string, v: JsonValue): Uint8Array {
  const t = utf8Encode(tag);
  const c = serialize(v);
  const m = new Uint8Array(t.length + 1 + c.length);
  m.set(t, 0);
  m[t.length] = 0;
  m.set(c, t.length + 1);
  return m;
}

export function sha256(data: Uint8Array): Uint8Array {
  return createHash("sha256").update(data).digest();
}

export function toHex(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += (b[i]! < 0x10 ? "0" : "") + b[i]!.toString(16);
  return s;
}

/** hashref(tag, v) = "sha256:" || lowercase-hex(SHA-256(UTF8(tag) || 0x00 || C(v))) */
export function hashref(tag: string, v: JsonValue): string {
  return "sha256:" + toHex(sha256(taggedInput(tag, v)));
}

/**
 * hashref(tag, v) of a value whose canonical text C(v) the caller writes
 * itself: for a small form that is hashed very often (`nextdigest`, RFC-0002
 * §6.4), this skips the generic serializer. The hash input is the same.
 */
export function hashrefOfCanonicalText(tag: string, text: string): string {
  return "sha256:" + createHash("sha256").update(tag + "\0" + text).digest("hex");
}
