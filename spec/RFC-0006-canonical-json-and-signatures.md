# RFC-0006 — Canonical JSON, Encodings, Hashing and Signatures

| | |
|---|---|
| Status | Draft (normative for milestones M1 to M6, M2b and M2b.1) |
| Protocol version | `warded/0.8` |
| License | CC-BY-4.0 (see `spec/LICENSE`) |
| Related | ADR-0003 (canonicalization), ADR-0004 (signature profile), ADR-0009 (identity rotation and recovery), ADR-0010 (resource requests), ADR-0011 (agreement continuity), ADR-0012 (witness checkpoints), ADR-0013 (key snapshots and supplied key history), RFC-0002, RFC-0003, RFC-0004, RFC-0005, RFC-0007 |

The key words MUST, MUST NOT, REQUIRED, SHALL, SHOULD, SHOULD NOT, MAY are to
be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they
appear in all capitals.

## 1. Purpose

Two independent implementations must compute **identical bytes** for the same
protocol object, so that hashes and signatures computed by one are verifiable
by the other. This document defines:

1. `warded-json-v1`: a strict JSON input profile (what bytes are accepted);
2. `warded-jcs-v1`: the canonical serialization (RFC 8785 JCS applied to that
   profile);
3. the encodings of binary values, identifiers and timestamps, and integer
   arithmetic on timestamps;
4. the hashing and Ed25519 signature profile, and the registry of domain
   tags.

Warded does not define a new canonicalization algorithm: canonical output is
exactly RFC 8785 output. The profile only **restricts the input** so that the
known JCS interoperability hazards (floating-point formatting, duplicate keys,
invalid Unicode) cannot occur.

## 2. Input profile `warded-json-v1`

A byte sequence is a valid `warded-json-v1` document if and only if every rule
below holds. A verifier MUST check the rules in the order of §2.1, and report
the error code of the first rule that fails.

The rules, and their limits, apply to one document at a time: a bundle, a
key event log, a key snapshot. Each log and each key snapshot of a supplied
key history (RFC-0002 §6.6) is a document of its own, checked apart from
the bundle and from the others: its size and its depth do not count against
theirs.

### 2.1 Checks, in order

1. **Size.** The input is at most 1,048,576 bytes. Otherwise `E_SIZE`.
2. **UTF-8.** The whole input is well-formed UTF-8 (RFC 3629): no overlong
   forms, no encoded surrogates (U+D800–U+DFFF), nothing above U+10FFFF.
   Otherwise `E_UTF8`. This check covers the entire input before parsing
   starts.
3. **Parse.** The input is parsed once, left to right, as a single JSON value
   (RFC 8259) surrounded by optional whitespace (U+0020, U+0009, U+000A,
   U+000D only). The first violation encountered, in input order, determines
   the error code:
   - any grammar violation, including a byte order mark (U+FEFF) at the start
     of the input, trailing non-whitespace content, an unescaped control
     character (U+0000–U+001F) inside a string, an invalid escape, and a
     number that cannot be completed (§2.2, case (a)) → `E_JSON`;
   - a string (member name or value) that, after escape decoding, contains a
     **lone surrogate** (an escaped `\uD800`–`\uDFFF` not forming a valid
     high/low pair) or a **noncharacter** (U+FDD0–U+FDEF, or any code point
     whose low 16 bits are 0xFFFE or 0xFFFF) → `E_STRING` (RFC 7493 §2.1);
   - a number token that is grammatical JSON but is not a permitted integer
     (§2.2) → `E_NUMBER`;
   - an object member name equal to an earlier member name of the same
     object, compared as sequences of Unicode code points after escape
     decoding, with no normalization → `E_DUPLICATE_KEY`;
   - opening an array or object at nesting depth 33 or more (the outermost
     value has depth 1) → `E_DEPTH`.

   **Detection points.** Each violation is detected at a byte offset of the
   input, its *detection point*. The error reported is the one with the
   smallest detection point. When two violations share a detection point, the
   order is `E_JSON`, `E_DEPTH`, `E_STRING`, `E_NUMBER`, `E_DUPLICATE_KEY`.
   End of input counts as offset N, where N is the input length.

   - `E_JSON`: the smallest offset k such that bytes [0, k] are not a prefix
     of any text matching the RFC 8259 grammar (with the whitespace and BOM
     rules above). This check uses only the grammar, not the profile rules of
     §2.2–§2.3. If the whole input is a proper prefix of a valid text, the
     detection point is N. So a token that starts where the grammar allows
     none is rejected at its first byte, before any check of its content:
     for example a member name with no comma before it, a number where `,`
     or `]` is required, a non-string member name, or any non-whitespace
     after the top-level value.
   - `E_DEPTH`: the offset of the `[` or `{` that opens depth 33.
   - `E_STRING`: the offset of the string's closing quote.
   - `E_NUMBER`: the offset of the last byte of the number token (§2.2), not
     of the byte that follows it.
   - `E_DUPLICATE_KEY`: the offset of the member name's closing quote (its
     own `E_STRING`, if any, wins by the tie order).

   Implementations MUST give the same result as a byte-by-byte recognizer
   that checks whether the input can still continue as valid JSON before
   running any content check on a token.

   Examples (input → first error): `{"a":1 "a":2}` → `E_JSON`;
   `["x" "\uD800"]` → `E_JSON`; `[1 1.0]` → `E_JSON`; `{1.0:2}` → `E_JSON`;
   `{} "\uDFFF"` → `E_JSON`; `[1.0x]` → `E_NUMBER`; `[1.0` (end of input) →
   `E_NUMBER`; `{"a":1,"a"` (end of input) → `E_DUPLICATE_KEY`.

### 2.2 Numbers

**Number token boundary.** A number starts when, at a value position, the
parser reads `-` or an ASCII digit. It then consumes bytes one at a time
through the RFC 8259 §6 grammar, restated exactly:

```
number = [ "-" ] int [ frac ] [ exp ]
int    = "0" / ( %x31-39 *%x30-39 )
frac   = "." 1*%x30-39
exp    = ( "e" / "E" ) [ "-" / "+" ] 1*%x30-39
```

Each byte is consumed while it can extend the bytes read so far toward a
string matching `number` (exponent digits may have leading zeros: `1e007` is
grammatical). When the next byte, or the end of input, cannot extend the
match:

- (a) if the bytes read so far are not a complete `number` (they end in `-`,
  `.`, `e`, `E`, `e+`, `e-`, `E+` or `E-`), the result is `E_JSON`;
- (b) otherwise the number token is exactly the bytes read so far. The
  permitted-integer check below runs on it (detection point: its last byte),
  and the following byte is then parsed as structure.

A `+` or `.` at a value position is `E_JSON`.

A number token is **permitted** if and only if:

- it matches `-?(0|[1-9][0-9]*)` exactly (no fraction, no exponent);
- it is not `-0`;
- its value is within the I-JSON safe range −(2^53 − 1) … 2^53 − 1.

A number token that is not permitted is `E_NUMBER`.

Examples (input → first error):

- `[1.0]`, `[1e3]`, `[1e007]`, `[1E+05]`, `[0e0]`, `[-0]`,
  `[9007199254740992]` → `E_NUMBER`
- `[-01]`, `[-00]` → `E_NUMBER` (token `-0`)
- `[1.5.3]` → `E_NUMBER` (token `1.5`); `[1.0-]` → `E_NUMBER` (token `1.0`);
  `[1e5e5]` → `E_NUMBER` (token `1e5`)
- `[01]`, `[00]`, `[0-1]` → `E_JSON` (token `0` is permitted; the next byte
  violates the grammar)
- `[1.]`, `[1.0e]`, `[1e+]`, `[-]`, `[.5]`, `[+1]`, `[-a]` → `E_JSON`
- `[9007199254740991]`, `[-9007199254740991]`, `[0]` → valid

Rationale: protocol objects (M1 to M6, M2b and M2b.1) contain no non-integer
numbers. Rejecting fractions and exponents, even integral ones such as `1.0`,
removes the ECMAScript number-formatting step of RFC 8785 §3.2.2.3 from the
interoperability surface.

### 2.3 Strings

- Strings carry any Unicode scalar value except noncharacters (§2.1).
- **No Unicode normalization** is applied, ever. The one-code-point string
  U+00E9 (LATIN SMALL LETTER E WITH ACUTE, escaped `"\u00e9"`) and the
  two-code-point string U+0065 U+0301 (escaped `"e\u0301"`) render alike but
  are different strings, different member names, and produce different
  canonical bytes and hashes.
- Escapes in the input are accepted in any valid form (`\u00e9`, `\u00E9`,
  `\/`, ...) and are decoded before any comparison; canonical output
  re-escapes per §3. Noncharacters are rejected whether written raw (as
  UTF-8, which passes the §2.1 UTF-8 check) or escaped.

## 3. Canonical serialization `warded-jcs-v1`

The canonical form `C(v)` of a value `v` parsed under `warded-json-v1` is its
RFC 8785 serialization. Because of §2, this reduces to:

- **Literals:** `true`, `false`, `null`.
- **Integers:** shortest decimal form: `0`, or an optional `-` followed by a
  non-zero digit and digits. (Identical to ECMAScript `Number.prototype.toString`
  for safe integers.)
- **Strings:** `"` + content + `"`, where:
  - U+0022 `"` → `\"`; U+005C `\` → `\\`;
  - U+0008 → `\b`, U+0009 → `\t`, U+000A → `\n`, U+000C → `\f`, U+000D → `\r`;
  - every other code point U+0000–U+001F → `\u00` + two **lowercase** hex digits;
  - every other code point (including U+007F, U+2028, U+2029, and all
    non-ASCII) is emitted as its UTF-8 bytes, unescaped. `/` is not escaped.
- **Arrays:** `[` + elements separated by `,` + `]`, order preserved.
- **Objects:** `{` + members separated by `,` + `}`, each member as
  `C(name) + ":" + C(value)`; members sorted by name, comparing names as
  sequences of **UTF-16 code units** (RFC 8785 §3.2.3), shortest first when
  one is a prefix of the other.
- No whitespace anywhere.

The output is UTF-8 bytes. Canonicalizing canonical bytes returns them
unchanged (idempotence).

Implementation note (non-normative): languages whose native string order is
by code point (Go, Rust) must convert names to UTF-16 to sort them. Code point
order and UTF-16 order differ only when names contain characters above U+FFFF
together with characters in U+E000–U+FFFF.

## 4. Encodings

### 4.0 Pattern notation

Syntax rules in Warded specifications are regular expressions written
`^...$`. A string S satisfies a pattern P if and only if P matches all of S,
from its first character to its last: `^` is the start of the string and `$`
the end of the string; neither ever matches at a line boundary or before a
final line feed (U+000A). Character classes such as `[a-z]` contain only the
listed ASCII code points (no locale or Unicode classes). `{m,n}` counts code
points (all Warded patterns are ASCII). Implementations in languages where `$`
can match before a trailing newline (Python `re`, PCRE, Perl, Ruby, Java
`find`) MUST use full-match semantics (`re.fullmatch`, `\A...\z`,
`Matcher.matches`) or an equivalent check.

### 4.1 Formats

| Name | Syntax | Rules |
|---|---|---|
| `b64url` | `^[A-Za-z0-9_-]*$` | RFC 4648 §5, **no padding**. The length modulo 4 MUST NOT be 1. Unused trailing bits MUST be zero: decoding then re-encoding MUST give back the input string exactly. |
| `hashref` | `^sha256:[0-9a-f]{64}$` | Lowercase hex of a 32-byte SHA-256 digest. Uppercase hex is invalid. |
| `timestamp` | `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$` | UTC only, no fractional seconds, no offset other than `Z`. Year 0001–9999; month 01–12; day valid for the month in the proleptic Gregorian calendar (leap years: divisible by 4 and not by 100, or divisible by 400); hour 00–23; minute 00–59; second 00–59 (no leap second). Because the format is fixed-width, timestamps compare correctly as strings (byte order). |
| `did:key` | see RFC-0002 §2.1, §3.1 | Ed25519 key identifier, 56 characters. Every signature names its key in this form; it is also an actor identifier. |
| `did:warded` | `^did:warded:[0-9a-f]{64}$` | Rotatable identity identifier (RFC-0002 §2.2, §3.2): `did:warded:` followed by the lowercase hex of `H("warded/v1/key-event-id", inception payload)` (§5), 75 characters. An actor identifier; it never names a key directly. |

### 4.2 Integer time arithmetic

Where a specification needs a duration between two timestamps (for
example RFC-0003 freshness and the `check=none` window, the key-state
freshness of RFC-0002 §7.6 (KeyFresh), and the request lifetime and step
QT of RFC-0007), it uses the function `secs(t)` defined here, and nothing
else. `secs(t)` maps a valid `timestamp` (§4.1) to the number of seconds
elapsed since 0001-01-01T00:00:00Z in the proleptic Gregorian calendar,
with no leap seconds.

For `t = YYYY-MM-DDThh:mm:ssZ`, read the decimal fields `Y` (year), `M`
(month), `D` (day), `h`, `mi`, `s` as integers. Then:

```
leap(Y) = (Y mod 4 = 0 and Y mod 100 ≠ 0) or (Y mod 400 = 0)
CUM     = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
y       = Y - 1
days    = 365·y + ⌊y/4⌋ - ⌊y/100⌋ + ⌊y/400⌋
          + CUM[M-1]                        (CUM indexed from 0)
          + (1 if M > 2 and leap(Y), else 0)
          + (D - 1)
secs(t) = days·86400 + h·3600 + mi·60 + s
```

Properties and rules:

- `y ≥ 0`, so every division is of non-negative integers and `⌊ ⌋` equals
  truncating integer division.
- `secs(0001-01-01T00:00:00Z) = 0` and `secs(9999-12-31T23:59:59Z) =
  315537897599`. Every value is in `[0, 2^53)`, and so is every
  intermediate value; all values are exactly representable as IEEE 754
  doubles (JavaScript `Number`).
- Expressions built from `secs()` values and protocol integers (such as
  `secs(at) - max_age`) are evaluated as **signed** mathematical integers and
  may be negative; their magnitude stays below 2^53.
- For valid timestamps, `secs(t1) < secs(t2)` if and only if `t1 < t2` as
  strings.
- Implementations MUST NOT use a platform date library (for example
  JavaScript `Date` or `Date.UTC`, which maps years 0–99 to 1900–1999) to
  compute `secs()`. They MUST compute the formula above with integer
  arithmetic.

Examples: `secs(0001-01-01T00:01:00Z) = 60`;
`secs(1970-01-01T00:00:00Z) = 62135596800`;
`secs(2000-03-01T00:00:00Z) - secs(2000-02-28T00:00:00Z) = 172800`
(2000 is a leap year); `secs(2100-03-01T00:00:00Z) -
secs(2100-02-28T00:00:00Z) = 86400` (2100 is not).

## 5. Hashing

All hashes are SHA-256 (FIPS 180-4) over a **domain-separated** input:

```
H(tag, v) = SHA-256( UTF8(tag) || 0x00 || C(v) )
hashref(tag, v) = "sha256:" || lowercase-hex( H(tag, v) )
```

Hash tags defined for `warded/0.8`:

| Tag | Used for |
|---|---|
| `warded/v1/agreement-version` | Agreement version identifier (RFC-0004 §5) |
| `warded/v1/delegation-id` | Delegation identifier `delegation_id` (RFC-0003 §6) |
| `warded/v1/revocation-status-id` | Revocation status identifier `status_id` (RFC-0003 §6) |
| `warded/v1/negotiation-id` | Negotiation identifier `negotiation_id`, over the genesis object (RFC-0005 §5.2) |
| `warded/v1/negotiation-event-id` | Negotiation event identifier `event_id`, over the event payload (RFC-0005 §6.4) |
| `warded/v1/key-event-id` | Key event identifier `event_id`, over the key event payload; for an inception, also the hex part of the `did:warded` identifier (RFC-0002 §2.2, §5.5) |
| `warded/v1/next-key` | Rotation-key commitment, over `{"key": k, "nonce": n}` with `n` the nonce of the committing key event (RFC-0002 §5.5) |
| `warded/v1/statement-seal` | Statement seal, over `{"tag": T, "payload": P}` with `T` the signature tag (§6.2) of the sealed statement and `P` its payload (RFC-0002 §5.5) |
| `warded/v1/witness-checkpoint-id` | Witness checkpoint identifier `checkpoint_id`, over the checkpoint payload (RFC-0002 §5.11) |
| `warded/v1/key-snapshot-id` | Key snapshot identifier `snapshot_id`, over the key snapshot object (RFC-0002 §5.12) |
| `warded/v1/request-id` | Request identifier `request_id`, over the request payload (RFC-0007 §6) |
| `warded/v1/request-args` | Arguments digest `args` of a request, over the arguments object (RFC-0007 §6) |

A tag never contains 0x00, so the input encoding is unambiguous.

Hash tags (this section) and signature tags (§6.2) are **disjoint
namespaces**: no string is registered as both, and a new tag MUST NOT reuse a
string registered in the other table. The `v1` in a tag names the
construction, not the protocol version; tags do not change when the bundle
`spec` value changes. A signature tag may appear as data inside a hashed
object (the `tag` member of a statement seal); that is not a registration
of the string as a hash tag.

For agreement objects, the tag `warded/v1/agreement-version`, `H` and
`hashref` with that tag, and the input and canonical forms of §2 and §3
are frozen for every later protocol version (RFC-0004 §4.1.1, S3): the
`version_id` and `agreement_id` of an agreement object never change with
the bundle `spec` value, which lets a later version carry an agreement
forward (RFC-0004 §4.1, ADR-0011).

Key events (RFC-0002 §5), witness checkpoints (RFC-0002 §5.11) and key
snapshots (RFC-0002 §5.12) carry **no `spec` member**: their format is
fixed by their `type` together with their tags, and does not change with
the bundle `spec` value. The tags are:

- for key events of both defined types, `"warded.key-event"` and
  `"warded.key-event.witnessed"` (RFC-0002 §5.10):
  `warded/v1/key-event-id`, `warded/v1/next-key` and
  `warded/v1/statement-seal` (this section) and `warded/v1/key-event`
  (§6.2). The two types use the same constructions, and never share an
  identifier or a signing input, because `type` is inside every hashed and
  signed payload;
- for witness checkpoints: `warded/v1/witness-checkpoint-id` (this section)
  and `warded/v1/witness-checkpoint` (§6.2);
- for key snapshots: `warded/v1/key-snapshot-id` (this section) and no
  signature tag, because a key snapshot is not signed (RFC-0002 §5.12).

Every verifier of `warded/0.6` or of a later version accepts key events of
type `"warded.key-event"` unchanged, and every verifier of `warded/0.8` or
of a later version witnessed key events, witness checkpoints and key
snapshots. A different key event format needs a new `type`, taken from the
reserved family `warded.key-event.*` that a verifier notes
(`E_UNSUPPORTED_KEY_EVENT`) rather than rejects when its version does not
define it. A new type reuses an existing tag where it uses the same
construction, and needs a new tag only where a construction changes
(RFC-0002 §5.8, §6.1; RFC-0004 §4.1.1, S4). A different key snapshot format
needs another `type` as well; it has no reserved family, because no bundle
holds a key snapshot and a verifier supplies only those that it can read.

## 6. Signature profile `Ed25519-warded-v1`

### 6.1 Algorithm

- Ed25519 as defined in RFC 8032 §5.1 (pure Ed25519: no prehash, no context).
- Signing is deterministic (RFC 8032). Implementations MUST use a maintained
  library for signing and for the verification equation; they MUST NOT
  implement the curve arithmetic themselves.
- The `alg` value is the exact string `Ed25519`.

### 6.2 Signing input

```
M(tag, payload) = UTF8(tag) || 0x00 || C(payload)
```

The signature is `Ed25519-Sign(sk, M(tag, payload))`. The signed bytes are the
**exact canonical bytes** of the payload, preceded by a fixed domain tag so
that a Warded signature can never be reinterpreted as a signature over another
kind of object or another protocol's message (ADR-0004).

Signature tags defined for `warded/0.8`:

| Tag | Used for |
|---|---|
| `warded/v1/consent` | Consent statements (RFC-0004 §6) |
| `warded/v1/delegation` | Delegations (RFC-0003 §4) |
| `warded/v1/revocation-status` | Revocation statuses (RFC-0003 §5) |
| `warded/v1/negotiation-event` | Negotiation events (RFC-0005 §6.3) |
| `warded/v1/key-event` | Key events of both types: inceptions and rotations (RFC-0002 §5.6, §5.10) |
| `warded/v1/witness-checkpoint` | Witness checkpoints (RFC-0002 §5.11) |
| `warded/v1/request` | Resource requests (RFC-0007 §4.2) |

### 6.3 Encoding

- A public key is 32 bytes (RFC 8032 encoding), carried inside a `did:key`
  identifier (RFC-0002). A `did:warded` identifier carries no key: a
  signature made for a `did:warded` actor names, in its `key` member, the
  `did:key` that signed, and RFC-0002 §7 decides whether that key counts
  for the actor.
- A signature is 64 bytes `R || S`, carried as `b64url` (86 characters).

### 6.4 Strict verification

Ed25519 libraries disagree on edge cases (non-canonical encodings,
small-order points, cofactored versus cofactorless equations). To make every
conforming verifier return the same answer, verification of a signature
`sig` by public key `A` over message `M` proceeds as follows:

1. `sig` decodes (`b64url`) to exactly 64 bytes. Let `R = sig[0:32]`,
   `S = sig[32:64]`.
2. `S`, read as a little-endian unsigned integer, is strictly less than
   `L = 2^252 + 27742317777372353535851937790883648493`.
3. `R` has a **canonical y-coordinate encoding** (a byte check only; `R` is
   not decoded): the little-endian integer of `R` with bit 255 cleared is
   strictly less than `p = 2^255 − 19`.
4. `R` is not in the **rejected encodings** list (§6.5).
5. `Ed25519-Verify(A, M, sig)` with a maintained library returns true. The
   verification is **cofactorless**: with `k = SHA-512(R || A || M) mod L`,
   the signature is valid if and only if the RFC 8032 encoding of
   `[S]B − [k]A` equals the 32 bytes `R`. `R` is never decoded to a point.
   (This is the behaviour of Go `crypto/ed25519` and of OpenSSL; libraries
   implementing the cofactored equation, such as ZIP-215 verifiers, are not
   conforming.)

Steps 1–4 failing is `E_SIGNATURE_ENCODING`; step 5 failing is `E_SIGNATURE`
(RFC-0004 error codes). Steps 1–4 do not guarantee that `R` or `A` decode to
curve points: a value that passes them but is not a point fails step 5
(`E_SIGNATURE`). Verifiers MUST NOT perform their own point decompression to
report it differently, and any exception raised by the library while
importing the key or verifying MUST be reported as `E_SIGNATURE`. The public key `A` itself is validated when the
`did:key` identifier is validated (RFC-0002 §3.1): canonical encoding and not in
the rejected encodings list.

### 6.5 Rejected point encodings

The following 32-byte encodings (lowercase hex) MUST be rejected as public
keys and as `R`. They are the canonical encodings of the eight points of small
order, plus the two encodings of x = 0 points with the sign bit set (which
RFC 8032 decoding rejects but some libraries accept as the identity or the
order-2 point):

```
0100000000000000000000000000000000000000000000000000000000000000   order 1 (identity)
ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f   order 2
0000000000000000000000000000000000000000000000000000000000000000   order 4
0000000000000000000000000000000000000000000000000000000000000080   order 4
26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05   order 8
26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85   order 8
c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a   order 8
c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa   order 8
0100000000000000000000000000000000000000000000000000000000000080   x = 0 with sign bit (invalid)
ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff   x = 0 with sign bit (invalid)
```

Non-canonical encodings (y ≥ p) are already rejected by the canonicality
check, so their small-order aliases need no separate entries.

### 6.6 What a valid signature means

A valid signature proves only that the holder of the private key for `A`
produced it over these exact bytes. It does **not** prove that the key holder
had the authority to commit anyone, that a declared timestamp is true, or that
the key was not compromised (RFC-0002 §9, RFC-0004 §9). Authority to consent
for another actor is established only by a delegation chain (RFC-0003), and
the standing of a key for a `did:warded` identity only by that identity's key
events (RFC-0002 §7).

## 7. Security considerations

- **Canonicalization ambiguity** is removed by restricting input (§2), not by
  normalizing it. A verifier never "repairs" input.
- **Duplicate keys** are rejected because parsers disagree on which value
  wins; accepting them would let two verifiers see different objects behind
  the same signature.
- **Unicode:** without normalization, visually identical strings can differ.
  This is intentional (no implicit transformation of signed content) and
  means applications that display signed text should flag confusable or
  invisible characters to humans.
- **Ed25519 edge cases** are pinned in §6.4; the required vectors, including
  inputs that cofactored verifiers accept and cofactorless verifiers reject,
  are listed in `testvectors/README.md`.
