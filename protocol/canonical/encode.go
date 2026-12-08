// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package canonical

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"unicode/utf16"
)

// Encode returns the warded-jcs-v1 canonical bytes of v (RFC-0006 §3):
// no whitespace, object members sorted by UTF-16 code units, strings
// escaped per §3. v is expected to come from Parse or to respect the same
// profile; Encode does not validate it.
func Encode(v Value) []byte {
	return appendValue(nil, v)
}

func appendValue(dst []byte, v Value) []byte {
	switch v.Kind {
	case KindNull:
		return append(dst, "null"...)
	case KindBool:
		if v.Bool {
			return append(dst, "true"...)
		}
		return append(dst, "false"...)
	case KindNumber:
		return strconv.AppendInt(dst, v.Int, 10)
	case KindString:
		return AppendString(dst, v.Str)
	case KindArray:
		dst = append(dst, '[')
		for i, e := range v.Elems {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendValue(dst, e)
		}
		return append(dst, ']')
	case KindObject:
		ms := slices.Clone(v.Members)
		slices.SortFunc(ms, func(a, b Member) int { return CompareUTF16(a.Name, b.Name) })
		dst = append(dst, '{')
		for i, m := range ms {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = AppendString(dst, m.Name)
			dst = append(dst, ':')
			dst = appendValue(dst, m.Value)
		}
		return append(dst, '}')
	}
	panic("canonical: invalid kind")
}

// CompareUTF16 compares a and b as sequences of UTF-16 code units
// (RFC 8785 §3.2.3); a proper prefix sorts first.
func CompareUTF16(a, b string) int {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	return slices.Compare(ua, ub)
}

// AppendString appends the canonical JSON form of s (RFC-0006 §3): `"` and
// `\` escaped, the five short control escapes, other C0 controls as
// \u00xx with lowercase hex, everything else raw.
func AppendString(dst []byte, s string) []byte {
	const hexdigits = "0123456789abcdef"
	dst = append(dst, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			dst = append(dst, '\\', '"')
		case '\\':
			dst = append(dst, '\\', '\\')
		case '\b':
			dst = append(dst, '\\', 'b')
		case '\t':
			dst = append(dst, '\\', 't')
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\f':
			dst = append(dst, '\\', 'f')
		case '\r':
			dst = append(dst, '\\', 'r')
		default:
			if c < 0x20 {
				dst = append(dst, '\\', 'u', '0', '0', hexdigits[c>>4], hexdigits[c&0xF])
			} else {
				dst = append(dst, c)
			}
		}
	}
	return append(dst, '"')
}

// H computes SHA-256(UTF8(tag) || 0x00 || C(v)) (RFC-0006 §5).
func H(tag string, v Value) [32]byte {
	h := sha256.New()
	h.Write([]byte(tag))
	h.Write([]byte{0})
	h.Write(Encode(v))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// HashRef returns "sha256:" followed by the lowercase hex of H(tag, v).
func HashRef(tag string, v Value) string {
	d := H(tag, v)
	return "sha256:" + hex.EncodeToString(d[:])
}
