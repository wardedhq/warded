// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package canonical

import (
	"strconv"
	"unicode/utf8"
)

// Error codes of RFC-0006 §2.1.
const (
	ESize         = "E_SIZE"
	EUTF8         = "E_UTF8"
	EJSON         = "E_JSON"
	EString       = "E_STRING"
	ENumber       = "E_NUMBER"
	EDuplicateKey = "E_DUPLICATE_KEY"
	EDepth        = "E_DEPTH"
)

// MaxSize is the largest accepted input, in bytes (RFC-0006 §2.1 rule 1).
const MaxSize = 1 << 20

// MaxDepth is the deepest accepted nesting; opening a container at depth
// MaxDepth+1 is E_DEPTH (RFC-0006 §2.1).
const MaxDepth = 32

// maxSafe is 2^53 - 1.
const maxSafe = 1<<53 - 1

// Error is a warded-json-v1 rejection. Offset is the detection point
// (RFC-0006 §2.1), or -1 for E_SIZE and E_UTF8.
type Error struct {
	Code   string
	Offset int
}

func (e *Error) Error() string {
	if e.Offset < 0 {
		return e.Code
	}
	return e.Code + " at offset " + strconv.Itoa(e.Offset)
}

// Parse checks data against warded-json-v1 (RFC-0006 §2) and returns the
// parsed value. On failure the error is an *Error carrying the code of the
// rule with the smallest detection point.
//
// The parser is a single left-to-right pass. Every violation is reported
// at its detection point: grammar errors (E_JSON) at the first byte that
// cannot continue a valid text, E_DEPTH at the opening bracket, E_STRING
// and E_DUPLICATE_KEY at the string's closing quote, E_NUMBER at the last
// byte of the number token. Because a token's content is only judged once
// the grammar has reached its detection point, the first error met is the
// one with the smallest detection point.
func Parse(data []byte) (Value, error) {
	if len(data) > MaxSize {
		return Value{}, &Error{Code: ESize, Offset: -1}
	}
	if !utf8.Valid(data) {
		return Value{}, &Error{Code: EUTF8, Offset: -1}
	}
	p := parser{b: data}
	p.skipWS()
	v, err := p.value(1)
	if err != nil {
		return Value{}, err
	}
	p.skipWS()
	if p.i != len(p.b) {
		return Value{}, p.fail(EJSON, p.i)
	}
	return v, nil
}

// Canonicalize parses data under warded-json-v1 and returns its
// warded-jcs-v1 canonical bytes.
func Canonicalize(data []byte) ([]byte, error) {
	v, err := Parse(data)
	if err != nil {
		return nil, err
	}
	return Encode(v), nil
}

type parser struct {
	b []byte
	i int
}

func (p *parser) fail(code string, off int) *Error { return &Error{Code: code, Offset: off} }

func (p *parser) skipWS() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

// value parses one value starting at p.i (whitespace already skipped).
// depth is the nesting depth the value would have if it is a container.
func (p *parser) value(depth int) (Value, error) {
	if p.i >= len(p.b) {
		return Value{}, p.fail(EJSON, len(p.b))
	}
	switch c := p.b[p.i]; {
	case c == '{':
		if depth > MaxDepth {
			return Value{}, p.fail(EDepth, p.i)
		}
		return p.object(depth)
	case c == '[':
		if depth > MaxDepth {
			return Value{}, p.fail(EDepth, p.i)
		}
		return p.array(depth)
	case c == '"':
		s, err := p.str()
		if err != nil {
			return Value{}, err
		}
		return String(s), nil
	case c == 't':
		return Bool(true), p.literal("true")
	case c == 'f':
		return Bool(false), p.literal("false")
	case c == 'n':
		return Null(), p.literal("null")
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		return Value{}, p.fail(EJSON, p.i)
	}
}

func (p *parser) literal(lit string) error {
	for j := 0; j < len(lit); j++ {
		if p.i >= len(p.b) {
			return p.fail(EJSON, len(p.b))
		}
		if p.b[p.i] != lit[j] {
			return p.fail(EJSON, p.i)
		}
		p.i++
	}
	return nil
}

func (p *parser) array(depth int) (Value, error) {
	p.i++ // '['
	elems := []Value{}
	p.skipWS()
	if p.i < len(p.b) && p.b[p.i] == ']' {
		p.i++
		return Array(elems...), nil
	}
	for {
		p.skipWS()
		v, err := p.value(depth + 1)
		if err != nil {
			return Value{}, err
		}
		elems = append(elems, v)
		p.skipWS()
		if p.i >= len(p.b) {
			return Value{}, p.fail(EJSON, len(p.b))
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case ']':
			p.i++
			return Array(elems...), nil
		default:
			return Value{}, p.fail(EJSON, p.i)
		}
	}
}

func (p *parser) object(depth int) (Value, error) {
	p.i++ // '{'
	members := []Member{}
	seen := map[string]struct{}{}
	p.skipWS()
	if p.i < len(p.b) && p.b[p.i] == '}' {
		p.i++
		return Object(members...), nil
	}
	for {
		p.skipWS()
		if p.i >= len(p.b) {
			return Value{}, p.fail(EJSON, len(p.b))
		}
		if p.b[p.i] != '"' {
			return Value{}, p.fail(EJSON, p.i)
		}
		name, err := p.str()
		if err != nil {
			return Value{}, err
		}
		if _, dup := seen[name]; dup {
			// Detection point: the closing quote of the member name.
			return Value{}, p.fail(EDuplicateKey, p.i-1)
		}
		seen[name] = struct{}{}
		p.skipWS()
		if p.i >= len(p.b) {
			return Value{}, p.fail(EJSON, len(p.b))
		}
		if p.b[p.i] != ':' {
			return Value{}, p.fail(EJSON, p.i)
		}
		p.i++
		p.skipWS()
		v, err := p.value(depth + 1)
		if err != nil {
			return Value{}, err
		}
		members = append(members, Member{Name: name, Value: v})
		p.skipWS()
		if p.i >= len(p.b) {
			return Value{}, p.fail(EJSON, len(p.b))
		}
		switch p.b[p.i] {
		case ',':
			p.i++
		case '}':
			p.i++
			return Object(members...), nil
		default:
			return Value{}, p.fail(EJSON, p.i)
		}
	}
}

// isNoncharacter reports whether cp is a Unicode noncharacter
// (U+FDD0..U+FDEF, or low 16 bits 0xFFFE or 0xFFFF).
func isNoncharacter(cp rune) bool {
	return (cp >= 0xFDD0 && cp <= 0xFDEF) || cp&0xFFFE == 0xFFFE
}

func hexVal(c byte) (rune, bool) {
	switch {
	case c >= '0' && c <= '9':
		return rune(c - '0'), true
	case c >= 'a' && c <= 'f':
		return rune(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return rune(c-'A') + 10, true
	}
	return 0, false
}

// str parses a string starting at the opening quote at p.i and leaves p.i
// after the closing quote. Content errors (lone surrogates,
// noncharacters) are remembered and reported at the closing quote, after
// the grammar has accepted the whole string.
func (p *parser) str() (string, error) {
	p.i++ // opening quote
	var out []byte
	bad := false
	pendingHigh := false // an escaped high surrogate awaits its low half
	var high rune
	for {
		if p.i >= len(p.b) {
			return "", p.fail(EJSON, len(p.b))
		}
		c := p.b[p.i]
		switch {
		case c == '"':
			if pendingHigh {
				bad = true
			}
			close := p.i
			p.i++
			if bad {
				return "", p.fail(EString, close)
			}
			return string(out), nil
		case c < 0x20:
			return "", p.fail(EJSON, p.i)
		case c == '\\':
			p.i++
			if p.i >= len(p.b) {
				return "", p.fail(EJSON, len(p.b))
			}
			e := p.b[p.i]
			if e == 'u' {
				var u rune
				for j := 1; j <= 4; j++ {
					if p.i+j >= len(p.b) {
						return "", p.fail(EJSON, len(p.b))
					}
					h, ok := hexVal(p.b[p.i+j])
					if !ok {
						return "", p.fail(EJSON, p.i+j)
					}
					u = u<<4 | h
				}
				p.i += 5
				if pendingHigh {
					pendingHigh = false
					if u >= 0xDC00 && u <= 0xDFFF {
						cp := 0x10000 + (high-0xD800)<<10 + (u - 0xDC00)
						if isNoncharacter(cp) {
							bad = true
						}
						out = utf8.AppendRune(out, cp)
						continue
					}
					bad = true // lone high surrogate
				}
				switch {
				case u >= 0xD800 && u <= 0xDBFF:
					pendingHigh, high = true, u
				case u >= 0xDC00 && u <= 0xDFFF:
					bad = true // lone low surrogate
				default:
					if isNoncharacter(u) {
						bad = true
					}
					out = utf8.AppendRune(out, u)
				}
				continue
			}
			var d byte
			switch e {
			case '"', '\\', '/':
				d = e
			case 'b':
				d = '\b'
			case 'f':
				d = '\f'
			case 'n':
				d = '\n'
			case 'r':
				d = '\r'
			case 't':
				d = '\t'
			default:
				return "", p.fail(EJSON, p.i)
			}
			if pendingHigh {
				pendingHigh, bad = false, true
			}
			out = append(out, d)
			p.i++
		default:
			if pendingHigh {
				pendingHigh, bad = false, true
			}
			// The whole input is valid UTF-8 (checked before parsing).
			r, size := utf8.DecodeRune(p.b[p.i:])
			if isNoncharacter(r) {
				bad = true
			}
			out = append(out, p.b[p.i:p.i+size]...)
			p.i += size
		}
	}
}

// number scans a number token per the boundary rule of RFC-0006 §2.2.
func (p *parser) number() (Value, error) {
	const (
		sStart = iota // nothing read
		sMinus        // "-"
		sZero         // int is "0"
		sInt          // int with non-zero first digit
		sDot          // "."
		sFrac         // frac digits
		sE            // "e" / "E"
		sESign        // exponent sign
		sExp          // exponent digits
	)
	start := p.i
	st := sStart
	frac := false
loop:
	for p.i < len(p.b) {
		c := p.b[p.i]
		digit := c >= '0' && c <= '9'
		next := -1
		switch st {
		case sStart:
			switch {
			case c == '-':
				next = sMinus
			case c == '0':
				next = sZero
			case digit:
				next = sInt
			}
		case sMinus:
			switch {
			case c == '0':
				next = sZero
			case digit:
				next = sInt
			}
		case sZero, sInt:
			switch {
			case digit && st == sInt:
				next = sInt
			case c == '.':
				next = sDot
			case c == 'e' || c == 'E':
				next = sE
			}
		case sDot, sFrac:
			switch {
			case digit:
				next = sFrac
			case st == sFrac && (c == 'e' || c == 'E'):
				next = sE
			}
		case sE:
			switch {
			case c == '+' || c == '-':
				next = sESign
			case digit:
				next = sExp
			}
		case sESign, sExp:
			if digit {
				next = sExp
			}
		}
		if next < 0 {
			break loop
		}
		if next == sDot || next == sE {
			frac = true
		}
		st = next
		p.i++
	}
	switch st {
	case sZero, sInt, sFrac, sExp:
	default:
		// (a) the bytes read cannot be completed into a number.
		return Value{}, p.fail(EJSON, p.i)
	}
	// (b) the token is b[start:p.i]; detection point is its last byte.
	last := p.i - 1
	tok := p.b[start:p.i]
	if frac {
		return Value{}, p.fail(ENumber, last)
	}
	neg := tok[0] == '-'
	digits := tok
	if neg {
		digits = tok[1:]
	}
	if neg && len(digits) == 1 && digits[0] == '0' {
		return Value{}, p.fail(ENumber, last) // -0
	}
	if len(digits) > 16 {
		return Value{}, p.fail(ENumber, last)
	}
	var n int64
	for _, d := range digits {
		n = n*10 + int64(d-'0')
	}
	if n > maxSafe {
		return Value{}, p.fail(ENumber, last)
	}
	if neg {
		n = -n
	}
	return Int(n), nil
}
