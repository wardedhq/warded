// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Package identity implements the actor identifiers of RFC-0002: did:key
// restricted to Ed25519 (rules 1–6) and the syntax of did:warded (rule
// W1), whose key state is defined by key events (package keylog); the
// strict b64url encoding of RFC-0006 §4.1; and the strict Ed25519
// verification profile of RFC-0006 §6.4–§6.5.
//
// It never performs curve arithmetic: key and R checks are byte checks,
// and the verification equation is delegated to crypto/ed25519.
package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"strings"
)

// Error codes reported by this package (RFC-0004 §11).
const (
	ESchema            = "E_SCHEMA"
	EKey               = "E_KEY"
	ESignatureEncoding = "E_SIGNATURE_ENCODING"
	ESignature         = "E_SIGNATURE"
)

// Error is a validation failure carrying an RFC-0004 error code.
type Error struct {
	Code   string
	Reason string
}

func (e *Error) Error() string { return e.Code + ": " + e.Reason }

func fail(code, reason string) *Error { return &Error{Code: code, Reason: reason} }

// DIDKeyPrefix is the fixed prefix of a did:key identifier.
const DIDKeyPrefix = "did:key:z"

// DIDKeyLength is the exact length of a valid did:key identifier.
const DIDKeyLength = 56

// DIDWardedPrefix is the fixed prefix of a did:warded identifier
// (RFC-0002 §2.2).
const DIDWardedPrefix = "did:warded:"

// DIDWardedLength is the exact length of a valid did:warded identifier:
// the prefix and 64 lowercase hex digits.
const DIDWardedLength = 75

// IsDIDWarded applies rule W1 of RFC-0002 §3.2: s matches
// ^did:warded:[0-9a-f]{64}$.
func IsDIDWarded(s string) bool {
	if len(s) != DIDWardedLength || s[:len(DIDWardedPrefix)] != DIDWardedPrefix {
		return false
	}
	for i := len(DIDWardedPrefix); i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// IsActorSyntax applies the syntax rules of RFC-0002 §3.3 to a member that
// accepts both forms: s is a did:key satisfying rules 1–4, or a did:warded
// satisfying W1. The key validity rules 5–6 are not checked.
func IsActorSyntax(s string) bool {
	if strings.HasPrefix(s, DIDWardedPrefix) {
		return IsDIDWarded(s)
	}
	_, err := ParseDIDKey(s)
	return err == nil
}

// IsWarded reports whether the actor identifier s, whose syntax was
// already checked, is a did:warded (otherwise it is a did:key).
func IsWarded(s string) bool { return strings.HasPrefix(s, DIDWardedPrefix) }

// ed25519PubCodec is the unsigned-varint multicodec prefix ed25519-pub.
var ed25519PubCodec = [2]byte{0xED, 0x01}

// EncodeDIDKey returns the did:key identifier of a 32-byte Ed25519 public
// key (RFC-0002 §2.1). It does not validate the key.
func EncodeDIDKey(pub []byte) string {
	b := make([]byte, 0, 34)
	b = append(b, ed25519PubCodec[:]...)
	b = append(b, pub...)
	return DIDKeyPrefix + Base58Encode(b)
}

// ParseDIDKey applies the syntax rules 1–4 of RFC-0002 §3.1 and returns the
// 32-byte public key. A failure is an *Error with code E_SCHEMA. Rule 1
// (pattern and length) is checked before any base58 decoding.
func ParseDIDKey(s string) ([]byte, error) {
	// Rule 1: ^did:key:z[1-9A-HJ-NP-Za-km-z]{47}$
	if len(s) != DIDKeyLength || s[:len(DIDKeyPrefix)] != DIDKeyPrefix {
		return nil, fail(ESchema, "did:key: bad prefix or length")
	}
	enc := s[len(DIDKeyPrefix):]
	for i := 0; i < len(enc); i++ {
		if b58index[enc[i]] < 0 {
			return nil, fail(ESchema, "did:key: character outside the base58btc alphabet")
		}
	}
	// Rule 2: decodes to exactly 34 bytes.
	raw, ok := Base58Decode(enc)
	if !ok || len(raw) != 34 {
		return nil, fail(ESchema, "did:key: does not decode to 34 bytes")
	}
	// Rule 3: ed25519-pub multicodec prefix.
	if raw[0] != ed25519PubCodec[0] || raw[1] != ed25519PubCodec[1] {
		return nil, fail(ESchema, "did:key: multicodec is not ed25519-pub")
	}
	// Rule 4: canonical re-encoding.
	if Base58Encode(raw) != enc {
		return nil, fail(ESchema, "did:key: non-canonical base58btc encoding")
	}
	return raw[2:], nil
}

// CheckKey applies the key validity rules 5–6 of RFC-0002 §3.1 to a 32-byte
// public key. A failure is an *Error with code E_KEY.
func CheckKey(pub []byte) error {
	if len(pub) != 32 {
		return fail(EKey, "public key is not 32 bytes")
	}
	if !IsCanonicalY(pub) {
		return fail(EKey, "public key has a non-canonical y-coordinate")
	}
	if IsRejectedEncoding(pub) {
		return fail(EKey, "public key is a rejected small-order or invalid encoding")
	}
	return nil
}

// ValidateDIDKey applies all rules of RFC-0002 §3.1 in order.
func ValidateDIDKey(s string) ([]byte, error) {
	pub, err := ParseDIDKey(s)
	if err != nil {
		return nil, err
	}
	if err := CheckKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// fieldP is p = 2^255 - 19, little-endian.
var fieldP = [32]byte{
	0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
}

// groupL is L = 2^252 + 27742317777372353535851937790883648493,
// little-endian.
var groupL = [32]byte{
	0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
	0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
}

// lessLE reports whether little-endian a < little-endian b.
func lessLE(a, b *[32]byte) bool {
	for i := 31; i >= 0; i-- {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// IsCanonicalY reports whether the 32-byte encoding b, with bit 255
// cleared, is a little-endian integer strictly less than p.
func IsCanonicalY(b []byte) bool {
	if len(b) != 32 {
		return false
	}
	var y [32]byte
	copy(y[:], b)
	y[31] &= 0x7f
	return lessLE(&y, &fieldP)
}

// IsScalarReduced reports whether the 32-byte little-endian s is < L.
func IsScalarReduced(s []byte) bool {
	if len(s) != 32 {
		return false
	}
	var v [32]byte
	copy(v[:], s)
	return lessLE(&v, &groupL)
}

// RejectedEncodings lists the ten encodings of RFC-0006 §6.5 (lowercase
// hex), in the order of the specification.
var RejectedEncodings = []string{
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
}

// IsRejectedEncoding reports whether b is one of RFC-0006 §6.5.
func IsRejectedEncoding(b []byte) bool {
	for _, h := range RejectedEncodings {
		r, _ := hex.DecodeString(h)
		if bytes.Equal(b, r) {
			return true
		}
	}
	return false
}

// CheckSignatureEncoding applies RFC-0006 §6.4 steps 1–4 to the b64url
// signature value and returns the 64 signature bytes. A failure is an
// *Error with code E_SIGNATURE_ENCODING.
func CheckSignatureEncoding(value string) ([]byte, error) {
	// Step 1: b64url decoding to exactly 64 bytes.
	sig, ok := DecodeB64URL(value)
	if !ok {
		return nil, fail(ESignatureEncoding, "signature is not canonical b64url")
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fail(ESignatureEncoding, "signature is not 64 bytes")
	}
	r, s := sig[:32], sig[32:]
	// Step 2: S < L.
	if !IsScalarReduced(s) {
		return nil, fail(ESignatureEncoding, "S is not reduced modulo L")
	}
	// Step 3: R has a canonical y-coordinate (byte check only).
	if !IsCanonicalY(r) {
		return nil, fail(ESignatureEncoding, "R has a non-canonical y-coordinate")
	}
	// Step 4: R is not a rejected encoding.
	if IsRejectedEncoding(r) {
		return nil, fail(ESignatureEncoding, "R is a rejected small-order or invalid encoding")
	}
	return sig, nil
}

// VerifySignature runs RFC-0006 §6.4 steps 1–5 for a signature value
// (b64url) by public key pub over msg. pub must already have been
// validated (RFC-0002 §3). Steps 1–4 failing is E_SIGNATURE_ENCODING;
// step 5 failing, including any panic of the library, is E_SIGNATURE.
func VerifySignature(pub []byte, msg []byte, value string) error {
	sig, err := CheckSignatureEncoding(value)
	if err != nil {
		return err
	}
	if !ed25519Verify(pub, msg, sig) {
		return fail(ESignature, "signature does not verify")
	}
	return nil
}

// ed25519Verify is step 5: the cofactorless verification of Go
// crypto/ed25519 (pure Ed25519). Any panic is a failure.
func ed25519Verify(pub, msg, sig []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), msg, sig)
}
