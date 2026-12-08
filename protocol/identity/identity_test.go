// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	if err != nil {
		return "?"
	}
	return ""
}

func testKey(name string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte("warded test vector key: " + name))
	return ed25519.NewKeyFromSeed(s[:])
}

func TestBase58(t *testing.T) {
	tests := []struct {
		raw []byte
		enc string
	}{
		{[]byte("hello world"), "StV1DL6CwTryKyV"},
		{[]byte{0, 0, 1}, "112"},
		{[]byte{}, ""},
		{[]byte{0}, "1"},
		{[]byte{0xff}, "5Q"},
	}
	for _, tc := range tests {
		if got := Base58Encode(tc.raw); got != tc.enc {
			t.Errorf("encode %x = %q, want %q", tc.raw, got, tc.enc)
		}
		dec, ok := Base58Decode(tc.enc)
		if !ok || !bytes.Equal(dec, tc.raw) {
			t.Errorf("decode %q = %x, %v", tc.enc, dec, ok)
		}
	}
	for _, bad := range []string{"0", "O", "I", "l", "+", "a b"} {
		if _, ok := Base58Decode(bad); ok {
			t.Errorf("decode %q should fail", bad)
		}
	}
}

func TestDIDKeyRoundTrip(t *testing.T) {
	// Expected identifier cross-checked with Node.js crypto (OpenSSL).
	const aliceDID = "did:key:z6MkgMZscj5zZd6sK6PxA6fyPnbdha8ngs5gajiPsqKhCLS7"
	pub := testKey("alice").Public().(ed25519.PublicKey)
	if got := EncodeDIDKey(pub); got != aliceDID {
		t.Fatalf("EncodeDIDKey = %s", got)
	}
	got, err := ValidateDIDKey(aliceDID)
	if err != nil || !bytes.Equal(got, pub) {
		t.Fatalf("ValidateDIDKey: %x, %v", got, err)
	}
}

func TestDIDKeySyntax(t *testing.T) {
	good := EncodeDIDKey(testKey("bob").Public().(ed25519.PublicKey))
	x25519 := Base58Encode(append([]byte{0xEC, 0x01}, make([]byte, 32)...))
	lead := Base58Encode(append([]byte{0x00, 0xED, 0x01}, bytes.Repeat([]byte{7}, 31)...))
	tests := map[string]string{
		"55 chars":        good[:55],
		"57 chars":        good + "z",
		"huge":            DIDKeyPrefix + strings.Repeat("z", 100000),
		"prefix case":     "did:key:Z" + good[9:],
		"other method":    "did:web:z" + good[9:],
		"bad char 0":      good[:30] + "0" + good[31:],
		"trailing LF":     good[:55] + "\n",
		"35 bytes":        DIDKeyPrefix + strings.Repeat("z", 47),
		"x25519 codec":    DIDKeyPrefix + x25519,
		"leading one":     DIDKeyPrefix + lead,
		"empty":           "",
		"non-ascii char":  good[:54] + "\U000000E9",
		"prefix only":     DIDKeyPrefix,
		"multibase other": "did:key:m" + good[9:],
	}
	for name, s := range tests {
		if _, err := ParseDIDKey(s); code(err) != ESchema {
			t.Errorf("%s: want E_SCHEMA, got %v", name, err)
		}
	}
	if len(DIDKeyPrefix+x25519) != DIDKeyLength || len(DIDKeyPrefix+lead) != DIDKeyLength {
		t.Fatal("test identifiers must have the valid length to exercise rules 2-4")
	}
}

func TestCheckKey(t *testing.T) {
	for _, h := range RejectedEncodings {
		k, _ := hex.DecodeString(h)
		if err := CheckKey(k); code(err) != EKey {
			t.Errorf("%s: want E_KEY, got %v", h, err)
		}
		// The did:key of a rejected key is syntactically valid.
		d := EncodeDIDKey(k)
		if _, err := ParseDIDKey(d); err != nil {
			t.Errorf("%s: syntax should pass: %v", h, err)
		}
		if _, err := ValidateDIDKey(d); code(err) != EKey {
			t.Errorf("%s: ValidateDIDKey want E_KEY, got %v", h, err)
		}
	}
	p := append([]byte{0xed}, bytes.Repeat([]byte{0xff}, 30)...)
	p = append(p, 0x7f)
	if err := CheckKey(p); code(err) != EKey {
		t.Errorf("y = p: want E_KEY, got %v", err)
	}
	if err := CheckKey(make([]byte, 31)); code(err) != EKey {
		t.Errorf("short key: want E_KEY, got %v", err)
	}
	pm1 := bytes.Clone(p)
	pm1[0] = 0xec // p - 1: canonical
	pm1[31] |= 0x80
	if !IsCanonicalY(pm1) {
		t.Error("p - 1 with sign bit is canonical")
	}
	if err := CheckKey(testKey("alice").Public().(ed25519.PublicKey)); err != nil {
		t.Errorf("valid key rejected: %v", err)
	}
}

func TestB64URL(t *testing.T) {
	ok := map[string][]byte{"": {}, "AA": {0}, "AAA": {0, 0}, "AAAA": {0, 0, 0}, "_-8": {0xff, 0xef}}
	for s, want := range ok {
		got, valid := DecodeB64URL(s)
		if !valid || !bytes.Equal(got, want) {
			t.Errorf("%q: got %x %v", s, got, valid)
		}
	}
	for _, s := range []string{"A", "AAAAA", "AB", "AAB", "AA==", "AA=", "A+", "A/", "AA\n", "\nAA", "AA AA", "AA\r"} {
		if _, valid := DecodeB64URL(s); valid {
			t.Errorf("%q should be rejected", s)
		}
	}
	if EncodeB64URL([]byte{0xff, 0xef}) != "_-8" {
		t.Fatal("EncodeB64URL")
	}
}

func TestVerifySignature(t *testing.T) {
	sk := testKey("bob")
	pub := sk.Public().(ed25519.PublicKey)
	msg := []byte("warded/v1/consent\x00{}")
	sig := ed25519.Sign(sk, msg)
	good := EncodeB64URL(sig)
	if err := VerifySignature(pub, msg, good); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if err := VerifySignature(pub, append(msg, 'x'), good); code(err) != ESignature {
		t.Fatalf("modified message: %v", err)
	}
	// S = L.
	l := bytes.Clone(groupL[:])
	if err := VerifySignature(pub, msg, EncodeB64URL(append(bytes.Clone(sig[:32]), l...))); code(err) != ESignatureEncoding {
		t.Fatalf("S = L: %v", err)
	}
	// R rejected.
	for _, h := range RejectedEncodings {
		r, _ := hex.DecodeString(h)
		if err := VerifySignature(pub, msg, EncodeB64URL(append(r, sig[32:]...))); code(err) != ESignatureEncoding {
			t.Fatalf("R = %s: %v", h, err)
		}
	}
	// R non-canonical.
	if err := VerifySignature(pub, msg, EncodeB64URL(append(bytes.Repeat([]byte{0xff}, 32), sig[32:]...))); code(err) != ESignatureEncoding {
		t.Fatalf("R = ff..ff: %v", err)
	}
	// Bad encodings and lengths.
	for _, v := range []string{good[:85], good + "A", good + "==", "", "AAAA"} {
		if err := VerifySignature(pub, msg, v); code(err) != ESignatureEncoding {
			t.Fatalf("%q: %v", v, err)
		}
	}
	// Keys the library cannot use: no panic, E_SIGNATURE.
	notPoint := make([]byte, 32)
	notPoint[0] = 2 // y = 2 is not on the curve
	for _, k := range [][]byte{notPoint, nil, make([]byte, 31)} {
		if err := VerifySignature(k, msg, good); code(err) != ESignature {
			t.Fatalf("key %x: %v", k, err)
		}
	}
	if !strings.Contains(VerifySignature(pub, msg, "").Error(), ESignatureEncoding) {
		t.Fatal("error string lacks the code")
	}
}
