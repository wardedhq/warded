// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package canonical

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestParseErrorCodesAndOffsets(t *testing.T) {
	tests := []struct {
		in     string
		code   string
		offset int
	}{
		{``, EJSON, 0},
		{`[`, EJSON, 1},
		{`{"a":1 "a":2}`, EJSON, 7},
		{`[1 1.0]`, EJSON, 3},
		{`{1.0:2}`, EJSON, 1},
		{`[1.0x]`, ENumber, 3},
		{`[1.0`, ENumber, 3},
		{`[1.]`, EJSON, 3},
		{`[1.`, EJSON, 3},
		{`[-]`, EJSON, 2},
		{`[01]`, EJSON, 2},
		{`[-01]`, ENumber, 2},
		{`[1e5e5]`, ENumber, 3},
		{`{"a":1,"a"`, EDuplicateKey, 9},
		{"[\"\\ud800\"]", EString, 8},
		{"[\"\\ud800", EJSON, 8},
		{"[\"\\x\"]", EJSON, 3},
		{"[\"\\u12G4\"]", EJSON, 6},
		{"[\"a\x01\"]", EJSON, 3},
		{"\xef\xbb\xbf{}", EJSON, 0},
		{`{}x`, EJSON, 2},
		{`[tru`, EJSON, 4},
		{`[trux]`, EJSON, 4},
		{strings.Repeat("[", 33), EDepth, 32},
		{`[9007199254740992]`, ENumber, 16},
	}
	for _, tc := range tests {
		_, err := Parse([]byte(tc.in))
		var ce *Error
		if !errors.As(err, &ce) {
			t.Errorf("%q: want %s, got %v", tc.in, tc.code, err)
			continue
		}
		if ce.Code != tc.code || ce.Offset != tc.offset {
			t.Errorf("%q: want %s at %d, got %s at %d", tc.in, tc.code, tc.offset, ce.Code, ce.Offset)
		}
	}
}

func TestParseSizeAndUTF8(t *testing.T) {
	_, err := Parse(bytes.Repeat([]byte(" "), MaxSize+1))
	if ce := (*Error)(nil); !errors.As(err, &ce) || ce.Code != ESize || ce.Offset != -1 {
		t.Fatalf("want E_SIZE, got %v", err)
	}
	_, err = Parse([]byte("[\"\xed\xa0\x80\"]"))
	if ce := (*Error)(nil); !errors.As(err, &ce) || ce.Code != EUTF8 {
		t.Fatalf("want E_UTF8, got %v", err)
	}
	if !strings.Contains((&Error{Code: EJSON, Offset: 3}).Error(), "offset 3") {
		t.Fatal("error string lacks offset")
	}
}

func TestParseValues(t *testing.T) {
	v, err := Parse([]byte("{\"b\":[1,-2,true,false,null,\"s\\u00e9\"],\"a\":{}}"))
	if err != nil {
		t.Fatal(err)
	}
	if v.Kind != KindObject || len(v.Members) != 2 || v.Members[0].Name != "b" {
		t.Fatalf("member order not preserved: %+v", v)
	}
	b, _ := v.Get("b")
	if len(b.Elems) != 6 || b.Elems[1].Int != -2 || !b.Elems[2].Bool || b.Elems[4].Kind != KindNull || b.Elems[5].Str != "s\U000000E9" {
		t.Fatalf("unexpected elements: %+v", b)
	}
	if _, ok := v.Get("zz"); ok {
		t.Fatal("Get found a missing member")
	}
	if _, ok := Int(1).Get("a"); ok {
		t.Fatal("Get on a non-object")
	}
}

func TestEncode(t *testing.T) {
	v := Object(
		M("b", Array(Int(-9007199254740991), Bool(false), Null())),
		M("a", String("q\"\\/\b\t\n\f\r\x00\x1f\x7f\U00002028")),
		M("\U0000E000", Int(1)),
		M("\U0001F600", Int(2)),
	)
	want := "{\"a\":\"q\\\"\\\\/\\b\\t\\n\\f\\r\\u0000\\u001f\x7f\U00002028\",\"b\":[-9007199254740991,false,null],\"\U0001F600\":2,\"\U0000E000\":1}"
	if got := string(Encode(v)); got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if string(Encode(Array())) != "[]" || string(Encode(Object())) != "{}" {
		t.Fatal("empty containers")
	}
}

func TestValueEditing(t *testing.T) {
	v := Object(M("a", Int(1)))
	c := v.Clone()
	c.Set("a", Int(2))
	c.Set("b", Array(String("x")))
	if a, _ := v.Get("a"); a.Int != 1 {
		t.Fatal("Clone shares members")
	}
	c.Delete("a")
	if string(Encode(c)) != `{"b":["x"]}` {
		t.Fatalf("got %s", Encode(c))
	}
	c.Delete("missing")
	defer func() {
		if recover() == nil {
			t.Fatal("Set on a non-object must panic")
		}
	}()
	n := Int(1)
	n.Set("a", Int(1))
}

func TestCompareUTF16(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"a", "b", -1},
		{"a", "aa", -1},
		{"", "a", -1},
		{"a", "a", 0},
		{"\U0001F600", "\U0000E000", -1}, // D83D < E000
		{"\U0000E000", "\U0000FFFD", -1},
		{"\U0000FFFD", "\U0001F600", 1},
	}
	for _, tc := range tests {
		if got := CompareUTF16(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareUTF16(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestIsTimestamp(t *testing.T) {
	valid := []string{
		"2026-12-08T10:00:00Z", "2024-02-29T00:00:00Z", "2000-02-29T23:59:59Z",
		"0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "2026-04-30T12:00:00Z",
	}
	invalid := []string{
		"", "2026-02-29T10:00:00Z", "2100-02-29T10:00:00Z", "0000-01-01T00:00:00Z",
		"2026-12-08T24:00:00Z", "2026-12-08T10:60:00Z", "2026-12-08T10:00:60Z",
		"2026-13-01T00:00:00Z", "2026-00-01T00:00:00Z", "2026-04-31T00:00:00Z",
		"2026-12-00T00:00:00Z", "2026-12-08T10:00:00z", "2026-12-08 10:00:00Z",
		"2026-12-08T10:00:00+01:00", "2026-12-08T10:00:00.5Z", "2026-12-08T10:00:00Z\n",
		"+026-12-08T10:00:00Z", "2026-1a-08T10:00:00Z",
	}
	for _, s := range valid {
		if !IsTimestamp(s) {
			t.Errorf("%q should be valid", s)
		}
	}
	for _, s := range invalid {
		if IsTimestamp(s) {
			t.Errorf("%q should be invalid", s)
		}
	}
}

func TestIsHashRef(t *testing.T) {
	ok := "sha256:" + strings.Repeat("0a", 32)
	if !IsHashRef(ok) {
		t.Fatal("valid hashref rejected")
	}
	for _, s := range []string{
		"", "sha256:", ok + "\n", ok[:len(ok)-1], "SHA256:" + ok[7:],
		"sha256:" + strings.Repeat("0A", 32), "sha256:" + strings.Repeat("0g", 32), "sha512:" + ok[7:],
	} {
		if IsHashRef(s) {
			t.Errorf("%q should be invalid", s)
		}
	}
}

func TestHash(t *testing.T) {
	v := Object(M("b", Int(1)), M("a", String("x")))
	sum := sha256.Sum256([]byte("tag\x00" + `{"a":"x","b":1}`))
	if got := H("tag", v); got != sum {
		t.Fatalf("H mismatch")
	}
	if got := HashRef("tag", v); got != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("HashRef = %s", got)
	}
}

func TestKindString(t *testing.T) {
	for k, want := range map[Kind]string{KindNull: "null", KindBool: "bool", KindNumber: "number",
		KindString: "string", KindArray: "array", KindObject: "object", Kind(99): "invalid"} {
		if k.String() != want {
			t.Errorf("%d: %s", k, k.String())
		}
	}
}
