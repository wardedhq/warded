// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Package canonical implements the warded-json-v1 input profile and the
// warded-jcs-v1 canonical serialization of RFC-0006 (§2, §3), the
// domain-separated hash of RFC-0006 §5, and the format checks of
// RFC-0006 §4.1 for timestamps and hash references.
package canonical

// Kind is the JSON type of a Value.
type Kind uint8

// JSON value kinds.
const (
	KindNull Kind = iota
	KindBool
	KindNumber
	KindString
	KindArray
	KindObject
)

func (k Kind) String() string {
	switch k {
	case KindNull:
		return "null"
	case KindBool:
		return "bool"
	case KindNumber:
		return "number"
	case KindString:
		return "string"
	case KindArray:
		return "array"
	case KindObject:
		return "object"
	}
	return "invalid"
}

// Value is a parsed JSON value. Numbers are always integers in the I-JSON
// safe range when produced by Parse. Object members keep their input order;
// Encode sorts them.
type Value struct {
	Kind    Kind
	Bool    bool
	Int     int64
	Str     string // UTF-8, escapes decoded
	Elems   []Value
	Members []Member
}

// Member is one name/value pair of an object.
type Member struct {
	Name  string
	Value Value
}

// Null returns the JSON null value.
func Null() Value { return Value{Kind: KindNull} }

// Bool returns a JSON boolean.
func Bool(b bool) Value { return Value{Kind: KindBool, Bool: b} }

// Int returns a JSON integer.
func Int(n int64) Value { return Value{Kind: KindNumber, Int: n} }

// String returns a JSON string.
func String(s string) Value { return Value{Kind: KindString, Str: s} }

// Array returns a JSON array holding elems.
func Array(elems ...Value) Value {
	if elems == nil {
		elems = []Value{}
	}
	return Value{Kind: KindArray, Elems: elems}
}

// Object returns a JSON object holding members in the given order.
func Object(members ...Member) Value {
	if members == nil {
		members = []Member{}
	}
	return Value{Kind: KindObject, Members: members}
}

// M builds a Member.
func M(name string, v Value) Member { return Member{Name: name, Value: v} }

// Get returns the value of the member called name, if v is an object that
// has one.
func (v Value) Get(name string) (Value, bool) {
	if v.Kind != KindObject {
		return Value{}, false
	}
	for _, m := range v.Members {
		if m.Name == name {
			return m.Value, true
		}
	}
	return Value{}, false
}

// Set replaces the value of member name, or appends the member if absent.
// It panics if v is not an object.
func (v *Value) Set(name string, x Value) {
	if v.Kind != KindObject {
		panic("canonical: Set on " + v.Kind.String())
	}
	for i := range v.Members {
		if v.Members[i].Name == name {
			v.Members[i].Value = x
			return
		}
	}
	v.Members = append(v.Members, Member{Name: name, Value: x})
}

// Delete removes member name from object v, if present.
func (v *Value) Delete(name string) {
	if v.Kind != KindObject {
		return
	}
	out := v.Members[:0:0]
	for _, m := range v.Members {
		if m.Name != name {
			out = append(out, m)
		}
	}
	v.Members = out
}

// Clone returns a deep copy of v.
func (v Value) Clone() Value {
	c := v
	if v.Elems != nil {
		c.Elems = make([]Value, len(v.Elems))
		for i, e := range v.Elems {
			c.Elems[i] = e.Clone()
		}
	}
	if v.Members != nil {
		c.Members = make([]Member, len(v.Members))
		for i, m := range v.Members {
			c.Members[i] = Member{Name: m.Name, Value: m.Value.Clone()}
		}
	}
	return c
}
