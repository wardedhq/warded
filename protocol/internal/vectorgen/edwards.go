// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

package main

// Minimal Edwards25519 arithmetic with math/big, used ONLY to build
// adversarial test inputs (mixed-order keys, R + T8, points that are not
// on the curve). testvectors/README.md allows this helper inside the
// generator; it MUST NOT be imported by verifier or identity code, and it
// is neither constant-time nor meant for signing real messages.

import (
	"crypto/sha512"
	"encoding/hex"
	"math/big"
)

var (
	edP, edL, edD, edSqrtM1 *big.Int
	edB                     point
	edT8                    point // order-8 point 26e8958f...fc05
)

func init() {
	edP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	edL, _ = new(big.Int).SetString("27742317777372353535851937790883648493", 10)
	edL.Add(edL, new(big.Int).Lsh(big.NewInt(1), 252))
	// d = -121665 / 121666 mod p
	num := new(big.Int).Sub(edP, big.NewInt(121665))
	edD = new(big.Int).Mul(num, new(big.Int).ModInverse(big.NewInt(121666), edP))
	edD.Mod(edD, edP)
	// sqrt(-1) = 2^((p-1)/4) mod p
	e := new(big.Int).Rsh(new(big.Int).Sub(edP, big.NewInt(1)), 2)
	edSqrtM1 = new(big.Int).Exp(big.NewInt(2), e, edP)
	var ok bool
	edB, ok = decodePoint(mustHex("5866666666666666666666666666666666666666666666666666666666666666"))
	if !ok {
		panic("vectorgen: base point")
	}
	edT8, ok = decodePoint(mustHex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"))
	if !ok {
		panic("vectorgen: T8")
	}
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

type point struct{ x, y *big.Int }

func identityPoint() point { return point{big.NewInt(0), big.NewInt(1)} }

// leInt reads a little-endian unsigned integer.
func leInt(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i := range b {
		be[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(be)
}

// le32 writes n (0 <= n < 2^256) as 32 little-endian bytes.
func le32(n *big.Int) []byte {
	be := n.FillBytes(make([]byte, 32))
	out := make([]byte, 32)
	for i := range be {
		out[31-i] = be[i]
	}
	return out
}

func mod(n *big.Int) *big.Int { return new(big.Int).Mod(n, edP) }

// xSquared returns (y^2 - 1) / (d y^2 + 1) mod p.
func xSquared(y *big.Int) *big.Int {
	y2 := mod(new(big.Int).Mul(y, y))
	u := mod(new(big.Int).Sub(y2, big.NewInt(1)))
	v := mod(new(big.Int).Add(new(big.Int).Mul(edD, y2), big.NewInt(1)))
	return mod(new(big.Int).Mul(u, new(big.Int).ModInverse(v, edP)))
}

// hasX reports whether some x satisfies the curve equation for y.
func hasX(y *big.Int) bool {
	x2 := xSquared(y)
	if x2.Sign() == 0 {
		return true
	}
	return big.Jacobi(x2, edP) == 1
}

// decodePoint implements RFC 8032 §5.1.3 decoding.
func decodePoint(b []byte) (point, bool) {
	if len(b) != 32 {
		return point{}, false
	}
	c := make([]byte, 32)
	copy(c, b)
	sign := c[31] >> 7
	c[31] &= 0x7f
	y := leInt(c)
	if y.Cmp(edP) >= 0 {
		return point{}, false
	}
	x2 := xSquared(y)
	x := new(big.Int).Exp(x2, new(big.Int).Rsh(new(big.Int).Add(edP, big.NewInt(3)), 3), edP)
	if mod(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
		x = mod(new(big.Int).Mul(x, edSqrtM1))
	}
	if mod(new(big.Int).Mul(x, x)).Cmp(x2) != 0 {
		return point{}, false
	}
	if x.Sign() == 0 && sign == 1 {
		return point{}, false
	}
	if uint(x.Bit(0)) != uint(sign) {
		x = mod(new(big.Int).Neg(x))
	}
	return point{x, y}, true
}

func (pt point) encode() []byte {
	b := le32(pt.y)
	if pt.x.Bit(0) == 1 {
		b[31] |= 0x80
	}
	return b
}

func (pt point) neg() point { return point{mod(new(big.Int).Neg(pt.x)), new(big.Int).Set(pt.y)} }

// add uses the twisted Edwards (a = -1) affine addition law.
func add(p1, p2 point) point {
	x1y2 := new(big.Int).Mul(p1.x, p2.y)
	y1x2 := new(big.Int).Mul(p1.y, p2.x)
	y1y2 := new(big.Int).Mul(p1.y, p2.y)
	x1x2 := new(big.Int).Mul(p1.x, p2.x)
	dxxyy := mod(new(big.Int).Mul(edD, mod(new(big.Int).Mul(x1x2, y1y2))))
	one := big.NewInt(1)
	x3 := new(big.Int).Mul(new(big.Int).Add(x1y2, y1x2), new(big.Int).ModInverse(mod(new(big.Int).Add(one, dxxyy)), edP))
	y3 := new(big.Int).Mul(new(big.Int).Add(y1y2, x1x2), new(big.Int).ModInverse(mod(new(big.Int).Sub(one, dxxyy)), edP))
	return point{mod(x3), mod(y3)}
}

func scalarMult(k *big.Int, pt point) point {
	acc := identityPoint()
	for i := k.BitLen() - 1; i >= 0; i-- {
		acc = add(acc, acc)
		if k.Bit(i) == 1 {
			acc = add(acc, pt)
		}
	}
	return acc
}

func (pt point) equal(q point) bool { return pt.x.Cmp(q.x) == 0 && pt.y.Cmp(q.y) == 0 }

// secretScalar returns the clamped Ed25519 secret scalar of a seed
// (RFC 8032 §5.1.5).
func secretScalar(seed []byte) *big.Int {
	h := sha512.Sum512(seed)
	s := h[:32]
	s[0] &= 248
	s[31] &= 127
	s[31] |= 64
	return leInt(s)
}

// challenge returns k = SHA-512(R || A || M) mod L.
func challenge(r, a, msg []byte) *big.Int {
	h := sha512.New()
	h.Write(r)
	h.Write(a)
	h.Write(msg)
	k := leInt(h.Sum(nil))
	return k.Mod(k, edL)
}

// scalarFromLabel derives a deterministic scalar mod L.
func scalarFromLabel(label string) *big.Int {
	h := sha512.Sum512([]byte("warded vectorgen scalar: " + label))
	k := leInt(h[:])
	return k.Mod(k, edL)
}

// cofactoredAccepts reports whether [8]([S]B - [k]A - R) is the identity,
// the cofactored verification equation (used only to assert that a
// discriminator vector really discriminates).
func cofactoredAccepts(a point, r point, s, k *big.Int) bool {
	sb := scalarMult(s, edB)
	ka := scalarMult(k, a)
	d := add(add(sb, ka.neg()), r.neg())
	return scalarMult(big.NewInt(8), d).equal(identityPoint())
}
