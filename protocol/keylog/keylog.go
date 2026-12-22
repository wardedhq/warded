// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Package keylog implements the key events of rotatable did:warded
// identities (RFC-0002 §5–§8): builders for inceptions, rotations and
// terminal rotations, plain or witnessed (§5.10), and their signed
// envelopes; the constructions event_id, nextdigest and seal; the
// validation steps K1–K9 and the derived key state (Check, State); the
// judgement of a signature made for a did:warded actor (KeyState,
// InChain) and the identity reports; witness checkpoints (§5.11), their
// steps CP1–CP7 (§6.5) and KeyFresh (§7.6); key snapshots (§5.12) with
// CheckKeySnapshot (§8.1) and SnapshotKeyEvents (§8.2); the key history a
// verifier supplies (History, CheckHistory: H1–H6, §6.6), which
// CheckWithHistory reads beside the key events of a bundle; and
// VerifyKeyEvents, the entry point for a key event log.
//
// Key events, witness checkpoints and key snapshots carry no spec member
// (RFC-0002 §5.8): nothing in this package depends on the protocol version
// of the bundles that carry or rely on them. The builders do not validate
// what they build, so that negative test vectors can be made; Check,
// CheckCheckpoints and CheckKeySnapshot decide what a list of key events,
// a list of checkpoints or a snapshot establishes.
package keylog

import (
	"crypto/ed25519"
	"sort"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
)

// Protocol constants (RFC-0002 §5, §8; RFC-0006 §5, §6.2).
const (
	TypeKeyEvent          = "warded.key-event"
	TypeKeyEventWitnessed = "warded.key-event.witnessed" // RFC-0002 §5.10
	TypeCheckpoint        = "warded.witness-checkpoint"  // RFC-0002 §5.11
	TypeSnapshot          = "warded.key-snapshot"        // RFC-0002 §5.12
	TypeLog               = "warded.key-event-log"
	KindInception         = "inception"
	KindRotation          = "rotation"
	AlgEd25519            = "Ed25519"

	TagEventID      = "warded/v1/key-event-id"          // hash, RFC-0006 §5
	TagNextKey      = "warded/v1/next-key"              // hash, RFC-0006 §5
	TagSeal         = "warded/v1/statement-seal"        // hash, RFC-0006 §5
	TagKeyEvent     = "warded/v1/key-event"             // signature, RFC-0006 §6.2
	TagCheckpointID = "warded/v1/witness-checkpoint-id" // hash, RFC-0006 §5
	TagCheckpoint   = "warded/v1/witness-checkpoint"    // signature, RFC-0006 §6.2
	TagSnapshotID   = "warded/v1/key-snapshot-id"       // hash, RFC-0006 §5

	MaxEvents      = 256 // key_events of a bundle or a log
	MaxSignatures  = 9
	MaxDigests     = 8
	MaxCompromised = 16
	MaxSeals       = 256
	MaxSequence    = 65535
	MinNonce       = 16 // nonce bytes
	MaxNonce       = 64
	MaxWitnesses   = 8        // witnesses.keys (RFC-0002 §5.10)
	MinMaxAge      = 60       // witnesses.max_age, seconds
	MaxMaxAge      = 31536000 // witnesses.max_age, seconds
	MaxCheckpoints = 256      // witness_checkpoints of a bundle (RFC-0004 §7, RFC-0007 §5.1)

	MaxRecords        = 1024 // records of a key snapshot (RFC-0002 §5.12)
	MaxSuppliedLogs   = 16   // H1
	MaxSnapshots      = 16   // H1
	MaxSuppliedEvents = 768  // H5: supplied elements, after merging
)

// Error codes of RFC-0002 §8 (and RFC-0004 §11, RFC-0005 §15).
const (
	ESchema              = "E_SCHEMA"
	EKey                 = "E_KEY"
	EDuplicateKeyEvent   = "E_DUPLICATE_KEY_EVENT"
	EUnsupportedKeyEvent = "E_UNSUPPORTED_KEY_EVENT"
	EUnsupportedAlg      = "E_UNSUPPORTED_ALG"
	ESignatureEncoding   = "E_SIGNATURE_ENCODING"
	ESignature           = "E_SIGNATURE"
	EKEL                 = "E_KEL"
	EKELAuthority        = "E_KEL_AUTHORITY"
	EKELMissing          = "E_KEL_MISSING"
	EKeyUnknown          = "E_KEY_UNKNOWN"
	EKeyCompromised      = "E_KEY_COMPROMISED"
	EKELDuplicity        = "E_KEL_DUPLICITY"
	EDuplicateCheckpoint = "E_DUPLICATE_CHECKPOINT" // CP3
	ESignerMismatch      = "E_SIGNER_MISMATCH"      // CP4
	EKeyStateStale       = "E_KEY_STATE_STALE"      // KeyFresh stale (RFC-0004 C9b, RFC-0003 C15.2)
	EKeyStateConflict    = "E_KEY_STATE_CONFLICT"   // KeyFresh conflict

	EKeySnapshotConflict = "E_KEY_SNAPSHOT_CONFLICT" // KS0; SnapshotKeyEvents N3
	EKeySnapshot         = "E_KEY_SNAPSHOT"          // CheckKeySnapshot S3, S4; SnapshotKeyEvents N0
	EKeySnapshotLimit    = "E_KEY_SNAPSHOT_LIMIT"    // SnapshotKeyEvents N5
)

// Bases of an ok judgement (RFC-0002 §7.1).
const (
	BasisCurrent    = "current"
	BasisSuperseded = "superseded"
	BasisSealed     = "sealed"
)

// Next is the next member of a key event: the commitment to the rotation
// keys of the state (RFC-0002 §5.4). Digests are written in the given
// order; Commit sorts them.
type Next struct {
	Threshold int64
	Digests   []string
}

// Witnesses is the witnesses member of a witnessed key event (RFC-0002
// §5.10): the witnesses the event designates, how many of them must vouch
// for the key state, and the greatest age of a checkpoint that counts.
// Keys are written in the given order (strictly ascending in a valid
// event).
type Witnesses struct {
	Threshold int64
	Keys      []string
	MaxAge    int64
}

// Event is a key event payload (RFC-0002 §5.2–§5.4, §5.10). An inception
// has Kind KindInception, Sequence 0, no Identity, Prev, Compromised or
// Seals. A terminal rotation has Key "" and Next nil. Optional members are
// omitted when empty (Identity, Prev, Key ""; Next, Compromised, Seals,
// Witnesses nil). An event with Witnesses is of type
// "warded.key-event.witnessed", any other of type "warded.key-event".
// Value writes what it is given, in the order of RFC-0002 §5.4.
type Event struct {
	Kind        string
	Identity    string
	Sequence    int64
	Prev        string
	Nonce       []byte
	Key         string
	Next        *Next
	Compromised []string
	Seals       []string
	Witnesses   *Witnesses
}

func strArray(list []string) canonical.Value {
	out := make([]canonical.Value, len(list))
	for i, s := range list {
		out[i] = canonical.String(s)
	}
	return canonical.Array(out...)
}

// Value returns the key event payload, members in the order of RFC-0002
// §5.4 (witnesses after next, §5.10). It carries no spec member (§5.8).
func (e Event) Value() canonical.Value {
	S, M := canonical.String, canonical.M
	typ := TypeKeyEvent
	if e.Witnesses != nil {
		typ = TypeKeyEventWitnessed
	}
	v := canonical.Object(M("type", S(typ)), M("kind", S(e.Kind)))
	if e.Identity != "" {
		v.Set("identity", S(e.Identity))
	}
	v.Set("sequence", canonical.Int(e.Sequence))
	if e.Prev != "" {
		v.Set("prev", S(e.Prev))
	}
	v.Set("nonce", S(identity.EncodeB64URL(e.Nonce)))
	if e.Key != "" {
		v.Set("key", S(e.Key))
	}
	if e.Next != nil {
		v.Set("next", e.Next.Value())
	}
	if e.Witnesses != nil {
		v.Set("witnesses", e.Witnesses.Value())
	}
	if e.Compromised != nil {
		v.Set("compromised", strArray(e.Compromised))
	}
	if e.Seals != nil {
		v.Set("seals", strArray(e.Seals))
	}
	return v
}

// Value returns the next member {threshold, digests}.
func (n Next) Value() canonical.Value {
	M := canonical.M
	return canonical.Object(M("threshold", canonical.Int(n.Threshold)), M("digests", strArray(n.Digests)))
}

// Value returns the witnesses member {threshold, keys, max_age}.
func (w Witnesses) Value() canonical.Value {
	M := canonical.M
	return canonical.Object(M("threshold", canonical.Int(w.Threshold)), M("keys", strArray(w.Keys)),
		M("max_age", canonical.Int(w.MaxAge)))
}

// EventID returns hashref("warded/v1/key-event-id", payload) (RFC-0002
// §5.5). It covers the payload, not the signatures.
func EventID(payload canonical.Value) string {
	return canonical.HashRef(TagEventID, payload)
}

// Identity returns identity(I) = "did:warded:" followed by the lowercase
// hex of H("warded/v1/key-event-id", I), the identifier of the identity
// whose inception payload is I (RFC-0002 §2.2).
func Identity(inception canonical.Value) string {
	return identity.DIDWardedPrefix + EventID(inception)[len("sha256:"):]
}

// identityOfID returns the did:warded identifier of an inception whose
// event_id is id.
func identityOfID(id string) string {
	return identity.DIDWardedPrefix + id[len("sha256:"):]
}

// NextDigest returns nextdigest(k, E) = hashref("warded/v1/next-key",
// {"key": k, "nonce": E.nonce}) (RFC-0002 §5.5), where nonce is the nonce
// member of the committing event E as it is written (b64url).
func NextDigest(key, nonce string) string {
	return canonical.HashRef(TagNextKey, canonical.Object(
		canonical.M("key", canonical.String(key)), canonical.M("nonce", canonical.String(nonce))))
}

// Seal returns seal(T, P) = hashref("warded/v1/statement-seal", {"tag": T,
// "payload": P}) (RFC-0002 §5.5): the seal of the statement whose payload
// is P and whose signature tag is T.
func Seal(tag string, payload canonical.Value) string {
	return canonical.HashRef(TagSeal, canonical.Object(
		canonical.M("tag", canonical.String(tag)), canonical.M("payload", payload)))
}

// Commit returns the next member of an event with the given nonce bytes
// that commits to the rotation keys keys with threshold: the digests
// nextdigest(k, E), sorted (strictly ascending when keys are distinct).
func Commit(nonce []byte, threshold int64, keys ...string) *Next {
	n := identity.EncodeB64URL(nonce)
	ds := make([]string, len(keys))
	for i, k := range keys {
		ds[i] = NextDigest(k, n)
	}
	sort.Strings(ds)
	return &Next{Threshold: threshold, Digests: ds}
}

// SigningInput returns M("warded/v1/key-event", payload) = UTF8(tag) ||
// 0x00 || C(payload) (RFC-0006 §6.2).
func SigningInput(payload canonical.Value) []byte {
	c := canonical.Encode(payload)
	m := make([]byte, 0, len(TagKeyEvent)+1+len(c))
	m = append(m, TagKeyEvent...)
	m = append(m, 0)
	return append(m, c...)
}

// Signature is one element of the signatures of a key event envelope.
type Signature struct {
	Alg   string
	Key   string
	Value string
}

// Envelope returns the key event envelope {payload, signatures} (RFC-0002
// §5.6) with the signatures in the given order.
func Envelope(payload canonical.Value, sigs ...Signature) canonical.Value {
	S, M := canonical.String, canonical.M
	out := make([]canonical.Value, len(sigs))
	for i, s := range sigs {
		out[i] = canonical.Object(M("alg", S(s.Alg)), M("key", S(s.Key)), M("value", S(s.Value)))
	}
	return canonical.Object(M("payload", payload), M("signatures", canonical.Array(out...)))
}

// SignWith returns the Ed25519 signature of the payload by sk, as a
// signature object.
func SignWith(payload canonical.Value, sk ed25519.PrivateKey) Signature {
	sig := ed25519.Sign(sk, SigningInput(payload))
	return Signature{Alg: AlgEd25519, Key: identity.EncodeDIDKey(sk.Public().(ed25519.PublicKey)),
		Value: identity.EncodeB64URL(sig)}
}

// Sign signs payload with every key of sks (deterministic Ed25519 over
// M("warded/v1/key-event", payload)) and returns the envelope, with the
// signatures strictly ascending by key as RFC-0002 §5.6 requires.
func Sign(payload canonical.Value, sks ...ed25519.PrivateKey) canonical.Value {
	sigs := make([]Signature, len(sks))
	for i, sk := range sks {
		sigs[i] = SignWith(payload, sk)
	}
	sort.Slice(sigs, func(i, j int) bool { return sigs[i].Key < sigs[j].Key })
	return Envelope(payload, sigs...)
}

// Log returns the key event log {"type": "warded.key-event-log",
// "key_events": [...]} (RFC-0002 §8).
func Log(keyEvents ...canonical.Value) canonical.Value {
	return canonical.Object(canonical.M("type", canonical.String(TypeLog)),
		canonical.M("key_events", canonical.Array(keyEvents...)))
}
