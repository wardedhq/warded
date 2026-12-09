// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Command warded-verify verifies Warded bundles (warded/0.6, including
// amendments with their lineage, delegated consents, revocation statuses
// and the key events of did:warded actors), negotiation bundles (RFC-0005,
// including declared conflicts) and key event logs (RFC-0002 §8), merges
// key events, and canonicalizes warded-json-v1 documents.
//
//	warded-verify verify --at <timestamp> <bundle-file>
//	warded-verify verify-negotiation --at <timestamp> <negotiation-file>
//	warded-verify keys <key-event-log-file>
//	warded-verify keys merge <file> <file>...
//	warded-verify canonicalize <file>
//
// A file argument of "-" reads standard input (at most once).
// verify-negotiation takes the same arguments as verify and prints the
// RFC-0005 §11.3 result object. keys runs VerifyKeyEvents, which takes no
// verification time, and prints its result object (RFC-0002 §8); a file
// named "merge" is given as "./merge".
//
// keys merge is assembler tooling of this command only, not a
// verification entry point: the TypeScript verifier has no such command,
// and the cross-implementation conformance check runs it on this command
// alone. It reads JSON objects (key event logs, RFC-0004 bundles or
// RFC-0005 negotiation bundles) whose key_events member, if present, is an
// array (absent counts as []), merges their key events by event_id in
// argument order (RFC-0002 §5.9, keylog.Merge), and prints the first
// object, with its key_events set to the merged list, in canonical form:
// the way for a relying party to add key events to a bundle without making
// it E_DUPLICATE_KEY_EVENT. When the first object is a negotiation bundle,
// the merged list, which includes the first object's own outer key
// events, is also merged into its embedded bundles (agreements): each key
// event goes to every embedded bundle that names its identity as a
// participant or as the issuer of a delegation or status, because outer
// key events never apply to embedded bundles (RFC-0002 §5.9, RFC-0005
// §7.2). A compromise declaration in the merged outer list thereby
// reaches every candidate that judges its identity. It does not verify
// the result.
//
// Exit codes: verify, verify-negotiation and keys 0 VALID, 1 INVALID,
// 2 INDETERMINATE; canonicalize and keys merge 0 success, 1 rejected input
// (printed as {"error": code}); 64 usage error (bad arguments, invalid
// --at, unreadable input).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/negotiation"
	"github.com/wardedhq/warded/protocol/verifier"
)

const exitUsage = 64

const usage = `usage:
  warded-verify verify --at <timestamp> <bundle-file>
  warded-verify verify-negotiation --at <timestamp> <negotiation-file>
  warded-verify keys <key-event-log-file>
  warded-verify keys merge <file> <file>...
  warded-verify canonicalize <file>
A file of "-" reads standard input. keys merge is assembler tooling of
this Go command only, not a verification entry point (the TypeScript
verifier has no such command): it merges the key events of the files by
event_id into the first file and, for a negotiation bundle, also into
each embedded bundle that judges their identity (RFC-0002 §5.9). It does
not verify its output.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		printUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "verify":
		return cmdVerify(args[1:], stdin, stdout, stderr, verifyBundle)
	case "verify-negotiation":
		return cmdVerify(args[1:], stdin, stdout, stderr, verifyNegotiation)
	case "keys":
		if len(args) > 1 && args[1] == "merge" {
			return cmdKeysMerge(args[2:], stdin, stdout, stderr)
		}
		return cmdKeys(args[1:], stdin, stdout, stderr)
	case "canonicalize":
		return cmdCanonicalize(args[1:], stdin, stdout, stderr)
	default:
		printUsage(stderr)
		return exitUsage
	}
}

// verifyFunc runs one verification entry point and returns the result
// object to print and its verdict.
type verifyFunc func(data []byte, at string) (result any, verdict string, err error)

func verifyBundle(data []byte, at string) (any, string, error) {
	res, err := verifier.Verify(data, at)
	return res, res.Verdict, err
}

func verifyNegotiation(data []byte, at string) (any, string, error) {
	res, err := verifier.VerifyNegotiation(data, at)
	return res, res.Verdict, err
}

func cmdVerify(args []string, stdin io.Reader, stdout, stderr io.Writer, verify verifyFunc) int {
	at, file, err := parseVerifyArgs(args)
	if err != nil {
		warn(stderr, err)
		printUsage(stderr)
		return exitUsage
	}
	data, err := readInput(file, stdin)
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	res, verdict, err := verify(data, at)
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	if err := writeJSON(stdout, res); err != nil {
		warn(stderr, err)
		return exitUsage
	}
	switch verdict {
	case verifier.Valid:
		return 0
	case verifier.Invalid:
		return 1
	default:
		return 2
	}
}

// cmdKeys runs VerifyKeyEvents (RFC-0002 §8) on one key event log. It
// takes exactly one file argument and no option: the entry point takes no
// verification time.
func cmdKeys(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 || (args[0] != "-" && strings.HasPrefix(args[0], "-")) {
		printUsage(stderr)
		return exitUsage
	}
	data, err := readInput(args[0], stdin)
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	res := keylog.VerifyKeyEvents(data)
	if err := writeJSON(stdout, res); err != nil {
		warn(stderr, err)
		return exitUsage
	}
	switch res.Verdict {
	case keylog.Valid:
		return 0
	case keylog.Invalid:
		return 1
	default:
		return 2
	}
}

// cmdKeysMerge merges the key events of two or more JSON objects, by
// event_id (keylog.Merge), into the first, and for a negotiation bundle
// into its embedded bundles as well (mergeEmbedded). An object without
// key_events contributes none; a key_events member that is not an array is
// rejected.
func cmdKeysMerge(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	stdinUsed := false
	for _, a := range args {
		if a == "-" {
			if stdinUsed {
				warn(stderr, "standard input given more than once")
				return exitUsage
			}
			stdinUsed = true
		} else if strings.HasPrefix(a, "-") {
			warn(stderr, "unknown option", a)
			printUsage(stderr)
			return exitUsage
		}
	}
	if len(args) < 2 {
		printUsage(stderr)
		return exitUsage
	}
	reject := func(code, why string) int {
		warn(stderr, why)
		if err := writeJSON(stdout, struct {
			Error string `json:"error"`
		}{code}); err != nil {
			return exitUsage
		}
		return 1
	}
	var first canonical.Value
	var all []canonical.Value // the key events of every input, in argument order
	for i, name := range args {
		data, err := readInput(name, stdin)
		if err != nil {
			warn(stderr, err)
			return exitUsage
		}
		v, err := canonical.Parse(data)
		if err != nil {
			code := canonical.EJSON
			var ce *canonical.Error
			if errors.As(err, &ce) {
				code = ce.Code
			}
			return reject(code, name+": "+err.Error())
		}
		if v.Kind != canonical.KindObject {
			return reject(verifier.ESchema, name+": not a JSON object")
		}
		if ke, ok := v.Get("key_events"); ok {
			if ke.Kind != canonical.KindArray {
				return reject(verifier.ESchema, name+": key_events is not an array")
			}
			all = append(all, ke.Elems...)
		}
		if i == 0 {
			first = v
		}
	}
	merged := keylog.Merge(all)
	if len(merged) > keylog.MaxEvents {
		return reject(verifier.ESchema, fmt.Sprintf("%d key events after merging, more than %d", len(merged), keylog.MaxEvents))
	}
	first.Set("key_events", canonical.Array(merged...))
	if t, _ := first.Get("type"); t.Kind == canonical.KindString && t.Str == negotiation.TypeBundle {
		if code, why := mergeEmbedded(&first, merged); code != "" {
			return reject(code, why)
		}
	}
	out := canonical.Encode(first)
	if len(out) > canonical.MaxSize {
		return reject(canonical.ESize, "the merged document exceeds the size limit")
	}
	if _, err := stdout.Write(out); err != nil {
		return exitUsage
	}
	return 0
}

// mergeEmbedded merges outer, the merged outer key events of the
// negotiation bundle nb (its own and those of the other inputs), into its
// embedded bundles as well: outer key events never apply to them
// (RFC-0002 §5.9, RFC-0005 §7.2), so a compromise declaration that only
// the outer list holds reaches no candidate until it is added there. Each
// key event goes to every element of agreements that names its identity
// as a participant of the agreement or as the issuer of a delegation or
// status, the actors on which that bundle calls KeyState (RFC-0004 C9a,
// D9, S8); an element that is not a key event goes nowhere. An element of
// agreements to which no key event applies is left unchanged; for the
// others, the merge is that of the outer list (the embedded bundle's own
// key events first), limit included. It returns a code and a reason when
// it rejects nb.
func mergeEmbedded(nb *canonical.Value, outer []canonical.Value) (code, why string) {
	ags, ok := nb.Get("agreements")
	if !ok || len(outer) == 0 {
		return "", ""
	}
	if ags.Kind != canonical.KindArray {
		return verifier.ESchema, "agreements is not an array"
	}
	ids := make([]string, len(outer)) // "" for an element that is not a key event
	for i, e := range outer {
		ids[i], _ = keylog.EventIdentity(e)
	}
	elems := append([]canonical.Value{}, ags.Elems...)
	for i, b := range elems {
		if b.Kind != canonical.KindObject {
			continue
		}
		named := judgedActors(b)
		var mine []canonical.Value
		for j, e := range outer {
			if ids[j] != "" && named[ids[j]] {
				mine = append(mine, e)
			}
		}
		if len(mine) == 0 {
			continue
		}
		var own []canonical.Value
		if ke, ok := b.Get("key_events"); ok {
			if ke.Kind != canonical.KindArray {
				return verifier.ESchema, fmt.Sprintf("agreements[%d]: key_events is not an array", i)
			}
			own = ke.Elems
		}
		merged := keylog.Merge(append(append([]canonical.Value{}, own...), mine...))
		if len(merged) > keylog.MaxEvents {
			return verifier.ESchema, fmt.Sprintf("agreements[%d]: %d key events after merging, more than %d", i, len(merged), keylog.MaxEvents)
		}
		b = b.Clone()
		b.Set("key_events", canonical.Array(merged...))
		elems[i] = b
	}
	nb.Set("agreements", canonical.Array(elems...))
	return "", ""
}

// judgedActors returns the string values naming actors in an RFC-0004
// bundle: agreement.participants[].actor, delegations[].payload.issuer
// and revocations[].payload.issuer. Malformed members contribute nothing.
func judgedActors(b canonical.Value) map[string]bool {
	out := map[string]bool{}
	elems := func(v canonical.Value, name string) []canonical.Value {
		if x, ok := v.Get(name); ok && x.Kind == canonical.KindArray {
			return x.Elems
		}
		return nil
	}
	str := func(v canonical.Value, path ...string) {
		for _, name := range path {
			if v.Kind != canonical.KindObject {
				return
			}
			v, _ = v.Get(name)
		}
		if v.Kind == canonical.KindString {
			out[v.Str] = true
		}
	}
	if a, ok := b.Get("agreement"); ok {
		for _, p := range elems(a, "participants") {
			str(p, "actor")
		}
	}
	for _, member := range []string{"delegations", "revocations"} {
		for _, d := range elems(b, member) {
			str(d, "payload", "issuer")
		}
	}
	return out
}

func cmdCanonicalize(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		printUsage(stderr)
		return exitUsage
	}
	data, err := readInput(args[0], stdin)
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	out, err := canonical.Canonicalize(data)
	if err != nil {
		code := canonical.EJSON
		var ce *canonical.Error
		if errors.As(err, &ce) {
			code = ce.Code
		}
		if err := writeJSON(stdout, struct {
			Error string `json:"error"`
		}{code}); err != nil {
			return exitUsage
		}
		return 1
	}
	if _, err := stdout.Write(out); err != nil {
		return exitUsage
	}
	return 0
}

// parseVerifyArgs implements the argument grammar shared with the
// TypeScript CLI: "--at <ts>" or "--at=<ts>" exactly once, in any position;
// exactly one positional file ("-" is stdin); any other argument starting
// with "-" (including "-at" and "--") is a usage error.
func parseVerifyArgs(args []string) (at, file string, err error) {
	var haveAt bool
	var files []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		var value string
		isAt := false
		switch {
		case a == "--at":
			if i+1 >= len(args) {
				return "", "", errors.New("--at requires a value")
			}
			i++
			value, isAt = args[i], true
		case strings.HasPrefix(a, "--at="):
			value, isAt = strings.TrimPrefix(a, "--at="), true
		case a != "-" && strings.HasPrefix(a, "-"):
			return "", "", fmt.Errorf("unknown option %s", a)
		default:
			files = append(files, a)
		}
		if isAt {
			if haveAt {
				return "", "", errors.New("--at given more than once")
			}
			at, haveAt = value, true
		}
	}
	if !haveAt {
		return "", "", errors.New("missing --at <timestamp>")
	}
	if len(files) != 1 {
		return "", "", errors.New("expected exactly one input file")
	}
	return at, files[0], nil
}

// readInput reads a file (or stdin for "-") as raw bytes. At most
// canonical.MaxSize+1 bytes are read: anything larger is rejected with
// E_SIZE by the parser either way.
func readInput(name string, stdin io.Reader) ([]byte, error) {
	r := stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }() // read-only: a close error loses nothing
		r = f
	}
	return io.ReadAll(io.LimitReader(r, canonical.MaxSize+1))
}

// warn writes one diagnostic line to stderr. A failure to write it is
// ignored: the exit code reports the outcome either way.
func warn(stderr io.Writer, a ...any) {
	_, _ = fmt.Fprintln(stderr, append([]any{"warded-verify:"}, a...)...)
}

// printUsage writes the usage text to stderr, ignoring a write failure as
// warn does.
func printUsage(stderr io.Writer) {
	_, _ = io.WriteString(stderr, usage)
}

// writeJSON writes v as one line of JSON without HTML escaping.
func writeJSON(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}
