// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Command warded-verify verifies Warded bundles (warded/0.8, including
// amendments with their lineage, delegated consents, revocation statuses
// and the key events of did:warded actors), negotiation bundles (RFC-0005,
// including declared conflicts), request bundles (RFC-0007, resource
// requests under resource delegations) and key event logs (RFC-0002 §8),
// makes and checks key snapshots (RFC-0002 §8.1, §8.2), merges key events,
// and canonicalizes warded-json-v1 documents.
//
//	warded-verify verify --at <timestamp> [<key history>] <bundle-file>
//	warded-verify verify-negotiation --at <timestamp> [<key history>] <negotiation-file>
//	warded-verify verify-request --at <timestamp> [--owner <actor>] [--server <actor>] [<key history>] <request-bundle-file>
//	warded-verify keys <key-event-log-file>
//	warded-verify keys snapshot --identity <did:warded> [--anchor <event_id>] [--base <file>] [--out <file>] [--check <file>] <key-event-log-file>
//	warded-verify keys check-snapshot <key-snapshot-file>
//	warded-verify keys merge <file> <file>...
//	warded-verify canonicalize <file>
//
// A file argument of "-" reads standard input, at most once per command
// over all the files it names. <key history> is the key history that the
// caller holds and supplies (RFC-0002 §6.6): "--key-events <file>" for a
// key event log and "--key-snapshot <file>" for a key snapshot, each any
// number of times, in any position; the order of the logs is that of the
// arguments. They are two options because a log proves itself, while a
// snapshot is trusted (RFC-0002 §5.12). A history that fails one of H1 to
// H6 is a usage error, whatever the bundle.
//
// verify-negotiation takes the same arguments as verify and prints the
// RFC-0005 §11.3 result object. verify-request prints the RFC-0007 §9.2
// result object, and takes in addition the expected owner and server, each
// an actor identifier (RFC-0002 §3.3), at most once each, in any position,
// as "--owner <actor>" or "--owner=<actor>": the result names the owner
// whose authority it establishes, whoever that actor is, so a relying
// party compares it with the owner and the server it expects (RFC-0007
// §11.2, §11.9). The comparison is outside VerifyRequest and never changes
// the printed result: one line on stderr reports, for each of owner and
// server, whether it matches, mismatches, or was not compared (no
// expected value given, or no value in the result). keys runs
// VerifyKeyEvents, which takes no verification time, and prints its
// result object (RFC-0002 §8); a file named "merge", "snapshot" or
// "check-snapshot" is given as "./merge", and so on.
//
// keys snapshot runs SnapshotKeyEvents (RFC-0002 §8.2) on one key event log
// for the identity given: up to its tip, or to the event_id given with
// --anchor, extending the key snapshot given with --base. It prints one
// line, the object {error, snapshot_id, sequence}, and with --out writes
// the snapshot, in canonical form, to that file, only when it exits 0.
// --check compares the snapshot_id with that of the key snapshot in the
// file given: the audit of a snapshot by whoever holds the log. keys
// check-snapshot runs CheckKeySnapshot (RFC-0002 §8.1) and prints its
// result object. Neither says that a snapshot is true: only making it
// again from the logs does.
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
// it E_DUPLICATE_KEY_EVENT. It merges their witness_checkpoints members
// (absent counts as []) the same way, by checkpoint_id (RFC-0002 §5.9,
// §5.11, keylog.MergeCheckpoints), and sets the merged list in the first
// object when that is an RFC-0004 bundle or a request bundle, and the list
// is not empty or the object had the member; a key event log and a
// negotiation bundle have no such member (RFC-0002 §8, RFC-0005 §7.1).
//
// When the first object is a negotiation bundle, the merged key events,
// which include the first object's own outer ones, are also merged into
// its embedded bundles (agreements): each key event goes to every embedded
// bundle that names its identity as a participant or as the issuer of a
// delegation or status, because outer key events never apply to embedded
// bundles (RFC-0002 §5.9, RFC-0005 §7.2). A compromise declaration in the
// merged outer list thereby reaches every candidate that judges its
// identity. The merged witness checkpoints go to the embedded bundles by
// the same rule, by the identity they name. When the first object is a
// request bundle, the merged key events and checkpoints are likewise
// merged into its embedded agreement bundle, if it names the identity: the
// key events and checkpoints of a bundle serve its own run only (RFC-0007
// §5.1). keys merge does not verify the result.
//
// Exit codes: verify, verify-negotiation, verify-request, keys and keys
// check-snapshot 0 VALID, 1 INVALID, 2 INDETERMINATE; verify-request 3 when
// the result is VALID but names another owner or server than the one given
// with --owner or --server; keys snapshot 0 success, 1 an error or a
// snapshot other than that of --check; canonicalize and keys merge 0
// success, 1 rejected input (printed as {"error": code}); 64 usage error,
// with nothing on standard output (bad arguments, invalid --at, a supplied
// key history that fails H1 to H6, an --owner or --server that is not an
// actor identifier, an --identity or --anchor of the wrong form, unreadable
// input).
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"strings"

	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
	"github.com/wardedhq/warded/protocol/negotiation"
	"github.com/wardedhq/warded/protocol/request"
	"github.com/wardedhq/warded/protocol/verifier"
)

const (
	exitUsage    = 64
	exitMismatch = 3 // verify-request: VALID, but not for the expected owner or server
)

const usage = `usage:
  warded-verify verify --at <timestamp> [<key history>] <bundle-file>
  warded-verify verify-negotiation --at <timestamp> [<key history>] <negotiation-file>
  warded-verify verify-request --at <timestamp> [--owner <actor>] [--server <actor>] [<key history>] <request-bundle-file>
  warded-verify keys <key-event-log-file>
  warded-verify keys snapshot --identity <did:warded> [--anchor <event_id>] [--base <file>] [--out <file>] [--check <file>] <key-event-log-file>
  warded-verify keys check-snapshot <key-snapshot-file>
  warded-verify keys merge <file> <file>...
  warded-verify canonicalize <file>
A file of "-" reads standard input, once at most. <key history> is what
you hold yourself about did:warded identities: --key-events <file> for a
key event log, --key-snapshot <file> for a key snapshot you trust, each
any number of times (RFC-0002 §6.6). verify-request compares the owner and
the server of its result with --owner and --server, if given, and reports
on stderr whether each matches or was not compared; it exits 3 when the
result is VALID but names another owner or server. keys snapshot makes a
key snapshot from a key event log (RFC-0002 §8.2): it prints the
snapshot_id, writes the snapshot to --out, and compares it with --check.
keys merge is assembler tooling of this Go command only, not a
verification entry point (the TypeScript verifier has no such command): it
merges the key events of the files by event_id, and their witness
checkpoints by checkpoint_id, into the first file and, for a negotiation
bundle or a request bundle, also into each embedded bundle that judges
their identity (RFC-0002 §5.9, §5.11). It does not verify its output.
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
	case "verify-request":
		return cmdVerifyRequest(args[1:], stdin, stdout, stderr)
	case "keys":
		if len(args) > 1 {
			switch args[1] {
			case "merge":
				return cmdKeysMerge(args[2:], stdin, stdout, stderr)
			case "snapshot":
				return cmdKeysSnapshot(args[2:], stdin, stdout, stderr)
			case "check-snapshot":
				return cmdKeysCheckSnapshot(args[2:], stdin, stdout, stderr)
			}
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
type verifyFunc func(data []byte, at string, history keylog.History) (result any, verdict string, err error)

func verifyBundle(data []byte, at string, history keylog.History) (any, string, error) {
	res, err := verifier.VerifyWithHistory(data, at, history)
	return res, res.Verdict, err
}

func verifyNegotiation(data []byte, at string, history keylog.History) (any, string, error) {
	res, err := verifier.VerifyNegotiationWithHistory(data, at, history)
	return res, res.Verdict, err
}

func cmdVerify(args []string, stdin io.Reader, stdout, stderr io.Writer, verify verifyFunc) int {
	opts, err := parseVerifyArgs(args)
	if err != nil {
		warn(stderr, err)
		printUsage(stderr)
		return exitUsage
	}
	data, history, err := readVerifyInputs(opts, stdin)
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	res, verdict, err := verify(data, opts.one["at"], history)
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	if err := writeJSON(stdout, res); err != nil {
		warn(stderr, err)
		return exitUsage
	}
	return verdictExit(verdict)
}

func verdictExit(verdict string) int {
	switch verdict {
	case verifier.Valid:
		return 0
	case verifier.Invalid:
		return 1
	default:
		return 2
	}
}

// cmdVerifyRequest runs VerifyRequest (RFC-0007 §8) and prints its result
// object unchanged, then compares the owner and the server of the result
// with --owner and --server (RFC-0007 §11.9): one line on stderr per
// field, and exit 3 when a VALID result names another owner or server.
func cmdVerifyRequest(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, err := parseVerifyArgs(args, "owner", "server")
	if err == nil {
		// The first invalid value is reported, --owner before --server.
		for _, name := range []string{"owner", "server"} {
			if v, ok := opts.one[name]; ok && !identity.IsActorSyntax(v) {
				err = fmt.Errorf("--%s %q is not an actor identifier (did:key or did:warded)", name, v)
				break
			}
		}
	}
	if err != nil {
		warn(stderr, err)
		printUsage(stderr)
		return exitUsage
	}
	data, history, err := readVerifyInputs(opts, stdin)
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	res, err := verifier.VerifyRequestWithHistory(data, opts.one["at"], history)
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	if err := writeJSON(stdout, res); err != nil {
		warn(stderr, err)
		return exitUsage
	}
	mismatch := false
	for _, c := range []struct {
		name string
		got  *string
	}{{"owner", res.Owner}, {"server", res.Server}} {
		want, given := opts.one[c.name]
		switch {
		case !given:
			warn(stderr, c.name+": not compared with any expected "+c.name+" (no --"+c.name+")")
		case c.got == nil:
			warn(stderr, c.name+": not compared (the result names no "+c.name+")")
		case *c.got == want:
			warn(stderr, c.name+": matches the expected "+c.name)
		default:
			mismatch = true
			warn(stderr, c.name+": MISMATCH: the result names "+*c.got+", expected "+want)
		}
	}
	if res.Verdict == verifier.Valid && mismatch {
		return exitMismatch
	}
	return verdictExit(res.Verdict)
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

// cmdKeysSnapshot runs SnapshotKeyEvents (RFC-0002 §8.2) on one key event
// log and prints its result object, which does not hold the snapshot:
// --out names the file it is written to, and --check a key snapshot to
// compare it with. Nothing is written unless the command exits 0.
func cmdKeysSnapshot(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, err := parseArgs(args, []string{"identity", "anchor", "base", "out", "check"}, nil)
	x, anchor := opts.one["identity"], opts.one["anchor"]
	_, anchored := opts.one["anchor"]
	switch {
	case err != nil:
	case len(opts.files) != 1:
		err = errors.New("expected exactly one key event log file")
	case !identity.IsDIDWarded(x):
		err = fmt.Errorf("--identity %q is not a did:warded identifier", x)
	case anchored && !canonical.IsHashRef(anchor):
		err = fmt.Errorf("--anchor %q is not an event_id", anchor)
	case opts.one["out"] == "-":
		err = errors.New("--out needs a file: standard output holds the result")
	}
	if err != nil {
		warn(stderr, err)
		printUsage(stderr)
		return exitUsage
	}
	in := inputs{stdin: stdin}
	log := in.read(opts.files[0])
	var base, check []byte
	if name, ok := opts.one["base"]; ok {
		base = in.read(name)
	}
	checkName, checked := opts.one["check"]
	if checked {
		check = in.read(checkName)
	}
	if in.err != nil {
		warn(stderr, in.err)
		return exitUsage
	}
	res, err := keylog.SnapshotKeyEvents(log, x, anchor, base)
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	code := 0
	if res.Error != nil {
		code = 1
	}
	if checked && code == 0 {
		switch c := keylog.CheckKeySnapshot(check); {
		case c.Verdict != keylog.Valid:
			warn(stderr, "check: "+checkName+" is not a key snapshot ("+*c.Error+")")
			code = 1
		case *c.SnapshotID != *res.SnapshotID:
			warn(stderr, "check: MISMATCH: "+checkName+" has the snapshot_id "+*c.SnapshotID)
			code = 1
		default:
			warn(stderr, "check: "+checkName+" is this key snapshot")
		}
	}
	if out, ok := opts.one["out"]; ok && code == 0 {
		if err := replaceFile(out, res.Snapshot); err != nil {
			warn(stderr, err)
			return exitUsage
		}
	}
	if err := writeJSON(stdout, res); err != nil {
		warn(stderr, err)
		return exitUsage
	}
	return code
}

// cmdKeysCheckSnapshot runs CheckKeySnapshot (RFC-0002 §8.1) on one file.
func cmdKeysCheckSnapshot(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, err := parseArgs(args, nil, nil)
	if err == nil && len(opts.files) != 1 {
		err = errors.New("expected exactly one key snapshot file")
	}
	if err != nil {
		warn(stderr, err)
		printUsage(stderr)
		return exitUsage
	}
	data, err := readInput(opts.files[0], stdin)
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	res := keylog.CheckKeySnapshot(data)
	if err := writeJSON(stdout, res); err != nil {
		warn(stderr, err)
		return exitUsage
	}
	return verdictExit(res.Verdict)
}

// cmdKeysMerge merges the key events of two or more JSON objects, by
// event_id (keylog.Merge), and their witness checkpoints, by checkpoint_id
// (keylog.MergeCheckpoints), into the first, and for a negotiation bundle
// into its embedded bundles as well (mergeEmbedded). An object without
// key_events or witness_checkpoints contributes none; a member that is not
// an array is rejected.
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
	var cps []canonical.Value // the witness checkpoints of every input, in argument order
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
		if wc, ok := v.Get("witness_checkpoints"); ok {
			if wc.Kind != canonical.KindArray {
				return reject(verifier.ESchema, name+": witness_checkpoints is not an array")
			}
			cps = append(cps, wc.Elems...)
		}
		if i == 0 {
			first = v
		}
	}
	merged := keylog.Merge(all)
	if len(merged) > keylog.MaxEvents {
		return reject(verifier.ESchema, fmt.Sprintf("%d key events after merging, more than %d", len(merged), keylog.MaxEvents))
	}
	mergedCPs := keylog.MergeCheckpoints(cps)
	if len(mergedCPs) > keylog.MaxCheckpoints {
		return reject(verifier.ESchema, fmt.Sprintf("%d witness checkpoints after merging, more than %d", len(mergedCPs), keylog.MaxCheckpoints))
	}
	first.Set("key_events", canonical.Array(merged...))
	if t, _ := first.Get("type"); t.Kind == canonical.KindString {
		var code, why string
		switch t.Str {
		case negotiation.TypeBundle:
			code, why = mergeEmbedded(&first, merged, mergedCPs)
		case request.TypeBundle:
			setCheckpoints(&first, mergedCPs)
			code, why = mergeEmbeddedAgreement(&first, merged, mergedCPs)
		case agreement.TypeBundle:
			setCheckpoints(&first, mergedCPs)
		}
		if code != "" {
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

// setCheckpoints sets the witness_checkpoints member of the bundle b to
// cps, unless cps is empty and b has no such member.
func setCheckpoints(b *canonical.Value, cps []canonical.Value) {
	if _, ok := b.Get("witness_checkpoints"); ok || len(cps) > 0 {
		b.Set("witness_checkpoints", canonical.Array(cps...))
	}
}

// mergeEmbedded merges outer, the merged outer key events of the
// negotiation bundle nb (its own and those of the other inputs), and cps,
// the merged witness checkpoints of the inputs, into its embedded bundles
// as well: outer key events never apply to them (RFC-0002 §5.9, RFC-0005
// §7.2), so a compromise declaration that only the outer list holds
// reaches no candidate until it is added there. Each key event goes to
// every element of agreements that names its identity as a participant of
// the agreement or as the issuer of a delegation or status, the actors on
// which that bundle calls KeyState (RFC-0004 C9a, D9, S8); an element that
// is not a key event goes nowhere. Each checkpoint goes, by the same rule,
// to every element of agreements that names the identity of its payload.
// An element of agreements to which no key event and no checkpoint applies
// is left unchanged; for the others, the merge is that of the outer list
// (the embedded bundle's own key events and checkpoints first), limits
// included. It returns a code and a reason when it rejects nb.
func mergeEmbedded(nb *canonical.Value, outer, cps []canonical.Value) (code, why string) {
	ags, ok := nb.Get("agreements")
	if !ok || len(outer) == 0 && len(cps) == 0 {
		return "", ""
	}
	if ags.Kind != canonical.KindArray {
		return verifier.ESchema, "agreements is not an array"
	}
	elems := append([]canonical.Value{}, ags.Elems...)
	for i, b := range elems {
		nb, code, why := mergeInto(b, outer, cps)
		if code != "" {
			return code, fmt.Sprintf("agreements[%d]: %s", i, why)
		}
		elems[i] = nb
	}
	nb.Set("agreements", canonical.Array(elems...))
	return "", ""
}

// mergeEmbeddedAgreement merges outer and cps, the merged key events and
// witness checkpoints of the request bundle rb, into its embedded
// agreement bundle as well, exactly as mergeEmbedded does for each
// embedded bundle of a negotiation bundle: the key events and checkpoints
// of a request bundle never apply to its agreement (RFC-0007 §5.1).
func mergeEmbeddedAgreement(rb *canonical.Value, outer, cps []canonical.Value) (code, why string) {
	b, ok := rb.Get("agreement")
	if !ok || len(outer) == 0 && len(cps) == 0 {
		return "", ""
	}
	nb, code, why := mergeInto(b, outer, cps)
	if code != "" {
		return code, "agreement: " + why
	}
	rb.Set("agreement", nb)
	return "", ""
}

// mergeInto returns the RFC-0004 bundle b with the key events of outer
// and the witness checkpoints of cps whose identity b names
// (judgedActors) merged into its own, its own first; b unchanged if it is
// not an object or none applies. It returns a code and a reason when it
// rejects b.
func mergeInto(b canonical.Value, outer, cps []canonical.Value) (canonical.Value, string, string) {
	if b.Kind != canonical.KindObject {
		return b, "", ""
	}
	named := judgedActors(b)
	var mine, mineCPs []canonical.Value
	for _, e := range outer {
		if id, _ := keylog.EventIdentity(e); id != "" && named[id] {
			mine = append(mine, e)
		}
	}
	for _, c := range cps {
		if id, _ := keylog.CheckpointIdentity(c); id != "" && named[id] {
			mineCPs = append(mineCPs, c)
		}
	}
	if len(mine) == 0 && len(mineCPs) == 0 {
		return b, "", ""
	}
	b = b.Clone()
	if len(mine) > 0 {
		var own []canonical.Value
		if ke, ok := b.Get("key_events"); ok {
			if ke.Kind != canonical.KindArray {
				return b, verifier.ESchema, "key_events is not an array"
			}
			own = ke.Elems
		}
		merged := keylog.Merge(append(append([]canonical.Value{}, own...), mine...))
		if len(merged) > keylog.MaxEvents {
			return b, verifier.ESchema, fmt.Sprintf("%d key events after merging, more than %d", len(merged), keylog.MaxEvents)
		}
		b.Set("key_events", canonical.Array(merged...))
	}
	if len(mineCPs) > 0 {
		var own []canonical.Value
		if wc, ok := b.Get("witness_checkpoints"); ok {
			if wc.Kind != canonical.KindArray {
				return b, verifier.ESchema, "witness_checkpoints is not an array"
			}
			own = wc.Elems
		}
		merged := keylog.MergeCheckpoints(append(append([]canonical.Value{}, own...), mineCPs...))
		if len(merged) > keylog.MaxCheckpoints {
			return b, verifier.ESchema, fmt.Sprintf("%d witness checkpoints after merging, more than %d", len(merged), keylog.MaxCheckpoints)
		}
		b.Set("witness_checkpoints", canonical.Array(merged...))
	}
	return b, "", ""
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

// options holds the arguments of a command: the options that are given at
// most once, those that are given any number of times, in order, and the
// positional arguments.
type options struct {
	one   map[string]string
	many  map[string][]string
	files []string
}

// parseArgs implements the argument grammar shared with the TypeScript CLI:
// each option as "--name <value>" or "--name=<value>", in any position, at
// most once for the names of single and any number of times for those of
// repeated; any other argument starting with "-", but "-" itself (stdin), is
// a usage error; every other argument is a file.
func parseArgs(args, single, repeated []string) (options, error) {
	opts := options{one: map[string]string{}, many: map[string][]string{}}
	isRepeated := map[string]bool{}
	for _, n := range repeated {
		isRepeated[n] = true
	}
	names := append(append([]string{}, single...), repeated...)
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, value, isOpt := "", "", false
		for _, n := range names {
			switch {
			case a == "--"+n:
				if i+1 >= len(args) {
					return options{}, fmt.Errorf("--%s requires a value", n)
				}
				i++
				name, value, isOpt = n, args[i], true
			case strings.HasPrefix(a, "--"+n+"="):
				name, value, isOpt = n, strings.TrimPrefix(a, "--"+n+"="), true
			}
			if isOpt {
				break
			}
		}
		switch {
		case isOpt && isRepeated[name]:
			opts.many[name] = append(opts.many[name], value)
		case isOpt:
			if _, dup := opts.one[name]; dup {
				return options{}, fmt.Errorf("--%s given more than once", name)
			}
			opts.one[name] = value
		case a != "-" && strings.HasPrefix(a, "-"):
			return options{}, fmt.Errorf("unknown option %s", a)
		default:
			opts.files = append(opts.files, a)
		}
	}
	return opts, nil
}

// parseVerifyArgs is parseArgs for the three verification commands: "--at"
// exactly once, the options named in extra at most once, the supplied key
// history ("--key-events" and "--key-snapshot") any number of times, and
// exactly one file.
func parseVerifyArgs(args []string, extra ...string) (options, error) {
	opts, err := parseArgs(args, append([]string{"at"}, extra...), []string{"key-events", "key-snapshot"})
	if err != nil {
		return options{}, err
	}
	if _, ok := opts.one["at"]; !ok {
		return options{}, errors.New("missing --at <timestamp>")
	}
	if len(opts.files) != 1 {
		return options{}, errors.New("expected exactly one input file")
	}
	return opts, nil
}

// readVerifyInputs reads the bundle and the supplied key history of a
// verification command.
func readVerifyInputs(opts options, stdin io.Reader) ([]byte, keylog.History, error) {
	in := inputs{stdin: stdin}
	data := in.read(opts.files[0])
	var h keylog.History
	for _, name := range opts.many["key-events"] {
		h.Logs = append(h.Logs, in.read(name))
	}
	for _, name := range opts.many["key-snapshot"] {
		h.Snapshots = append(h.Snapshots, in.read(name))
	}
	return data, h, in.err
}

// inputs reads the files of one command. err is the first failure: a file
// that cannot be read, or "-" given more than once.
type inputs struct {
	stdin io.Reader
	used  bool // stdin is read
	err   error
}

func (in *inputs) read(name string) []byte {
	if in.err != nil {
		return nil
	}
	if name == "-" {
		if in.used {
			in.err = errors.New("standard input given more than once")
			return nil
		}
		in.used = true
	}
	data, err := readInput(name, in.stdin)
	if err != nil {
		in.err = err
	}
	return data
}

// replaceFile writes data to the file name through a new file beside it,
// which then takes its place: whatever fails, name holds its old content or
// data. A relying party extends its own key snapshot in place that way
// (--base F --out F) and never loses it.
func replaceFile(name string, data []byte) error {
	f, err := createBeside(name)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), name)
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return nil
}

// createBeside creates a new file beside the file name, called name, a
// random number and ".tmp": a file that a killed run left behind never stops
// a later one. It has the mode of any file that a command creates, where
// os.CreateTemp makes one that only its owner can read.
func createBeside(name string) (*os.File, error) {
	for try := 1; ; try++ {
		tmp := fmt.Sprintf("%s.%08x.tmp", name, rand.Uint32())
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o666)
		if try == 100 || !errors.Is(err, fs.ErrExist) {
			return f, err
		}
	}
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
