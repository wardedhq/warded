// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Command warded-verify verifies Warded bundles (warded/0.5, including
// amendments with their lineage, delegated consents and revocation
// statuses) and negotiation bundles (RFC-0005, including declared
// conflicts), and canonicalizes warded-json-v1 documents.
//
//	warded-verify verify --at <timestamp> <bundle-file>
//	warded-verify verify-negotiation --at <timestamp> <negotiation-file>
//	warded-verify canonicalize <file>
//
// A file argument of "-" reads standard input. verify-negotiation takes
// the same arguments as verify and prints the RFC-0005 §11.3 result
// object. Exit codes: verify and verify-negotiation 0 VALID, 1 INVALID,
// 2 INDETERMINATE; canonicalize 0 success, 1 rejected input; 64 usage
// error (bad arguments, invalid --at, unreadable input).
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
	"github.com/wardedhq/warded/protocol/verifier"
)

const exitUsage = 64

const usage = `usage:
  warded-verify verify --at <timestamp> <bundle-file>
  warded-verify verify-negotiation --at <timestamp> <negotiation-file>
  warded-verify canonicalize <file>
A file of "-" reads standard input.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "verify":
		return cmdVerify(args[1:], stdin, stdout, stderr, verifyBundle)
	case "verify-negotiation":
		return cmdVerify(args[1:], stdin, stdout, stderr, verifyNegotiation)
	case "canonicalize":
		return cmdCanonicalize(args[1:], stdin, stdout, stderr)
	default:
		fmt.Fprint(stderr, usage)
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
		fmt.Fprintln(stderr, "warded-verify:", err)
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	data, err := readInput(file, stdin)
	if err != nil {
		fmt.Fprintln(stderr, "warded-verify:", err)
		return exitUsage
	}
	res, verdict, err := verify(data, at)
	if err != nil {
		fmt.Fprintln(stderr, "warded-verify:", err)
		return exitUsage
	}
	if err := writeJSON(stdout, res); err != nil {
		fmt.Fprintln(stderr, "warded-verify:", err)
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

func cmdCanonicalize(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	data, err := readInput(args[0], stdin)
	if err != nil {
		fmt.Fprintln(stderr, "warded-verify:", err)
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
		defer f.Close()
		r = f
	}
	return io.ReadAll(io.LimitReader(r, canonical.MaxSize+1))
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
