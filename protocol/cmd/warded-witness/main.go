// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Command warded-witness is a minimal witness of did:warded identities
// (RFC-0002 §5.10, §5.11): it follows the key events that it is given and
// signs witness checkpoints of them, by the witness rules WO-1 to WO-6.
//
//	warded-witness init --dir <dir>
//	warded-witness sign --dir <dir> <key-event-log-file>...
//	warded-witness show --dir <dir>
//
// It works on files only: it uses no network and runs no daemon. It is a
// signer, not a verification entry point, and the TypeScript verifier has
// no counterpart. It reads the system clock, and has no option that sets
// another time, because a witness never backdates a checkpoint (WO-6).
//
// init creates <dir> and in it a new Ed25519 key (<dir>/key, mode 0600),
// which must sign nothing but checkpoints (WO-8), and prints its did:key:
// the value that an identity lists in the witnesses of its key events. It
// never replaces a key.
//
// sign reads key event logs (RFC-0002 §8; "-" is standard input), which
// may hold only the new key events of an identity that the witness already
// follows. For each identity of the logs, taken in order, it keeps the key
// events that it lacks if they extend the one chain that it accepted
// (WO-1), then signs a checkpoint of the latest key event at the current
// time if that event, or its parent, designates the witness (WO-2; once
// only if only the parent does). It prints the checkpoints that it signed
// as one JSON array: elements for the witness_checkpoints member of a
// bundle. For an identity that has none, one line on stderr says why. Run
// it again at least every max_age / 2 seconds, with the same log if nothing
// is new (WO-7).
//
// A key event log holds at most 256 key events. Give the whole history of
// a longer identity in one run, as several logs in the order of the chain:
// sign signs nothing before it has read them all. It checks new key events
// against its own key snapshot (RFC-0002 §5.12, §8.2) of the chain that it
// accepted, so it can follow an identity up to 1024 key events.
//
// The state of an identity is in <dir>/state, in files named by <hex>,
// which ends its identifier: <hex>.snapshot, the key snapshot; <hex>.json,
// a key event log of the key events accepted last, after <hex>-1.json,
// <hex>-2.json and so on for those of a long history; and <hex>.signed,
// what was signed. Two key events with the same parent are a fork: sign
// keeps both and never signs for that identity again (WO-4). The key event
// logs are then the evidence to send to the holder.
//
// What it signed is on disk before a checkpoint is printed (WO-5). After a
// restore of <dir> from a backup, give sign the full history of the holder:
// the program cannot tell that its state is old.
//
// show prints one line of JSON: the did:key of the witness and, for each
// identity that it follows, the head, sequence and issued_at of the last
// checkpoint that it signed (null if none) and its fork, a sequence or
// null (RFC-0002 §7.5).
//
// Exit codes: 0 success, including an identity for which the witness has
// nothing to sign; 1 sign refused at least one identity, or all the logs
// (it prints the checkpoints of the others, or an empty array); 64 usage
// error, unreadable input, or a directory that init did not prepare or
// that another run is using.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/wardedhq/warded/protocol/canonical"
)

const (
	exitRefused = 1
	exitUsage   = 64
)

const usage = `usage:
  warded-witness init --dir <dir>
  warded-witness sign --dir <dir> <key-event-log-file>...
  warded-witness show --dir <dir>
init creates a witness key in <dir> and prints its did:key. sign adds the
key events of the logs ("-" is standard input), in order, to what <dir>
holds, then prints the witness checkpoints that it signs at the current
time, as a JSON array. show prints what the witness last signed for each
identity.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, time.Now))
}

// run executes the command line args. now is the clock of the witness.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer, now func() time.Time) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitUsage
	}
	takesFiles, ok := map[string]bool{"init": false, "sign": true, "show": false}[args[0]]
	if !ok {
		printUsage(stderr)
		return exitUsage
	}
	dir, files, err := parseArgs(args[1:], takesFiles)
	if err != nil {
		warn(stderr, err)
		printUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "init":
		return cmdInit(dir, stdout, stderr)
	case "sign":
		return cmdSign(dir, files, stdin, stdout, stderr, now)
	default:
		return cmdShow(dir, stdout, stderr)
	}
}

func cmdInit(dir string, stdout, stderr io.Writer) int {
	w, err := create(dir)
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	if _, err := fmt.Fprintln(stdout, w.did); err != nil {
		return exitUsage
	}
	return 0
}

func cmdSign(dir string, files []string, stdin io.Reader, stdout, stderr io.Writer, now func() time.Time) int {
	var logs [][]byte
	for _, file := range files {
		data, err := readInput(file, stdin)
		if err != nil {
			warn(stderr, err)
			return exitUsage
		}
		logs = append(logs, data)
	}
	w, err := open(dir)
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	unlock, err := w.lock()
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	defer unlock()

	code := 0
	cps := []canonical.Value{}
	groups, err := splitLogs(logs)
	if err != nil {
		warn(stderr, "nothing signed:", err)
		code = exitRefused
	}
	for _, g := range groups {
		cp, why, err := w.follow(g, now)
		switch {
		case err != nil:
			warn(stderr, g.identity+": refused:", err)
			code = exitRefused
		case why != "":
			warn(stderr, g.identity+": nothing to sign:", why)
		default:
			cps = append(cps, cp)
		}
	}
	if _, err := stdout.Write(append(canonical.Encode(canonical.Array(cps...)), '\n')); err != nil {
		warn(stderr, err)
		return exitUsage
	}
	return code
}

func cmdShow(dir string, stdout, stderr io.Writer) int {
	w, err := open(dir)
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	list, err := w.summaries()
	if err != nil {
		warn(stderr, err)
		return exitUsage
	}
	if err := writeJSON(stdout, struct {
		Witness    string    `json:"witness"`
		Identities []summary `json:"identities"`
	}{w.did, list}); err != nil {
		return exitUsage
	}
	return 0
}

// parseArgs reads "--dir <dir>" or "--dir=<dir>", exactly once and in any
// position, and the file arguments: at least one if the command takes them,
// otherwise none ("-", at most once, is standard input). Any other argument
// that starts with "-" is an error.
func parseArgs(args []string, takesFiles bool) (dir string, files []string, err error) {
	var dirs []string
	stdin := 0
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--dir":
			if i+1 >= len(args) {
				return "", nil, errors.New("--dir requires a value")
			}
			i++
			dirs = append(dirs, args[i])
		case strings.HasPrefix(a, "--dir="):
			dirs = append(dirs, strings.TrimPrefix(a, "--dir="))
		case a != "-" && strings.HasPrefix(a, "-"):
			return "", nil, fmt.Errorf("unknown option %s", a)
		default:
			if a == "-" {
				stdin++
			}
			files = append(files, a)
		}
	}
	switch {
	case len(dirs) != 1 || dirs[0] == "":
		return "", nil, errors.New("--dir <dir> must be given once")
	case takesFiles != (len(files) > 0):
		return "", nil, fmt.Errorf("%d file arguments", len(files))
	case stdin > 1:
		return "", nil, errors.New("standard input given more than once")
	}
	return dirs[0], files, nil
}

// readInput reads a file (or stdin for "-") as raw bytes, at most
// canonical.MaxSize+1 of them: the parser rejects anything larger.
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
	_, _ = fmt.Fprintln(stderr, append([]any{"warded-witness:"}, a...)...)
}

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
