// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Command-line interface:
//
//   node src/cli.ts verify --at <timestamp> <file|->
//       prints one line of JSON (RFC-0004 §9.3 result) and exits
//       0 VALID, 1 INVALID, 2 INDETERMINATE, 64 usage error.
//   node src/cli.ts verify-negotiation --at <timestamp> <file|->
//       same arguments and exit codes; prints the RFC-0005 §11.3 result.
//   node src/cli.ts keys <file|->
//       verifies a key event log (RFC-0002 §8, VerifyKeyEvents, which takes
//       no `at`: any option, `--at` included, is a usage error); prints
//       {"verdict","error","identities"} on one line, same exit codes.
//       `keys merge ...` is assembler tooling of the Go CLI only, not a
//       verification command: it merges key events by `event_id` into a
//       bundle and, for a negotiation bundle, into each embedded bundle
//       that judges their identity (RFC-0002 §5.9), and verifies nothing.
//       This CLI has no such command: `keys merge` is a usage error here
//       whatever follows, so that `merge` is never read as a file name (a
//       log file named `merge` is given as `./merge`, as for the Go CLI).
//       interop/conformance.mjs never runs `keys merge` on this CLI: it
//       merges with the Go CLI and verifies the merged bundle with both.
//   node src/cli.ts canonicalize <file|->
//       writes the exact canonical bytes to stdout and exits 0, or prints
//       {"error":"E_..."} and exits 1. Usage errors exit 64.

import { closeSync, openSync, readSync } from "node:fs";
import process from "node:process";
import { canonicalize, MAX_INPUT_BYTES } from "./canonical.ts";
import { keyEventsResultToJson, verifyKeyEvents } from "./keylog.ts";
import { negotiationResultToJson, verifyNegotiation } from "./negotiation.ts";
import { resultToJson, UsageError, verifyBundle } from "./verify.ts";

const EXIT_USAGE = 64;

const USAGE =
  "usage:\n" +
  "  node src/cli.ts verify --at <timestamp> <file|->\n" +
  "  node src/cli.ts verify-negotiation --at <timestamp> <file|->\n" +
  "  node src/cli.ts keys <file|->\n" +
  "  node src/cli.ts canonicalize <file|->\n" +
  'A file of "-" reads standard input. There is no "keys merge" here: it is\n' +
  "assembler tooling of the Go CLI (warded-verify) only, not a verification\n" +
  "command (RFC-0002 §5.9); a log file named merge is given as ./merge.\n";

function usage(message?: string): never {
  if (message !== undefined) process.stderr.write("error: " + message + "\n");
  process.stderr.write(USAGE);
  process.exit(EXIT_USAGE);
}

// readInput reads a file (or stdin for "-") as raw bytes, at most
// MAX_INPUT_BYTES + 1 of them: anything larger is rejected with E_SIZE by the
// parser either way, so the result never depends on the real input size.
// A non-blocking stdin that is not yet readable (EAGAIN) is retried.
function readInput(path: string): Uint8Array {
  const limit = MAX_INPUT_BYTES + 1;
  const buf = new Uint8Array(limit);
  const sleeper = new Int32Array(new SharedArrayBuffer(4));
  let fd: number;
  try {
    fd = path === "-" ? 0 : openSync(path, "r");
  } catch (e) {
    usage("cannot read " + path + ": " + String(e));
  }
  let n = 0;
  try {
    while (n < limit) {
      let got: number;
      try {
        got = readSync(fd, buf, n, limit - n, null);
      } catch (e) {
        if ((e as { code?: string }).code === "EAGAIN") {
          Atomics.wait(sleeper, 0, 0, 10);
          continue;
        }
        throw e;
      }
      if (got === 0) break;
      n += got;
    }
  } catch (e) {
    usage("cannot read " + path + ": " + String(e));
  } finally {
    if (fd !== 0) closeSync(fd);
  }
  return buf.subarray(0, n);
}

// Argument grammar shared with the Go CLI by "verify" and
// "verify-negotiation": "--at <ts>" or "--at=<ts>" exactly once, in any
// position; exactly one positional file ("-" is stdin); any other argument
// starting with "-" is a usage error.
function parseVerifyArgs(rest: string[]): { at: string; file: string } {
  let at: string | undefined;
  const positional: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    let value: string | undefined;
    if (a === "--at") {
      if (i + 1 >= rest.length) usage("--at requires a value");
      value = rest[++i]!;
    } else if (a.startsWith("--at=")) {
      value = a.slice(5);
    } else if (a !== "-" && a.startsWith("-")) {
      usage("unknown option " + a);
    } else {
      positional.push(a);
    }
    if (value !== undefined) {
      if (at !== undefined) usage("--at given more than once");
      at = value;
    }
  }
  if (at === undefined) usage("missing --at <timestamp>");
  if (positional.length !== 1) usage("expected exactly one input file");
  return { at, file: positional[0]! };
}

const EXIT: Record<string, number> = { VALID: 0, INVALID: 1, INDETERMINATE: 2 };

function main(argv: string[]): number {
  const [command, ...rest] = argv;
  if (command === "verify" || command === "verify-negotiation") {
    const { at, file } = parseVerifyArgs(rest);
    const input = readInput(file);
    let line: string;
    let verdict: string;
    try {
      if (command === "verify") {
        const r = verifyBundle(input, at);
        [line, verdict] = [resultToJson(r), r.verdict];
      } else {
        const r = verifyNegotiation(input, at);
        [line, verdict] = [negotiationResultToJson(r), r.verdict];
      }
    } catch (e) {
      if (e instanceof UsageError) usage(e.message);
      throw e;
    }
    process.stdout.write(line + "\n");
    return EXIT[verdict]!;
  }
  if (command === "keys") {
    // Exactly one positional file ("-" is stdin); VerifyKeyEvents takes no
    // `at`, so every other argument starting with "-" is a usage error.
    if (rest[0] === "merge") usage("keys merge is assembler tooling of the Go CLI only; give a log file named merge as ./merge");
    for (const a of rest) if (a !== "-" && a.startsWith("-")) usage("unknown option " + a);
    if (rest.length !== 1) usage("expected exactly one input file");
    const r = verifyKeyEvents(readInput(rest[0]!));
    process.stdout.write(keyEventsResultToJson(r) + "\n");
    return EXIT[r.verdict]!;
  }
  if (command === "canonicalize") {
    if (rest.length !== 1) usage("expected exactly one input file");
    const r = canonicalize(readInput(rest[0]!));
    if (!r.ok) {
      process.stdout.write(JSON.stringify({ error: r.error }) + "\n");
      return 1;
    }
    process.stdout.write(r.bytes);
    return 0;
  }
  return usage(command === undefined ? undefined : "unknown command " + command);
}

process.exitCode = main(process.argv.slice(2));
