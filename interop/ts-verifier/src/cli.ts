// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Command-line interface:
//
//   node src/cli.ts verify --at <timestamp> <file|->
//       prints one line of JSON (RFC-0004 §9.3 result) and exits
//       0 VALID, 1 INVALID, 2 INDETERMINATE, 64 usage error.
//   node src/cli.ts verify-negotiation --at <timestamp> <file|->
//       same arguments and exit codes; prints the RFC-0005 §11.3 result.
//   node src/cli.ts verify-request --at <timestamp> [--owner <actor>]
//                   [--server <actor>] <file|->
//       prints the RFC-0007 §9.2 result, same exit codes. It compares the
//       `owner` and `server` of the result with --owner and --server, if
//       given (RFC-0007 §11.9), and reports on stderr, for each, whether it
//       matches or was not compared; it exits 3 when the result is VALID
//       but names another owner or server. The comparison is outside
//       VerifyRequest and never changes the result printed.
//   node src/cli.ts keys <file|->
//       verifies a key event log (RFC-0002 §8, VerifyKeyEvents, which takes
//       no `at`: any option, `--at` included, is a usage error); prints
//       {"verdict","error","identities"} on one line, same exit codes.
//       `keys merge ...` is assembler tooling of the Go CLI only, not a
//       verification command: it merges key events by `event_id`, and
//       witness checkpoints by `checkpoint_id`, into a bundle and, for a
//       negotiation bundle or a request bundle, into each embedded bundle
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
import { requestResultToJson, verifyRequest } from "./request.ts";
import { isActor } from "./schema.ts";
import { resultToJson, UsageError, verifyBundle } from "./verify.ts";

const EXIT_USAGE = 64;
/** verify-request: a VALID result that names another owner or server. */
const EXIT_MISMATCH = 3;
const PROGRAM = "cli.ts";

const USAGE =
  "usage:\n" +
  "  node src/cli.ts verify --at <timestamp> <file|->\n" +
  "  node src/cli.ts verify-negotiation --at <timestamp> <file|->\n" +
  "  node src/cli.ts verify-request --at <timestamp> [--owner <actor>] [--server <actor>] <file|->\n" +
  "  node src/cli.ts keys <file|->\n" +
  "  node src/cli.ts canonicalize <file|->\n" +
  'A file of "-" reads standard input. verify-request compares the owner and\n' +
  "the server of its result with --owner and --server, if given, and reports\n" +
  "on stderr whether each matches or was not compared; it exits 3 when the\n" +
  "result is VALID but names another owner or server (RFC-0007 §11.9).\n" +
  'There is no "keys merge" here: it is\n' +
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

// Argument grammar shared with the Go CLI by "verify", "verify-negotiation"
// and "verify-request": "--at <ts>" or "--at=<ts>" exactly once, in any
// position; for "verify-request" only, "--owner <actor>" and
// "--server <actor>" (or "--owner=<actor>", "--server=<actor>") at most
// once each, in any position. An option given as a separate argument takes
// the next argument as its value, whatever it is ("-" included). Exactly
// one positional file ("-" is stdin); any other argument starting with "-"
// is a usage error. Then, in this order: "--at" is present, there is
// exactly one file, and each expected actor satisfies the syntax rules of
// RFC-0002 §3.3 (a did:key, rules 1–4, or a did:warded, W1); the value of
// "--at" is checked by the verifier (RFC-0004 §8.1, RFC-0007 §8.1).
interface VerifyArgs {
  at: string;
  file: string;
  owner: string | undefined;
  server: string | undefined;
}

function parseVerifyArgs(rest: string[], withExpected: boolean): VerifyArgs {
  const names = withExpected ? ["at", "owner", "server"] : ["at"];
  const values = new Map<string, string>();
  const positional: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    let name: string | undefined;
    let value: string | undefined;
    for (const n of names) {
      if (a === "--" + n) {
        if (i + 1 >= rest.length) usage("--" + n + " requires a value");
        [name, value] = [n, rest[++i]!];
      } else if (a.startsWith("--" + n + "=")) {
        [name, value] = [n, a.slice(n.length + 3)];
      }
      if (name !== undefined) break;
    }
    if (name !== undefined) {
      if (values.has(name)) usage("--" + name + " given more than once");
      values.set(name, value!);
    } else if (a !== "-" && a.startsWith("-")) {
      usage("unknown option " + a);
    } else {
      positional.push(a);
    }
  }
  const at = values.get("at");
  if (at === undefined) usage("missing --at <timestamp>");
  if (positional.length !== 1) usage("expected exactly one input file");
  for (const n of ["owner", "server"]) {
    const v = values.get(n);
    if (v !== undefined && !isActor(v)) usage("--" + n + " " + JSON.stringify(v) + " is not an actor identifier (did:key or did:warded)");
  }
  return { at, file: positional[0]!, owner: values.get("owner"), server: values.get("server") };
}

/**
 * RFC-0007 §11.9: compares one actor of a request result with the expected
 * one. Returns the label reported on stderr and whether it is a mismatch.
 */
function compareActor(what: "owner" | "server", got: string | null, expected: string | undefined): { label: string; mismatch: boolean } {
  if (expected === undefined) {
    return { label: `${what}: not compared with any expected ${what} (no --${what})`, mismatch: false };
  }
  if (got === null) return { label: `${what}: not compared (the result names no ${what})`, mismatch: false };
  if (got === expected) return { label: `${what}: matches the expected ${what}`, mismatch: false };
  return { label: `${what}: MISMATCH: the result names ${got}, expected ${expected}`, mismatch: true };
}

const EXIT: Record<string, number> = { VALID: 0, INVALID: 1, INDETERMINATE: 2 };

function main(argv: string[]): number {
  const [command, ...rest] = argv;
  if (command === "verify-request") {
    const { at, file, owner, server } = parseVerifyArgs(rest, true);
    const input = readInput(file);
    let r;
    try {
      r = verifyRequest(input, at);
    } catch (e) {
      if (e instanceof UsageError) usage(e.message);
      throw e;
    }
    process.stdout.write(requestResultToJson(r) + "\n");
    const o = compareActor("owner", r.owner, owner);
    const s = compareActor("server", r.server, server);
    process.stderr.write(`${PROGRAM}: ${o.label}\n${PROGRAM}: ${s.label}\n`);
    if (r.verdict === "VALID" && (o.mismatch || s.mismatch)) return EXIT_MISMATCH;
    return EXIT[r.verdict]!;
  }
  if (command === "verify" || command === "verify-negotiation") {
    const { at, file } = parseVerifyArgs(rest, false);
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
