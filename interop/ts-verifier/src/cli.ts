// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Command-line interface:
//
//   node src/cli.ts verify --at <timestamp> [<history>] <file|->
//       prints one line of JSON (RFC-0004 §9.3 result) and exits
//       0 VALID, 1 INVALID, 2 INDETERMINATE, 64 usage error.
//   node src/cli.ts verify-negotiation --at <timestamp> [<history>] <file|->
//       same arguments and exit codes; prints the RFC-0005 §11.3 result.
//   node src/cli.ts verify-request --at <timestamp> [--owner <actor>]
//                   [--server <actor>] [<history>] <file|->
//       prints the RFC-0007 §9.2 result, same exit codes. It compares the
//       `owner` and `server` of the result with --owner and --server, if
//       given (RFC-0007 §11.9), and reports on stderr, for each, whether it
//       matches or was not compared; it exits 3 when the result is VALID
//       but names another owner or server. The comparison is outside
//       VerifyRequest and never changes the result printed.
//   <history>: [--key-events <file|->]... [--key-snapshot <file|->]...
//       the supplied key history (RFC-0002 §6.6) of the three commands above:
//       key event logs, in the order given, and key snapshots. One that
//       fails H1–H6 is a usage error, like an unreadable file: exit 64 and
//       nothing on stdout, whatever the bundle.
//   node src/cli.ts keys <file|->
//       verifies a key event log (RFC-0002 §8, VerifyKeyEvents, which takes
//       no `at` and no key history: any option is a usage error); prints
//       {"verdict","error","identities"} on one line, same exit codes.
//   node src/cli.ts keys check-snapshot <file|->
//       checks the form of a key snapshot (RFC-0002 §8.1, CheckKeySnapshot);
//       prints {"verdict","error","snapshot_id"} on one line and exits
//       0 VALID, 1 INVALID.
//   node src/cli.ts keys snapshot --identity <did:warded>
//                   [--anchor <event_id>] [--base <file|->] [--out <file>]
//                   [--check <file|->] <file|->
//       makes the key snapshot of an identity from a key event log (RFC-0002
//       §8.2, SnapshotKeyEvents) and prints {"error","snapshot_id",
//       "sequence"} on one line; exits 0 if `error` is null, 1 otherwise.
//       --out receives the bytes of the key snapshot, only when the command
//       exits 0, and is replaced as a whole or not at all. --check names a
//       key snapshot to audit: the command exits 1 if its `snapshot_id` is
//       not that of the key snapshot made here. A log file named `snapshot`
//       or `check-snapshot` is given to `keys` as `./snapshot`, and so on.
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

import { randomBytes } from "node:crypto";
import { closeSync, fsyncSync, openSync, readSync, renameSync, rmSync, writeFileSync } from "node:fs";
import process from "node:process";
import { canonicalize, MAX_INPUT_BYTES } from "./canonical.ts";
import type { KeyHistoryInput } from "./history.ts";
import { keyEventsResultToJson, verifyKeyEvents } from "./keylog.ts";
import { negotiationResultToJson, verifyNegotiation } from "./negotiation.ts";
import { requestResultToJson, verifyRequest } from "./request.ts";
import { isActor } from "./schema.ts";
import {
  checkKeySnapshot,
  checkKeySnapshotResultToJson,
  snapshotKeyEvents,
  snapshotKeyEventsResultToJson,
} from "./snapshot.ts";
import { resultToJson, UsageError, verifyBundle } from "./verify.ts";

const EXIT_USAGE = 64;
/** verify-request: a VALID result that names another owner or server. */
const EXIT_MISMATCH = 3;
const PROGRAM = "cli.ts";

const USAGE =
  "usage:\n" +
  "  node src/cli.ts verify --at <timestamp> [<history>] <file|->\n" +
  "  node src/cli.ts verify-negotiation --at <timestamp> [<history>] <file|->\n" +
  "  node src/cli.ts verify-request --at <timestamp> [--owner <actor>] [--server <actor>] [<history>] <file|->\n" +
  "  node src/cli.ts keys <file|->\n" +
  "  node src/cli.ts keys check-snapshot <file|->\n" +
  "  node src/cli.ts keys snapshot --identity <did:warded> [--anchor <event_id>] [--base <file|->]\n" +
  "                                [--out <file>] [--check <file|->] <file|->\n" +
  "  node src/cli.ts canonicalize <file|->\n" +
  "with <history>: [--key-events <file|->]... [--key-snapshot <file|->]...\n" +
  'A file of "-" reads standard input, at most once per command. --key-events\n' +
  "supplies a key event log, which proves itself, and --key-snapshot a key\n" +
  "snapshot, which you vouch for (RFC-0002 §5.12, §6.6). verify-request compares\n" +
  "the owner and the server of its result with --owner and --server, if given,\n" +
  "and reports on stderr whether each matches or was not compared; it exits 3\n" +
  "when the result is VALID but names another owner or server (RFC-0007 §11.9).\n" +
  "keys snapshot makes a key snapshot from a key event log (RFC-0002 §8.2):\n" +
  "--base extends an earlier one, --out writes it, --check compares it with one.\n" +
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

// readInputs reads the files that one command names, in order; an absent one
// stays undefined. Standard input can be read once only, so a second "-" is a
// usage error, before anything is read.
function readInputs(paths: readonly (string | undefined)[]): (Uint8Array | undefined)[] {
  if (paths.filter((p) => p === "-").length > 1) usage('standard input ("-") named more than once');
  return paths.map((p) => (p === undefined ? undefined : readInput(p)));
}

// replaceFile gives the file `path` the content `bytes`, as a whole or not at
// all: the bytes go to a new file of the same directory, which then takes the
// name `path`. The name of the new file is random, because a file that a
// killed run left behind must not stop a later one, even with the same process
// id (testvectors/README.md, "Key snapshot vector descriptor (M6)", --out). A
// file that cannot be written is a usage error.
function replaceFile(path: string, bytes: Uint8Array): void {
  const name = `${path}.${randomBytes(8).toString("hex")}.tmp`;
  let created = false;
  try {
    const fd = openSync(name, "wx");
    created = true;
    try {
      writeFileSync(fd, bytes);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(name, path);
  } catch (e) {
    if (created) rmSync(name, { force: true });
    usage("cannot write " + path + ": " + String(e));
  }
}

// Options shared with the Go CLI: "--name <value>" or "--name=<value>", in any
// position. An option given as a separate argument takes the next argument as
// its value, whatever it is ("-" included). The names of `once` are given at
// most once each, those of `repeated` any number of times. Any other argument
// is a file ("-" is stdin), unless it starts with "-": then it is a usage
// error.
interface Options {
  values: Map<string, string[]>;
  files: string[];
}

function parseOptions(rest: readonly string[], once: readonly string[], repeated: readonly string[] = []): Options {
  const values = new Map<string, string[]>();
  const files: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    const name = [...once, ...repeated].find((n) => a === "--" + n || a.startsWith("--" + n + "="));
    if (name === undefined) {
      if (a !== "-" && a.startsWith("-")) usage("unknown option " + a);
      files.push(a);
      continue;
    }
    let value: string;
    if (a === "--" + name) {
      if (i + 1 >= rest.length) usage("--" + name + " requires a value");
      value = rest[++i]!;
    } else {
      value = a.slice(name.length + 3);
    }
    const given = values.get(name);
    if (given === undefined) values.set(name, [value]);
    else if (once.includes(name)) usage("--" + name + " given more than once");
    else given.push(value);
  }
  return { values, files };
}

// Arguments of "verify", "verify-negotiation" and "verify-request": "--at"
// exactly once, the files of the supplied key history ("--key-events",
// "--key-snapshot"), for "verify-request" only "--owner" and "--server", and
// exactly one bundle. Then, in this order: "--at" is present, there is exactly
// one bundle, each expected actor satisfies the syntax rules of RFC-0002 §3.3
// (a did:key, rules 1–4, or a did:warded, W1), and every file is readable. The
// value of "--at", then H1–H6 on the history, are checked by the verifier
// (RFC-0004 §8.1, RFC-0005 §9.1, RFC-0007 §8.1).
interface VerifyArgs {
  at: string;
  input: Uint8Array;
  history: KeyHistoryInput;
  owner: string | undefined;
  server: string | undefined;
}

function parseVerifyArgs(rest: string[], withExpected: boolean): VerifyArgs {
  const once = withExpected ? ["at", "owner", "server"] : ["at"];
  const { values, files } = parseOptions(rest, once, ["key-events", "key-snapshot"]);
  const at = values.get("at")?.[0];
  if (at === undefined) usage("missing --at <timestamp>");
  if (files.length !== 1) usage("expected exactly one input file");
  const [owner, server] = ["owner", "server"].map((n) => {
    const v = values.get(n)?.[0];
    if (v !== undefined && !isActor(v)) usage("--" + n + " " + JSON.stringify(v) + " is not an actor identifier (did:key or did:warded)");
    return v;
  });
  const logs = values.get("key-events") ?? [];
  const snapshots = values.get("key-snapshot") ?? [];
  const [input, ...supplied] = readInputs([files[0]!, ...logs, ...snapshots]) as Uint8Array[];
  return {
    at,
    input: input!,
    history: { logs: supplied.slice(0, logs.length), snapshots: supplied.slice(logs.length) },
    owner,
    server,
  };
}

/** Runs an entry point; its usage errors (`at`, H1–H6) become those of the command. */
function orUsage<T>(run: () => T): T {
  try {
    return run();
  } catch (e) {
    if (e instanceof UsageError) usage(e.message);
    throw e;
  }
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

/** `keys check-snapshot <file>` (RFC-0002 §8.1). */
function checkSnapshotCommand(rest: string[]): number {
  const { files } = parseOptions(rest, []);
  if (files.length !== 1) usage("expected exactly one key snapshot");
  const r = checkKeySnapshot(readInput(files[0]!));
  process.stdout.write(checkKeySnapshotResultToJson(r) + "\n");
  return EXIT[r.verdict]!;
}

/** `keys snapshot --identity <did:warded> [options] <log>` (RFC-0002 §8.2). */
function snapshotCommand(rest: string[]): number {
  const { values, files } = parseOptions(rest, ["identity", "anchor", "base", "out", "check"]);
  const [identity, anchor, base, out, check] = ["identity", "anchor", "base", "out", "check"].map((n) => values.get(n)?.[0]);
  if (identity === undefined) usage("missing --identity <did:warded>");
  if (files.length !== 1) usage("expected exactly one key event log");
  if (out === "-") usage("--out names a file, not standard output");
  const [log, baseBytes, checked] = readInputs([files[0]!, base, check]);
  const { result, bytes } = orUsage(() => snapshotKeyEvents(log!, identity, anchor ?? null, baseBytes ?? null));

  // The audit compares identifiers and never changes the result printed.
  let ok = bytes !== null;
  if (bytes !== null && checked !== undefined) {
    const c = checkKeySnapshot(checked);
    if (c.snapshot_id !== result.snapshot_id) {
      ok = false;
      const got = c.snapshot_id === null ? `is not a key snapshot (${c.error})` : `is key snapshot ${c.snapshot_id}`;
      process.stderr.write(`${PROGRAM}: check: ${check} ${got}, not ${result.snapshot_id}\n`);
    }
  }
  // Before the result is printed: a file that cannot be written is a usage
  // error, which prints nothing on stdout.
  if (ok && out !== undefined) replaceFile(out, bytes!);
  process.stdout.write(snapshotKeyEventsResultToJson(result) + "\n");
  return ok ? 0 : 1;
}

function main(argv: string[]): number {
  const [command, ...rest] = argv;
  if (command === "verify-request") {
    const { at, input, history, owner, server } = parseVerifyArgs(rest, true);
    const r = orUsage(() => verifyRequest(input, at, history));
    process.stdout.write(requestResultToJson(r) + "\n");
    const o = compareActor("owner", r.owner, owner);
    const s = compareActor("server", r.server, server);
    process.stderr.write(`${PROGRAM}: ${o.label}\n${PROGRAM}: ${s.label}\n`);
    if (r.verdict === "VALID" && (o.mismatch || s.mismatch)) return EXIT_MISMATCH;
    return EXIT[r.verdict]!;
  }
  if (command === "verify") {
    const { at, input, history } = parseVerifyArgs(rest, false);
    const r = orUsage(() => verifyBundle(input, at, history));
    process.stdout.write(resultToJson(r) + "\n");
    return EXIT[r.verdict]!;
  }
  if (command === "verify-negotiation") {
    const { at, input, history } = parseVerifyArgs(rest, false);
    const r = orUsage(() => verifyNegotiation(input, at, history));
    process.stdout.write(negotiationResultToJson(r) + "\n");
    return EXIT[r.verdict]!;
  }
  if (command === "keys") {
    if (rest[0] === "merge") usage("keys merge is assembler tooling of the Go CLI only; give a log file named merge as ./merge");
    if (rest[0] === "check-snapshot") return checkSnapshotCommand(rest.slice(1));
    if (rest[0] === "snapshot") return snapshotCommand(rest.slice(1));
    // Exactly one log ("-" is stdin); VerifyKeyEvents takes no `at` and no
    // supplied key history, so there is no option.
    const { files } = parseOptions(rest, []);
    if (files.length !== 1) usage("expected exactly one input file");
    const r = verifyKeyEvents(readInput(files[0]!));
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
