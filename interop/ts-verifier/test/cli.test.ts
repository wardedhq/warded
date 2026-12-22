// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// The `keys merge` and `verify-request` command lines, and those of the
// supplied key history and of key snapshots. `keys merge` is assembler
// tooling of the Go CLI only (RFC-0002 §5.9): this CLI has no such command,
// and interop/conformance.mjs never runs it here, so this test checks that
// it is a usage error whatever follows and that `merge` is never read as a
// file name. For `verify-request`, it checks the owner and server labels,
// exit 3 and the usage errors of --owner and --server without the Go CLI.
// For --key-events and --key-snapshot, `keys check-snapshot` and `keys
// snapshot`, it checks each rule of testvectors/README.md ("Supplied key
// history (M6)" and "Key snapshot vector descriptor (M6)", Command line),
// the files that --out writes included. Every other command line, and these
// too, is compared with the Go CLI by interop/conformance.mjs.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { utf8Encode } from "../src/canonical.ts";
import { BUNDLE_FILE, loadIndex, readJson } from "./vector-runner.ts";
import type { BundleCategory } from "./vector-runner.ts";

const here = dirname(fileURLToPath(import.meta.url));
const cli = join(here, "..", "src", "cli.ts");
const vectorRoot = join(here, "..", "..", "..", "testvectors");
const EXIT: Record<string, number> = { VALID: 0, INVALID: 1, INDETERMINATE: 2 };

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runCli(args: string[], options: { input?: Uint8Array; cwd?: string; pid?: number } = {}): Run {
  const { pid, ...spawn } = options;
  // `pid` makes the process id that the CLI sees a known one.
  const node = pid === undefined ? [] : ["--import", `data:text/javascript,Object.defineProperty(process,"pid",{value:${pid}})`];
  const r = spawnSync(process.execPath, [...node, cli, ...args], { input: "", ...spawn, encoding: "utf8" });
  if (r.error !== undefined) throw r.error;
  return r;
}

test("keys merge is a usage error whatever follows; keys <file> still verifies", () => {
  const id = loadIndex(vectorRoot).keys[0]!;
  const sample = join(vectorRoot, id, "key-event-log.json");
  for (const args of [["merge"], ["merge", sample], ["merge", sample, sample], ["merge", "-"], ["merge", "--at", "x"]]) {
    const r = runCli(["keys", ...args]);
    assert.equal(r.status, 64, JSON.stringify(args));
    assert.equal(r.stdout, "", JSON.stringify(args));
    assert.match(r.stderr, /keys merge is assembler tooling of the Go CLI only/);
  }
  const ok = runCli(["keys", sample]);
  assert.equal(ok.status, EXIT[readJson(join(vectorRoot, id, "vector.json")).expected.verdict as string]);
  assert.match(ok.stdout, /^\{"verdict":/);
  // The usage text says that the command belongs to the Go CLI.
  const help = runCli([]);
  assert.equal(help.status, 64);
  assert.match(help.stderr, /no "keys merge" here: it is\nassembler tooling of the Go CLI/);
});

// `verify-request` (RFC-0007 §11.9): the owner and server labels on stderr,
// exit 3 for a VALID result that names another owner or server, and the
// usage errors of --owner and --server. interop/conformance.mjs compares the
// same command lines with the Go CLI.
test("verify-request labels the owner and server comparison and exits 3 on a VALID mismatch", () => {
  const index = loadIndex(vectorRoot);
  const expectedOf = (id: string) => readJson(join(vectorRoot, id, "vector.json"));
  const id = index.request.find((x) => expectedOf(x).expected.verdict === "VALID")!;
  const v = expectedOf(id);
  const file = join(vectorRoot, id, "request-bundle.json");
  const labels = (stderr: string): string[] => stderr.split("\n").filter((l) => l.startsWith("cli.ts: ")).map((l) => l.slice("cli.ts: ".length));
  const plainRun = runCli(["verify-request", "--at", v.verification_time, file]);
  assert.equal(plainRun.status, 0);
  assert.deepEqual(JSON.parse(plainRun.stdout), v.expected);
  assert.deepEqual(labels(plainRun.stderr), [
    "owner: not compared with any expected owner (no --owner)",
    "server: not compared with any expected server (no --server)",
  ]);
  const match = runCli(["verify-request", "--at", v.verification_time, "--owner", v.expected.owner, "--server=" + v.expected.server, file]);
  assert.equal(match.status, 0);
  assert.equal(match.stdout, plainRun.stdout);
  assert.deepEqual(labels(match.stderr), ["owner: matches the expected owner", "server: matches the expected server"]);
  const other = "did:warded:" + "0".repeat(64);
  const mismatch = runCli(["verify-request", file, "--server", other, "--at", v.verification_time]);
  assert.equal(mismatch.status, 3);
  assert.equal(mismatch.stdout, plainRun.stdout);
  assert.deepEqual(labels(mismatch.stderr), [
    "owner: not compared with any expected owner (no --owner)",
    `server: MISMATCH: the result names ${v.expected.server}, expected ${other}`,
  ]);
  // A result that names no owner is not compared; INVALID keeps exit 1.
  const invalidId = index.request.find((x) => expectedOf(x).expected.verdict === "INVALID")!;
  const inv = runCli(["verify-request", "--at", expectedOf(invalidId).verification_time, "--owner", other, "--server", other, join(vectorRoot, invalidId, "request-bundle.json")]);
  assert.equal(inv.status, 1);
  assert.deepEqual(labels(inv.stderr), ["owner: not compared (the result names no owner)", "server: not compared (the result names no server)"]);
  // Usage errors: duplicate, missing value, not an actor, unknown option,
  // and --owner on the other verify commands.
  for (const args of [
    ["--at", v.verification_time, "--owner", other, "--owner", other, file],
    ["--at", v.verification_time, file, "--server"],
    ["--at", v.verification_time, "--owner", "did:warded:abc", file],
    ["--at", v.verification_time, "--owner=", file],
    ["--at", v.verification_time, "--Owner", other, file],
    ["--owner", other, file],
  ]) {
    const r = runCli(["verify-request", ...args]);
    assert.equal(r.status, 64, JSON.stringify(args));
    assert.equal(r.stdout, "", JSON.stringify(args));
  }
  for (const command of ["verify", "verify-negotiation"]) {
    assert.equal(runCli([command, "--at", v.verification_time, "--owner", other, file]).status, 64, command);
  }
  // Both values invalid: the first is reported, --owner before --server,
  // whatever their order on the command line (as the Go CLI does).
  for (const args of [
    ["--at", v.verification_time, "--owner", "bad1", "--server", "bad2", file],
    ["--server", "bad2", "--owner", "bad1", "--at", v.verification_time, file],
  ]) {
    const r = runCli(["verify-request", ...args]);
    assert.equal(r.status, 64, JSON.stringify(args));
    assert.equal(r.stdout, "", JSON.stringify(args));
    assert.match(r.stderr, /--owner "bad1" is not an actor identifier/, JSON.stringify(args));
    assert.equal(r.stderr.includes("bad2"), false, JSON.stringify(args));
  }
});

/** Exit 64 and nothing on stdout. */
function assertUsage(r: Run, label: string): void {
  assert.deepEqual([r.status, r.stdout], [64, ""], label);
}

/** The result, on one line of stdout, and the exit status. */
function assertResult(r: Run, expected: unknown, status: number, label: string): void {
  assert.equal(r.status, status, label + ": " + r.stderr);
  assert.match(r.stdout, /^\{[^\n]*\}\n$/, label);
  assert.deepEqual(JSON.parse(r.stdout), expected, label);
}

const COMMAND: Record<BundleCategory, string> = { agreement: "verify", negotiation: "verify-negotiation", request: "verify-request" };

/** A vector that supplies a key history, as the arguments of a command. */
interface HistoryCase {
  id: string;
  v: any;
  command: string;
  at: string;
  bundle: string;
  logs: string[];
  snapshots: string[];
}

const index = loadIndex(vectorRoot);

/** The first vector of a category with a key history that satisfies `want`. */
function historyCase(category: BundleCategory, want: (c: HistoryCase) => boolean): HistoryCase {
  for (const id of index[category]) {
    const dir = join(vectorRoot, id);
    const v = readJson(join(dir, "vector.json"));
    if (v.key_history === undefined) continue;
    const paths = (names: string[]): string[] => names.map((n) => join(dir, n));
    const { logs, snapshots } = v.key_history;
    const bundle = join(dir, BUNDLE_FILE[category]);
    const c = { id, v, command: COMMAND[category], at: v.verification_time, bundle, logs: paths(logs), snapshots: paths(snapshots) };
    if (want(c)) return c;
  }
  throw new Error("no such vector: " + category);
}

const withVerdict =
  (verdict: string, more: (c: HistoryCase) => boolean = () => true) =>
  (c: HistoryCase): boolean =>
    c.v.expected?.verdict === verdict && more(c);
const logOptions = (c: HistoryCase): string[] => c.logs.flatMap((f) => ["--key-events", f]);
const snapshotOptions = (c: HistoryCase): string[] => c.snapshots.flatMap((f) => ["--key-snapshot", f]);

test("--key-events and --key-snapshot supply a key history to the three verify commands, which keep their exit status", () => {
  for (const category of ["agreement", "negotiation", "request"] as const) {
    for (const verdict of ["VALID", "INVALID", "INDETERMINATE"]) {
      const c = historyCase(category, withVerdict(verdict));
      const r = runCli([c.command, "--at", c.at, ...logOptions(c), ...snapshotOptions(c), c.bundle]);
      assertResult(r, c.v.expected, EXIT[verdict]!, c.id);
      // Without its history, the vector has another result.
      if (verdict !== "INVALID") assert.notEqual(runCli([c.command, "--at", c.at, c.bundle]).stdout, r.stdout, c.id);
    }
    const usage = historyCase(category, (c) => c.v.expected_usage_error === true);
    assertUsage(runCli([usage.command, "--at", usage.at, ...logOptions(usage), ...snapshotOptions(usage), usage.bundle]), usage.id);
  }
});

test("the options of the key history: two forms, any position, repeated, in the order of the logs", () => {
  const both = historyCase("agreement", withVerdict("VALID", (c) => c.logs.length === 1 && c.snapshots.length === 1));
  const [log, snapshot] = [both.logs[0]!, both.snapshots[0]!];
  for (const args of [
    ["--at", both.at, "--key-events=" + log, "--key-snapshot=" + snapshot, both.bundle],
    [both.bundle, "--key-snapshot", snapshot, "--at=" + both.at, "--key-events", log],
    ["--key-snapshot=" + snapshot, both.bundle, "--key-events", log, "--at", both.at],
    // The same log again is a second log with identical copies (H4).
    ["--key-events", log, "--key-snapshot", snapshot, "--key-events", log, "--at", both.at, both.bundle],
  ]) {
    assertResult(runCli(["verify", ...args]), both.v.expected, 0, args.join(" "));
  }
  // The history is not found in the bundle: with one source missing, the
  // result differs.
  const one = runCli(["verify", "--at", both.at, "--key-events", log, both.bundle]);
  assert.ok(one.status !== 64 && one.stdout !== JSON.stringify(both.v.expected) + "\n");
  // Two logs, in the two orders: the result of these is the same.
  const two = historyCase("agreement", withVerdict("VALID", (c) => c.logs.length === 2));
  for (const c of [two, { ...two, logs: [...two.logs].reverse() }]) {
    assertResult(runCli(["verify", "--at", c.at, c.bundle, ...logOptions(c)]), c.v.expected, 0, c.logs.join(" "));
  }
});

test("standard input gives one file at most: the bundle, a log or a key snapshot", () => {
  const c = historyCase("agreement", withVerdict("VALID", (x) => x.logs.length === 1 && x.snapshots.length === 1));
  const [log, snapshot] = [c.logs[0]!, c.snapshots[0]!];
  const at = ["verify", "--at", c.at];
  assertResult(runCli([...at, "--key-events", "-", "--key-snapshot", snapshot, c.bundle], { input: readFileSync(log) }), c.v.expected, 0, "a log");
  assertResult(runCli([...at, "--key-events", log, "--key-snapshot=-", c.bundle], { input: readFileSync(snapshot) }), c.v.expected, 0, "a key snapshot");
  assertResult(runCli([...at, "--key-events", log, "--key-snapshot", snapshot, "-"], { input: readFileSync(c.bundle) }), c.v.expected, 0, "the bundle");
  for (const args of [
    ["--key-events", "-", "-"],
    ["--key-snapshot=-", "-"],
    ["--key-events", "-", "--key-snapshot", "-", c.bundle],
    ["--key-events=-", "--key-events=-", c.bundle],
  ]) {
    const r = runCli([...at, ...args], { input: readFileSync(log) });
    assertUsage(r, args.join(" "));
    assert.match(r.stderr, /named more than once/);
  }
});

test("a key history that cannot be read or fails H1–H6 is a usage error, whatever the bundle", () => {
  const c = historyCase("agreement", withVerdict("VALID", (x) => x.logs.length === 1 && x.snapshots.length === 1));
  const [log, snapshot] = [c.logs[0]!, c.snapshots[0]!];
  const missing = join(vectorRoot, "no such file");
  const at = ["verify", "--at", c.at];
  for (const args of [
    ["--key-events", missing, c.bundle],
    ["--key-snapshot", missing, c.bundle],
    ["--key-events", vectorRoot, c.bundle], // a directory
    // The next argument is the value whatever it looks like: here the bundle
    // is missing, and there the file is.
    ["--key-events", c.bundle],
    ["--key-events", "--key-snapshot", snapshot, c.bundle],
    [c.bundle, "--key-events"],
    [c.bundle, "--key-snapshot"],
    ["--key-events=", c.bundle],
    ["--Key-Events", log, c.bundle],
    ["--key-event", log, c.bundle],
    ["-key-events", log, c.bundle],
    ["--key-snapshots", snapshot, c.bundle],
    // Each in the place of the other.
    ["--key-events", snapshot, c.bundle],
    ["--key-snapshot", log, c.bundle],
    ["--key-snapshot", snapshot, "--key-snapshot", snapshot, c.bundle],
    [...Array.from({ length: 17 }, () => "--key-events=" + log), c.bundle],
    // The bundle is not read as one first.
    ["--key-events", snapshot, log],
  ]) {
    assertUsage(runCli([...at, ...args]), args.slice(0, 4).join(" "));
  }
  assertResult(runCli([...at, ...Array.from({ length: 16 }, () => "--key-events=" + log), "--key-snapshot", snapshot, c.bundle]), c.v.expected, 0, "16 logs");
  // Any other command does not know these options.
  for (const args of [
    ["keys", "--key-events", log, log],
    ["keys", "--key-snapshot=" + snapshot, log],
    ["keys", "check-snapshot", "--key-snapshot", snapshot],
    ["keys", "snapshot", "--identity", "did:warded:" + "0".repeat(64), "--key-events", log, log],
    ["canonicalize", "--key-events", log],
  ]) {
    assertUsage(runCli(args), args.join(" "));
  }
});

test("verify-request exits 3 for another owner with a supplied key history too", () => {
  const c = historyCase("request", withVerdict("VALID"));
  const r = runCli(["verify-request", "--at", c.at, ...logOptions(c), ...snapshotOptions(c), "--owner", "did:warded:" + "0".repeat(64), c.bundle]);
  assertResult(r, c.v.expected, 3, c.id);
  assert.match(r.stderr, /cli\.ts: owner: MISMATCH/);
});

/** The `snapshots/` vectors: their directory, descriptor and files. */
interface SnapshotCase {
  id: string;
  v: any;
  file: (name: string) => string;
}

function snapshotCase(want: (v: any) => boolean): SnapshotCase {
  for (const id of index.snapshots) {
    const v = readJson(join(vectorRoot, id, "vector.json"));
    if (want(v)) return { id, v, file: (name) => join(vectorRoot, id, name) };
  }
  throw new Error("no such snapshots vector");
}

test("keys check-snapshot takes one file and no option, and exits 0 or 1", () => {
  const valid = snapshotCase((v) => v.entry === "check-snapshot" && v.expected.verdict === "VALID");
  const invalid = snapshotCase((v) => v.entry === "check-snapshot" && v.expected.error === "E_KEY_SNAPSHOT");
  const file = valid.file("key-snapshot.json");
  assertResult(runCli(["keys", "check-snapshot", file]), valid.v.expected, 0, valid.id);
  assertResult(runCli(["keys", "check-snapshot", "-"], { input: readFileSync(file) }), valid.v.expected, 0, "stdin");
  assertResult(runCli(["keys", "check-snapshot", invalid.file("key-snapshot.json")]), invalid.v.expected, 1, invalid.id);
  for (const args of [[], [file, file], ["--at", "2026-12-08T12:00:00Z", file], ["--check", file, file], [join(vectorRoot, "no such file")]]) {
    assertUsage(runCli(["keys", "check-snapshot", ...args]), args.join(" "));
  }
});

/** The first `snapshot` vector with this error, and this base and anchor or none. */
const madeCase = (error: string | null, base: boolean, anchor: boolean): SnapshotCase =>
  snapshotCase((v) => v.entry === "snapshot" && v.expected.error === error && (v.base !== null) === base && (v.anchor !== null) === anchor);
const LOG = "key-event-log.json";
const BASE = "base-snapshot.json";
const MADE = "expected-snapshot.json";

/** Runs `f` on a new directory, then removes it. */
function inDirectory(f: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "warded-ts-cli-"));
  try {
    f(dir);
  } finally {
    rmSync(dir, { force: true, recursive: true });
  }
}

test("keys snapshot: the inputs of SnapshotKeyEvents as options, and its result", () => {
  const anchored = madeCase(null, false, true);
  const command = ["keys", "snapshot", "--identity", anchored.v.identity];
  const log = anchored.file(LOG);
  for (const args of [
    [...command, "--anchor", anchored.v.anchor, log],
    ["keys", "snapshot", log, "--anchor=" + anchored.v.anchor, "--identity=" + anchored.v.identity],
  ]) {
    assertResult(runCli(args), anchored.v.expected, 0, args.join(" "));
  }
  assertResult(runCli([...command, "--anchor", anchored.v.anchor, "-"], { input: readFileSync(log) }), anchored.v.expected, 0, "a log on stdin");
  const rolled = madeCase(null, true, false);
  const rolling = ["keys", "snapshot", "--identity", rolled.v.identity, rolled.file(LOG)];
  assertResult(runCli([...rolling, "--base", "-"], { input: readFileSync(rolled.file(BASE)) }), rolled.v.expected, 0, "a base on stdin");
  const failed = madeCase("E_KEL_AUTHORITY", false, false);
  assertResult(runCli(["keys", "snapshot", "--identity", failed.v.identity, failed.file(LOG)]), failed.v.expected, 1, failed.id);

  const zeros = "0".repeat(64);
  const { identity } = anchored.v;
  for (const args of [
    [log],
    ["--identity", identity],
    ["--identity", identity, log, log],
    ["--identity", "did:warded:" + zeros.slice(1), log], // W1
    ["--identity", (identity as string).toUpperCase(), log],
    ["--identity", "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp", log],
    ["--identity", identity, "--anchor", zeros, log], // not a hashref
    ["--identity", identity, "--anchor", "sha256:" + "A".repeat(64), log],
    ["--identity", identity, "--anchor=", log],
    ["--identity", identity, "--identity", identity, log],
    ["--identity", identity, "--anchor", anchored.v.anchor, "--anchor", anchored.v.anchor, log],
    ["--identity", identity, "--base", rolled.file(BASE), "--base", rolled.file(BASE), log],
    ["--identity", identity, "--check", rolled.file(BASE), "--check", rolled.file(BASE), log],
    ["--identity", identity, "--at", "2026-12-08T12:00:00Z", log],
    ["--identity", identity, "--base", "-", "-"],
    ["--identity", identity, "--check=-", "-"],
    ["--identity", identity, "--base=-", "--check", "-", log],
    ["--identity", identity, "--base", join(vectorRoot, "no such file"), log],
    ["--identity", identity, "--check", join(vectorRoot, "no such file"), log],
    ["--identity", identity, join(vectorRoot, "no such file")],
    [log, "--identity"],
  ]) {
    assertUsage(runCli(["keys", "snapshot", ...args], { input: readFileSync(log) }), args.join(" "));
  }
});

test("keys snapshot --out: the bytes, and nothing else, only when the command exits 0", () =>
  inDirectory((dir) => {
    const made = madeCase(null, true, false);
    const command = ["keys", "snapshot", "--identity", made.v.identity, made.file(LOG)];
    const out = join(dir, "out.json");
    // The files of `dir`, by name, with their bytes.
    const written = (): unknown => readdirSync(dir).sort().map((name) => [name, [...readFileSync(join(dir, name))]]);
    const exactly = [["out.json", [...readFileSync(made.file(MADE))]]];
    const kept = [["out.json", [...utf8Encode("kept")]]];
    // Without --out, no file at all.
    assertResult(runCli([...command, "--base", made.file(BASE)], { cwd: dir }), made.v.expected, 0, made.id);
    assert.deepEqual(written(), []);
    // A new file, an existing one, and the base itself, in place.
    const base = made.file(BASE);
    const before: [Uint8Array | null, string][] = [[null, base], [utf8Encode("kept"), base], [readFileSync(base), out]];
    for (const [content, from] of before) {
      if (content !== null) writeFileSync(out, content);
      assertResult(runCli([...command, "--base", from, "--out", out]), made.v.expected, 0, from);
      assert.deepEqual(written(), exactly, from);
    }
    // Under a relative name.
    rmSync(out);
    assertResult(runCli([...command, "--base", base, "--out=out.json"], { cwd: dir }), made.v.expected, 0, "relative");
    assert.deepEqual(written(), exactly);
    // Beside the temporary files of killed runs, one of the same process id
    // included (in a container, most runs have the same one).
    const left = ["out.json.4242.tmp", "out.json.tmp"].map((name) => [name, [...utf8Encode("left behind")]]);
    for (const [name] of left) writeFileSync(join(dir, name as string), "left behind");
    assertResult(runCli([...command, "--base", base, "--out", out], { pid: 4242 }), made.v.expected, 0, "leftovers");
    assert.deepEqual(written(), [...exactly, ...left]);
    for (const [name] of left) rmSync(join(dir, name as string));
    // An error leaves the file as it is, and creates none.
    const failed = madeCase("E_KEL_AUTHORITY", false, false);
    const failing = ["keys", "snapshot", "--identity", failed.v.identity, failed.file(LOG), "--out", out];
    writeFileSync(out, "kept");
    assertResult(runCli(failing), failed.v.expected, 1, failed.id);
    assert.deepEqual(written(), kept);
    // So does a usage error of any kind.
    assertUsage(runCli([...command, "--base", made.file(LOG) + "x", "--out", out]), "an unreadable base");
    assertUsage(runCli([...command, "--out", out, "--out", out]), "--out twice");
    assertUsage(runCli([...command, "--out"]), "--out without a value");
    assertUsage(runCli([...command, "--out", "-"]), "--out -");
    assert.deepEqual(written(), kept);
    rmSync(out);
    // A file that cannot be written: a usage error, without a result, and
    // without a file left behind.
    mkdirSync(join(dir, "taken"));
    writeFileSync(join(dir, "taken", "file"), "kept");
    for (const name of [join(dir, "missing", "out.json"), join(dir, "taken"), ""]) {
      const r = runCli([...command, "--base", base, "--out=" + name], { cwd: dir });
      assertUsage(r, "--out=" + name);
      assert.match(r.stderr, /cannot write/);
      assert.deepEqual([readdirSync(dir), readdirSync(join(dir, "taken"))], [["taken"], ["file"]], name);
    }
  }));

test("keys snapshot --check: the comparison changes the exit status, not the result", () =>
  inDirectory((dir) => {
    const made = madeCase(null, true, false);
    const command = ["keys", "snapshot", "--identity", made.v.identity, "--base", made.file(BASE), made.file(LOG)];
    const out = join(dir, "out.json");
    const id = made.v.expected.snapshot_id as string;
    const baseId = JSON.parse(runCli(["keys", "check-snapshot", made.file(BASE)]).stdout).snapshot_id as string;
    assert.notEqual(baseId, id);
    // The same key snapshot, in another encoding: `snapshot_id` is compared.
    const pretty = join(dir, "pretty.json");
    writeFileSync(pretty, JSON.stringify(readJson(made.file(MADE)), null, 2));
    for (const [file, options] of [[made.file(MADE), {}], [pretty, {}], ["-", { input: readFileSync(pretty) }]] as const) {
      const r = runCli([...command, "--check", file], options);
      assertResult(r, made.v.expected, 0, file);
      assert.equal(r.stderr, "", file);
    }
    // Another key snapshot, and a file that is not one: exit 1, one line on
    // stderr, the same result, and nothing written.
    const cases: [string, string][] = [
      [made.file(BASE), `is key snapshot ${baseId}, not ${id}`],
      [made.file(LOG), `is not a key snapshot (E_SCHEMA), not ${id}`],
    ];
    for (const [file, message] of cases) {
      const r = runCli([...command, "--check", file, "--out", out]);
      assertResult(r, made.v.expected, 1, file);
      assert.equal(r.stderr, `cli.ts: check: ${file} ${message}\n`);
      assert.deepEqual(readdirSync(dir), ["pretty.json"]);
    }
    assertResult(runCli([...command, "--check", pretty, "--out", out]), made.v.expected, 0, "both");
    assert.deepEqual(readFileSync(out), readFileSync(made.file(MADE)));
    // Without a key snapshot, there is nothing to compare.
    const failed = madeCase("E_KEL_AUTHORITY", false, false);
    const r = runCli(["keys", "snapshot", "--identity", failed.v.identity, "--check", made.file(MADE), failed.file(LOG)]);
    assertResult(r, failed.v.expected, 1, failed.id);
    assert.equal(r.stderr, "");
  }));

test("keys <file>: a log named as a subcommand is given with ./", () =>
  inDirectory((dir) => {
    const id = index.keys.find((x) => readJson(join(vectorRoot, x, "vector.json")).expected.verdict === "VALID")!;
    const { expected } = readJson(join(vectorRoot, id, "vector.json"));
    for (const name of ["snapshot", "check-snapshot", "merge"]) {
      writeFileSync(join(dir, name), readFileSync(join(vectorRoot, id, LOG)));
      assertResult(runCli(["keys", "./" + name], { cwd: dir }), expected, 0, name);
      assertUsage(runCli(["keys", name], { cwd: dir }), name);
    }
  }));
