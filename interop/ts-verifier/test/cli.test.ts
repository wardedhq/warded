// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// The `keys merge` and `verify-request` command lines. `keys merge` is
// assembler tooling of the Go CLI only (RFC-0002 §5.9): this CLI has no
// such command, and interop/conformance.mjs never runs it here, so this
// test checks that it is a usage error whatever follows and that `merge`
// is never read as a file name. For `verify-request`, it checks the owner
// and server labels, exit 3 and the usage errors of --owner and --server
// without the Go CLI. Every other command line, and these too, is compared
// with the Go CLI by interop/conformance.mjs.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { loadIndex, readJson } from "./vector-runner.ts";

const here = dirname(fileURLToPath(import.meta.url));
const cli = join(here, "..", "src", "cli.ts");
const vectorRoot = join(here, "..", "..", "..", "testvectors");
const EXIT: Record<string, number> = { VALID: 0, INVALID: 1, INDETERMINATE: 2 };

function runCli(args: string[]): { status: number | null; stdout: string; stderr: string } {
  const r = spawnSync(process.execPath, [cli, ...args], { input: "", encoding: "utf8" });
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
