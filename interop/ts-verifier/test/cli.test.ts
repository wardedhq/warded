// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// The `keys merge` command line. `keys merge` is assembler tooling of the
// Go CLI only (RFC-0002 §5.9): this CLI has no such command, and
// interop/conformance.mjs never runs it here, so this test checks that it
// is a usage error whatever follows and that `merge` is never read as a
// file name. Every other command line is compared with the Go CLI by
// interop/conformance.mjs.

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
