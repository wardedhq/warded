// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Runs the shared conformance vectors (testvectors/index.json) in-process
// (canonical, agreement, negotiation, keys and request categories):
//   node test/vectors.ts [path/to/testvectors]
// Inputs are read as raw bytes. Exits 1 on any mismatch or malformed vector.

import { dirname, join } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { CATEGORIES, checkVector, loadIndex } from "./vector-runner.ts";

const here = dirname(fileURLToPath(import.meta.url));
const root = process.argv[2] ?? join(here, "..", "..", "..", "testvectors");

function out(s: string): void {
  process.stdout.write(s + "\n");
}

let index;
try {
  index = loadIndex(root);
} catch (e) {
  out(String((e as Error).message));
  process.exit(1);
}

let total = 0;
let pass = 0;
let embeddedChecks = 0;
const failures: string[] = [];
const perCategory: string[] = [];
for (const category of CATEGORIES) {
  let catPass = 0;
  for (const id of index[category]) {
    total++;
    const o = checkVector(root, category, id);
    embeddedChecks += o.embeddedChecks;
    if (o.failure === null) {
      pass++;
      catPass++;
    } else failures.push(o.failure);
  }
  perCategory.push(`${category} ${catPass}/${index[category].length}`);
}

for (const f of failures) out("FAIL " + f);
out(`vectors: ${pass}/${total} passed, ${failures.length} failed (${perCategory.join(", ")}; ${embeddedChecks} standalone/embedded checks)`);
process.exitCode = failures.length === 0 ? 0 : 1;
