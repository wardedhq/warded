// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Runs every shared conformance vector of testvectors/index.json (canonical,
// agreement, negotiation, keys, request) as one node:test test each, so
// that `npm test` covers them. Negotiation vectors also check standalone
// versus embedded equivalence (RFC-0005 §9.8), and request vectors whose
// run reached QA step 2 the same equivalence for their `agreement` summary
// (RFC-0007 §8.7).

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { CATEGORIES, checkVector, loadIndex } from "./vector-runner.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "testvectors");
const index = loadIndex(root);

for (const category of CATEGORIES) {
  describe("vectors: " + category, () => {
    test("index lists vectors", () => {
      assert.ok(index[category].length > 0, "no " + category + " vectors in index.json");
    });
    for (const id of index[category]) {
      test(id, () => {
        const o = checkVector(root, category, id);
        if (o.failure !== null) assert.fail(o.failure);
      });
    }
  });
}
