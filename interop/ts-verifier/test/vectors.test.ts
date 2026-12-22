// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors

// Runs every shared conformance vector of testvectors/index.json (canonical,
// agreement, negotiation, keys, request, snapshots) as one node:test test
// each, so that `npm test` covers them. Negotiation vectors also check
// standalone versus embedded equivalence (RFC-0005 §9.8), and request vectors
// whose run reached QA step 2 the same equivalence for their `agreement`
// summary (RFC-0007 §8.7), both with the supplied key history of the vector.
// The continuity fixtures listed under `continuity` (not a category) are
// checked as testvectors/README.md, "Continuity fixtures", requires, and so
// are the properties of the supplied key history and of key snapshots
// ("Properties", key-history.ts).

import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { checkProperties } from "./key-history.ts";
import { CATEGORIES, checkContinuity, checkVector, loadIndex, readJson } from "./vector-runner.ts";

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

describe("continuity fixtures (RFC-0004 §4.1.1 S5)", () => {
  test("manifests, fixture bytes and identifiers, and the vectors that name them", () => {
    const o = checkContinuity(root);
    assert.deepEqual(o.failures, []);
    assert.ok(o.directories > 0, "no continuity directory in index.json");
    assert.ok(o.fixtures > 0, "no fixture");
    assert.ok(o.references > 0, "no vector names a fixture");
  });
});

describe("properties of the supplied key history and of key snapshots (RFC-0002 §5.12, §6.6, §8.2)", () => {
  for (const p of checkProperties(root, index)) {
    test(p.name, () => {
      assert.deepEqual(p.failures, []);
      assert.ok(p.checks > 0, "no input for this property");
    });
  }
  test("only the vectors named kel-history-*, history-usage-* and those of the M6 integration have a key_history; both outcomes occur", () => {
    // testvectors/README.md, "Required coverage for M6 key snapshots" and "…
    // for M6 integration", whose names start with `x-` but for one.
    const named = /\/\d+-(kel-history-|history-usage-|x-|cont-carry-forward-f3-snapshots$)/;
    let results = 0;
    let usageErrors = 0;
    for (const category of ["agreement", "negotiation", "request"] as const) {
      for (const id of index[category]) {
        const desc = readJson(join(root, id, "vector.json"));
        if (!("key_history" in desc)) continue;
        assert.match(id, named);
        if (desc.expected_usage_error === true) usageErrors++;
        else results++;
      }
    }
    assert.ok(results > 0 && usageErrors > 0);
  });
});
