// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors
//
// Cross-implementation conformance check: runs the Go and TypeScript
// verifier CLIs on every shared test vector (canonical: `canonicalize`;
// agreement: `verify`; negotiation: `verify-negotiation`, RFC-0005) and
// fails if their outputs or exit codes differ from each other or from the
// expected results.
//
// Usage: node interop/conformance.mjs <go-warded-verify-binary> [testvectors-dir]

import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const goBin = process.argv[2];
// The second argument may name the testvectors directory or the repository
// root that contains it.
let vecDir = resolve(process.argv[3] ?? join(here, '..', 'testvectors'));
if (!existsSync(join(vecDir, 'index.json')) && existsSync(join(vecDir, 'testvectors', 'index.json'))) {
  vecDir = join(vecDir, 'testvectors');
}
const tsCli = join(here, 'ts-verifier', 'src', 'cli.ts');
if (!goBin) {
  console.error('usage: node interop/conformance.mjs <go-warded-verify-binary> [testvectors-dir]');
  process.exit(64);
}

const run = (cmd, args) => {
  const r = spawnSync(cmd, args, { maxBuffer: 8 << 20 });
  if (r.error) throw r.error;
  return { code: r.status, out: r.stdout };
};
const impls = {
  go: (args) => run(goBin, args),
  ts: (args) => run(process.execPath, [tsCli, ...args]),
};
// RFC-0004 §9.3 (unchanged in warded/0.4): the result object has exactly
// these keys, plus an optional free-form `detail` that is never compared.
const FIELDS = [
  'verdict', 'error', 'agreement_id', 'version_id', 'state', 'missing_consents', 'window',
  'key_revocation', 'delegation_revocation', 'authority',
];
const OPTIONAL = new Set(['detail']);
// Canonical form for comparison: object members sorted by key, so member
// order inside `authority` entries does not matter.
const canon = (x) => JSON.stringify(x, (_k, val) =>
  val && typeof val === 'object' && !Array.isArray(val)
    ? Object.fromEntries(Object.keys(val).sort().map((k) => [k, val[k]]))
    : val);
const EXIT = { VALID: 0, INVALID: 1, INDETERMINATE: 2 };

const index = JSON.parse(readFileSync(join(vecDir, 'index.json'), 'utf8'));
// Every category must be present and non-empty, as the Go vector tests
// require: a missing or misspelled key must fail the gate, not skip it.
for (const cat of ['canonical', 'agreement', 'negotiation']) {
  if (!Array.isArray(index[cat]) || index[cat].length === 0) {
    console.error(`FAIL index: no ${cat} vectors in index.json`);
    process.exit(1);
  }
}

let failures = 0;
let total = 0;
const fail = (id, msg) => { failures++; console.error(`FAIL ${id}: ${msg}`); };

for (const id of index.canonical) {
  total++;
  const dir = join(vecDir, id);
  const v = JSON.parse(readFileSync(join(dir, 'vector.json'), 'utf8'));
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl(['canonicalize', join(dir, 'input.json')]);
    if (v.expected_error === null) {
      const want = readFileSync(join(dir, 'output.json'));
      if (r.code !== 0 || !Buffer.from(r.out).equals(want)) fail(id, `${name}: canonical bytes differ (exit ${r.code})`);
    } else {
      let got = null;
      try { got = JSON.parse(Buffer.from(r.out).toString('utf8')).error; } catch { /* reported below */ }
      if (r.code !== 1 || got !== v.expected_error) fail(id, `${name}: expected ${v.expected_error}, got ${got} (exit ${r.code})`);
    }
  }
}

for (const id of index.agreement) {
  total++;
  const dir = join(vecDir, id);
  const v = JSON.parse(readFileSync(join(dir, 'vector.json'), 'utf8'));
  const results = {};
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl(['verify', '--at', v.verification_time, join(dir, 'bundle.json')]);
    let got;
    try { got = JSON.parse(Buffer.from(r.out).toString('utf8')); } catch { fail(id, `${name}: unparsable output`); continue; }
    results[name] = got;
    const keys = got && typeof got === 'object' && !Array.isArray(got) ? Object.keys(got) : [];
    for (const k of keys) if (!FIELDS.includes(k) && !OPTIONAL.has(k)) fail(id, `${name}: unexpected result key ${k}`);
    for (const f of FIELDS) if (!keys.includes(f)) fail(id, `${name}: missing result key ${f}`);
    const wantKeys = Object.keys(v.expected);
    if (wantKeys.length !== FIELDS.length || !FIELDS.every((f) => wantKeys.includes(f))) fail(id, `descriptor: expected key set is not the RFC-0004 §9.3 result key set`);
    if (r.code !== EXIT[v.expected.verdict]) fail(id, `${name}: exit ${r.code}, want ${EXIT[v.expected.verdict]}`);
    for (const f of FIELDS) {
      if (canon(got[f]) !== canon(v.expected[f])) {
        fail(id, `${name}: ${f} = ${JSON.stringify(got[f])}, want ${JSON.stringify(v.expected[f])}`);
      }
    }
  }
  if (results.go && results.ts) {
    for (const f of FIELDS) {
      if (canon(results.go[f]) !== canon(results.ts[f])) fail(id, `go/ts disagree on ${f}`);
    }
  }
}

// RFC-0005 §11.3 (warded/0.4): the negotiation result object has exactly
// these keys (plus an optional top-level `detail`, never compared); each
// candidate has exactly the keys of §10.1 (no `detail`), and each non-null
// candidate `result` the RFC-0004 §9.3 keys plus an optional `detail`.
const NEG_FIELDS = [
  'verdict', 'error', 'negotiation_id', 'state', 'members', 'heads', 'inert', 'ignored_agreements',
  'candidates', 'key_revocation', 'conflict_check', 'time',
];
const CANDIDATE_FIELDS = [
  'version_id', 'agreement_id', 'proposals', 'proposers', 'counters', 'participants', 'unadmitted',
  'rejected_by', 'withdrawn', 'status', 'result',
];
const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const sameKeys = (o, want, optional = new Set()) => {
  const ks = Object.keys(o).filter((k) => !optional.has(k));
  return ks.length === want.length && want.every((k) => ks.includes(k));
};
// Drops the optional `detail` of every candidate result before comparing.
const negView = (r) => ({
  ...r,
  candidates: Array.isArray(r.candidates)
    ? r.candidates.map((c) => (isObj(c) && isObj(c.result) ? { ...c, result: Object.fromEntries(Object.entries(c.result).filter(([k]) => k !== 'detail')) } : c))
    : r.candidates,
});

for (const id of index.negotiation) {
  total++;
  const dir = join(vecDir, id);
  const v = JSON.parse(readFileSync(join(dir, 'vector.json'), 'utf8'));
  if (!sameKeys(v.expected, NEG_FIELDS)) fail(id, 'descriptor: expected key set is not the RFC-0005 §11.3 key set');
  const results = {};
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl(['verify-negotiation', '--at', v.verification_time, join(dir, 'negotiation.json')]);
    let got;
    try { got = JSON.parse(Buffer.from(r.out).toString('utf8')); } catch { fail(id, `${name}: unparsable output (exit ${r.code})`); continue; }
    if (!isObj(got)) { fail(id, `${name}: result is not an object`); continue; }
    if (!sameKeys(got, NEG_FIELDS, OPTIONAL)) fail(id, `${name}: result key set is not the RFC-0005 §11.3 key set: ${Object.keys(got)}`);
    for (const c of Array.isArray(got.candidates) ? got.candidates : []) {
      if (!isObj(c) || !sameKeys(c, CANDIDATE_FIELDS)) { fail(id, `${name}: candidate key set is not the RFC-0005 §10.1 key set`); continue; }
      if (c.result !== null && (!isObj(c.result) || !sameKeys(c.result, FIELDS, OPTIONAL))) fail(id, `${name}: candidate result key set is not the RFC-0004 §9.3 key set`);
    }
    results[name] = negView(got);
    if (r.code !== EXIT[v.expected.verdict]) fail(id, `${name}: exit ${r.code}, want ${EXIT[v.expected.verdict]}`);
    for (const f of NEG_FIELDS) {
      if (canon(results[name][f]) !== canon(v.expected[f])) {
        fail(id, `${name}: ${f} = ${JSON.stringify(got[f])}, want ${JSON.stringify(v.expected[f])}`);
      }
    }
  }
  if (results.go && results.ts) {
    for (const f of NEG_FIELDS) {
      if (canon(results.go[f]) !== canon(results.ts[f])) fail(id, `go/ts disagree on ${f}`);
    }
  }
}

// CLI argument grammar: both tools must accept or reject the same command
// lines (exit codes compared; 64 is a usage error).
const sample = join(vecDir, 'agreement', '001-valid-two-party', 'bundle.json');
const AT = '2026-12-08T12:00:00Z';
const grammar = [
  [['--at', AT, sample], 0],
  [['--at=' + AT, sample], 0],
  [[sample, '--at', AT], 0],
  [['-at', AT, sample], 64],
  [['--at', AT, '--', sample], 64],
  [['--at', AT, '--at', AT, sample], 64],
  [['--at', AT], 64],
  [['--at', AT, sample, sample], 64],
  [[sample], 64],
  [['--at=', sample], 64],
  [['--at', '2026-12-08T12:00:00+01:00', sample], 64],
];
const negSample = join(vecDir, 'negotiation', '001-mvp-resolved-self-signed', 'negotiation.json');
for (const [command, file] of [['verify', sample], ['verify-negotiation', negSample]]) {
  if (!existsSync(file)) { fail(command, `sample ${file} missing`); continue; }
  for (const [args, want] of grammar) {
    total++;
    const a = args.map((x) => (x === sample ? file : x));
    for (const [name, impl] of Object.entries(impls)) {
      const r = impl([command, ...a]);
      if (r.code !== want) fail(`${command} args ${JSON.stringify(a)}`, `${name}: exit ${r.code}, want ${want}`);
    }
  }
}

// Cross-mode inputs: an agreement bundle given to verify-negotiation and a
// negotiation bundle given to verify both fail B2 (E_SCHEMA, exit 1), and
// the two tools print the same result.
for (const [command, file] of [['verify-negotiation', sample], ['verify', negSample]]) {
  total++;
  const outs = {};
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl([command, '--at', AT, file]);
    let got = null;
    try { got = JSON.parse(Buffer.from(r.out).toString('utf8')); } catch { /* reported below */ }
    if (r.code !== 1 || got?.error !== 'E_SCHEMA') fail(`cross-mode ${command}`, `${name}: exit ${r.code}, error ${got?.error}`);
    outs[name] = canon(negView(got ?? {}));
  }
  if (outs.go !== outs.ts) fail(`cross-mode ${command}`, 'go/ts disagree');
}

// Standard input through a pipe that becomes readable late.
total++;
const shellQuote = (s) => `'${s.replaceAll("'", "'\\''")}'`;
for (const [name, cmd] of [['go', shellQuote(goBin)], ['ts', `${shellQuote(process.execPath)} ${shellQuote(tsCli)}`]]) {
  for (const [command, file] of [['verify', sample], ['verify-negotiation', negSample]]) {
    const r = spawnSync('sh', ['-c', `(sleep 0.3; cat ${shellQuote(file)}) | ${cmd} ${command} --at ${AT} -`]);
    if (r.status !== 0) fail(`stdin-pipe ${command}`, `${name}: exit ${r.status}, want 0`);
  }
}

console.log(`conformance: ${total} cases (canonical ${index.canonical.length}, agreement ${index.agreement.length}, negotiation ${index.negotiation.length}), ${failures} failures (go and ts)`);
process.exit(failures === 0 ? 0 : 1);
