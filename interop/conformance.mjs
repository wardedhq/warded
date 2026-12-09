// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors
//
// Cross-implementation conformance check: runs the Go and TypeScript
// verifier CLIs on every shared test vector (canonical: `canonicalize`;
// agreement: `verify`; negotiation: `verify-negotiation`, RFC-0005; keys:
// `keys`, RFC-0002 §8) and fails if their outputs or exit codes differ from
// each other or from the expected results. `keys merge`, assembler tooling
// of the Go CLI only (RFC-0002 §5.9), is run on the Go CLI only; both CLIs
// verify what it produces.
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
// RFC-0004 §9.3 (warded/0.6): the result object has exactly these keys,
// plus an optional free-form `detail` that is never compared.
const FIELDS = [
  'verdict', 'error', 'agreement_id', 'version_id', 'lineage', 'depends_on', 'state',
  'missing_consents', 'window', 'key_revocation', 'identities', 'key_basis',
  'delegation_revocation', 'authority', 'dependency_check', 'supersession',
];
const OPTIONAL = new Set(['detail']);
// RFC-0002 §7.5: an identity report and a `key_basis` element have exactly
// these keys; RFC-0002 §8: a key event log result has exactly KEYS_FIELDS
// (plus an optional `detail`, never compared).
const IDENTITY_FIELDS = ['identity', 'tip', 'sequence', 'terminal', 'fork', 'compromised'];
const BASIS_FIELDS = ['actor', 'key', 'basis'];
const KEYS_FIELDS = ['verdict', 'error', 'identities'];
// Canonical form for comparison: object members sorted by key, so member
// order inside `authority` entries does not matter.
const canon = (x) => JSON.stringify(x, (_k, val) =>
  val && typeof val === 'object' && !Array.isArray(val)
    ? Object.fromEntries(Object.keys(val).sort().map((k) => [k, val[k]]))
    : val);
const EXIT = { VALID: 0, INVALID: 1, INDETERMINATE: 2 };

const isObj = (x) => x !== null && typeof x === 'object' && !Array.isArray(x);
const sameKeys = (o, want, optional = new Set()) => {
  const ks = Object.keys(o).filter((k) => !optional.has(k));
  return ks.length === want.length && want.every((k) => ks.includes(k));
};
// Key sets of the `identities` and `key_basis` elements of a result (either
// list may be null, and a key event log result has no `key_basis`): returns
// the first mismatch, or null.
const keyReportShapeError = (r) => {
  if (r.identities !== null) {
    if (!Array.isArray(r.identities)) return 'identities is neither null nor an array';
    for (const x of r.identities) {
      if (!isObj(x) || !sameKeys(x, IDENTITY_FIELDS)) return 'identity report key set is not the RFC-0002 §7.5 key set';
    }
  }
  if ('key_basis' in r && r.key_basis !== null) {
    if (!Array.isArray(r.key_basis)) return 'key_basis is neither null nor an array';
    for (const x of r.key_basis) {
      if (!isObj(x) || !sameKeys(x, BASIS_FIELDS)) return 'key_basis element key set is not the RFC-0002 §7.5 key set';
    }
  }
  return null;
};

const index = JSON.parse(readFileSync(join(vecDir, 'index.json'), 'utf8'));
// Every category must be present and non-empty, as the Go vector tests
// require: a missing or misspelled key must fail the gate, not skip it.
for (const cat of ['canonical', 'agreement', 'negotiation', 'keys']) {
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
    const descriptorShape = keyReportShapeError(v.expected);
    if (descriptorShape !== null) fail(id, `descriptor: ${descriptorShape}`);
    const shape = isObj(got) ? keyReportShapeError(got) : 'result is not an object';
    if (shape !== null) fail(id, `${name}: ${shape}`);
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

// RFC-0005 §11.3 (warded/0.6): the negotiation result object has exactly
// these keys (plus an optional top-level `detail`, never compared); each
// candidate has exactly the keys of §10.1, each conflict those of §10.4.2,
// each conflict subject `version_id`, `agreement_id` and `later_versions`,
// and each resolution the keys of §10.4.3 (no `detail` in any of them); each
// non-null candidate `result` has the RFC-0004 §9.3 keys plus an optional
// `detail`; every `identities` and `key_basis` element, outer or in a
// candidate result, has the keys of RFC-0002 §7.5.
const NEG_FIELDS = [
  'verdict', 'error', 'negotiation_id', 'state', 'members', 'heads', 'inert', 'ignored_agreements',
  'candidates', 'conflicts', 'key_revocation', 'identities', 'key_basis', 'conflict_check', 'time',
];
const CANDIDATE_FIELDS = [
  'version_id', 'version', 'agreement_id', 'amends_origin', 'proposals', 'proposers', 'counters',
  'participants', 'unadmitted', 'rejected_by', 'withdrawn', 'status', 'result',
];
const CONFLICT_FIELDS = ['versions', 'subjects', 'declarations', 'declared_by', 'affected', 'resolutions', 'status'];
const SUBJECT_FIELDS = ['version_id', 'agreement_id', 'later_versions'];
const RESOLUTION_FIELDS = ['version_id', 'outcome', 'missing_affected', 'missing_instruments', 'effective'];
// Key sets of the nested objects of a negotiation result (or of a vector's
// expected result): returns the first mismatch, or null.
const nestedShapeError = (r) => {
  const outer = keyReportShapeError(r);
  if (outer !== null) return outer;
  for (const c of Array.isArray(r.candidates) ? r.candidates : []) {
    if (!isObj(c) || !sameKeys(c, CANDIDATE_FIELDS)) return 'candidate key set is not the RFC-0005 §10.1 key set';
    if (c.result !== null && (!isObj(c.result) || !sameKeys(c.result, FIELDS, OPTIONAL))) return 'candidate result key set is not the RFC-0004 §9.3 key set';
    if (c.result !== null) {
      const inner = keyReportShapeError(c.result);
      if (inner !== null) return `candidate result: ${inner}`;
    }
  }
  for (const k of Array.isArray(r.conflicts) ? r.conflicts : []) {
    if (!isObj(k) || !sameKeys(k, CONFLICT_FIELDS)) return 'conflict key set is not the RFC-0005 §10.4.2 key set';
    for (const s of Array.isArray(k.subjects) ? k.subjects : [null]) {
      if (!isObj(s) || !sameKeys(s, SUBJECT_FIELDS)) return 'conflict subject key set is not the RFC-0005 §10.4.2 key set';
    }
    for (const x of Array.isArray(k.resolutions) ? k.resolutions : [null]) {
      if (!isObj(x) || !sameKeys(x, RESOLUTION_FIELDS)) return 'resolution key set is not the RFC-0005 §10.4.3 key set';
    }
  }
  return null;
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
  const descriptorShape = nestedShapeError(v.expected);
  if (descriptorShape !== null) fail(id, `descriptor: ${descriptorShape}`);
  const results = {};
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl(['verify-negotiation', '--at', v.verification_time, join(dir, 'negotiation.json')]);
    let got;
    try { got = JSON.parse(Buffer.from(r.out).toString('utf8')); } catch { fail(id, `${name}: unparsable output (exit ${r.code})`); continue; }
    if (!isObj(got)) { fail(id, `${name}: result is not an object`); continue; }
    if (!sameKeys(got, NEG_FIELDS, OPTIONAL)) fail(id, `${name}: result key set is not the RFC-0005 §11.3 key set: ${Object.keys(got)}`);
    const shape = nestedShapeError(got);
    if (shape !== null) fail(id, `${name}: ${shape}`);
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

// RFC-0002 §8: a key event log, verified by `keys <file>` (no time).
for (const id of index.keys) {
  total++;
  const dir = join(vecDir, id);
  const v = JSON.parse(readFileSync(join(dir, 'vector.json'), 'utf8'));
  if ('verification_time' in v) fail(id, 'descriptor: a keys/ descriptor has no verification_time');
  if (!isObj(v.expected) || !sameKeys(v.expected, KEYS_FIELDS)) fail(id, 'descriptor: expected key set is not the RFC-0002 §8 result key set');
  const descriptorShape = isObj(v.expected) ? keyReportShapeError(v.expected) : null;
  if (descriptorShape !== null) fail(id, `descriptor: ${descriptorShape}`);
  const results = {};
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl(['keys', join(dir, 'key-event-log.json')]);
    let got;
    try { got = JSON.parse(Buffer.from(r.out).toString('utf8')); } catch { fail(id, `${name}: unparsable output (exit ${r.code})`); continue; }
    if (!isObj(got)) { fail(id, `${name}: result is not an object`); continue; }
    if (!sameKeys(got, KEYS_FIELDS, OPTIONAL)) fail(id, `${name}: result key set is not the RFC-0002 §8 key set: ${Object.keys(got)}`);
    const shape = keyReportShapeError(got);
    if (shape !== null) fail(id, `${name}: ${shape}`);
    results[name] = got;
    if (r.code !== EXIT[v.expected.verdict]) fail(id, `${name}: exit ${r.code}, want ${EXIT[v.expected.verdict]}`);
    for (const f of KEYS_FIELDS) {
      if (canon(got[f]) !== canon(v.expected[f])) {
        fail(id, `${name}: ${f} = ${JSON.stringify(got[f])}, want ${JSON.stringify(v.expected[f])}`);
      }
    }
  }
  if (results.go && results.ts) {
    for (const f of KEYS_FIELDS) {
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

// `keys` takes exactly one input and no option: `--at` is a usage error.
// `keys merge` is assembler tooling of the Go CLI only (two or more
// inputs, RFC-0002 §5.9), and this script never runs it on the TypeScript
// CLI: the cases marked 'go' check that the Go CLI rejects it with fewer
// inputs, so that it never reads `merge` as a file. The TypeScript CLI,
// which has no `keys merge`, rejects it whatever follows; its own test
// (interop/ts-verifier/test/cli.test.ts) checks that.
const keysSampleId = index.keys[0];
const keysSample = join(vecDir, keysSampleId, 'key-event-log.json');
if (!existsSync(keysSample)) {
  fail('keys', `sample ${keysSample} missing`);
} else {
  const keysWant = EXIT[JSON.parse(readFileSync(join(vecDir, keysSampleId, 'vector.json'), 'utf8')).expected.verdict];
  const keysGrammar = [
    [[keysSample], keysWant],
    [[], 64],
    [[keysSample, keysSample], 64],
    [['--at', AT, keysSample], 64],
    [['--at=' + AT, keysSample], 64],
    [['-x', keysSample], 64],
    [['--', keysSample], 64],
    [['merge'], 64, 'go'],
    [['merge', keysSample], 64, 'go'],
  ];
  for (const [args, want, only] of keysGrammar) {
    total++;
    for (const [name, impl] of Object.entries(impls)) {
      if (only !== undefined && name !== only) continue;
      const r = impl(['keys', ...args]);
      if (r.code !== want) fail(`keys args ${JSON.stringify(args)}`, `${name}: exit ${r.code}, want ${want}`);
    }
  }
}

// Cross-mode inputs: an agreement bundle given to verify-negotiation and a
// negotiation bundle or a key event log given to verify all fail B2, and an
// agreement bundle given to keys fails L1 (E_SCHEMA, exit 1); the two tools
// print the same result.
for (const [command, file] of [['verify-negotiation', sample], ['verify', negSample], ['verify', keysSample], ['keys', sample]]) {
  total++;
  const outs = {};
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl(command === 'keys' ? [command, file] : [command, '--at', AT, file]);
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
  const r = spawnSync('sh', ['-c', `(sleep 0.3; cat ${shellQuote(keysSample)}) | ${cmd} keys -`]);
  const want = EXIT[JSON.parse(readFileSync(join(vecDir, keysSampleId, 'vector.json'), 'utf8')).expected.verdict];
  if (r.status !== want) fail('stdin-pipe keys', `${name}: exit ${r.status}, want ${want}`);
}

// `keys merge` into a negotiation bundle, run on the Go CLI only (assembler
// tooling, never run on the TypeScript CLI): negotiation/
// kel-outer-declaration holds alice-w's declaration in its outer
// key_events only, so its candidate stays ACCEPTED. The merge pushes the
// merged outer key events, those of the first input included, into each
// embedded bundle that judges their identity (RFC-0002 §5.9, RFC-0005
// §7.2), here the one that names alice-w. Two second inputs, on standard
// input: a log of the same events, and an empty log (only the first
// input's own outer key events are pushed down). For each, both CLIs
// verify the merged bundle, must agree, and must give the candidates of
// negotiation/kel-embedded-declaration (PENDING).
const outerId = index.negotiation.find((id) => id.endsWith('-kel-outer-declaration'));
const embeddedId = index.negotiation.find((id) => id.endsWith('-kel-embedded-declaration'));
if (outerId === undefined || embeddedId === undefined) {
  total++;
  fail('keys merge', 'negotiation vectors kel-outer-declaration and kel-embedded-declaration required');
} else {
  const negFile = join(vecDir, outerId, 'negotiation.json');
  const outerEvents = JSON.parse(readFileSync(negFile, 'utf8')).key_events;
  const at = JSON.parse(readFileSync(join(vecDir, outerId, 'vector.json'), 'utf8')).verification_time;
  const want = JSON.parse(readFileSync(join(vecDir, embeddedId, 'vector.json'), 'utf8')).expected.candidates;
  for (const [label, events] of [['same events', outerEvents], ['empty log', []]]) {
    total++;
    const id = `keys merge (${label})`;
    const log = JSON.stringify({ type: 'warded.key-event-log', key_events: events });
    const m = spawnSync(goBin, ['keys', 'merge', negFile, '-'], { input: log, maxBuffer: 8 << 20 });
    if (m.error || m.status !== 0) { fail(id, `go: exit ${m.status}`); continue; }
    const results = {};
    for (const [name, cmd, pre] of [['go', goBin, []], ['ts', process.execPath, [tsCli]]]) {
      const r = spawnSync(cmd, [...pre, 'verify-negotiation', '--at', at, '-'], { input: m.stdout, maxBuffer: 8 << 20 });
      let got = null;
      try { got = JSON.parse(Buffer.from(r.stdout).toString('utf8')); } catch { /* reported below */ }
      if (r.status !== 0 || !isObj(got)) { fail(id, `${name}: exit ${r.status} on the merged bundle`); continue; }
      results[name] = negView(got);
      if (canon(results[name].candidates) !== canon(want)) fail(id, `${name}: candidates differ from ${embeddedId}`);
    }
    if (results.go && results.ts && canon(results.go) !== canon(results.ts)) fail(id, 'go/ts disagree on the merged bundle');
  }
}

console.log(`conformance: ${total} cases (canonical ${index.canonical.length}, agreement ${index.agreement.length}, negotiation ${index.negotiation.length}, keys ${index.keys.length}), ${failures} failures (go and ts)`);
process.exit(failures === 0 ? 0 : 1);
