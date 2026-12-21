// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Warded Authors
//
// Cross-implementation conformance check: runs the Go and TypeScript
// verifier CLIs on every shared test vector (canonical: `canonicalize`;
// agreement: `verify`; negotiation: `verify-negotiation`, RFC-0005; keys:
// `keys`, RFC-0002 §8; request: `verify-request`, RFC-0007) and fails if
// their outputs or exit codes differ from each other or from the expected
// results. For `verify-request` it also compares the owner and server
// labels that both CLIs print on stderr (RFC-0007 §11.9) and the exit code
// 3 of a VALID result that names another owner or server. `keys merge`,
// assembler tooling of the Go CLI only (RFC-0002 §5.9), is run on the Go
// CLI only; both CLIs verify what it produces. It also checks the frozen
// continuity fixtures that `index.json` lists under `continuity` (RFC-0004
// §4.1.1 S5): their bytes against the manifest digests and version_ids,
// both CLIs' `canonicalize` against their bytes, and the vectors that name
// them in their descriptor's `fixture` member.
//
// Usage: node interop/conformance.mjs <go-warded-verify-binary> [testvectors-dir]

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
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
  return { code: r.status, out: r.stdout, err: r.stderr };
};
const impls = {
  go: (args) => run(goBin, args),
  ts: (args) => run(process.execPath, [tsCli, ...args]),
};
// RFC-0004 §9.3 (warded/0.8): the result object has exactly these keys,
// plus an optional free-form `detail` that is never compared.
const FIELDS = [
  'verdict', 'error', 'agreement_id', 'version_id', 'lineage', 'depends_on', 'state',
  'missing_consents', 'window', 'key_revocation', 'identities', 'key_basis', 'key_freshness',
  'delegation_revocation', 'authority', 'dependency_check', 'supersession',
];
const OPTIONAL = new Set(['detail']);
// RFC-0002 §7.5: an identity report, a `key_basis` element and a
// `key_freshness` element have exactly these keys; RFC-0002 §8: a key event
// log result has exactly KEYS_FIELDS (plus an optional `detail`, never
// compared).
const IDENTITY_FIELDS = ['identity', 'tip', 'sequence', 'terminal', 'fork', 'compromised'];
const BASIS_FIELDS = ['actor', 'key', 'basis'];
const KEY_FRESHNESS_FIELDS = ['identity', 'freshness', 'witnessed_at'];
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
// Key sets of the `identities`, `key_basis` and `key_freshness` elements of
// a result (each list may be null; a key event log result has neither
// `key_basis` nor `key_freshness`, and a negotiation result has no
// `key_freshness`): returns the first mismatch, or null.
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
  if ('key_freshness' in r && r.key_freshness !== null) {
    if (!Array.isArray(r.key_freshness)) return 'key_freshness is neither null nor an array';
    for (const x of r.key_freshness) {
      if (!isObj(x) || !sameKeys(x, KEY_FRESHNESS_FIELDS)) return 'key_freshness element key set is not the RFC-0002 §7.5 key set';
    }
  }
  return null;
};

const index = JSON.parse(readFileSync(join(vecDir, 'index.json'), 'utf8'));
// Every category must be present and non-empty, as the Go vector tests
// require: a missing or misspelled key must fail the gate, not skip it.
for (const cat of ['canonical', 'agreement', 'negotiation', 'keys', 'request']) {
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

// RFC-0005 §11.3 (warded/0.8): the negotiation result object has exactly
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

// RFC-0007 §9.2 (warded/0.8): the request result object has exactly these
// keys (plus an optional top-level `detail`, never compared); `authority`,
// when set, has exactly `chain` and `status_times`; the `agreement`
// summary, when set, exactly `verdict`, `error`, `version_id` and `window`;
// every `identities`, `key_basis` and `key_freshness` element has the keys
// of RFC-0002 §7.5.
const REQ_FIELDS = [
  'verdict', 'error', 'request_id', 'owner', 'agent', 'server', 'action', 'resource', 'resources',
  'args', 'authority', 'delegation_revocation', 'key_revocation', 'identities', 'key_basis', 'key_freshness',
  'agreement',
];
const REQ_AUTHORITY_FIELDS = ['chain', 'status_times'];
const AGREEMENT_SUMMARY_FIELDS = ['verdict', 'error', 'version_id', 'window'];
const requestShapeError = (r) => {
  const keys = keyReportShapeError(r);
  if (keys !== null) return keys;
  if (r.authority !== null && (!isObj(r.authority) || !sameKeys(r.authority, REQ_AUTHORITY_FIELDS))) {
    return 'authority key set is not the RFC-0007 §9.2 key set';
  }
  if (r.agreement !== null && (!isObj(r.agreement) || !sameKeys(r.agreement, AGREEMENT_SUMMARY_FIELDS))) {
    return 'agreement summary key set is not the RFC-0007 §9.2 key set';
  }
  return null;
};
const withoutDetail = (r) => Object.fromEntries(Object.entries(r).filter(([k]) => k !== 'detail'));
// The owner and server labels of `verify-request` on stderr, without the
// program name that prefixes each line (`warded-verify: `, `cli.ts: `):
// exactly one `owner: ...` line, then one `server: ...` line.
const labelsOf = (stderr) =>
  Buffer.from(stderr).toString('utf8').split('\n')
    .map((l) => /^[^:]+: ((?:owner|server): .*)$/.exec(l)?.[1])
    .filter((l) => l !== undefined);
// Runs `verify-request` on both CLIs; checks the result against `want`
// (a vector's expected result), the exit code against `wantCode`, the
// labels against the predicates `wantLabels` (owner, server), and the two
// CLIs against each other, labels included. Returns the Go result.
const checkRequestRun = (id, args, want, wantCode, wantLabels) => {
  const results = {};
  const labels = {};
  for (const [name, impl] of Object.entries(impls)) {
    const r = impl(['verify-request', ...args]);
    let got;
    try { got = JSON.parse(Buffer.from(r.out).toString('utf8')); } catch { fail(id, `${name}: unparsable output (exit ${r.code})`); continue; }
    if (!isObj(got)) { fail(id, `${name}: result is not an object`); continue; }
    if (!sameKeys(got, REQ_FIELDS, OPTIONAL)) fail(id, `${name}: result key set is not the RFC-0007 §9.2 key set: ${Object.keys(got)}`);
    const shape = requestShapeError(got);
    if (shape !== null) fail(id, `${name}: ${shape}`);
    results[name] = withoutDetail(got);
    if (r.code !== wantCode) fail(id, `${name}: exit ${r.code}, want ${wantCode}`);
    for (const f of REQ_FIELDS) {
      if (canon(got[f]) !== canon(want[f])) fail(id, `${name}: ${f} = ${JSON.stringify(got[f])}, want ${JSON.stringify(want[f])}`);
    }
    labels[name] = labelsOf(r.err);
    const [ownerLabel, serverLabel] = labels[name];
    if (labels[name].length !== 2 || !ownerLabel.startsWith('owner: ') || !serverLabel.startsWith('server: ')) {
      fail(id, `${name}: stderr labels ${JSON.stringify(labels[name])}, want one owner and one server label`);
    } else if (!wantLabels[0].test(ownerLabel) || !wantLabels[1].test(serverLabel)) {
      fail(id, `${name}: stderr labels ${JSON.stringify(labels[name])}, want ${wantLabels.map(String).join(' and ')}`);
    }
  }
  if (results.go && results.ts) {
    for (const f of REQ_FIELDS) {
      if (canon(results.go[f]) !== canon(results.ts[f])) fail(id, `go/ts disagree on ${f}`);
    }
    if (canon(labels.go) !== canon(labels.ts)) fail(id, `go/ts disagree on the stderr labels: ${JSON.stringify(labels.go)} vs ${JSON.stringify(labels.ts)}`);
  }
  return results.go;
};
const NOT_COMPARED = (what) => new RegExp(`^${what}: not compared with any expected ${what} \\(no --${what}\\)$`);
const NAMES_NONE = (what) => new RegExp(`^${what}: not compared \\(the result names no ${what}\\)$`);
const MATCHES = (what) => new RegExp(`^${what}: matches the expected ${what}$`);
const MISMATCH = (what, got, expected) => new RegExp(`^${what}: MISMATCH: the result names ${got}, expected ${expected}$`);
// Test identities (testvectors/keys.json): `alice`, the owner of the
// baseline chains, and `server-g`, the server of the baseline requests.
const testKeys = JSON.parse(readFileSync(join(vecDir, 'keys.json'), 'utf8'));
const didOf = (name) => {
  const k = Array.isArray(testKeys) ? testKeys.find((x) => x.name === name) : testKeys[name];
  const did = typeof k === 'string' ? k : k?.did;
  if (typeof did !== 'string') throw new Error(`keys.json: no did for ${name}`);
  return did;
};
const ALICE = didOf('alice');
const SERVER_G = didOf('server-g');
const MALLORY = didOf('mallory');

// Every request vector, twice on each CLI: without --owner and --server
// (both labelled "not compared"), and with the expected owner and server of
// the result, or alice and server-g where the result names none (labelled
// "matches", or "not compared" because the result names none). The options
// never change the result or, since they match, the exit code.
for (const id of index.request) {
  total++;
  const dir = join(vecDir, id);
  const v = JSON.parse(readFileSync(join(dir, 'vector.json'), 'utf8'));
  if (!isObj(v.expected) || !sameKeys(v.expected, REQ_FIELDS)) fail(id, 'descriptor: expected key set is not the RFC-0007 §9.2 key set');
  const descriptorShape = isObj(v.expected) ? requestShapeError(v.expected) : null;
  if (descriptorShape !== null) fail(id, `descriptor: ${descriptorShape}`);
  const file = join(dir, 'request-bundle.json');
  const code = EXIT[v.expected.verdict];
  checkRequestRun(id, ['--at', v.verification_time, file], v.expected, code, [NOT_COMPARED('owner'), NOT_COMPARED('server')]);
  const owner = v.expected.owner ?? ALICE;
  const server = v.expected.server ?? SERVER_G;
  checkRequestRun(`${id} (--owner, --server)`, ['--at', v.verification_time, '--owner', owner, '--server', server, file], v.expected, code, [
    v.expected.owner === null ? NAMES_NONE('owner') : MATCHES('owner'),
    v.expected.server === null ? NAMES_NONE('server') : MATCHES('server'),
  ]);
}

// A result compared with another owner or server: exit 3 if it is VALID,
// else the exit code of its verdict, with a MISMATCH label for each actor
// that the result names and that differs. Every VALID request vector, the
// first INDETERMINATE one that names an owner, the first that names a
// server but no owner, and the first INVALID one, with mallory as the
// expected owner, then as the expected server, then as both.
{
  const expectedOf = (id) => JSON.parse(readFileSync(join(vecDir, id, 'vector.json'), 'utf8')).expected;
  const firstWhere = (pred) => index.request.find((id) => pred(expectedOf(id)));
  const ids = [...new Set([
    ...index.request.filter((id) => expectedOf(id).verdict === 'VALID'),
    firstWhere((e) => e.verdict === 'INDETERMINATE' && e.owner !== null),
    firstWhere((e) => e.verdict === 'INDETERMINATE' && e.owner === null && e.server !== null),
    firstWhere((e) => e.verdict === 'INVALID'),
  ].filter((x) => x !== undefined))];
  if (!index.request.some((id) => expectedOf(id).verdict === 'INDETERMINATE' && expectedOf(id).owner !== null)) {
    total++;
    fail('verify-request', 'no INDETERMINATE request vector that names an owner');
  }
  for (const id of ids) {
    const dir = join(vecDir, id);
    const v = JSON.parse(readFileSync(join(dir, 'vector.json'), 'utf8'));
    const file = join(dir, 'request-bundle.json');
    const label = (what, expected) => {
      const got = v.expected[what];
      if (got === null) return NAMES_NONE(what);
      return got === expected ? MATCHES(what) : MISMATCH(what, got, expected);
    };
    for (const [owner, server] of [[MALLORY, v.expected.server ?? SERVER_G], [v.expected.owner ?? ALICE, MALLORY], [MALLORY, MALLORY]]) {
      total++;
      const mismatch = (v.expected.owner !== null && v.expected.owner !== owner) || (v.expected.server !== null && v.expected.server !== server);
      const code = v.expected.verdict === 'VALID' && mismatch ? 3 : EXIT[v.expected.verdict];
      checkRequestRun(`${id} (--owner ${owner === MALLORY ? 'mallory' : 'expected'}, --server ${server === MALLORY ? 'mallory' : 'expected'})`,
        ['--at', v.verification_time, '--owner', owner, '--server', server, file], v.expected, code, [label('owner', owner), label('server', server)]);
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
  // --owner and --server belong to verify-request only.
  [['--at', AT, '--owner', ALICE, sample], 64],
  [['--at', AT, '--server=' + SERVER_G, sample], 64],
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

// `verify-request`: the grammar of `verify`, plus --owner and --server
// (separate or `=` form, at most once each, any position; a separate option
// takes the next argument as its value). After parsing: --at present, then
// exactly one file, then each expected actor passes the syntax rules of
// RFC-0002 §3.3 (did:key rules 1–4 or did:warded W1; key validity rules are
// not applied, so a small-order did:key is accepted). The sample is VALID
// at its time (exit 0), names alice and server-g, and exits 3 with another
// owner or server.
const reqSampleId = index.request.find((id) => JSON.parse(readFileSync(join(vecDir, id, 'vector.json'), 'utf8')).expected.verdict === 'VALID');
const reqSample = reqSampleId === undefined ? undefined : join(vecDir, reqSampleId, 'request-bundle.json');
const reqAt = reqSampleId === undefined ? undefined : JSON.parse(readFileSync(join(vecDir, reqSampleId, 'vector.json'), 'utf8')).verification_time;
// A did:key that satisfies rules 1–4 but names a small-order point, which
// rules 5–6 reject (RFC-0002 §3.1): accepted as an expected actor.
const SMALL_ORDER = 'did:key:z6MkeXATEjyXENzBXBxgC5EHk2JE5aqd7qMGGtDpLUH1e2Sj';
if (reqSample === undefined) {
  total++;
  fail('verify-request', 'no VALID request vector for the grammar checks');
} else {
  const sampleReq = JSON.parse(readFileSync(join(vecDir, reqSampleId, 'vector.json'), 'utf8')).expected;
  const O = sampleReq.owner;
  const S = sampleReq.server;
  const requestGrammar = [
    [['--at', reqAt, reqSample], 0],
    [['--at=' + reqAt, reqSample], 0],
    [[reqSample, '--at', reqAt], 0],
    [['-at', reqAt, reqSample], 64],
    [['--at', reqAt, '--', reqSample], 64],
    [['--at', reqAt, '--at', reqAt, reqSample], 64],
    [['--at', reqAt], 64],
    [['--at', reqAt, reqSample, reqSample], 64],
    [[reqSample], 64],
    [['--at=', reqSample], 64],
    [['--at', '2026-12-10T09:03:00+01:00', reqSample], 64],
    [['--at', reqAt, '--owner', O, reqSample], 0],
    [['--owner=' + O, '--at', reqAt, reqSample], 0],
    [[reqSample, '--server', S, '--at', reqAt, '--owner', O], 0],
    [['--at', reqAt, '--server=' + S, reqSample], 0],
    [['--at', reqAt, '--owner', MALLORY, reqSample], 3],
    [['--at', reqAt, '--server', MALLORY, reqSample], 3],
    [['--at', reqAt, '--owner', SMALL_ORDER, reqSample], 3],
    [['--at', reqAt, '--owner', 'did:warded:' + '0'.repeat(64), reqSample], 3],
    [['--at', reqAt, '--owner', O, '--owner', O, reqSample], 64],
    [['--at', reqAt, '--server=' + S, '--server', S, reqSample], 64],
    [['--at', reqAt, reqSample, '--owner'], 64],
    [['--at', reqAt, reqSample, '--server'], 64],
    [['--at', reqAt, '--owner', '', reqSample], 64],
    [['--at', reqAt, '--owner=', reqSample], 64],
    [['--at', reqAt, '--server=', reqSample], 64],
    [['--at', reqAt, '--owner', '-', reqSample], 64],
    [['--at', reqAt, '--owner', O + ' ', reqSample], 64],
    [['--at', reqAt, '--owner', O.slice(0, -1), reqSample], 64],
    [['--at', reqAt, '--owner', 'did:warded:abc', reqSample], 64],
    [['--at', reqAt, '--server', 'did:warded:' + '0'.repeat(63) + 'A', reqSample], 64],
    [['--at', reqAt, '--Owner', O, reqSample], 64],
    [['--at', reqAt, '-owner', O, reqSample], 64],
    [['--at', reqAt, '--owner-x', O, reqSample], 64],
    [['--owner', O, reqSample], 64],
    [['--owner', '--at', reqAt, reqSample], 64],
    [['--at', reqAt, '--owner', O], 64],
    [['--at', 'x', '--owner', O, reqSample], 64],
  ];
  for (const [args, want] of requestGrammar) {
    total++;
    for (const [name, impl] of Object.entries(impls)) {
      const r = impl(['verify-request', ...args]);
      if (r.code !== want) fail(`verify-request args ${JSON.stringify(args)}`, `${name}: exit ${r.code}, want ${want}`);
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
// agreement bundle given to keys fails L1 (E_SCHEMA, exit 1); a request
// bundle fails B2 of verify and verify-negotiation and L1 of keys, and an
// agreement bundle, a negotiation bundle or a key event log given to
// verify-request fails QB1 or QB2 (E_SCHEMA, exit 1); the two tools print
// the same result.
const crossMode = [['verify-negotiation', sample], ['verify', negSample], ['verify', keysSample], ['keys', sample]];
if (reqSample !== undefined) {
  crossMode.push(['verify', reqSample], ['verify-negotiation', reqSample], ['keys', reqSample]);
  crossMode.push(['verify-request', sample], ['verify-request', negSample], ['verify-request', keysSample]);
}
for (const [command, file] of crossMode) {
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
  if (reqSample !== undefined) {
    const r = spawnSync('sh', ['-c', `(sleep 0.3; cat ${shellQuote(reqSample)}) | ${cmd} verify-request --at ${reqAt} -`]);
    if (r.status !== 0) fail('stdin-pipe verify-request', `${name}: exit ${r.status}, want 0`);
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

// `keys merge` into a request bundle, run on the Go CLI only (assembler
// tooling): request/warded-bound-counterparty-key-events holds bob-w's
// inception in the request bundle's key_events only, so its embedded
// agreement run is INDETERMINATE E_KEL_MISSING and the request
// INDETERMINATE E_AGREEMENT_UNCONFIRMED (the request bundle's key events
// never apply to the embedded bundle, RFC-0007 §5.1). A merge with an empty
// log pushes the first input's own key events into the embedded bundle that
// judges bob-w (RFC-0002 §5.9). Both CLIs verify the merged bundle and must
// agree: the request fields are unchanged, and the bound agreement, now
// presented with bob-w's key events, is VALID within its validity period,
// so the request is VALID.
const boundId = index.request.find((id) => id.endsWith('-warded-bound-counterparty-key-events'));
total++;
if (boundId === undefined) {
  fail('keys merge (request)', 'request vector warded-bound-counterparty-key-events required');
} else {
  const id = 'keys merge (request bundle)';
  const reqFile = join(vecDir, boundId, 'request-bundle.json');
  const bv = JSON.parse(readFileSync(join(vecDir, boundId, 'vector.json'), 'utf8'));
  const log = JSON.stringify({ type: 'warded.key-event-log', key_events: [] });
  const m = spawnSync(goBin, ['keys', 'merge', reqFile, '-'], { input: log, maxBuffer: 8 << 20 });
  if (m.error || m.status !== 0) {
    fail(id, `go: exit ${m.status}`);
  } else {
    const results = {};
    for (const [name, cmd, pre] of [['go', goBin, []], ['ts', process.execPath, [tsCli]]]) {
      const r = spawnSync(cmd, [...pre, 'verify-request', '--at', bv.verification_time, '-'], { input: m.stdout, maxBuffer: 8 << 20 });
      let got = null;
      try { got = JSON.parse(Buffer.from(r.stdout).toString('utf8')); } catch { /* reported below */ }
      if (r.status !== 0 || !isObj(got)) { fail(id, `${name}: exit ${r.status} on the merged bundle`); continue; }
      results[name] = withoutDetail(got);
      for (const f of REQ_FIELDS) {
        if (['verdict', 'error', 'agreement'].includes(f)) continue;
        if (canon(got[f]) !== canon(bv.expected[f])) fail(id, `${name}: ${f} = ${JSON.stringify(got[f])}, want ${JSON.stringify(bv.expected[f])}`);
      }
      const want = { verdict: 'VALID', error: null, version_id: bv.expected.agreement?.version_id, window: 'WITHIN_VALIDITY' };
      if (canon(got.agreement) !== canon(want)) fail(id, `${name}: agreement = ${JSON.stringify(got.agreement)}, want ${JSON.stringify(want)}`);
    }
    if (results.go && results.ts && canon(results.go) !== canon(results.ts)) fail(id, 'go/ts disagree on the merged request bundle');
  }
}

// `keys merge` of witness checkpoints, run on the Go CLI only (assembler
// tooling): negotiation/witness-negotiation-stale embeds a bundle of Vx
// without witness_checkpoints, so its candidate is PENDING with inner
// E_KEY_STATE_STALE. The second input, on standard input, is an object
// whose witness_checkpoints are those of the embedded bundle of
// negotiation/witness-negotiation-fresh. The merge pushes them, by the
// identity they name, into the embedded bundle that judges alice-x and
// bob-x, never into the outer record (RFC-0002 §5.9, RFC-0005 §7.1). Both
// CLIs verify the merged bundle, must agree, and must give the candidates
// of witness-negotiation-fresh (ACCEPTED, inner key_revocation fresh).
const wStaleId = index.negotiation.find((id) => id.endsWith('-witness-negotiation-stale'));
const wFreshId = index.negotiation.find((id) => id.endsWith('-witness-negotiation-fresh'));
total++;
if (wStaleId === undefined || wFreshId === undefined) {
  fail('keys merge (checkpoints)', 'negotiation vectors witness-negotiation-stale and witness-negotiation-fresh required');
} else {
  const id = 'keys merge (checkpoints)';
  const negFile = join(vecDir, wStaleId, 'negotiation.json');
  const freshBundle = JSON.parse(readFileSync(join(vecDir, wFreshId, 'negotiation.json'), 'utf8'));
  const fv = JSON.parse(readFileSync(join(vecDir, wFreshId, 'vector.json'), 'utf8'));
  const input = JSON.stringify({ witness_checkpoints: freshBundle.agreements[0].witness_checkpoints });
  const m = spawnSync(goBin, ['keys', 'merge', negFile, '-'], { input, maxBuffer: 8 << 20 });
  let merged = null;
  try { merged = JSON.parse(Buffer.from(m.stdout).toString('utf8')); } catch { /* reported below */ }
  if (m.error || m.status !== 0 || !isObj(merged)) {
    fail(id, `go: exit ${m.status}`);
  } else if ('witness_checkpoints' in merged) {
    fail(id, 'go: the merged negotiation bundle has an outer witness_checkpoints member');
  } else {
    const results = {};
    for (const [name, cmd, pre] of [['go', goBin, []], ['ts', process.execPath, [tsCli]]]) {
      const r = spawnSync(cmd, [...pre, 'verify-negotiation', '--at', fv.verification_time, '-'], { input: m.stdout, maxBuffer: 8 << 20 });
      let got = null;
      try { got = JSON.parse(Buffer.from(r.stdout).toString('utf8')); } catch { /* reported below */ }
      if (r.status !== 0 || !isObj(got)) { fail(id, `${name}: exit ${r.status} on the merged bundle`); continue; }
      results[name] = negView(got);
      if (canon(results[name].candidates) !== canon(fv.expected.candidates)) fail(id, `${name}: candidates differ from ${wFreshId}`);
    }
    if (results.go && results.ts && canon(results.go) !== canon(results.ts)) fail(id, 'go/ts disagree on the merged bundle');
  }
}

// Continuity fixtures (RFC-0004 §4.1.1 S5, testvectors/README.md,
// "Continuity fixtures"): every directory listed under `continuity` holds
// a manifest.json; each fixture file has the manifest's SHA-256 digest,
// is the canonical form that both CLIs' `canonicalize` reproduce, and
// hashes to the manifest's version_id under the manifest's hash_tag. A
// descriptor's `fixture` member names "<directory>/<fixture name>"; the
// vector must then carry the fixture's agreement_id (an agreement vector:
// expected.agreement_id; a negotiation vector: the agreement_id of a
// candidate or conflict subject), and every VALID agreement vector named
// cont-* with a non-empty expected lineage must name a fixture.
const sha256hex = (b) => createHash('sha256').update(b).digest('hex');
const fixtures = new Map();
if (!Array.isArray(index.continuity) || index.continuity.length === 0) {
  total++;
  fail('index', 'no continuity fixture directories in index.json');
} else {
  for (const cdir of index.continuity) {
    total++;
    const mpath = join(vecDir, cdir, 'manifest.json');
    let m;
    try { m = JSON.parse(readFileSync(mpath, 'utf8')); } catch { fail(cdir, 'unreadable manifest.json'); continue; }
    if (typeof m.spec !== 'string' || m.hash_tag !== 'warded/v1/agreement-version' || !Array.isArray(m.fixtures) || m.fixtures.length === 0) {
      fail(cdir, 'manifest: spec, hash_tag or fixtures');
      continue;
    }
    for (const f of m.fixtures) {
      total++;
      const id = `${cdir}/${f.name}`;
      const path = join(vecDir, cdir, f.file);
      if (!existsSync(path)) { fail(id, `no file ${f.file}`); continue; }
      const bytes = readFileSync(path);
      if (sha256hex(bytes) !== f.sha256) fail(id, 'sha256 differs from the manifest');
      const vid = 'sha256:' + sha256hex(Buffer.concat([Buffer.from(m.hash_tag, 'utf8'), Buffer.from([0]), bytes]));
      if (vid !== f.version_id) fail(id, `version_id ${vid}, manifest ${f.version_id}`);
      let obj = null;
      try { obj = JSON.parse(bytes.toString('utf8')); } catch { fail(id, 'not JSON'); }
      if (isObj(obj) && (obj.spec !== m.spec || obj.version !== f.version)) fail(id, 'spec or version differs from the manifest');
      if (typeof f.agreement_id !== 'string' || (f.version === 1 && f.agreement_id !== f.version_id)) fail(id, 'agreement_id');
      for (const [name, impl] of Object.entries(impls)) {
        const r = impl(['canonicalize', path]);
        if (r.code !== 0 || !Buffer.from(r.out).equals(bytes)) fail(id, `${name}: canonicalize does not reproduce the fixture bytes`);
      }
      if (f.key_events !== undefined) {
        const kpath = join(vecDir, cdir, f.key_events.file);
        if (!existsSync(kpath)) { fail(id, `no file ${f.key_events.file}`); continue; }
        const kb = readFileSync(kpath);
        if (sha256hex(kb) !== f.key_events.sha256) fail(id, 'key events sha256 differs from the manifest');
        try { if (!Array.isArray(JSON.parse(kb.toString('utf8')))) fail(id, 'key events are not an array'); } catch { fail(id, 'key events are not JSON'); }
      }
      fixtures.set(id, f);
    }
  }
}
let fixtureRefs = 0;
const fixtureOf = (id, v) => {
  if (v.fixture === undefined) return null;
  fixtureRefs++;
  total++;
  const f = fixtures.get(v.fixture);
  if (f === undefined) fail(id, `unknown fixture ${v.fixture}`);
  return f ?? null;
};
for (const id of index.agreement) {
  const v = JSON.parse(readFileSync(join(vecDir, id, 'vector.json'), 'utf8'));
  const f = fixtureOf(id, v);
  if (f !== null && v.expected.agreement_id !== f.agreement_id) fail(id, `agreement_id is not the one recorded for ${v.fixture}`);
  if (/^agreement\/\d+-cont-/.test(id) && v.expected.verdict === 'VALID' && Array.isArray(v.expected.lineage) &&
      v.expected.lineage.length > 0 && v.fixture === undefined) {
    total++;
    fail(id, 'a VALID carry-forward names no fixture');
  }
}
for (const id of index.negotiation) {
  const v = JSON.parse(readFileSync(join(vecDir, id, 'vector.json'), 'utf8'));
  const f = fixtureOf(id, v);
  if (f === null) continue;
  const ids = [
    ...(v.expected.candidates ?? []).map((c) => c.agreement_id),
    ...(v.expected.conflicts ?? []).flatMap((c) => c.subjects.map((x) => x.agreement_id)),
  ];
  if (!ids.includes(f.agreement_id)) fail(id, `no candidate or subject with the agreement_id recorded for ${v.fixture}`);
}

console.log(`conformance: ${total} cases (canonical ${index.canonical.length}, agreement ${index.agreement.length}, negotiation ${index.negotiation.length}, keys ${index.keys.length}, request ${index.request.length}, continuity ${fixtures.size} fixtures named by ${fixtureRefs} vectors), ${failures} failures (go and ts)`);
process.exit(failures === 0 ? 0 : 1);
